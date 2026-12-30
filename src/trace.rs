// SPDX-License-Identifier: GPL-2.0-only
// Based on ui/net.c of mtr, rewritten in Rust and changed for mtr-windows in 2026.
// Copyright (C) 1997,1998 Matt Kimball

//! Trace state and statistics, ported from upstream `ui/net.c`. No I/O happens here.

use std::collections::HashMap;
use std::net::IpAddr;
use std::ops::Range;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant, SystemTime};

pub const MAX_HOPS: usize = 256;
pub const MAX_ADDRESSES: usize = 128;
pub const SAVED_PINGS: usize = 400;
pub const MIN_PACKET: i32 = 28;
pub const MAX_PACKET: i32 = 65_535;

/// No probe was sent in this slot of the ping history.
pub const PING_UNUSED: i32 = -2;
/// A probe was sent in this slot and no reply has arrived.
pub const PING_UNANSWERED: i32 = -1;

/// Marks a history slot without a known address.
const NO_ADDRESS: u8 = u8::MAX;
/// A probe unanswered for this long, or for twice the hop's worst reply, is treated as lost by
/// the history even though its timeout has not passed.
const LATE_REPLY: Duration = Duration::from_secs(1);

const MIN_SEQUENCE: u32 = 33_000;
const SEQUENCE_COUNT: u32 = 65_536 - MIN_SEQUENCE;
const INITIAL_HOP_ESTIMATE: usize = 10;

static NEXT_EPOCH: AtomicU32 = AtomicU32::new(0);
/// Shared by every trace, so late replies to an old trace rarely match a new sequence.
static NEXT_SEQUENCE: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProbeToken {
    pub epoch: u32,
    pub sequence: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Icmp,
    Udp,
    Tcp,
}

impl Protocol {
    pub fn name(self) -> &'static str {
        match self {
            Protocol::Icmp => "ICMP",
            Protocol::Udp => "UDP",
            Protocol::Tcp => "TCP",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ProbeRequest {
    pub token: ProbeToken,
    pub ttl: u8,
    pub size: u16,
    pub pattern: u8,
    pub tos: u8,
    pub protocol: Protocol,
    pub target: IpAddr,
    pub scope_id: u32,
    /// Unspecified lets Windows pick the source, so a trace survives an address change.
    pub source: IpAddr,
    pub port: Option<u16>,
    pub local_port: Option<u16>,
    pub timeout: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Reply(IpAddr),
    TtlExpired(IpAddr),
    Unreachable(IpAddr),
    TimedOut,
    SendFailed(u32),
}

#[derive(Clone, Copy, Debug)]
pub struct ProbeResult {
    pub token: ProbeToken,
    pub outcome: Outcome,
    pub rtt: Duration,
}

/// What a recorded answer changed, for outputs that log every event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Recorded {
    pub hop: usize,
    pub address: IpAddr,
    pub microseconds: i32,
    /// The address had never answered at this hop.
    pub new_address: bool,
    /// The hop's latest address changed.
    pub latest_changed: bool,
}

/// One probe of the ping history whose fate is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample {
    /// Round number; the same for all hops of a round.
    pub column: u64,
    /// Microseconds, or `PING_UNANSWERED`.
    pub ping: i32,
    pub address: Option<IpAddr>,
}

impl Sample {
    pub fn is_lost(&self) -> bool {
        self.ping == PING_UNANSWERED
    }
}

/// Nearest-rank percentile; `None` without values. Reorders the values.
pub fn percentile(values: &mut [i32], percent: usize) -> Option<i32> {
    let rank = (values.len() * percent).div_ceil(100).max(1);

    if rank > values.len() {
        return None;
    }

    Some(*values.select_nth_unstable(rank - 1).1)
}

/// Probe settings. The live screen changes them while the trace runs.
#[derive(Clone, Debug)]
pub struct TraceSettings {
    pub protocol: Protocol,
    pub first_ttl: u8,
    pub max_ttl: u8,
    /// TTL that must be reached before the trace may stop; 0 means none.
    pub due_ttl: u8,
    pub max_unknown: i32,
    /// Negative means a random size up to the absolute value.
    pub packet_size: i32,
    /// Negative means a random pattern.
    pub bit_pattern: i32,
    pub tos: u8,
    pub port: Option<u16>,
    pub local_port: Option<u16>,
    pub timeout: Duration,
    pub cache: Option<Duration>,
}

impl Default for TraceSettings {
    fn default() -> Self {
        Self {
            protocol: Protocol::Icmp,
            first_ttl: 1,
            max_ttl: 30,
            due_ttl: 0,
            max_unknown: 12,
            packet_size: 64,
            bit_pattern: 0,
            tos: 0,
            port: None,
            local_port: None,
            timeout: Duration::from_secs(10),
            cache: None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Destination {
    pub target: IpAddr,
    pub scope_id: u32,
    pub source: IpAddr,
}

/// Statistics of one TTL. Times are whole microseconds, truncated as upstream does.
#[derive(Clone, Debug)]
pub struct Hop {
    /// Latest address that answered.
    pub address: Option<IpAddr>,
    /// Every address that has answered, in order of appearance.
    pub addresses: Vec<IpAddr>,
    pub unreachable: bool,
    pub up: bool,
    pub sent: i32,
    pub received: i32,
    pub last: i32,
    pub best: i32,
    pub worst: i32,
    pub average: i32,
    pub geometric_mean: i32,
    pub jitter: i32,
    pub mean_jitter: i32,
    pub worst_jitter: i32,
    pub interarrival_jitter: i32,
    squared_differences: i64,
    icmp_reply: bool,
    in_transit: bool,
    unanswered: bool,
    seen: Option<Instant>,
    /// Ring indexed by history column modulo its length.
    saved: Box<[i32; SAVED_PINGS]>,
    /// Index into `addresses` of the host that answered, in the same ring.
    answered_by: Box<[u8; SAVED_PINGS]>,
}

impl Default for Hop {
    fn default() -> Self {
        Self {
            address: None,
            addresses: Vec::new(),
            unreachable: false,
            up: false,
            sent: 0,
            received: 0,
            last: 0,
            best: 0,
            worst: 0,
            average: 0,
            geometric_mean: 0,
            jitter: 0,
            mean_jitter: 0,
            worst_jitter: 0,
            interarrival_jitter: 0,
            squared_differences: 0,
            icmp_reply: false,
            in_transit: false,
            unanswered: false,
            seen: None,
            saved: Box::new([PING_UNUSED; SAVED_PINGS]),
            answered_by: Box::new([NO_ADDRESS; SAVED_PINGS]),
        }
    }
}

impl Hop {
    /// Probes whose fate is known, which excludes the one still in transit.
    pub fn completed(&self) -> i32 {
        self.sent - i32::from(self.in_transit)
    }

    /// Loss in thousandths of a percent.
    pub fn loss(&self) -> i32 {
        let completed = self.completed();

        if completed == 0 {
            return 0;
        }

        (1000.0 * (100.0 - 100.0 * f64::from(self.received) / f64::from(completed))) as i32
    }

    pub fn dropped(&self) -> i32 {
        self.completed() - self.received
    }

    pub fn standard_deviation(&self) -> i32 {
        if self.received < 2 {
            return 0;
        }

        (self.squared_differences as f64 / (f64::from(self.received) - 1.0)).sqrt() as i32
    }

    /// Percentile of the saved replies in microseconds, or 0 without any.
    pub fn percentile(&self, percent: usize) -> i32 {
        // The live screen asks for this many times per frame, so it does not allocate.
        let mut replies = [0; SAVED_PINGS];
        let mut count = 0;

        for (slot, &ping) in replies
            .iter_mut()
            .zip(self.saved.iter().filter(|&&ping| ping >= 0))
        {
            *slot = ping;
            count += 1;
        }

        percentile(&mut replies[..count], percent).unwrap_or_default()
    }

    fn add_sample(&mut self, microseconds: i32) {
        self.jitter = (microseconds - self.last).abs();
        self.last = microseconds;

        if self.received < 1 {
            self.best = microseconds;
            self.worst = microseconds;
            self.geometric_mean = microseconds;
            self.average = 0;
            self.squared_differences = 0;
            self.jitter = 0;
            self.worst_jitter = 0;
            self.interarrival_jitter = 0;
        }

        self.best = self.best.min(microseconds);
        self.worst = self.worst.max(microseconds);
        self.worst_jitter = self.worst_jitter.max(self.jitter);
        self.received += 1;

        let count = f64::from(self.received);
        let old_average = self.average;
        let from_old = f64::from(microseconds) - f64::from(old_average);
        self.average = (f64::from(old_average) + from_old / count) as i32;

        let from_new = f64::from(microseconds) - f64::from(self.average);
        self.squared_differences = (self.squared_differences as f64 + from_old * from_new) as i64;

        self.mean_jitter += (self.jitter - self.mean_jitter) / self.received;
        // RFC 1889, A.8.
        self.interarrival_jitter += self.jitter - ((self.interarrival_jitter + 8) >> 4);

        if self.received > 1 {
            let previous = f64::from(self.geometric_mean).powf((count - 1.0) / count);
            self.geometric_mean = (previous * f64::from(microseconds).powf(1.0 / count)) as i32;
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct InFlight {
    hop: usize,
    column: u64,
    protocol: Protocol,
    sent: Instant,
}

#[derive(Debug)]
pub struct Trace {
    pub settings: TraceSettings,
    destination: Destination,
    hops: Vec<Hop>,
    in_flight: HashMap<u16, InFlight>,
    epoch: u32,
    /// Newest column of the ping history, shared by all hops.
    column: u64,
    /// When each history column was opened, in the same ring as the pings.
    column_times: Vec<Option<SystemTime>>,
    batch_at: usize,
    hop_estimate: usize,
    /// Hop where the target itself last answered.
    target_hop: usize,
    rounds: u32,
    batch_size: u16,
    batch_pattern: u8,
    send_error: Option<u32>,
}

impl Trace {
    pub fn new(settings: TraceSettings, destination: Destination) -> Self {
        let mut trace = Self {
            settings,
            destination,
            hops: Vec::new(),
            in_flight: HashMap::new(),
            epoch: 0,
            column: 0,
            column_times: Vec::new(),
            batch_at: 0,
            hop_estimate: INITIAL_HOP_ESTIMATE,
            target_hop: 0,
            rounds: 0,
            batch_size: 0,
            batch_pattern: 0,
            send_error: None,
        };
        trace.reset();
        trace
    }

    /// Clears all statistics. Answers to earlier probes are ignored from now on.
    pub fn reset(&mut self) {
        self.hops.clear();
        self.hops.resize_with(MAX_HOPS, Hop::default);
        self.in_flight.clear();
        self.epoch = NEXT_EPOCH.fetch_add(1, Ordering::Relaxed);
        self.column = 0;
        self.column_times = vec![None; SAVED_PINGS];
        self.batch_at = self.first();
        self.hop_estimate = INITIAL_HOP_ESTIMATE;
        self.target_hop = 0;
        self.rounds = 0;
        self.send_error = None;
    }

    pub fn target(&self) -> IpAddr {
        self.destination.target
    }

    pub fn hop(&self, at: usize) -> &Hop {
        &self.hops[at]
    }

    /// Hops expected per round, which sets the spacing between probes.
    pub fn hop_estimate(&self) -> usize {
        self.hop_estimate
    }

    /// Completed rounds since the last reset.
    pub fn rounds(&self) -> u32 {
        self.rounds
    }

    pub fn in_flight(&self) -> usize {
        self.in_flight.len()
    }

    pub fn send_error(&self) -> Option<u32> {
        self.send_error
    }

    pub fn first(&self) -> usize {
        usize::from(self.settings.first_ttl) - 1
    }

    /// Indices of the hops worth showing.
    pub fn visible(&self) -> Range<usize> {
        self.first()..self.end()
    }

    fn end(&self) -> usize {
        let limit = usize::from(self.settings.max_ttl);
        let mut end = 0;

        for (at, hop) in self.hops[..limit].iter().enumerate() {
            if self.target_reached(at) || hop.unreachable {
                return at + 1;
            }

            if hop.address.is_some() {
                end = at + 2;
            }
        }

        end.min(limit)
    }

    /// Index of the hop where the destination answers, once it has.
    pub fn destination_hop(&self) -> Option<usize> {
        self.visible().last().filter(|&at| self.target_reached(at))
    }

    /// The target may answer an ICMP probe from another of its addresses. A firewall that
    /// rejects probes also looks like a reply, so a reply does not count when it comes from a
    /// router of an earlier hop, or when the target itself last answered at a later hop.
    fn target_reached(&self, at: usize) -> bool {
        if at + 1 < usize::from(self.settings.due_ttl) {
            return false;
        }

        let hop = &self.hops[at];

        if hop.address == Some(self.destination.target) {
            return true;
        }

        let is_candidate = at >= self.target_hop
            && hop.icmp_reply
            && hop.up
            && self.settings.protocol == Protocol::Icmp;

        is_candidate
            && !self.hops[..at]
                .iter()
                .any(|earlier| !earlier.icmp_reply && earlier.address == hop.address)
    }

    /// Ping history of a hop, oldest first.
    pub fn saved_pings(&self, at: usize) -> impl DoubleEndedIterator<Item = i32> + '_ {
        let oldest = ((self.column + 1) % SAVED_PINGS as u64) as usize;
        let (newer, older) = self.hops[at].saved.split_at(oldest);

        older.iter().chain(newer).copied()
    }

    /// Probes of a hop whose fate is known, oldest first.
    pub fn history(&self, at: usize) -> Vec<Sample> {
        let hop = &self.hops[at];
        let patience = LATE_REPLY.max(Duration::from_micros(2 * hop.worst.max(0) as u64));
        let pending: Vec<u64> = self
            .in_flight
            .values()
            .filter(|probe| probe.hop == at && probe.sent.elapsed() < patience)
            .map(|probe| probe.column)
            .collect();
        let oldest = self.column.saturating_sub(SAVED_PINGS as u64 - 1);

        (oldest..=self.column)
            .filter(|column| !pending.contains(column))
            .map(|column| Sample {
                column,
                ping: hop.saved[slot(column)],
                address: hop
                    .addresses
                    .get(usize::from(hop.answered_by[slot(column)]))
                    .copied(),
            })
            .filter(|sample| sample.ping != PING_UNUSED)
            .collect()
    }

    /// When a round of the ping history started.
    pub fn column_time(&self, column: u64) -> Option<SystemTime> {
        self.column_times[slot(column)]
    }

    /// Advances the batch by one hop. The flag reports that a round finished.
    pub fn next_batch(&mut self) -> (Option<ProbeRequest>, bool) {
        if self.batch_at < usize::from(self.settings.first_ttl) {
            self.choose_payload();
        }

        let at = self.batch_at;
        let request = (!self.is_cached(at)).then(|| self.new_probe(at));
        let first = self.first();
        let mut unknown = 0;
        let mut reached = None;

        for earlier in first..at {
            if self.hops[earlier].address.is_none() {
                unknown += 1;
            }

            if self.target_reached(earlier) {
                reached = Some(earlier);
                break;
            }
        }

        let gave_up =
            unknown > self.settings.max_unknown && usize::from(self.settings.due_ttl) <= at + 1;
        let at_limit = at + 1 >= usize::from(self.settings.max_ttl);

        if self.target_reached(at) || gave_up || at_limit {
            reached = Some(at);
        }

        let Some(last) = reached else {
            self.batch_at += 1;
            return (request, false);
        };

        self.hop_estimate = (last + 1).saturating_sub(first).max(1);
        self.batch_at = first;
        self.rounds += 1;
        (request, true)
    }

    fn choose_payload(&mut self) {
        let size = self.settings.packet_size;
        let chosen = if size >= 0 {
            size
        } else if -size <= MIN_PACKET {
            MIN_PACKET
        } else {
            fastrand::i32(MIN_PACKET..-size)
        };

        self.batch_size = u16::try_from(chosen).unwrap_or(u16::MAX);
        self.batch_pattern =
            u8::try_from(self.settings.bit_pattern).unwrap_or_else(|_| fastrand::u8(..));
    }

    fn is_cached(&self, at: usize) -> bool {
        let hop = &self.hops[at];
        let (Some(lifetime), Some(seen)) = (self.settings.cache, hop.seen) else {
            return false;
        };

        hop.up && seen.elapsed() <= lifetime
    }

    fn new_probe(&mut self, at: usize) -> ProbeRequest {
        let offset = NEXT_SEQUENCE.fetch_add(1, Ordering::Relaxed) % SEQUENCE_COUNT;
        let sequence = (MIN_SEQUENCE + offset) as u16;
        let column = self.save_sent(at);
        let hop = &mut self.hops[at];

        hop.sent += 1;
        hop.in_transit = true;

        if hop.unanswered {
            hop.up = false;
            // An old error must not hide a destination that answers again.
            hop.unreachable = false;
        }

        hop.unanswered = true;
        self.in_flight.insert(
            sequence,
            InFlight {
                hop: at,
                column,
                protocol: self.settings.protocol,
                sent: Instant::now(),
            },
        );

        ProbeRequest {
            token: ProbeToken {
                epoch: self.epoch,
                sequence,
            },
            ttl: (at + 1) as u8,
            size: self.batch_size,
            pattern: self.batch_pattern,
            tos: self.settings.tos,
            protocol: self.settings.protocol,
            target: self.destination.target,
            scope_id: self.destination.scope_id,
            source: self.destination.source,
            port: self.settings.port,
            local_port: self.settings.local_port,
            timeout: self.settings.timeout,
        }
    }

    /// Marks the newest history column of a hop as sent, opening a column if it is taken.
    fn save_sent(&mut self, at: usize) -> u64 {
        if self.hops[at].saved[slot(self.column)] != PING_UNUSED {
            self.column += 1;
            let index = slot(self.column);

            for hop in &mut self.hops {
                hop.saved[index] = PING_UNUSED;
                hop.answered_by[index] = NO_ADDRESS;
            }

            self.column_times[index] = None;
        }

        self.column_times[slot(self.column)].get_or_insert_with(SystemTime::now);

        self.hops[at].saved[slot(self.column)] = PING_UNANSWERED;
        self.column
    }

    fn save_received(&mut self, probe: InFlight, microseconds: i32, address: IpAddr) {
        if self.column - probe.column >= SAVED_PINGS as u64 {
            return;
        }

        let index = slot(probe.column);
        let hop = &mut self.hops[probe.hop];
        let position = hop.addresses.iter().position(|known| *known == address);

        hop.saved[index] = microseconds;
        hop.answered_by[index] = position
            .and_then(|position| u8::try_from(position).ok())
            .unwrap_or(NO_ADDRESS);
    }

    /// Applies a probe result. Returns `None` unless a host answered a known probe.
    pub fn record(&mut self, result: &ProbeResult) -> Option<Recorded> {
        if result.token.epoch != self.epoch {
            return None;
        }

        let probe = self.in_flight.remove(&result.token.sequence)?;

        let address = match result.outcome {
            Outcome::Reply(address) | Outcome::TtlExpired(address) => {
                self.send_error = None;
                address
            }
            Outcome::Unreachable(address) => address,
            Outcome::TimedOut => return None,
            Outcome::SendFailed(code) => {
                self.hops[probe.hop].in_transit = false;
                self.send_error = Some(code);
                return None;
            }
        };

        Some(self.record_answer(probe, result, address))
    }

    fn record_answer(
        &mut self,
        probe: InFlight,
        result: &ProbeResult,
        address: IpAddr,
    ) -> Recorded {
        let at = probe.hop;
        let microseconds = i32::try_from(result.rtt.as_micros()).unwrap_or(i32::MAX);
        let is_target = address == self.destination.target;

        if is_target {
            self.target_hop = at;
        }

        // With -D, answers from the target before the due TTL do not become the hop's address.
        let is_early = is_target && at + 1 < usize::from(self.settings.due_ttl);
        let caches = self.settings.cache.is_some();
        let hop = &mut self.hops[at];

        hop.unreachable = matches!(result.outcome, Outcome::Unreachable(_));
        hop.icmp_reply =
            matches!(result.outcome, Outcome::Reply(_)) && probe.protocol == Protocol::Icmp;

        let new_address = !hop.addresses.contains(&address) && hop.addresses.len() < MAX_ADDRESSES;

        if new_address {
            hop.addresses.push(address);
        }

        let latest_changed = hop.address != Some(address) && !is_early;

        if latest_changed {
            hop.address = Some(address);
        }

        hop.add_sample(microseconds);
        hop.unanswered = false;
        hop.up = true;
        hop.in_transit = false;

        if caches {
            hop.seen = Some(Instant::now());
        }

        self.save_received(probe, microseconds, address);

        Recorded {
            hop: at,
            address,
            microseconds,
            new_address,
            latest_changed,
        }
    }

    /// Counts probes that are still unanswered as lost, for the final report.
    pub fn end_transit(&mut self) {
        self.in_flight.clear();

        for hop in &mut self.hops {
            hop.in_transit = false;
        }
    }
}

/// Position of a history column in the rings.
fn slot(column: u64) -> usize {
    (column % SAVED_PINGS as u64) as usize
}

#[cfg(test)]
pub mod fixture {
    //! Drives a trace through scripted rounds.

    use super::*;
    use std::net::Ipv4Addr;

    pub const TARGET: IpAddr = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));

    pub fn router(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(80, 0, 0, last))
    }

    pub fn trace_with(settings: TraceSettings) -> Trace {
        Trace::new(
            settings,
            Destination {
                target: TARGET,
                scope_id: 0,
                source: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            },
        )
    }

    pub fn answer(request: &ProbeRequest, outcome: Outcome, milliseconds: u64) -> ProbeResult {
        ProbeResult {
            token: request.token,
            outcome,
            rtt: Duration::from_millis(milliseconds),
        }
    }

    /// Runs whole rounds; `reply` gets the round and TTL and returns the outcome and RTT in ms.
    pub fn run(trace: &mut Trace, rounds: u32, mut reply: impl FnMut(u32, u8) -> (Outcome, u64)) {
        for round in 0..rounds {
            run_round(trace, |ttl| reply(round, ttl));
        }

        trace.end_transit();
    }

    fn run_round(trace: &mut Trace, mut reply: impl FnMut(u8) -> (Outcome, u64)) {
        loop {
            let (request, finished) = trace.next_batch();

            if let Some(request) = request {
                let (outcome, milliseconds) = reply(request.ttl);
                trace.record(&answer(&request, outcome, milliseconds));
            }

            if finished {
                return;
            }
        }
    }

    /// A path of `length` hops that answers everything, `ttl` ms per hop.
    pub fn clean(length: u8, ttl: u8) -> (Outcome, u64) {
        let outcome = if ttl >= length {
            Outcome::Reply(TARGET)
        } else {
            Outcome::TtlExpired(router(ttl))
        };

        (outcome, u64::from(ttl))
    }
}

#[cfg(test)]
mod tests {
    use super::fixture::*;
    use super::*;

    fn next(trace: &mut Trace) -> ProbeRequest {
        trace.next_batch().0.expect("no cache is configured")
    }

    #[test]
    fn statistics_match_upstream() {
        let mut hop = Hop::default();

        for sample in [10_000, 20_000, 15_000] {
            hop.add_sample(sample);
        }

        assert_eq!(hop.last, 15_000);
        assert_eq!(hop.best, 10_000);
        assert_eq!(hop.worst, 20_000);
        assert_eq!(hop.average, 15_000);
        assert_eq!(hop.geometric_mean, 14_422);
        assert_eq!(hop.standard_deviation(), 5000);
        assert_eq!(hop.jitter, 5000);
        assert_eq!(hop.mean_jitter, 5000);
        assert_eq!(hop.worst_jitter, 10_000);
        assert_eq!(hop.interarrival_jitter, 14_375);
    }

    #[test]
    fn results_from_before_a_reset_are_ignored() {
        let mut trace = trace_with(TraceSettings::default());
        let old = next(&mut trace);
        trace.reset();
        let current = next(&mut trace);

        assert!(
            trace
                .record(&answer(&old, Outcome::Reply(TARGET), 1))
                .is_none()
        );

        let stale = ProbeResult {
            token: ProbeToken {
                epoch: old.token.epoch,
                sequence: current.token.sequence,
            },
            ..answer(&current, Outcome::Reply(TARGET), 1)
        };
        assert!(trace.record(&stale).is_none());
        assert_eq!(trace.hop(0).received, 0);
    }

    #[test]
    fn loss_excludes_the_probe_in_transit() {
        let settings = TraceSettings {
            max_ttl: 1,
            ..TraceSettings::default()
        };
        let mut trace = trace_with(settings);
        let first = next(&mut trace);
        trace.record(&answer(&first, Outcome::TtlExpired(router(1)), 1));
        next(&mut trace);

        assert_eq!(trace.hop(0).sent, 2);
        assert_eq!(trace.hop(0).loss(), 0);

        next(&mut trace);
        assert_eq!(trace.hop(0).loss(), 50_000);
    }

    #[test]
    fn round_stops_at_the_target() {
        let mut trace = trace_with(TraceSettings::default());
        run(&mut trace, 3, |_, ttl| clean(4, ttl));

        assert_eq!(trace.visible(), 0..4);
        assert_eq!(trace.destination_hop(), Some(3));
        assert_eq!(trace.hop(3).sent, 3);
        // The first round probes one hop further, because no answer was known yet.
        assert_eq!(trace.hop(4).sent, 1);
        assert_eq!(trace.hop_estimate(), 4);
        assert_eq!(trace.rounds(), 3);
    }

    #[test]
    fn round_stops_after_too_many_unknown_hops() {
        let mut trace = trace_with(TraceSettings::default());
        run(&mut trace, 1, |_, _| (Outcome::TimedOut, 0));

        // The limit is exceeded once 13 earlier hops are unknown.
        assert_eq!(trace.hop(13).sent, 1);
        assert_eq!(trace.hop(14).sent, 0);
    }

    #[test]
    fn send_failure_counts_as_loss_until_a_reply_clears_the_error() {
        let settings = TraceSettings {
            max_ttl: 1,
            ..TraceSettings::default()
        };
        let mut trace = trace_with(settings);
        let failed = next(&mut trace);
        trace.record(&answer(&failed, Outcome::SendFailed(1231), 0));

        assert_eq!(trace.hop(0).loss(), 100_000);
        assert_eq!(trace.send_error(), Some(1231));

        let answered = next(&mut trace);
        trace.record(&answer(&answered, Outcome::TtlExpired(router(1)), 1));

        assert_eq!(trace.hop(0).loss(), 50_000);
        assert_eq!(trace.send_error(), None);
    }

    #[test]
    fn unreachable_hop_ends_the_path() {
        let mut trace = trace_with(TraceSettings::default());
        run(&mut trace, 1, |_, ttl| match ttl {
            3 => (Outcome::Unreachable(router(3)), 1),
            _ => clean(9, ttl),
        });

        assert_eq!(trace.visible(), 0..3);
        assert!(trace.hop(2).unreachable);
        assert_eq!(trace.destination_hop(), None);
    }

    #[test]
    fn an_old_error_does_not_hide_a_working_destination() {
        let mut trace = trace_with(TraceSettings::default());
        run(&mut trace, 4, |round, ttl| match (round, ttl) {
            (0, 3) => (Outcome::Unreachable(router(3)), 1),
            (_, 3) => (Outcome::TimedOut, 0),
            _ => clean(5, ttl),
        });

        assert_eq!(trace.destination_hop(), Some(4));
    }

    #[test]
    fn history_keeps_columns_aligned() {
        let settings = TraceSettings {
            max_ttl: 1,
            ..TraceSettings::default()
        };
        let mut trace = trace_with(settings);
        run(&mut trace, 2, |round, _| match round {
            0 => (Outcome::TimedOut, 0),
            _ => (Outcome::TtlExpired(router(1)), 7),
        });

        let newest: Vec<i32> = trace.saved_pings(0).rev().take(3).collect();
        assert_eq!(newest, [7000, PING_UNANSWERED, PING_UNUSED]);
        assert_eq!(trace.saved_pings(0).count(), SAVED_PINGS);
    }

    #[test]
    fn history_remembers_who_answered_and_skips_pending_probes() {
        let mut trace = trace_with(TraceSettings {
            max_ttl: 1,
            ..TraceSettings::default()
        });

        for address in [router(1), router(2)] {
            let request = next(&mut trace);
            trace.record(&answer(&request, Outcome::TtlExpired(address), 5));
        }

        next(&mut trace);
        let history = trace.history(0);
        let addresses: Vec<_> = history.iter().filter_map(|sample| sample.address).collect();

        assert_eq!(addresses, [router(1), router(2)]);
        assert_eq!(history.len(), 2);
        assert!(trace.column_time(history[0].column).is_some());

        trace.end_transit();
        assert!(trace.history(0)[2].is_lost());
    }

    #[test]
    fn percentiles_use_the_nearest_rank() {
        let mut values: Vec<i32> = (1..=100).rev().collect();

        assert_eq!(percentile(&mut values, 50), Some(50));
        assert_eq!(percentile(&mut values, 95), Some(95));
        assert_eq!(percentile(&mut values, 99), Some(99));
        assert_eq!(percentile(&mut [7], 1), Some(7));
        assert_eq!(percentile(&mut [], 50), None);
    }

    #[test]
    fn cached_hops_are_skipped() {
        let settings = TraceSettings {
            cache: Some(Duration::from_secs(60)),
            ..TraceSettings::default()
        };
        let mut trace = trace_with(settings);
        run(&mut trace, 3, |_, ttl| clean(2, ttl));

        assert_eq!(trace.hop(0).sent, 1);
        assert_eq!(trace.rounds(), 3);
    }

    #[test]
    fn target_answers_before_the_due_ttl_do_not_stop_the_trace() {
        let settings = TraceSettings {
            due_ttl: 4,
            ..TraceSettings::default()
        };
        let mut trace = trace_with(settings);
        run(&mut trace, 2, |_, ttl| clean(2, ttl));

        assert_eq!(trace.hop(1).address, None);
        assert_eq!(trace.hop(1).addresses, [TARGET]);
        assert_eq!(trace.destination_hop(), Some(3));
    }
}
