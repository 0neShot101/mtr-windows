// SPDX-License-Identifier: GPL-2.0-only

//! Turns the measurements of one trace into findings.

use std::cmp::Reverse;
use std::net::IpAddr;
use std::time::SystemTime;

use crate::trace::{Hop, Protocol, Sample, percentile};

use super::evidence::{Confidence, LossPattern, LossRange};
use super::route::{self, RouteEvent};
use super::{
    ENOUGH_PROBES, Finding, JITTER_CRITICAL, JITTER_WARNING, Kind, LOSS_CRITICAL, MILLISECOND,
    Names, PERCENT, Path, Segment, Severity, above, answers,
};

/// Rounds without an answer from the destination before calling it silent.
const PATIENT_ROUNDS: u32 = 3;
const LOSS_WARNING: i32 = PERCENT;
const LOSS_WARNING_COUNT: i32 = 2;
const LOSS_CRITICAL_COUNT: i32 = 3;
const QUEUE_WARNING: i32 = 30 * MILLISECOND;
const QUEUE_CRITICAL: i32 = 100 * MILLISECOND;
/// Replies that decide whether queuing is happening now.
const RECENT_REPLIES: usize = 30;
const LATENCY_STEP: i32 = 50 * MILLISECOND;
const RATE_LIMIT_EXCESS: i32 = 5 * PERCENT;
const RATE_LIMIT_COUNT: i32 = 2;
/// Latency difference worth mentioning after a route change.
const ROUTE_LATENCY_CHANGE: i32 = 5 * MILLISECOND;
/// Only the newest route changes are listed.
const MAX_ROUTE_EVENTS: usize = 3;
const LONG_STREAK: usize = 10;
/// Replies needed before jitter may count as critical; one slow reply dominates fewer.
const JITTER_REPLIES: usize = 30;

pub fn explain(path: &Path<'_>, names: &Names<'_>, send_error: Option<&str>) -> Vec<Finding> {
    let events = route::events(path.trace);
    // Latency before a route change says nothing about queuing on the new route.
    let route_start = events.last().map_or(0, RouteEvent::column);
    let histories: Vec<Vec<Sample>> = (0..path.visible.end)
        .map(|at| path.trace.history(at))
        .collect();
    let delays = histories
        .iter()
        .map(|history| Delay::new(history, route_start))
        .collect();
    let losses = histories
        .iter()
        .map(|history| LossPattern::new(history))
        .collect();

    let mut report = Report {
        path,
        names,
        events,
        delays,
        losses,
        findings: Vec::new(),
    };

    report.add_connectivity(send_error);
    report.add_destination_quality();
    report.add_route_changes();
    report.add_path_notes();
    report.add_summary();

    let mut findings = report.findings;
    findings.sort_by_key(|finding| (Reverse(finding.severity), finding.hop));
    findings
}

/// How far the replies of a hop are above its fastest one, in microseconds.
#[derive(Clone, Copy, Debug, Default)]
struct Delay {
    replies: usize,
    /// Extra time that at least half of the replies need, overall or recently.
    persistent: i32,
    /// The extra time shows only in the recent replies.
    is_recent: bool,
    /// Extra time on average, which a few slow replies can raise.
    average: i32,
    typical: i32,
    worst: i32,
}

impl Delay {
    fn new(history: &[Sample], from_column: u64) -> Self {
        let mut pings: Vec<i32> = history
            .iter()
            .filter(|sample| sample.column >= from_column && !sample.is_lost())
            .map(|sample| sample.ping)
            .collect();
        let (Some(&best), Some(&worst)) = (pings.iter().min(), pings.iter().max()) else {
            return Self::default();
        };

        let mut recent = pings[pings.len().saturating_sub(RECENT_REPLIES)..].to_vec();
        let total: i64 = pings.iter().map(|&ping| i64::from(ping)).sum();
        let average = (total / pings.len() as i64) as i32;
        let replies = pings.len();
        let typical = percentile(&mut pings, 50).unwrap_or(best);
        let lately = percentile(&mut recent, 50).unwrap_or(best);

        Self {
            replies,
            persistent: typical.max(lately) - best,
            is_recent: lately > typical,
            average: average - best,
            typical,
            worst,
        }
    }
}

struct Report<'a> {
    path: &'a Path<'a>,
    names: &'a Names<'a>,
    events: Vec<RouteEvent>,
    delays: Vec<Delay>,
    losses: Vec<LossPattern>,
    findings: Vec<Finding>,
}

impl Report<'_> {
    fn note(&mut self, kind: Kind, severity: Severity, hop: Option<usize>, text: String) {
        self.findings.push(Finding {
            kind,
            severity,
            hop,
            confidence: None,
            text,
        });
    }

    /// Adds a judgement. Weak evidence never makes it critical.
    fn judge(
        &mut self,
        kind: Kind,
        severity: Severity,
        hop: usize,
        confidence: Confidence,
        text: String,
    ) {
        let severity = match confidence {
            Confidence::Low => severity.min(Severity::Warning),
            Confidence::Medium | Confidence::High => severity,
        };

        self.findings.push(Finding {
            kind,
            severity,
            hop: Some(hop),
            confidence: Some(confidence),
            text,
        });
    }

    fn hop(&self, at: usize) -> &Hop {
        self.path.trace.hop(at)
    }

    fn describe(&self, at: usize) -> String {
        match self.hop(at).address {
            Some(address) => format!("hop {} ({})", at + 1, (self.names.label)(address)),
            None => format!("hop {}", at + 1),
        }
    }

    /// Like `describe`, for the start of a sentence.
    fn describe_first(&self, at: usize) -> String {
        self.describe(at).replacen('h', "H", 1)
    }

    /// " at 13:45:02" for a history column, or nothing if its time is unknown.
    fn at_time(&self, column: u64) -> String {
        self.path
            .trace
            .column_time(column)
            .map_or_else(String::new, |time| format!(" at {}", clock(time)))
    }

    /// The destination's hop index, once enough probes to it completed.
    fn measured_destination(&self) -> Option<usize> {
        self.path
            .destination
            .filter(|&at| self.hop(at).completed() >= ENOUGH_PROBES)
    }

    fn has_problem(&self) -> bool {
        self.findings
            .iter()
            .any(|finding| finding.severity >= Severity::Warning)
    }

    /// Enough probes reached the destination, none was lost and nothing else looks wrong.
    fn is_destination_healthy(&self) -> bool {
        let has_no_loss = self
            .measured_destination()
            .is_some_and(|at| self.hop(at).dropped() == 0);

        has_no_loss && !self.has_problem()
    }

    fn add_connectivity(&mut self, send_error: Option<&str>) {
        if let Some(error) = send_error {
            self.note(
                Kind::SendError,
                Severity::Critical,
                None,
                format!("Cannot send probes: {error}. Check that this PC is connected."),
            );
        }

        let unreachable = self
            .path
            .visible
            .clone()
            .find(|&at| self.hop(at).unreachable);

        if let Some(at) = unreachable {
            let text = format!(
                "{} reports that the destination is unreachable or blocked.",
                self.describe_first(at)
            );
            self.note(Kind::Unreachable, Severity::Critical, Some(at), text);
        }

        if self.path.destination.is_some() {
            return;
        }

        if let Some((first, second, address)) = self.find_loop() {
            let text = format!(
                "Routing loop: {address} answers at hops {} and {}.",
                first + 1,
                second + 1
            );
            self.note(Kind::RoutingLoop, Severity::Critical, Some(first), text);
        }

        if self.findings.is_empty() && self.path.trace.rounds() >= PATIENT_ROUNDS {
            self.add_silent_destination();
        }
    }

    /// The first address that answers at two hops with a different router between them.
    fn find_loop(&self) -> Option<(usize, usize, IpAddr)> {
        let route: Vec<(usize, IpAddr)> = self
            .path
            .answering()
            .filter_map(|at| Some((at, self.hop(at).address?)))
            .collect();

        route
            .iter()
            .enumerate()
            .find_map(|(index, &(at, address))| {
                route[index + 1..]
                    .iter()
                    .skip_while(|(_, later)| *later == address)
                    .find(|(_, later)| *later == address)
                    .map(|&(repeat, _)| (at, repeat, address))
            })
    }

    fn add_silent_destination(&mut self) {
        let Some(last) = self.path.last_answering else {
            self.note(
                Kind::NoAnswer,
                Severity::Critical,
                None,
                "No hop answers. Check your connection and firewall.".to_owned(),
            );
            return;
        };
        let settings = &self.path.trace.settings;

        if last + 1 == usize::from(settings.max_ttl) {
            let text = format!(
                "The trace ends at hop {} because of the hop limit (-m); the destination is farther away.",
                last + 1
            );
            self.note(Kind::HopLimit, Severity::Benign, Some(last), text);
            return;
        }

        let limit = usize::from(settings.max_ttl);

        if self.hop(limit - 1).completed() > 0 {
            let text = format!(
                "No answer from hop {} up to the hop limit {limit} (-m): the destination is farther away or does not answer.",
                last + 2
            );
            self.note(Kind::HopLimit, Severity::Warning, Some(last), text);
            return;
        }

        let hint = match settings.protocol {
            Protocol::Icmp | Protocol::Udp => "try -T -P 443",
            Protocol::Tcp => "check the port or try without -T",
        };
        let text = format!(
            "The destination does not answer; the last reply came from {}. A firewall may block {}; {hint}.",
            self.describe(last),
            settings.protocol.name()
        );
        self.note(
            Kind::SilentDestination,
            Severity::Critical,
            Some(last),
            text,
        );
    }

    fn add_destination_quality(&mut self) {
        let Some(at) = self.measured_destination() else {
            return;
        };

        if self.hop(at).dropped() > 0 {
            self.add_loss(at);
        }

        self.add_delay(at);
        self.add_jitter(at);
    }

    fn add_loss(&mut self, at: usize) {
        let pattern = self.losses[at];
        let outage = pattern.outage();
        let burst = pattern.burst().filter(|_| outage.is_none());

        if let Some(streak) = outage {
            let start = self
                .path
                .start_of(at, |at| self.losses[at].trailing.length as i32);
            // A run that fills the whole history began before it, at an unknown time.
            let time = if streak.length < pattern.probes {
                self.at_time(streak.start)
            } else {
                String::new()
            };
            let text = format!(
                "The destination stopped answering{time}: the last {} probes were lost, starting at {}: {}.",
                streak.length,
                self.describe(start),
                self.path.advice(start)
            );
            let confidence =
                Confidence::from_evidence(pattern.probes, streak.length >= LONG_STREAK);
            self.judge(Kind::Outage, Severity::Critical, start, confidence, text);
        }

        if let Some(streak) = burst {
            let start = self.path.start_of(at, |at| self.hop(at).loss());
            // Wi-Fi can only be the cause if the loss starts in the local network.
            let cause = match self.path.segment(start) {
                Segment::Local => "Short dropouts, such as Wi-Fi drops,",
                _ => "Short dropouts or rerouting",
            };
            let text = format!(
                "Packets are lost in bursts: {} probes in a row{}. {cause} are more likely than a steadily overloaded link.",
                streak.length,
                self.at_time(streak.start)
            );
            let confidence =
                Confidence::from_evidence(pattern.probes, streak.length >= LONG_STREAK / 2);
            self.judge(Kind::LossBurst, Severity::Warning, at, confidence, text);
        }

        self.add_loss_rate(at, outage.is_some() || burst.is_some());
    }

    fn add_loss_rate(&mut self, at: usize, is_clustered: bool) {
        let hop = self.hop(at);
        let (loss, lost, completed) = (hop.loss(), hop.dropped(), hop.completed());
        let range = LossRange::new(lost, completed);

        let (severity, threshold) = if loss >= LOSS_CRITICAL && lost >= LOSS_CRITICAL_COUNT {
            (Severity::Critical, LOSS_CRITICAL)
        } else if loss >= LOSS_WARNING && lost >= LOSS_WARNING_COUNT {
            (Severity::Warning, LOSS_WARNING)
        } else {
            if !is_clustered {
                let text = format!(
                    "{lost} of {completed} probes to the destination were lost: too few to call it a fault. Keep running to be sure."
                );
                self.note(Kind::MinorLoss, Severity::Benign, Some(at), text);
            }

            return;
        };

        let start = self.path.start_of(at, |at| self.hop(at).loss());
        let history = self.losses[at];
        // Older losses have left the history, so nothing is known about their pattern.
        let is_complete = history.lost == lost as usize;
        let pattern = if is_complete && history.is_scattered() {
            " The losses are scattered, not in bursts."
        } else {
            ""
        };
        let text = format!(
            "{}% packet loss (95% range {:.0} to {:.0}%) reaches the destination, starting at {}: {}.{pattern}",
            percent(loss),
            range.low,
            range.high,
            self.describe(start),
            self.path.advice(start)
        );
        let is_clear = range.low * f64::from(PERCENT) >= f64::from(threshold);
        let confidence = Confidence::from_evidence(completed as usize, is_clear);
        self.judge(Kind::Loss, severity, start, confidence, text);
    }

    /// Tells lasting queues, which mean congestion, from a few slow replies.
    fn add_delay(&mut self, at: usize) {
        let delay = self.delays[at];

        if delay.replies < ENOUGH_PROBES as usize {
            return;
        }

        if let Some(severity) = above(delay.persistent, QUEUE_WARNING, QUEUE_CRITICAL) {
            let start = self.path.start_of(at, |at| self.delays[at].persistent);
            let share = if delay.is_recent {
                "recent replies"
            } else {
                "replies"
            };
            let text = format!(
                "Congestion: at least half of the {share} take {} ms longer than the best one, and this persists on every hop from {}: {}.",
                milliseconds(delay.persistent),
                self.describe(start),
                self.path.advice(start)
            );
            let confidence = margin(
                delay.replies,
                delay.persistent,
                severity,
                QUEUE_WARNING,
                QUEUE_CRITICAL,
            );
            self.judge(Kind::Congestion, severity, start, confidence, text);
            return;
        }

        if delay.average < QUEUE_WARNING {
            return;
        }

        let start = self.path.start_of(at, |at| self.delays[at].average);
        let text = format!(
            "Latency spikes: replies usually take {} ms but sometimes up to {} ms, starting at {}: {}.",
            milliseconds(delay.typical),
            milliseconds(delay.worst),
            self.describe(start),
            self.path.advice(start)
        );
        let confidence = margin(
            delay.replies,
            delay.average,
            Severity::Warning,
            QUEUE_WARNING,
            QUEUE_CRITICAL,
        );
        self.judge(
            Kind::LatencySpikes,
            Severity::Warning,
            start,
            confidence,
            text,
        );
    }

    fn add_jitter(&mut self, at: usize) {
        let hop = self.hop(at);
        let (jitter, replies) = (hop.mean_jitter, hop.received as usize);
        let Some(severity) = above(jitter, JITTER_WARNING, JITTER_CRITICAL) else {
            return;
        };
        let severity = if replies < JITTER_REPLIES {
            Severity::Warning
        } else {
            severity
        };
        let text = format!(
            "Unstable latency at the destination ({} ms jitter); calls and games will suffer.",
            milliseconds(jitter)
        );
        let confidence = margin(replies, jitter, severity, JITTER_WARNING, JITTER_CRITICAL);
        self.judge(Kind::Jitter, severity, at, confidence, text);
    }

    fn add_route_changes(&mut self) {
        let first = self.events.len().saturating_sub(MAX_ROUTE_EVENTS);

        for index in first..self.events.len() {
            self.add_route_change(index);
        }
    }

    fn add_route_change(&mut self, index: usize) {
        let event = &self.events[index];
        let Some(change) = event.first_hop() else {
            return;
        };
        let providers = self.provider_change(event);
        let latency = self.latency_change(index);
        let label = self.names.label;
        let text = format!(
            "The route changed{} from hop {} on: {} was replaced by {}.{}{}",
            self.at_time(event.column()),
            change.hop + 1,
            label(change.from),
            label(change.to),
            providers.as_deref().unwrap_or_default(),
            latency.unwrap_or_default()
        );
        let kind = if providers.is_some() {
            Kind::ProviderChange
        } else {
            Kind::RouteChange
        };
        let hop = change.hop;
        self.note(kind, Severity::Benign, Some(hop), text);
    }

    /// Compares the networks on the whole path, because a longer or shorter route shifts routers
    /// to other hops without any change of provider.
    fn provider_change(&self, event: &RouteEvent) -> Option<String> {
        let (before, after) = route::routes_around(self.path.trace, event);
        let (old, new) = (self.networks(&before), self.networks(&after));
        let has_new_network = new.iter().any(|network| !old.contains(network));

        if old.is_empty() || !has_new_network {
            return None;
        }

        Some(format!(
            " Traffic switched providers: {} became {}.",
            old.join(" > "),
            new.join(" > ")
        ))
    }

    /// Known networks along a route, each named once.
    fn networks(&self, route: &[IpAddr]) -> Vec<String> {
        let mut networks: Vec<String> = Vec::new();

        for asn in route
            .iter()
            .filter_map(|&address| (self.names.asn)(address))
        {
            let network = format!("AS{asn}");

            if !networks.contains(&network) {
                networks.push(network);
            }
        }

        networks
    }

    /// Typical latency to the destination between this route change and its neighbours.
    fn latency_change(&self, index: usize) -> Option<String> {
        let changed = self.events[index].column();
        let start = match index {
            0 => 0,
            _ => self.events[index - 1].column(),
        };
        let end = self
            .events
            .get(index + 1)
            .map_or(u64::MAX, RouteEvent::column);
        let target = self.path.trace.target();
        let last = usize::from(self.path.trace.settings.max_ttl);
        let (mut before, mut after) = (Vec::new(), Vec::new());

        // The destination may have moved to another hop.
        for sample in (self.path.visible.start..last).flat_map(|at| self.path.trace.history(at)) {
            let is_relevant = (start..end).contains(&sample.column);

            if sample.address != Some(target) || !is_relevant {
                continue;
            }

            if sample.column < changed {
                before.push(sample.ping);
            } else {
                after.push(sample.ping);
            }
        }

        let old = percentile(&mut before, 50)?;
        let new = percentile(&mut after, 50)?;

        if (new - old).abs() < ROUTE_LATENCY_CHANGE {
            return None;
        }

        Some(format!(
            " Typical latency went from {} to {} ms.",
            milliseconds(old),
            milliseconds(new)
        ))
    }

    fn add_path_notes(&mut self) {
        let mut previous_best = None;

        for at in self.path.answering().collect::<Vec<_>>() {
            let best = self.path.through(at, |at| self.hop(at).best);
            let rise = best - previous_best.unwrap_or(best);
            previous_best = Some(best);

            if rise >= LATENCY_STEP {
                let text = format!(
                    "Latency rises by {} ms at {}; a steady rise usually means distance, not a fault.",
                    milliseconds(rise),
                    self.describe(at)
                );
                self.note(Kind::LatencyStep, Severity::Benign, Some(at), text);
            }

            self.add_router_loss(at);
            self.add_multiple_addresses(at);
        }

        self.add_silent_hops();
    }

    fn add_router_loss(&mut self, at: usize) {
        let hop = self.hop(at);
        let loss = hop.loss();
        let through = self.path.through(at, |at| self.hop(at).loss());

        if loss - through < RATE_LIMIT_EXCESS || hop.dropped() < RATE_LIMIT_COUNT {
            return;
        }

        let has_similar_loss = self
            .path
            .answering()
            .filter(|&later| later > at)
            .any(|later| self.hop(later).loss() * 2 >= loss);
        let is_destination_clean = self
            .path
            .destination
            .is_some_and(|destination| self.hop(destination).dropped() == 0);

        let later = if through == 0 && !has_similar_loss {
            "Subsequent hops show no corresponding loss".to_owned()
        } else if is_destination_clean {
            "The destination shows no corresponding loss".to_owned()
        } else if through == 0 {
            "A later hop shows no loss".to_owned()
        } else {
            format!("A later hop loses only {}%", percent(through))
        };
        let impact = if self.is_destination_healthy() {
            " No end-to-end impact observed."
        } else {
            ""
        };
        let text = format!(
            "{} did not respond to {}% of probes. {later}. ICMP rate limiting or deprioritization is likely.{impact}",
            self.describe_first(at),
            percent(loss)
        );
        let range = LossRange::new(hop.dropped(), hop.completed());
        let is_clear = range.low * f64::from(PERCENT) > f64::from(through + RATE_LIMIT_EXCESS);
        let confidence = Confidence::from_evidence(hop.completed() as usize, is_clear);
        self.judge(Kind::RouterLoss, Severity::Benign, at, confidence, text);
    }

    fn add_multiple_addresses(&mut self, at: usize) {
        let addresses = self.hop(at).addresses.len();
        let is_explained = self
            .events
            .iter()
            .flat_map(|event| &event.changes)
            .any(|change| change.hop == at);

        if addresses < 2 || is_explained {
            return;
        }

        let text = format!(
            "{} has {addresses} addresses: load balancing or a brief route change.",
            self.describe_first(at)
        );
        self.note(Kind::MultipleAddresses, Severity::Benign, Some(at), text);
    }

    fn add_silent_hops(&mut self) {
        let Some(last) = self.path.last_answering else {
            return;
        };
        let silent: Vec<usize> = (self.path.visible.start..last)
            .filter(|&at| !answers(self.hop(at)) && self.hop(at).completed() > 0)
            .collect();

        let text = match silent.as_slice() {
            [] => return,
            [only] => format!(
                "Hop {} never answers but traffic passes it; this is normal.",
                only + 1
            ),
            many => {
                let list: Vec<String> = many.iter().map(|at| (at + 1).to_string()).collect();
                format!(
                    "Hops {} never answer but traffic passes them; this is normal.",
                    list.join(", ")
                )
            }
        };
        self.note(Kind::SilentHops, Severity::Benign, Some(silent[0]), text);
    }

    fn add_summary(&mut self) {
        if self.has_problem() {
            return;
        }

        if let Some(at) = self.measured_destination() {
            let hop = self.hop(at);
            let (dropped, completed) = (hop.dropped(), hop.completed());

            if dropped > 0 {
                return;
            }

            let text = format!(
                "No problems found: 0% loss in {completed} probes, {:.1} ms average to the destination.",
                f64::from(hop.average) / f64::from(MILLISECOND)
            );
            let range = LossRange::new(0, completed);
            let is_clear = range.high * f64::from(PERCENT) < f64::from(LOSS_CRITICAL);
            let confidence = Confidence::from_evidence(completed as usize, is_clear);
            self.judge(Kind::Healthy, Severity::Good, at, confidence, text);
            return;
        }

        let completed = match self.path.destination {
            Some(at) => self.hop(at).completed(),
            None => i32::try_from(self.path.trace.rounds()).unwrap_or(i32::MAX),
        };

        if completed < ENOUGH_PROBES {
            self.note(
                Kind::Collecting,
                Severity::Benign,
                None,
                format!("Collecting data ({completed} of {ENOUGH_PROBES} probes)."),
            );
        }
    }
}

/// Confidence of a value that passed a threshold: clear if it is half as much again.
fn margin(
    replies: usize,
    value: i32,
    severity: Severity,
    warning: i32,
    critical: i32,
) -> Confidence {
    let threshold = match severity {
        Severity::Critical => critical,
        _ => warning,
    };

    Confidence::from_evidence(replies, value >= threshold + threshold / 2)
}

/// One decimal, dropped when it is zero.
fn percent(loss: i32) -> String {
    let text = format!("{:.1}", f64::from(loss) / f64::from(PERCENT));

    text.strip_suffix(".0").map_or(text.clone(), str::to_owned)
}

fn milliseconds(time: i32) -> i32 {
    (f64::from(time) / f64::from(MILLISECOND)).round() as i32
}

fn clock(time: SystemTime) -> String {
    chrono::DateTime::<chrono::Local>::from(time)
        .format("%H:%M:%S")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::super::Status;
    use super::*;
    use crate::fields::Metric;
    use crate::trace::fixture::{clean, router, run, trace_with};
    use crate::trace::{Outcome, Trace, TraceSettings};

    const LOST: (Outcome, u64) = (Outcome::TimedOut, 0);

    fn traced(rounds: u32, reply: impl FnMut(u32, u8) -> (Outcome, u64)) -> Trace {
        let mut trace = trace_with(TraceSettings::default());
        run(&mut trace, rounds, reply);
        trace
    }

    fn explained(trace: &Trace, send_error: Option<&str>) -> Vec<Finding> {
        let names = Names {
            label: &|address| address.to_string(),
            // Routers 80.0.0.60 and up belong to another network.
            asn: &|address| match address {
                IpAddr::V4(address) if address.octets()[3] >= 60 => Some("200".to_owned()),
                _ => Some("100".to_owned()),
            },
        };

        Path::new(trace).findings(&names, send_error)
    }

    fn findings(trace: &Trace) -> Vec<Finding> {
        explained(trace, None)
    }

    fn kinds(findings: &[Finding]) -> Vec<Kind> {
        findings.iter().map(|finding| finding.kind).collect()
    }

    fn find(findings: &[Finding], kind: Kind) -> &Finding {
        findings
            .iter()
            .find(|finding| finding.kind == kind)
            .unwrap_or_else(|| panic!("no {kind:?} in {findings:#?}"))
    }

    #[test]
    fn loss_at_one_router_is_harmless() {
        let trace = traced(10, |round, ttl| match ttl {
            3 if round % 5 < 3 => LOST,
            _ => clean(6, ttl),
        });
        let path = Path::new(&trace);
        let findings = findings(&trace);

        assert_eq!(path.cell(2, Metric::Loss), Some(Severity::Benign));
        assert_eq!(path.cell(3, Metric::Loss), Some(Severity::Good));
        assert_eq!(kinds(&findings), [Kind::RouterLoss, Kind::Healthy]);
        assert_eq!(
            findings[0].to_string(),
            "Hop 3 (80.0.0.3) did not respond to 60% of probes. Subsequent hops show no corresponding loss. ICMP rate limiting or deprioritization is likely. No end-to-end impact observed. (medium confidence)"
        );
    }

    #[test]
    fn router_loss_claims_no_impact_only_when_the_destination_is_healthy() {
        let too_few = traced(5, |round, ttl| match ttl {
            3 if round < 3 => LOST,
            _ => clean(6, ttl),
        });
        let lossy = traced(20, |round, ttl| match ttl {
            3 if round % 5 < 3 => LOST,
            4.. if round % 5 == 1 => LOST,
            _ => clean(6, ttl),
        });

        assert!(
            !find(&findings(&too_few), Kind::RouterLoss)
                .text
                .contains("No end-to-end impact")
        );
        assert!(find(&findings(&lossy), Kind::RouterLoss).text.ends_with(
            "A later hop loses only 20%. ICMP rate limiting or deprioritization is likely."
        ));
    }

    #[test]
    fn loss_that_persists_is_critical_where_it_starts() {
        let trace = traced(40, |round, ttl| match ttl {
            4.. if round % 5 == 1 => LOST,
            _ => clean(6, ttl),
        });
        let findings = findings(&trace);

        assert_eq!(kinds(&findings), [Kind::Loss]);
        assert_eq!(findings[0].severity, Severity::Critical);
        assert_eq!(findings[0].confidence, Some(Confidence::High));
        assert_eq!(
            findings[0].text,
            "20% packet loss (95% range 10 to 35%) reaches the destination, starting at hop 4 (80.0.0.4): inside a provider network on the way; report it to your ISP with this output. The losses are scattered, not in bursts."
        );
        assert_eq!(
            Path::new(&trace).cell(3, Metric::Loss),
            Some(Severity::Critical)
        );
    }

    #[test]
    fn weak_evidence_is_never_critical() {
        // 3 of 25 lost is 12 %, but the true rate may be below 5 %.
        let trace = traced(25, |round, ttl| match ttl {
            5.. if round % 8 == 1 && round < 20 => LOST,
            _ => clean(6, ttl),
        });
        let findings = findings(&trace);
        let loss = find(&findings, Kind::Loss);

        assert_eq!(loss.severity, Severity::Warning);
        assert_eq!(loss.confidence, Some(Confidence::Low));
    }

    #[test]
    fn consecutive_loss_is_a_burst() {
        let trace = traced(100, |round, ttl| match ttl {
            2.. if (40..45).contains(&round) => LOST,
            _ => clean(5, ttl),
        });
        let findings = findings(&trace);
        let burst = find(&findings, Kind::LossBurst);

        assert_eq!(burst.severity, Severity::Warning);
        assert!(burst.text.contains("5 probes in a row at "));
        assert!(!burst.text.contains("Wi-Fi"));
        assert!(!find(&findings, Kind::Loss).text.contains("not in bursts"));
    }

    #[test]
    fn a_destination_that_stops_answering_is_an_outage() {
        let trace = traced(50, |round, ttl| match ttl {
            3.. if round >= 38 => LOST,
            _ => clean(5, ttl),
        });
        let findings = findings(&trace);
        let outage = find(&findings, Kind::Outage);

        assert_eq!(outage.severity, Severity::Critical);
        assert_eq!(outage.hop, Some(2));
        assert!(outage.text.contains("the last 12 probes were lost"));
        assert!(!kinds(&findings).contains(&Kind::LossBurst));
    }

    #[test]
    fn silent_destination_is_critical() {
        let trace = traced(3, |_, ttl| match ttl {
            1..=3 => clean(9, ttl),
            _ => LOST,
        });
        let findings = findings(&trace);

        assert_eq!(kinds(&findings), [Kind::SilentDestination]);
        assert_eq!(
            findings[0].text,
            "The destination does not answer; the last reply came from hop 3 (80.0.0.3). A firewall may block ICMP; try -T -P 443."
        );
        assert_eq!(Status::of(&findings), Status::Critical);
    }

    #[test]
    fn no_answers_at_all() {
        assert_eq!(kinds(&findings(&traced(3, |_, _| LOST))), [Kind::NoAnswer]);
    }

    #[test]
    fn hop_limit_is_not_blamed_on_a_firewall() {
        let mut trace = trace_with(TraceSettings {
            max_ttl: 3,
            ..TraceSettings::default()
        });
        run(&mut trace, 5, |_, ttl| clean(9, ttl));
        let findings = findings(&trace);

        assert!(kinds(&findings).contains(&Kind::HopLimit));
        assert_eq!(Status::of(&findings), Status::Unknown);
    }

    #[test]
    fn routing_loop_is_reported_once() {
        let trace = traced(3, |_, ttl| {
            (Outcome::TtlExpired(router(ttl % 2 + 1)), u64::from(ttl))
        });
        let findings = findings(&trace);

        assert_eq!(kinds(&findings), [Kind::RoutingLoop]);
        assert_eq!(
            findings[0].text,
            "Routing loop: 80.0.0.2 answers at hops 1 and 3."
        );
    }

    #[test]
    fn one_lost_probe_is_not_a_fault() {
        let trace = traced(10, |round, ttl| match (round, ttl) {
            (4, 5) => LOST,
            _ => clean(5, ttl),
        });
        let findings = findings(&trace);

        assert_eq!(kinds(&findings), [Kind::MinorLoss]);
        assert!(findings[0].text.starts_with("1 of 10 probes"));
        assert_eq!(Status::of(&findings), Status::Ok);
    }

    #[test]
    fn confidence_in_a_clean_path_grows_with_probes() {
        let confidence = |rounds| {
            let findings = findings(&traced(rounds, |_, ttl| clean(5, ttl)));
            assert_eq!(kinds(&findings), [Kind::Healthy]);
            findings[0].confidence
        };

        assert_eq!(confidence(10), Some(Confidence::Low));
        assert_eq!(confidence(40), Some(Confidence::Medium));
        assert_eq!(confidence(100), Some(Confidence::High));
    }

    #[test]
    fn few_probes_give_no_verdict() {
        let findings = findings(&traced(2, |_, ttl| clean(5, ttl)));

        assert_eq!(kinds(&findings), [Kind::Collecting]);
        assert_eq!(findings[0].text, "Collecting data (2 of 10 probes).");
        assert_eq!(Status::of(&findings), Status::Unknown);
    }

    /// Adds `delay(round)` ms from hop 2 on.
    fn delayed(rounds: u32, delay: impl Fn(u32) -> u64) -> Trace {
        traced(rounds, |round, ttl| {
            let (outcome, time) = clean(4, ttl);
            let extra = if ttl >= 2 { delay(round) } else { 0 };
            (outcome, time + extra)
        })
    }

    #[test]
    fn lasting_delay_is_congestion_even_if_it_began_recently() {
        let findings = findings(&delayed(100, |round| if round < 70 { 0 } else { 200 }));
        let congestion = find(&findings, Kind::Congestion);

        assert_eq!(congestion.severity, Severity::Critical);
        assert_eq!(congestion.hop, Some(1));
        assert!(congestion.text.contains("200 ms longer"));
        assert!(!kinds(&findings).contains(&Kind::LatencySpikes));
    }

    #[test]
    fn rare_slow_replies_are_spikes_not_congestion() {
        let findings = findings(&delayed(40, |round| if round % 8 == 7 { 400 } else { 0 }));
        let spikes = find(&findings, Kind::LatencySpikes);

        assert_eq!(spikes.severity, Severity::Warning);
        assert!(
            spikes
                .text
                .contains("usually take 4 ms but sometimes up to 404 ms")
        );
        assert!(!kinds(&findings).contains(&Kind::Congestion));
    }

    #[test]
    fn a_slow_router_alone_is_not_congestion() {
        let trace = traced(40, |round, ttl| {
            let (outcome, time) = clean(4, ttl);
            let extra = if ttl == 2 && round > 0 { 200 } else { 0 };
            (outcome, time + extra)
        });

        assert_eq!(kinds(&findings(&trace)), [Kind::Healthy]);
    }

    /// Hop 2 moves from router 50 to `next` after 20 rounds and the path gets 40 ms slower.
    fn rerouted(next: u8) -> Vec<Finding> {
        findings(&traced(60, |round, ttl| {
            let is_new = round >= 20;
            let (outcome, time) = clean(4, ttl);
            let extra = if ttl >= 2 && is_new { 40 } else { 0 };

            match ttl {
                2 => {
                    let address = router(if is_new { next } else { 50 });
                    (Outcome::TtlExpired(address), time + extra)
                }
                _ => (outcome, time + extra),
            }
        }))
    }

    #[test]
    fn a_new_route_is_not_mistaken_for_congestion() {
        let findings = rerouted(51);
        let change = find(&findings, Kind::RouteChange);

        assert_eq!(change.severity, Severity::Benign);
        assert!(change.text.contains("80.0.0.50 was replaced by 80.0.0.51."));
        assert!(
            change
                .text
                .ends_with("Typical latency went from 4 to 44 ms.")
        );
        assert!(!kinds(&findings).contains(&Kind::Congestion));
        assert!(!kinds(&findings).contains(&Kind::MultipleAddresses));
    }

    #[test]
    fn a_new_network_on_the_path_is_a_provider_change() {
        let findings = rerouted(60);
        let change = find(&findings, Kind::ProviderChange);

        assert!(
            change
                .text
                .contains("Traffic switched providers: AS100 became AS100 > AS200.")
        );
    }

    #[test]
    fn a_link_that_dies_in_a_short_report_is_an_outage() {
        let findings = findings(&traced(10, |round, ttl| match ttl {
            2.. if round >= 5 => LOST,
            _ => clean(5, ttl),
        }));

        find(&findings, Kind::Outage);
        assert!(!find(&findings, Kind::Loss).text.contains("scattered"));
    }

    #[test]
    fn a_silent_end_at_the_hop_limit_is_not_critical() {
        let mut trace = trace_with(TraceSettings {
            max_ttl: 4,
            ..TraceSettings::default()
        });
        run(&mut trace, 10, |_, ttl| match ttl {
            4 => LOST,
            _ => clean(9, ttl),
        });
        let findings = findings(&trace);

        assert_eq!(find(&findings, Kind::HopLimit).severity, Severity::Warning);
        assert_eq!(Status::of(&findings), Status::Warning);
    }

    #[test]
    fn one_slow_reply_does_not_make_jitter_critical() {
        let findings = findings(&delayed(10, |round| if round == 5 { 400 } else { 0 }));

        assert_eq!(find(&findings, Kind::Jitter).severity, Severity::Warning);
    }

    #[test]
    fn neighbours_that_also_skip_replies_are_not_called_clean() {
        let findings = findings(&traced(10, |round, ttl| match ttl {
            1 | 2 if round % 2 == 0 => LOST,
            _ => clean(5, ttl),
        }));
        let first = findings.iter().find(|finding| finding.hop == Some(0));

        assert!(
            first
                .unwrap()
                .text
                .contains("The destination shows no corresponding loss.")
        );
    }

    #[test]
    fn latency_is_compared_with_the_route_just_before() {
        let findings = findings(&traced(140, |round, ttl| {
            let (last, time) = match round {
                0..100 => (50, 10),
                100..120 => (51, 100),
                _ => (52, 50),
            };

            match ttl {
                2 => (Outcome::TtlExpired(router(last)), time),
                3.. => (clean(4, ttl).0, time),
                _ => clean(4, ttl),
            }
        }));
        let changes: Vec<&Finding> = findings
            .iter()
            .filter(|finding| finding.kind == Kind::RouteChange)
            .collect();

        assert_eq!(changes.len(), 2);
        assert!(changes[0].text.contains("from 10 to 100 ms"));
        assert!(changes[1].text.contains("from 100 to 50 ms"));
    }

    #[test]
    fn distance_and_silent_hops_are_benign() {
        let trace = traced(10, |_, ttl| match ttl {
            2 | 3 => LOST,
            4.. => (clean(5, ttl).0, 90),
            _ => clean(5, ttl),
        });
        let findings = findings(&trace);

        assert_eq!(
            kinds(&findings),
            [Kind::SilentHops, Kind::LatencyStep, Kind::Healthy]
        );
        assert!(findings[0].text.starts_with("Hops 2, 3 never answer"));
        assert!(
            findings[1]
                .text
                .starts_with("Latency rises by 89 ms at hop 4")
        );
    }

    #[test]
    fn send_error_hides_the_firewall_guess() {
        let trace = traced(3, |_, _| (Outcome::SendFailed(1231), 0));
        let findings = explained(&trace, Some("no network"));

        assert_eq!(kinds(&findings), [Kind::SendError]);
        assert_eq!(
            findings[0].text,
            "Cannot send probes: no network. Check that this PC is connected."
        );
    }
}
