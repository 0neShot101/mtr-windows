// SPDX-License-Identifier: GPL-2.0-only

//! Rates results and explains them in plain words.
//!
//! Routers often answer probes slowly or not at all while forwarding traffic perfectly. A value
//! is therefore a problem only if every later answering hop shows it too; that minimum over the
//! rest of the path is called the "through" value here.

pub mod compare;
pub mod evidence;
mod findings;
pub mod route;

use std::fmt;
use std::net::IpAddr;
use std::ops::Range;

use crate::fields::{self, Metric};
use crate::trace::{Hop, Trace};

use evidence::Confidence;

/// Probes needed before a percentage or an average means much.
const ENOUGH_PROBES: i32 = 10;

/// Loss is in thousandths of a percent and times are in microseconds, as in `Hop`.
const PERCENT: i32 = 1000;
const MILLISECOND: i32 = 1000;

const LOSS_CRITICAL: i32 = 5 * PERCENT;
const LATENCY_WARNING: i32 = 100 * MILLISECOND;
const LATENCY_CRITICAL: i32 = 250 * MILLISECOND;
const JITTER_WARNING: i32 = 20 * MILLISECOND;
const JITTER_CRITICAL: i32 = 50 * MILLISECOND;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Good,
    Benign,
    Warning,
    Critical,
}

impl Severity {
    /// Marks findings, so that meaning never depends on colour alone.
    pub fn symbol(self) -> char {
        match self {
            Severity::Good => '+',
            Severity::Benign => '~',
            Severity::Warning => '!',
            Severity::Critical => 'X',
        }
    }

    /// Stable name for programs that read the diagnosis.
    pub fn name(self) -> &'static str {
        match self {
            Severity::Good => "good",
            Severity::Benign => "info",
            Severity::Warning => "warning",
            Severity::Critical => "critical",
        }
    }
}

/// What a finding is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    SendError,
    Unreachable,
    RoutingLoop,
    NoAnswer,
    SilentDestination,
    HopLimit,
    Outage,
    Loss,
    LossBurst,
    MinorLoss,
    Congestion,
    LatencySpikes,
    Jitter,
    LatencyStep,
    RouterLoss,
    SilentHops,
    MultipleAddresses,
    RouteChange,
    ProviderChange,
    Comparison,
    Healthy,
    Collecting,
}

impl Kind {
    /// Stable name for programs that read the diagnosis.
    pub fn name(self) -> &'static str {
        match self {
            Kind::SendError => "send-error",
            Kind::Unreachable => "unreachable",
            Kind::RoutingLoop => "routing-loop",
            Kind::NoAnswer => "no-answer",
            Kind::SilentDestination => "silent-destination",
            Kind::HopLimit => "hop-limit",
            Kind::Outage => "outage",
            Kind::Loss => "loss",
            Kind::LossBurst => "loss-burst",
            Kind::MinorLoss => "minor-loss",
            Kind::Congestion => "congestion",
            Kind::LatencySpikes => "latency-spikes",
            Kind::Jitter => "jitter",
            Kind::LatencyStep => "latency-step",
            Kind::RouterLoss => "router-loss",
            Kind::SilentHops => "silent-hops",
            Kind::MultipleAddresses => "multiple-addresses",
            Kind::RouteChange => "route-change",
            Kind::ProviderChange => "provider-change",
            Kind::Comparison => "comparison",
            Kind::Healthy => "healthy",
            Kind::Collecting => "collecting",
        }
    }
}

impl Kind {
    /// Short heading for people.
    pub fn title(self) -> &'static str {
        match self {
            Kind::SendError => "Probes cannot be sent",
            Kind::Unreachable => "Destination unreachable or blocked",
            Kind::RoutingLoop => "Routing loop",
            Kind::NoAnswer => "No hop answers",
            Kind::SilentDestination => "Destination does not answer",
            Kind::HopLimit => "Hop limit reached",
            Kind::Outage => "Destination stopped answering",
            Kind::Loss => "Packet loss",
            Kind::LossBurst => "Packet loss in bursts",
            Kind::MinorLoss => "Too little loss to call it a fault",
            Kind::Congestion => "Congestion",
            Kind::LatencySpikes => "Latency spikes",
            Kind::Jitter => "Unstable latency",
            Kind::LatencyStep => "Latency step",
            Kind::RouterLoss => "Router skips replies",
            Kind::SilentHops => "Silent routers",
            Kind::MultipleAddresses => "Several routers at one hop",
            Kind::RouteChange => "Route change",
            Kind::ProviderChange => "Provider change",
            Kind::Comparison => "Comparison",
            Kind::Healthy => "No fault found",
            Kind::Collecting => "Not enough data for a verdict",
        }
    }

    /// Whether the hop of such a finding is where a fault begins.
    pub fn locates_fault(self) -> bool {
        matches!(
            self,
            Kind::Outage | Kind::Loss | Kind::Congestion | Kind::LatencySpikes | Kind::Unreachable
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub kind: Kind,
    pub severity: Severity,
    /// Index of the hop it concerns; `None` for the whole path.
    pub hop: Option<usize>,
    /// How well the measurements support it; `None` for plain observations.
    pub confidence: Option<Confidence>,
    pub text: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.text)?;

        match self.confidence {
            Some(confidence) => write!(formatter, " ({} confidence)", confidence.name()),
            None => Ok(()),
        }
    }
}

/// Overall result of a trace.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    Ok,
    /// Too little data to judge.
    Unknown,
    Warning,
    Critical,
}

impl Status {
    pub fn of(findings: &[Finding]) -> Self {
        let worst = findings.iter().map(|finding| finding.severity).max();
        let is_measured = findings
            .iter()
            .any(|finding| matches!(finding.kind, Kind::Healthy | Kind::MinorLoss));

        match worst {
            Some(Severity::Critical) => Status::Critical,
            Some(Severity::Warning) => Status::Warning,
            _ if is_measured => Status::Ok,
            _ => Status::Unknown,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::Unknown => "unknown",
            Status::Warning => "warning",
            Status::Critical => "critical",
        }
    }

    pub fn severity(self) -> Severity {
        match self {
            Status::Ok => Severity::Good,
            Status::Unknown => Severity::Benign,
            Status::Warning => Severity::Warning,
            Status::Critical => Severity::Critical,
        }
    }
}

/// What is known about addresses besides the trace itself.
pub struct Names<'a> {
    /// Host name or address for messages.
    pub label: &'a dyn Fn(IpAddr) -> String,
    /// Number of the network that owns an address, without the `AS` prefix.
    pub asn: &'a dyn Fn(IpAddr) -> Option<String>,
}

type HopValue = fn(&Hop) -> i32;
type Classifier = fn(i32) -> Severity;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Segment {
    Local,
    Access,
    Transit,
    Destination,
}

impl Segment {
    fn advice(self) -> &'static str {
        match self {
            Segment::Local => {
                "inside your local network; check Wi-Fi signal, cables or your router"
            }
            Segment::Access => {
                "on the link to your internet provider; contact them if it continues"
            }
            Segment::Transit => {
                "inside a provider network on the way; report it to your ISP with this output"
            }
            Segment::Destination => {
                "at the destination or its last link; the server may be overloaded or filtering probes"
            }
        }
    }
}

/// A view of a trace that knows which hops answer.
pub struct Path<'a> {
    trace: &'a Trace,
    visible: Range<usize>,
    last_answering: Option<usize>,
    destination: Option<usize>,
}

impl<'a> Path<'a> {
    pub fn new(trace: &'a Trace) -> Self {
        let visible = trace.visible();
        let last_answering = visible.clone().rev().find(|&at| answers(trace.hop(at)));

        Self {
            trace,
            visible,
            last_answering,
            destination: trace.destination_hop(),
        }
    }

    /// Explains the trace, worst first. `send_error` is the system's reason why probes cannot
    /// leave this computer.
    pub fn findings(&self, names: &Names<'_>, send_error: Option<&str>) -> Vec<Finding> {
        findings::explain(self, names, send_error)
    }

    /// Severity of one cell; `None` for columns and hops that carry no judgement.
    pub fn cell(&self, at: usize, metric: Metric) -> Option<Severity> {
        let hop = self.trace.hop(at);

        if hop.completed() == 0 {
            return None;
        }

        let (value, classify): (HopValue, Classifier) = match metric {
            Metric::Loss | Metric::Dropped => (Hop::loss, classify_loss),
            Metric::Last => (|hop| hop.last, classify_latency),
            Metric::Best => (|hop| hop.best, classify_latency),
            Metric::Average => (|hop| hop.average, classify_latency),
            Metric::Worst => (|hop| hop.worst, classify_latency),
            Metric::GeometricMean => (|hop| hop.geometric_mean, classify_latency),
            Metric::Median => (|hop| hop.percentile(50), classify_latency),
            Metric::Percentile95 => (|hop| hop.percentile(95), classify_latency),
            Metric::Percentile99 => (|hop| hop.percentile(99), classify_latency),
            Metric::StandardDeviation => (Hop::standard_deviation, classify_jitter),
            Metric::Jitter => (|hop| hop.jitter, classify_jitter),
            Metric::MeanJitter => (|hop| hop.mean_jitter, classify_jitter),
            Metric::WorstJitter => (|hop| hop.worst_jitter, classify_jitter),
            Metric::Gap | Metric::Received | Metric::Sent | Metric::InterarrivalJitter => {
                return None;
            }
        };
        let is_loss = matches!(metric, Metric::Loss | Metric::Dropped);

        if !is_loss && !answers(hop) {
            return None;
        }

        // A router that never answers says nothing about the traffic it forwards.
        if !answers(hop) && self.last_answering.is_some_and(|last| at < last) {
            return Some(Severity::Benign);
        }

        let limit = if is_loss {
            self.loss_limit(at)
        } else {
            Severity::Critical
        };
        let own = classify(value(hop)).min(limit);
        let through = classify(self.through(at, |at| value(self.trace.hop(at)))).min(limit);

        Some(if own > through { Severity::Benign } else { own })
    }

    /// Worst severity among the shown columns of a hop. The all-time worst values do not count,
    /// because a single slow reply would mark the hop for the rest of the run.
    pub fn hop_severity(&self, at: usize, order: &str) -> Severity {
        if self.trace.hop(at).unreachable {
            return Severity::Critical;
        }

        fields::active(order)
            .filter(|field| !matches!(field.metric, Metric::Worst | Metric::WorstJitter))
            .filter_map(|field| self.cell(at, field.metric))
            .max()
            .unwrap_or(Severity::Good)
    }

    /// Loss proves little after few probes, or where the visible path simply ends.
    fn loss_limit(&self, at: usize) -> Severity {
        let has_few_probes = self.trace.hop(at).completed() < ENOUGH_PROBES;
        let is_open_end = self.destination.is_none() && self.last_answering == Some(at);

        if has_few_probes || is_open_end {
            Severity::Warning
        } else {
            Severity::Critical
        }
    }

    /// Smallest value among this hop and the later hops that answer.
    fn through(&self, at: usize, value: impl Fn(usize) -> i32) -> i32 {
        let end = self.last_answering.map_or(0, |last| last + 1);

        (at + 1..end)
            .filter(|&later| answers(self.trace.hop(later)))
            .map(&value)
            .fold(value(at), i32::min)
    }

    fn answering(&self) -> impl Iterator<Item = usize> + '_ {
        self.visible
            .clone()
            .filter(|&at| answers(self.trace.hop(at)))
    }

    fn segment(&self, at: usize) -> Segment {
        let is_local = |at: usize| self.trace.hop(at).address.is_some_and(is_private);
        let first_outside = self.answering().find(|&at| !is_local(at));

        if first_outside.is_none_or(|outside| at < outside) {
            Segment::Local
        } else if self.destination == Some(at) {
            Segment::Destination
        } else if first_outside == Some(at) {
            Segment::Access
        } else {
            Segment::Transit
        }
    }

    /// Where a hop is and what to do about a fault there.
    fn advice(&self, at: usize) -> &'static str {
        let segment = self.segment(at);
        let is_first = self.answering().next() == Some(at);

        // Providers use private addresses too, so only the first router is surely the user's.
        if segment == Segment::Local && !is_first {
            return "inside your local network or your provider's private network; check your own router first";
        }

        segment.advice()
    }

    /// What to do about a fault that starts at a hop, as a sentence for the head of a report.
    pub fn next_step(&self, at: usize) -> &'static str {
        match self.segment(at) {
            Segment::Local => {
                "Check your own router, cables and Wi-Fi first. The fault starts in a private network."
            }
            Segment::Access => {
                "Contact your internet provider. The fault starts on the link to its network."
            }
            Segment::Transit => {
                "Send this report to your internet provider. The fault starts inside a network on the way."
            }
            Segment::Destination => {
                "Contact the operator of the destination. The fault starts there or on its last link."
            }
        }
    }

    /// First hop from which at least half of the destination's value persists.
    fn start_of(&self, destination: usize, value: impl Fn(usize) -> i32) -> usize {
        let total = i64::from(value(destination));

        self.answering()
            .find(|&at| i64::from(self.through(at, &value)) * 2 >= total)
            .unwrap_or(destination)
    }
}

fn answers(hop: &Hop) -> bool {
    hop.received > 0
}

pub fn is_private(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            address.is_private() || address.is_loopback() || address.is_link_local()
        }
        IpAddr::V6(address) => {
            address.is_loopback() || address.is_unicast_link_local() || address.is_unique_local()
        }
    }
}

fn above(value: i32, warning: i32, critical: i32) -> Option<Severity> {
    if value >= critical {
        Some(Severity::Critical)
    } else if value >= warning {
        Some(Severity::Warning)
    } else {
        None
    }
}

fn classify_loss(loss: i32) -> Severity {
    above(loss, 1, LOSS_CRITICAL).unwrap_or(Severity::Good)
}

fn classify_latency(time: i32) -> Severity {
    above(time, LATENCY_WARNING, LATENCY_CRITICAL).unwrap_or(Severity::Good)
}

fn classify_jitter(time: i32) -> Severity {
    above(time, JITTER_WARNING, JITTER_CRITICAL).unwrap_or(Severity::Good)
}

/// Joins names as in "a, b and c".
fn join_names(names: &[&str]) -> String {
    match names {
        [] => String::new(),
        [only] => (*only).to_owned(),
        [first @ .., last] => format!("{} and {last}", first.join(", ")),
    }
}
