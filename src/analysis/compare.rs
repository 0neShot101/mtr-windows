// SPDX-License-Identifier: GPL-2.0-only

//! Compares traces to several destinations to locate a shared fault.

use std::net::IpAddr;

use super::{Finding, Kind, Path, Segment, Severity, answers, join_names};

/// One traced destination with its own findings.
pub struct Member<'a> {
    pub name: &'a str,
    pub path: Path<'a>,
    pub findings: &'a [Finding],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Health {
    Healthy,
    /// Has a problem, which starts at this hop if that is known.
    Affected(Option<usize>),
    /// Never answered, which is often just a firewall.
    Silent,
    /// Too little data yet.
    Pending,
}

impl Member<'_> {
    fn health(&self) -> Health {
        let is_problem = |finding: &&Finding| finding.severity >= Severity::Warning;
        let has = |kind: Kind| self.findings.iter().any(|finding| finding.kind == kind);

        if has(Kind::SilentDestination) || has(Kind::HopLimit) {
            return Health::Silent;
        }

        if let Some(problem) = self.findings.iter().find(is_problem) {
            // Findings about the route name the place where the trouble starts.
            let located = self.findings.iter().filter(is_problem).find(|finding| {
                matches!(finding.kind, Kind::Outage | Kind::Loss | Kind::Congestion)
            });

            return Health::Affected(located.unwrap_or(problem).hop);
        }

        if has(Kind::Healthy) || has(Kind::MinorLoss) {
            return Health::Healthy;
        }

        Health::Pending
    }

    fn uses(&self, address: IpAddr) -> bool {
        self.path
            .answering()
            .any(|at| self.path.trace.hop(at).addresses.contains(&address))
    }
}

/// Locates a fault by what affected destinations share and healthy ones do not. Returns `None`
/// for a single destination.
pub fn compare(members: &[Member<'_>], label: &dyn Fn(IpAddr) -> String) -> Option<Finding> {
    if members.len() < 2 {
        return None;
    }

    let mut healthy = Vec::new();
    let mut affected = Vec::new();
    let mut silent = Vec::new();

    for member in members {
        match member.health() {
            Health::Healthy => healthy.push(member),
            Health::Affected(start) => affected.push((member, start)),
            Health::Silent => silent.push(member.name),
            Health::Pending => {}
        }
    }

    let (severity, mut text) = if healthy.len() + affected.len() < 2 {
        (
            Severity::Benign,
            "Comparing destinations needs at least two that answer 10 probes.".to_owned(),
        )
    } else if affected.is_empty() {
        (
            Severity::Good,
            format!(
                "All {} measured destinations are healthy, so your local network and connection work.",
                healthy.len()
            ),
        )
    } else if healthy.is_empty() {
        (worst(&affected), describe_shared_fault(&affected, label))
    } else {
        (
            Severity::Benign,
            describe_isolated_fault(&affected, &healthy, label),
        )
    };

    if !silent.is_empty() {
        text.push_str(&format!(
            " Not compared, because it never answered: {}.",
            join_names(&silent)
        ));
    }

    Some(Finding {
        kind: Kind::Comparison,
        severity,
        hop: None,
        confidence: None,
        text,
    })
}

type Affected<'a, 'b> = (&'a Member<'b>, Option<usize>);

fn worst(affected: &[Affected<'_, '_>]) -> Severity {
    affected
        .iter()
        .flat_map(|(member, _)| member.findings)
        .map(|finding| finding.severity)
        .max()
        .unwrap_or(Severity::Warning)
}

/// Hop and address where all affected members' problems start, if it is the same router.
fn common_start(affected: &[Affected<'_, '_>]) -> Option<(usize, IpAddr)> {
    let start_address = |(member, start): &Affected<'_, '_>| {
        let at = (*start)?;
        Some((at, member.path.trace.hop(at).address?))
    };
    let (at, address) = start_address(affected.first()?)?;
    let is_common = affected
        .iter()
        .all(|member| start_address(member).is_some_and(|(_, other)| other == address));

    is_common.then_some((at, address))
}

/// Every measured destination has a problem.
fn describe_shared_fault(
    affected: &[Affected<'_, '_>],
    label: &dyn Fn(IpAddr) -> String,
) -> String {
    let count = affected.len();
    let first = affected[0].0;

    if let Some((at, address)) = common_start(affected) {
        return format!(
            "All {count} measured destinations have problems that start at the same place, hop {} ({}): {}.",
            at + 1,
            label(address),
            first.path.advice(at)
        );
    }

    let others: Vec<&Member<'_>> = affected[1..].iter().map(|(member, _)| *member).collect();

    match last_shared_hop(first, &others) {
        Some((at, address)) => format!(
            "All {count} measured destinations have problems. They share the path up to hop {} ({}), so look there first, starting with your own network.",
            at + 1,
            label(address)
        ),
        None => format!(
            "All {count} measured destinations have problems but share no router that answers; your own connection is the likely cause."
        ),
    }
}

/// Some destinations have a problem and others do not.
fn describe_isolated_fault(
    affected: &[Affected<'_, '_>],
    healthy: &[&Member<'_>],
    label: &dyn Fn(IpAddr) -> String,
) -> String {
    let affected_names: Vec<&str> = affected.iter().map(|(member, _)| member.name).collect();
    let healthy_names: Vec<&str> = healthy.iter().map(|member| member.name).collect();
    let verb = if affected.len() == 1 { "has" } else { "have" };
    let healthy_verb = if healthy.len() == 1 { "is" } else { "are" };
    let summary = format!(
        "Only {} {verb} problems; {} {healthy_verb} healthy",
        join_names(&affected_names),
        join_names(&healthy_names)
    );
    let local_start = affected.iter().find_map(|&(member, start)| {
        start
            .filter(|&at| member.path.segment(at) == Segment::Local)
            .map(|at| (member, at))
    });

    if let Some((member, at)) = local_start {
        return format!(
            "{summary}. The problem of {} starts at hop {}, {}.",
            member.name,
            at + 1,
            member.path.advice(at)
        );
    }

    if affected.len() > 1
        && let Some((at, address)) = common_start(affected)
        && !healthy.iter().any(|member| member.uses(address))
    {
        return format!(
            "{summary}. The problems start at hop {} ({}), which the healthy ones do not use, so the fault is probably there or just before it.",
            at + 1,
            label(address)
        );
    }

    match last_shared_hop(affected[0].0, healthy) {
        Some((at, address)) => format!(
            "{summary} over the same first hops up to hop {} ({}). Your local network is unlikely to be the cause.",
            at + 1,
            label(address)
        ),
        None => format!(
            "{summary}. They share no router that answers, so this says nothing about your local network."
        ),
    }
}

/// Last router up to which all the others use the same ones as a member.
fn last_shared_hop(member: &Member<'_>, others: &[&Member<'_>]) -> Option<(usize, IpAddr)> {
    routers(member)
        .take_while(|&(_, address)| others.iter().all(|other| other.uses(address)))
        .last()
}

fn routers<'a>(member: &'a Member<'_>) -> impl Iterator<Item = (usize, IpAddr)> + 'a {
    let trace = member.path.trace;

    member
        .path
        .visible
        .clone()
        .filter(|&at| answers(trace.hop(at)))
        .filter_map(|at| Some((at, trace.hop(at).address?)))
}

#[cfg(test)]
mod tests {
    use super::super::Names;
    use super::*;
    use crate::trace::fixture::{TARGET, router, run, trace_with};
    use crate::trace::{Outcome, Trace, TraceSettings};

    /// Traces a path of routers, losing every fifth probe from hop `lossy_from` on.
    fn traced(route: &[u8], lossy_from: Option<u8>) -> Trace {
        let mut trace = trace_with(TraceSettings::default());
        run(&mut trace, 40, |round, ttl| {
            let is_lossy = lossy_from.is_some_and(|first| ttl >= first);

            if is_lossy && round % 5 == 1 {
                return (Outcome::TimedOut, 0);
            }

            match route.get(usize::from(ttl) - 1) {
                Some(&last) => (Outcome::TtlExpired(router(last)), 1),
                None => (Outcome::Reply(TARGET), 1),
            }
        });
        trace
    }

    fn compared(traces: &[(&str, Trace)]) -> Finding {
        let names = Names {
            label: &|address| address.to_string(),
            asn: &|_| None,
        };
        let findings: Vec<Vec<Finding>> = traces
            .iter()
            .map(|(_, trace)| Path::new(trace).findings(&names, None))
            .collect();
        let members: Vec<Member<'_>> = traces
            .iter()
            .zip(&findings)
            .map(|((name, trace), findings)| Member {
                name,
                path: Path::new(trace),
                findings,
            })
            .collect();

        compare(&members, names.label).expect("several members were given")
    }

    #[test]
    fn healthy_destinations_clear_the_local_network() {
        let finding = compared(&[("a", traced(&[1, 2], None)), ("b", traced(&[1, 3], None))]);

        assert_eq!(finding.severity, Severity::Good);
        assert!(
            finding
                .text
                .starts_with("All 2 measured destinations are healthy")
        );
    }

    #[test]
    fn a_common_start_is_named() {
        let finding = compared(&[
            ("a", traced(&[1, 2, 5], Some(2))),
            ("b", traced(&[1, 2, 6], Some(2))),
        ]);

        assert_eq!(finding.severity, Severity::Critical);
        assert!(
            finding
                .text
                .contains("start at the same place, hop 2 (80.0.0.2)")
        );
    }

    #[test]
    fn one_bad_destination_is_not_a_local_fault() {
        let finding = compared(&[
            ("a", traced(&[1, 2, 5], Some(4))),
            ("b", traced(&[1, 2, 6], None)),
            ("c", traced(&[1, 2, 7], None)),
        ]);

        assert_eq!(finding.severity, Severity::Benign);
        assert_eq!(
            finding.text,
            "Only a has problems; b and c are healthy over the same first hops up to hop 2 (80.0.0.2). Your local network is unlikely to be the cause."
        );
    }

    #[test]
    fn a_router_used_only_by_affected_destinations_is_the_suspect() {
        let finding = compared(&[
            ("a", traced(&[1, 5, 6], Some(2))),
            ("b", traced(&[1, 5, 7], Some(2))),
            ("c", traced(&[1, 2, 8], None)),
        ]);

        assert!(
            finding
                .text
                .starts_with("Only a and b have problems; c is healthy.")
        );
        assert!(finding.text.contains("problems start at hop 2 (80.0.0.5)"));
    }

    #[test]
    fn no_shared_router_means_no_verdict_about_the_local_network() {
        let finding = compared(&[
            ("a", traced(&[1, 2], Some(2))),
            ("b", traced(&[8, 9], None)),
        ]);

        assert!(
            finding
                .text
                .contains("says nothing about your local network")
        );
    }

    #[test]
    fn a_shared_router_before_the_fault_is_not_blamed() {
        let finding = compared(&[
            ("a", traced(&[1, 5, 6], Some(4))),
            ("b", traced(&[1, 5, 7], Some(3))),
            ("c", traced(&[1, 2, 8], None)),
        ]);

        assert!(!finding.text.contains("80.0.0.5"));
    }
}
