// SPDX-License-Identifier: GPL-2.0-only

//! Finds lasting route changes and tells them apart from load balancing.

use std::net::IpAddr;

use crate::trace::{Sample, Trace};

/// Answers compared on each side of a possible change. Load balancing mixes the addresses, so
/// two disjoint groups of this size are very unlikely to come from it.
const WINDOW: usize = 8;
/// Changes at several hops within this many rounds belong to one event.
const EVENT_ROUNDS: u64 = 3;

/// One lasting switch of the router at a hop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HopChange {
    pub hop: usize,
    /// History column of the first answer from the new router.
    pub column: u64,
    pub from: IpAddr,
    pub to: IpAddr,
}

/// Changes that happened together. The first one is where the routes part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteEvent {
    pub changes: Vec<HopChange>,
}

impl RouteEvent {
    pub fn column(&self) -> u64 {
        self.changes
            .iter()
            .map(|change| change.column)
            .min()
            .unwrap_or_default()
    }

    /// Column by which all hops of the event had switched.
    pub fn last_column(&self) -> u64 {
        self.changes
            .iter()
            .map(|change| change.column)
            .max()
            .unwrap_or_default()
    }

    pub fn first_hop(&self) -> Option<&HopChange> {
        self.changes.iter().min_by_key(|change| change.hop)
    }
}

/// Route changes in the ping history, oldest first.
pub fn events(trace: &Trace) -> Vec<RouteEvent> {
    let mut changes: Vec<HopChange> = trace
        .visible()
        .filter(|&at| trace.hop(at).addresses.len() > 1)
        .flat_map(|at| hop_changes(at, &trace.history(at)))
        .collect();
    changes.sort_by_key(|change| (change.column, change.hop));

    let mut events: Vec<RouteEvent> = Vec::new();

    for change in changes {
        match events.last_mut() {
            Some(event) if change.column - event.column() <= EVENT_ROUNDS => {
                event.changes.push(change);
            }
            _ => events.push(RouteEvent {
                changes: vec![change],
            }),
        }
    }

    events
}

fn hop_changes(hop: usize, samples: &[Sample]) -> Vec<HopChange> {
    let answers: Vec<(u64, IpAddr)> = samples
        .iter()
        .filter_map(|sample| Some((sample.column, sample.address?)))
        .collect();

    answers
        .windows(2 * WINDOW)
        .filter_map(|window| {
            let (before, after) = window.split_at(WINDOW);
            let is_change = before
                .iter()
                .all(|(_, old)| after.iter().all(|(_, new)| old != new));

            is_change.then(|| HopChange {
                hop,
                column: after[0].0,
                from: before[WINDOW - 1].1,
                to: after[0].1,
            })
        })
        .collect()
}

/// Routers that answered last before an event, and first after it was complete, by hop.
pub fn routes_around(trace: &Trace, event: &RouteEvent) -> (Vec<IpAddr>, Vec<IpAddr>) {
    let mut before = Vec::new();
    let mut after = Vec::new();

    for at in trace.visible() {
        let history = trace.history(at);
        let old_end = history.partition_point(|sample| sample.column < event.column());
        let new_start = history.partition_point(|sample| sample.column < event.last_column());

        before.extend(
            history[..old_end]
                .iter()
                .rev()
                .find_map(|sample| sample.address),
        );
        after.extend(
            history[new_start..]
                .iter()
                .find_map(|sample| sample.address),
        );
    }

    (before, after)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trace::fixture::{clean, router, run, trace_with};
    use crate::trace::{Outcome, TraceSettings};

    /// Hop 2 answers as `choose` says; the others are stable.
    fn traced(rounds: u32, choose: impl Fn(u32) -> u8) -> Trace {
        let mut trace = trace_with(TraceSettings::default());
        run(&mut trace, rounds, |round, ttl| match ttl {
            2 => (Outcome::TtlExpired(router(choose(round))), 2),
            _ => clean(4, ttl),
        });
        trace
    }

    #[test]
    fn a_lasting_switch_is_one_event() {
        let trace = traced(30, |round| if round < 12 { 50 } else { 60 });
        let events = events(&trace);

        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].first_hop(),
            Some(&HopChange {
                hop: 1,
                column: 12,
                from: router(50),
                to: router(60),
            })
        );
        assert_eq!(routes_around(&trace, &events[0]).0[1], router(50));
        assert_eq!(routes_around(&trace, &events[0]).1[1], router(60));
    }

    #[test]
    fn load_balancing_is_not_a_route_change() {
        assert!(events(&traced(100, |round| 50 + (round % 2) as u8)).is_empty());
        assert!(events(&traced(100, |round| 50 + (round % 7 / 6) as u8)).is_empty());
    }

    #[test]
    fn a_failover_and_its_return_are_two_events() {
        let trace = traced(60, |round| if (20..40).contains(&round) { 60 } else { 50 });

        assert_eq!(events(&trace).len(), 2);
    }
}
