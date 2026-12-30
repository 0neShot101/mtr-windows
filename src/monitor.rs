// SPDX-License-Identifier: GPL-2.0-only
// Based on ui/select.c of mtr, rewritten in Rust and changed for mtr-windows in 2026.
// Copyright (C) 1997,1998 Matt Kimball

//! One traced target with its probe schedule.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::analysis::compare::{Member, compare};
use crate::analysis::{Finding, Names, Path};
use crate::cli::{Options, seconds};
use crate::probe;
use crate::trace::{ProbeRequest, Trace};

/// Falling further behind than this drops the missed probes instead of sending a burst.
const MAX_LAG: Duration = Duration::from_secs(1);

pub struct Monitor {
    pub name: String,
    pub local_address: IpAddr,
    pub trace: Trace,
    /// Unlike the trace's own count, this one survives a reset.
    rounds: i32,
    next_send: Instant,
    grace_end: Option<Instant>,
    is_finished: bool,
}

/// The findings of every monitor and what they have in common.
#[derive(Default)]
pub struct Diagnosis {
    pub findings: Vec<Vec<Finding>>,
    pub comparison: Option<Finding>,
}

impl Diagnosis {
    pub fn new(monitors: &[Monitor], names: &Names<'_>) -> Self {
        let findings: Vec<Vec<Finding>> = monitors
            .iter()
            .map(|monitor| {
                let send_error = monitor.trace.send_error().map(probe::error_text);
                Path::new(&monitor.trace).findings(names, send_error.as_deref())
            })
            .collect();
        let members: Vec<Member<'_>> = monitors
            .iter()
            .zip(&findings)
            .map(|(monitor, findings)| Member {
                name: &monitor.name,
                path: Path::new(&monitor.trace),
                findings,
            })
            .collect();
        let comparison = compare(&members, names.label);

        Self {
            findings,
            comparison,
        }
    }
}

/// What a monitor needs next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Need {
    Send,
    /// Nothing until this time, or until an event if there is none.
    Wait(Option<Instant>),
    Finished,
}

impl Monitor {
    pub fn new(name: String, local_address: IpAddr, trace: Trace) -> Self {
        Self {
            name,
            local_address,
            trace,
            rounds: 0,
            next_send: Instant::now(),
            grace_end: None,
            is_finished: false,
        }
    }

    /// Postpones the first probe, so that targets traced together do not probe their shared
    /// routers at the same moment.
    pub fn delay_start(&mut self, delay: Duration) {
        self.next_send += delay;
    }

    pub fn poll(&mut self, now: Instant, options: &Options, is_paused: bool) -> Need {
        if self.is_finished {
            return Need::Finished;
        }

        if self.grace_end.is_none() && self.is_count_reached(options) {
            self.grace_end = Some(now + seconds(options.grace));
        }

        if let Some(end) = self.grace_end {
            if now < end && self.trace.in_flight() > 0 {
                return Need::Wait(Some(end));
            }

            self.is_finished = true;
            return Need::Finished;
        }

        if is_paused {
            Need::Wait(None)
        } else if now >= self.next_send {
            Need::Send
        } else {
            Need::Wait(Some(self.next_send))
        }
    }

    /// The next probe, unless the hop was answered recently enough to skip it.
    pub fn next_probe(&mut self, now: Instant, options: &Options) -> Option<ProbeRequest> {
        let (request, is_round_over) = self.trace.next_batch();

        if is_round_over {
            self.rounds = self.rounds.saturating_add(1);
        }

        self.schedule(now, options.interval);
        request
    }

    fn is_count_reached(&self, options: &Options) -> bool {
        let has_limit = !options.mode.is_interactive() || options.cycles_forced;

        has_limit && self.rounds >= options.cycles
    }

    /// Adds the spacing to the planned time, because Windows timers are too coarse to add it to
    /// the time the probe really left.
    fn schedule(&mut self, now: Instant, interval: f64) {
        let spacing = interval / self.trace.hop_estimate() as f64;
        let next = self.next_send + seconds(spacing);

        self.next_send = if next + MAX_LAG < now { now } else { next };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::Mode;
    use crate::trace::fixture::{TARGET, answer, trace_with};
    use crate::trace::{Outcome, TraceSettings};

    #[test]
    fn finishes_once_the_last_answer_arrived() {
        let options = Options {
            mode: Mode::Report,
            cycles: 1,
            ..Options::default()
        };
        let settings = TraceSettings {
            max_ttl: 1,
            ..TraceSettings::default()
        };
        let mut monitor = Monitor::new("a".to_owned(), TARGET, trace_with(settings));
        let now = Instant::now();

        assert_eq!(monitor.poll(now, &options, false), Need::Send);

        let probe = monitor.next_probe(now, &options).unwrap();
        assert!(matches!(
            monitor.poll(now, &options, false),
            Need::Wait(Some(_))
        ));

        monitor
            .trace
            .record(&answer(&probe, Outcome::Reply(TARGET), 1));
        assert_eq!(monitor.poll(now, &options, false), Need::Finished);
    }

    #[test]
    fn long_delays_do_not_cause_a_burst() {
        let options = Options::default();
        let mut monitor =
            Monitor::new("a".to_owned(), TARGET, trace_with(TraceSettings::default()));
        let later = Instant::now() + Duration::from_secs(60);

        monitor.next_probe(later, &options);
        monitor.next_probe(later, &options);
        assert!(matches!(
            monitor.poll(later, &options, false),
            Need::Wait(Some(_))
        ));
    }
}
