// SPDX-License-Identifier: GPL-2.0-only

//! One status line per target in the format that Nagios-compatible monitors read.

use crate::analysis::{Finding, Kind, Status};
use crate::trace::Hop;

use super::Context;

/// Loss thresholds in percent that go with the performance data.
const LOSS_THRESHOLDS: &str = "1;5";

pub fn line(context: &Context<'_>, findings: &[Finding]) -> String {
    format!("MTR {}\n", summary(context, findings))
}

/// Status, target, reason and numbers in one line.
pub fn summary(context: &Context<'_>, findings: &[Finding]) -> String {
    let status = Status::of(findings);
    let explains_status = |finding: &&Finding| match status {
        Status::Ok => matches!(finding.kind, Kind::Healthy | Kind::MinorLoss),
        Status::Unknown => matches!(finding.kind, Kind::Collecting | Kind::HopLimit),
        Status::Warning | Status::Critical => true,
    };
    // Harmless notes about routers may come before the finding that decided the status.
    let reason = findings
        .iter()
        .find(explains_status)
        .or(findings.first())
        .map(ToString::to_string)
        .unwrap_or_default();
    let numbers = context
        .trace
        .destination_hop()
        .map(|at| performance_data(context.trace.hop(at)))
        .unwrap_or_default();

    // A bar would start the performance data early.
    format!(
        "{} - {}: {}{numbers}",
        status.name().to_uppercase(),
        context.target_name,
        reason.replace('|', "/")
    )
}

fn performance_data(hop: &Hop) -> String {
    let milliseconds = |time: i32| f64::from(time) / 1000.0;

    format!(
        " | loss={:.2}%;{LOSS_THRESHOLDS};0;100 avg={:.1}ms p50={:.1}ms p95={:.1}ms p99={:.1}ms jitter={:.1}ms",
        milliseconds(hop.loss()),
        milliseconds(hop.average),
        milliseconds(hop.percentile(50)),
        milliseconds(hop.percentile(95)),
        milliseconds(hop.percentile(99)),
        milliseconds(hop.mean_jitter)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::Options;
    use crate::resolve::LookupCache;
    use crate::trace::fixture::{TARGET, clean, run, trace_with};
    use crate::trace::{Outcome, TraceSettings};

    #[test]
    fn a_healthy_line_leads_with_the_verdict() {
        let mut trace = trace_with(TraceSettings::default());
        run(&mut trace, 10, |round, ttl| match ttl {
            2 if round % 2 == 0 => (Outcome::TimedOut, 0),
            _ => clean(4, ttl),
        });
        let options = Options::default();
        let names = LookupCache::default();
        let context = Context {
            options: &options,
            trace: &trace,
            names: &names,
            target_name: "host",
            local_host: "pc",
            local_address: TARGET,
        };
        let line = line(&context, &context.diagnose());

        assert!(line.starts_with("MTR OK - host: No problems found"));
        assert!(line.contains(" | loss=0.00%;1;5;0;100 avg=4.0ms p50=4.0ms"));
        assert_eq!(line.matches('|').count(), 1);
    }
}
