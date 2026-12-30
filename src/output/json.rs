// SPDX-License-Identifier: GPL-2.0-only
// Based on ui/report.c of mtr, rewritten in Rust and changed for mtr-windows in 2026.
// Copyright (C) 1997,1998 Matt Kimball

//! JSON with upstream's keys, order and indentation. The diagnosis is an optional addition.

use serde::Serialize;
use serde_json::ser::{PrettyFormatter, Serializer};
use serde_json::{Map, Value, json};

use crate::analysis::evidence::{LossPattern, LossRange};
use crate::analysis::{Finding, Status};
use crate::fields;

use super::Context;

/// The report of one target, with its diagnosis if `findings` are given.
pub fn report(context: &Context<'_>, findings: Option<&[Finding]>) -> Value {
    let hubs: Vec<Value> = context.trace.visible().map(|at| hub(context, at)).collect();
    let mut report = json!({
        "mtr": {
            "src": context.local_host,
            "dst": context.target_name,
            "tos": context.trace.settings.tos,
            "tests": context.options.cycles,
            "psize": context.packet_size_text(),
            "bitpattern": context.bit_pattern_text(),
        },
        "hubs": hubs,
    });

    if let Some(findings) = findings {
        report["diagnosis"] = json!({
            "status": Status::of(findings).name(),
            "destination": destination(context),
            "findings": findings.iter().map(finding).collect::<Vec<_>>(),
        });
    }

    json!({ "report": report })
}

pub fn finding(finding: &Finding) -> Value {
    json!({
        "kind": finding.kind.name(),
        "severity": finding.severity.name(),
        "confidence": finding.confidence.map(|confidence| confidence.name()),
        "hop": finding.hop.map(|at| at + 1),
        "text": finding.text,
    })
}

pub fn to_text(value: &Value) -> serde_json::Result<String> {
    let mut output = Vec::new();
    let formatter = PrettyFormatter::with_indent(b"    ");
    value.serialize(&mut Serializer::with_formatter(&mut output, formatter))?;
    output.push(b'\n');

    Ok(String::from_utf8_lossy(&output).into_owned())
}

/// Measurements behind the diagnosis; `null` until the destination answers.
fn destination(context: &Context<'_>) -> Value {
    let Some(at) = context.trace.destination_hop() else {
        return Value::Null;
    };
    let hop = context.trace.hop(at);
    let range = LossRange::new(hop.dropped(), hop.completed());
    let pattern = LossPattern::new(&context.trace.history(at));
    let hundredths = |percent: f64| (percent * 100.0).round() / 100.0;

    json!({
        "hop": at + 1,
        "probes": hop.completed(),
        "lost": hop.dropped(),
        "loss": thousandths(hop.loss()),
        "loss_range": [hundredths(range.low), hundredths(range.high)],
        "longest_loss_run": pattern.longest.length,
        "history_probes": pattern.probes,
        "avg_ms": thousandths(hop.average),
        "p50_ms": thousandths(hop.percentile(50)),
        "p95_ms": thousandths(hop.percentile(95)),
        "p99_ms": thousandths(hop.percentile(99)),
        "jitter_ms": thousandths(hop.mean_jitter),
    })
}

fn hub(context: &Context<'_>, at: usize) -> Value {
    let hop = context.trace.hop(at);
    let mut hub = Map::new();
    hub.insert("count".to_owned(), json!(at + 1));
    hub.insert("host".to_owned(), json!(context.hop_text(hop)));

    if context.options.ipinfo.contains(&0) {
        let asn = context.names.ipinfo_field(hop.address, 0);
        hub.insert("ASN".to_owned(), json!(asn.trim()));
    }

    for field in fields::active(&context.options.order).filter(|field| !field.is_gap()) {
        let value = field.metric.value(hop);
        let number = if field.is_fractional() {
            json!(thousandths(value))
        } else {
            json!(value)
        };
        hub.insert(field.title.to_owned(), number);
    }

    Value::Object(hub)
}

fn thousandths(value: i32) -> f64 {
    f64::from(value) / 1000.0
}
