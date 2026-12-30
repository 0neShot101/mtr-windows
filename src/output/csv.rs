// SPDX-License-Identifier: GPL-2.0-only
// Based on ui/report.c of mtr, rewritten in Rust and changed for mtr-windows in 2026.
// Copyright (C) 1997,1998 Matt Kimball

//! Comma separated values with upstream's columns.

use std::net::IpAddr;

use crate::cli::VERSION;
use crate::fields;
use crate::trace::Hop;

use super::Context;

/// `now` is the time in seconds since 1970.
pub fn render(context: &Context<'_>, now: i64) -> String {
    let mut output = String::new();

    for at in context.trace.visible() {
        let hop = context.trace.hop(at);

        if output.is_empty() {
            output.push_str(&header(context));
        }

        let name = context.hop_text(hop);
        output.push_str(&row(context, now, at, &name, hop.address));

        if !context.options.wide {
            continue;
        }

        for address in context.alternates(hop) {
            let name = context.address_text(Some(address));
            output.push_str(&row(context, now, at, &name, Some(address)));
        }
    }

    output
}

fn header(context: &Context<'_>) -> String {
    let asn = if shows_asn(context) { ",Asn" } else { "" };
    let titles: String = fields::active(&context.options.order)
        .map(|field| format!(",{}", field.title.trim()))
        .collect();

    format!("Mtr_Version,Start_Time,Status,Host,Hop,Ip{asn}{titles}\n")
}

fn row(context: &Context<'_>, now: i64, at: usize, name: &str, address: Option<IpAddr>) -> String {
    let asn = if shows_asn(context) {
        format!(",{}", context.names.ipinfo_field(address, 0).trim())
    } else {
        String::new()
    };

    format!(
        "MTR.{VERSION},{now},OK,{},{},{name}{asn}{}\n",
        context.target_name,
        at + 1,
        values(context, context.trace.hop(at))
    )
}

fn values(context: &Context<'_>, hop: &Hop) -> String {
    fields::active(&context.options.order)
        .map(|field| {
            let value = field.metric.value(hop);

            if field.is_gap() {
                ",".to_owned()
            } else if field.is_fractional() {
                format!(",{:.2}", f64::from(value) / 1000.0)
            } else {
                format!(",{value}")
            }
        })
        .collect()
}

fn shows_asn(context: &Context<'_>) -> bool {
    context.options.ipinfo.contains(&0)
}
