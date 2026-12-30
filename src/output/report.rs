// SPDX-License-Identifier: GPL-2.0-only
// Based on ui/report.c of mtr, rewritten in Rust and changed for mtr-windows in 2026.
// Copyright (C) 1997,1998 Matt Kimball

//! The text report, laid out exactly as upstream prints it.

use crate::analysis::{Finding, Path, Severity};
use crate::fields;
use crate::resolve::ipinfo_width;

use super::Context;

/// Column where the statistics start in a normal report; longer names are cut there.
const NAME_WIDTH: usize = 33;
const RESET: &str = "\x1b[0m";

pub fn render(context: &Context<'_>, color: bool) -> String {
    let layout = Layout::new(context);
    let path = Path::new(context.trace);
    let mut output = header(context, &layout);

    for at in context.trace.visible() {
        output.push_str(&hop_row(context, &layout, &path, at, color));
        output.push_str(&alternate_rows(context, &layout, at));
    }

    output
}

/// The findings, one per line, after a blank line and a title.
pub fn render_findings(title: &str, findings: &[Finding], color: bool) -> String {
    let mut output = format!("\n{title}:\n");

    for finding in findings {
        let marker = format!("[{}]", finding.severity.symbol());
        let marker = paint(&marker, color.then_some(finding.severity));
        output.push_str(&format!("  {marker} {finding}\n"));
    }

    output
}

struct Layout {
    name_width: usize,
    header_width: usize,
    /// Fixed start of the statistics; `None` lets wide reports follow the names.
    statistics: Option<usize>,
}

impl Layout {
    fn new(context: &Context<'_>) -> Self {
        let options = context.options;
        let has_ipinfo = !options.ipinfo.is_empty();
        let extra = ipinfo_width(&options.ipinfo);

        if !options.wide {
            return Self {
                name_width: NAME_WIDTH,
                header_width: NAME_WIDTH + extra,
                statistics: Some(NAME_WIDTH + extra),
            };
        }

        let longest = context
            .trace
            .visible()
            .map(|at| context.hop_text(context.trace.hop(at)).chars().count())
            .chain([context.local_host.chars().count()])
            .max()
            .unwrap_or_default();

        Self {
            name_width: longest + usize::from(has_ipinfo),
            header_width: longest + extra,
            statistics: None,
        }
    }

    /// Cuts or pads the text before the statistics.
    fn place(&self, text: String) -> String {
        match self.statistics {
            Some(width) => format!("{text:<width$.width$}"),
            None => text,
        }
    }
}

fn header(context: &Context<'_>, layout: &Layout) -> String {
    let width = layout.header_width;
    let host = layout.place(format!("HOST: {:<width$}", context.local_host));

    format!("{host}{}\n", fields::header(&context.options.order))
}

fn hop_row(
    context: &Context<'_>,
    layout: &Layout,
    path: &Path<'_>,
    at: usize,
    color: bool,
) -> String {
    let hop = context.trace.hop(at);
    let ipinfo = &context.options.ipinfo;
    let name = context.hop_text(hop);
    let number = at + 1;
    let width = layout.name_width;

    let start = if ipinfo.is_empty() {
        format!(" {number:2}.|-- {name:<width$}")
    } else {
        let info = context.names.ipinfo(hop.address, ipinfo);
        format!(" {number:2}. {info}{name:<width$}")
    };

    let mut row = layout.place(start);

    for (field, cell) in fields::columns(&context.options.order, |field| field.report_cell(hop)) {
        let severity = path.cell(at, field.metric).filter(|_| color);
        row.push_str(&paint(&cell, severity));
    }

    row.push('\n');
    row
}

fn alternate_rows(context: &Context<'_>, layout: &Layout, at: usize) -> String {
    let ipinfo = &context.options.ipinfo;
    let width = layout.name_width;

    context
        .alternates(context.trace.hop(at))
        .map(|address| {
            let name = context.address_text(Some(address));

            if ipinfo.is_empty() {
                return format!("        {name:<width$}\n");
            }

            let info = context.names.ipinfo(Some(address), ipinfo);
            format!("     {info}{name}\n")
        })
        .collect()
}

/// Colours finished text, so that the text itself never changes.
fn paint(text: &str, severity: Option<Severity>) -> String {
    let code = match severity {
        None => return text.to_owned(),
        Some(Severity::Good) => "32",
        Some(Severity::Benign) => "36",
        Some(Severity::Warning) => "33",
        Some(Severity::Critical) => "1;31",
    };

    format!("\x1b[{code}m{text}{RESET}")
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;
    use crate::cli::Options;
    use crate::resolve::LookupCache;
    use crate::trace::fixture::{TARGET, clean, router, run, trace_with};
    use crate::trace::{Outcome, Trace, TraceSettings};

    fn troubled_trace() -> Trace {
        let mut trace = trace_with(TraceSettings::default());
        run(&mut trace, 10, |round, ttl| match ttl {
            2 if round < 6 => (Outcome::TimedOut, 0),
            3 => (Outcome::TtlExpired(router(3 + (round % 2) as u8 * 10)), 120),
            _ => clean(4, ttl),
        });
        trace
    }

    fn names() -> LookupCache {
        let mut names = LookupCache::default();
        let long = "a-very-long-router-name.example-provider.net";
        names.store_name(router(1), Some(long.to_owned()));
        names.store_name(TARGET, Some("target.example".to_owned()));
        names
    }

    fn rendered(options: &Options, color: bool) -> String {
        let trace = troubled_trace();
        let names = names();
        let context = Context {
            options,
            trace: &trace,
            names: &names,
            target_name: "target.example",
            local_host: "pc",
            local_address: TARGET,
        };

        render(&context, color)
    }

    fn strip_escapes(text: &str) -> String {
        let mut parts = text.split("\x1b[");
        let first = parts.next().unwrap_or_default().to_owned();

        parts.fold(first, |plain, part| {
            plain + part.split_once('m').map_or("", |(_, rest)| rest)
        })
    }

    #[test]
    fn columns_match_upstream() {
        let options = Options::default();
        let report = rendered(&options, false);
        let lines: Vec<&str> = report.lines().collect();

        assert_eq!(
            lines[0],
            "HOST: pc                            Loss%   Snt   Last   Avg  Best  Wrst StDev"
        );
        assert_eq!(
            lines[1],
            "  1.|-- a-very-long-router-name.e   0.00%    10    1.0   1.0   1.0   1.0   0.0"
        );
        assert!(lines[4].starts_with("        80.0.0.3 "));
    }

    #[test]
    fn colour_never_changes_the_text() {
        for wide in [false, true] {
            let options = Options {
                wide,
                ipinfo: vec![0],
                ..Options::default()
            };
            let plain = rendered(&options, false);
            let colored = rendered(&options, true);

            assert!(!plain.contains('\x1b'));
            assert!(colored.contains("\x1b[36m"));
            assert_eq!(strip_escapes(&colored), plain);
        }
    }

    #[test]
    fn wide_reports_keep_whole_names() {
        let options = Options {
            wide: true,
            show_ips: true,
            ..Options::default()
        };
        let report = rendered(&options, false);

        assert!(report.contains("a-very-long-router-name.example-provider.net (80.0.0.1)"));
    }

    #[test]
    fn alternates_appear_once_with_ipinfo() {
        let options = Options {
            ipinfo: vec![0],
            ..Options::default()
        };
        let report = rendered(&options, false);
        let other: IpAddr = router(3);

        assert_eq!(report.matches(&format!("{other}\n")).count(), 1);
    }
}
