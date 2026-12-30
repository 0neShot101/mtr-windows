// SPDX-License-Identifier: GPL-2.0-only

//! A standalone HTML report to attach to support tickets. See `DESIGN.md` for its look.

use std::fmt::Write;
use std::time::SystemTime;

use crate::analysis::{Finding, Kind, Path, Severity, Status, is_private, route};
use crate::cli::VERSION;
use crate::fields::{FIELDS, Metric};
use crate::trace::{Hop, Sample};

use super::xml::escape;
use super::{Context, hop_state, json, report};

const STYLE: &str = include_str!("report.css");
const ICON: &[u8] = include_bytes!("../../assets/icon-96.png");

/// Drawing units of the charts; the browser stretches them to the space available.
const CHART_WIDTH: f64 = 1000.0;
const CHART_HEIGHT: f64 = 100.0;
/// Latency uses the upper part; lost probes have a lane of their own below it.
const LATENCY_HEIGHT: f64 = 78.0;
const LOST_LANE_TOP: f64 = 86.0;
/// Leading digits of a chart's top value whose half is a round number too.
const ROUND_TOPS: [f64; 9] = [1.0, 1.2, 1.6, 2.0, 3.0, 4.0, 5.0, 6.0, 8.0];

const COLUMNS: [(&str, Metric); 5] = [
    ("Best", Metric::Best),
    ("P50", Metric::Median),
    ("P95", Metric::Percentile95),
    ("P99", Metric::Percentile99),
    ("Worst", Metric::Worst),
];

/// Combines the sections of all targets into one file.
pub fn document(sections: &[String], comparison: Option<&Finding>) -> String {
    let icon = format!("data:image/png;base64,{}", base64(ICON));
    let time = local_time(SystemTime::now(), "%Y-%m-%d %H:%M:%S %:z");
    let comparison = comparison.map(comparison_section).unwrap_or_default();

    format!(
        "<!DOCTYPE html>\n\
         <html lang=\"en\">\n\
         <head>\n\
         <meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>mtr-windows network report</title>\n\
         <link rel=\"icon\" href=\"{icon}\">\n\
         <style>\n{STYLE}</style>\n\
         </head>\n\
         <body>\n\
         <header class=\"masthead\"><img src=\"{icon}\" alt=\"\"><strong>mtr-windows network report</strong><time>{time}</time></header>\n\
         <main>\n{comparison}{}</main>\n\
         <footer>Made by mtr-windows {VERSION}. This file contains host names and addresses from the sender's network.</footer>\n\
         </body>\n\
         </html>\n",
        sections.concat()
    )
}

/// The part of the document about one target.
pub fn section(context: &Context<'_>, findings: &[Finding]) -> serde_json::Result<String> {
    let raw = raw_data(context, findings)?;

    Ok(format!(
        "<article>\n{}{}{}{}{raw}</article>\n",
        summary(context, findings),
        diagnosis(findings),
        destination_chart(context),
        hop_table(context, fault_start(findings)),
    ))
}

fn comparison_section(finding: &Finding) -> String {
    format!(
        "<article>\n<h2>Comparison</h2>\n<p class=\"comparison {}\">{}</p>\n</article>\n",
        class(finding.severity),
        escape(&finding.text)
    )
}

/// The most severe finding that names the hop where a fault begins.
fn located_fault(findings: &[Finding]) -> Option<&Finding> {
    findings
        .iter()
        .find(|finding| finding.severity >= Severity::Warning && finding.kind.locates_fault())
}

fn fault_start(findings: &[Finding]) -> Option<usize> {
    located_fault(findings)?.hop
}

/// Names the fault, its hop and the responsible network.
fn headline(context: &Context<'_>, findings: &[Finding]) -> String {
    let status = Status::of(findings);

    if status == Status::Ok {
        return Kind::Healthy.title().to_owned();
    }

    let first = findings.first();
    let most_severe = first.map(|finding| finding.severity);
    // A located fault says more than another finding of the same severity.
    let located = located_fault(findings).filter(|fault| Some(fault.severity) == most_severe);

    let Some(finding) = located.or(first).filter(|_| status != Status::Unknown) else {
        return Kind::Collecting.title().to_owned();
    };
    let title = finding.kind.title();

    match finding.hop.filter(|_| finding.kind.locates_fault()) {
        Some(at) => {
            let network = hop_network(context, context.trace.hop(at));
            format!("{title} from hop {}{network}", at + 1)
        }
        None => title.to_owned(),
    }
}

fn hop_network(context: &Context<'_>, hop: &Hop) -> String {
    hop.address
        .and_then(|address| context.names.asn(address))
        .map_or_else(String::new, |asn| format!(" (network AS{asn})"))
}

fn summary(context: &Context<'_>, findings: &[Finding]) -> String {
    let status = Status::of(findings);
    let next_step = fault_start(findings).map_or_else(String::new, |at| {
        let step = Path::new(context.trace).next_step(at);
        let hop = context.trace.hop(at);
        let owner = hop
            .address
            .and_then(|address| context.names.asn(address))
            .map_or_else(String::new, |asn| format!("AS{asn}, "));

        format!(
            "<p class=\"action\">Fault location: {}hop {} ({})</p>\n<p class=\"step\">{step}</p>\n",
            escape(&owner),
            at + 1,
            escape(&context.address_text(hop.address))
        )
    });

    format!(
        "<h1 class=\"{}\">{}</h1>\n<p class=\"target\">{}</p>\n{next_step}<dl class=\"facts\">\n{}</dl>\n",
        class(status.severity()),
        escape(&headline(context, findings)),
        escape(context.target_name),
        facts(context)
    )
}

fn facts(context: &Context<'_>) -> String {
    let settings = &context.trace.settings;
    let protocol = match settings.port {
        Some(port) => format!("{} port {port}", settings.protocol.name()),
        None => settings.protocol.name().to_owned(),
    };
    let mut output = String::new();

    if let Some(at) = context.trace.destination_hop() {
        let hop = context.trace.hop(at);
        let severity = Path::new(context.trace).cell(at, Metric::Loss);
        let latency = format!(
            "{:.1} / {:.1} ms",
            ratio(hop.percentile(50)),
            ratio(hop.percentile(95))
        );

        output.push_str(&fact(
            "Loss to destination",
            &format!("{:.1}%", ratio(hop.loss())),
            &format!("metric {}", highlight(severity)),
        ));
        output.push_str(&fact("Typical / 95th percentile", &latency, "metric"));
    }

    let source = format!("{} ({})", context.local_host, context.local_address);
    let probes = format!("{} rounds, {protocol}", context.trace.rounds());

    output.push_str(&fact(
        "Destination address",
        &context.trace.target().to_string(),
        "",
    ));
    output.push_str(&fact("Measured from", &source, ""));
    output.push_str(&fact("Probes", &probes, ""));
    output
}

fn fact(label: &str, value: &str, class: &str) -> String {
    format!(
        "<div><dt>{label}</dt><dd class=\"{class}\">{}</dd></div>\n",
        escape(value)
    )
}

/// Problems and route changes are visible; harmless notes are folded away.
fn diagnosis(findings: &[Finding]) -> String {
    let (notes, visible): (Vec<&Finding>, Vec<&Finding>) = findings.iter().partition(|finding| {
        finding.severity == Severity::Benign
            && !matches!(
                finding.kind,
                Kind::RouteChange | Kind::ProviderChange | Kind::MinorLoss | Kind::Collecting
            )
    });
    let mut output = "<h2>Diagnosis</h2>\n".to_owned();

    if !visible.is_empty() {
        output.push_str(&finding_list(&visible));
    }

    if !notes.is_empty() {
        let title = match notes.len() {
            1 => "1 note, no action needed".to_owned(),
            count => format!("{count} notes, no action needed"),
        };
        output.push_str(&format!(
            "<details class=\"notes\"><summary>{title}</summary>\n{}</details>\n",
            finding_list(&notes)
        ));
    }

    output
}

fn finding_list(findings: &[&Finding]) -> String {
    let items: String = findings
        .iter()
        .map(|finding| finding_item(finding))
        .collect();

    format!("<ul class=\"findings\">\n{items}</ul>\n")
}

fn finding_item(finding: &Finding) -> String {
    let label = match finding.severity {
        Severity::Good => "Good",
        Severity::Benign => "Note",
        Severity::Warning => "Warning",
        Severity::Critical => "Critical",
    };
    let confidence = finding.confidence.map_or_else(String::new, |confidence| {
        format!("<small>Confidence: {}</small>", confidence.name())
    });

    // The heading already says what the text starts with.
    let title = finding.kind.title();
    let text = finding
        .text
        .strip_prefix(title)
        .and_then(|rest| rest.strip_prefix(": "))
        .map_or_else(|| finding.text.clone(), capitalize);

    format!(
        "<li><b class=\"{}\">{label}</b><div><h3>{}</h3><p>{}</p></div>{confidence}</li>\n",
        class(finding.severity),
        title,
        escape(&text)
    )
}

fn capitalize(text: &str) -> String {
    let mut characters = text.chars();

    characters
        .next()
        .map(|first| first.to_uppercase().chain(characters).collect())
        .unwrap_or_default()
}

fn destination_chart(context: &Context<'_>) -> String {
    let trace = context.trace;
    let Some(at) = trace.destination_hop() else {
        return String::new();
    };
    let samples = trace.history(at);
    let (Some(first), Some(last)) = (samples.first(), samples.last()) else {
        return String::new();
    };
    let axis = Axis {
        first: first.column,
        last: last.column,
        top: round_top(highest_ping(&samples)),
    };
    let events = route::events(trace);
    let markers: String = events
        .iter()
        .filter(|event| event.column() >= first.column)
        .map(|event| vertical_line("route", axis.x(event.column()), 0.0))
        .collect();
    let route_key = if markers.is_empty() {
        ""
    } else {
        "<span class=\"key route\">Route change</span>"
    };
    let time = |column| {
        trace
            .column_time(column)
            .map_or_else(String::new, |time| local_time(time, "%H:%M:%S"))
    };
    let label = |value: f64| {
        let decimals = usize::from(axis.top < 10.0);
        format!("{value:.decimals$} ms")
    };
    let half_way = first.column + (last.column - first.column) / 2;
    let middle = LATENCY_HEIGHT / 2.0;
    let lost_lane = (LOST_LANE_TOP + CHART_HEIGHT) / 2.0;

    format!(
        "<div class=\"heading\"><h2>Latency to the destination</h2><span>Last {} probes</span></div>\n\
         <figure>\n\
         <figcaption><span class=\"key\">Reply time</span><span class=\"key lost\">Lost probe</span>{route_key}</figcaption>\n\
         <div class=\"chart\">\n\
         <div class=\"scale\"><span style=\"top:0\">{}</span><span style=\"top:{middle}%\">{}</span><span style=\"top:{LATENCY_HEIGHT}%\">0 ms</span><span style=\"top:{lost_lane}%\">Lost</span></div>\n\
         <svg viewBox=\"0 0 {CHART_WIDTH} {CHART_HEIGHT}\" preserveAspectRatio=\"none\" role=\"img\" aria-label=\"Reply times of the destination over time\">\
         <path class=\"grid\" d=\"M0 0H{CHART_WIDTH}M0 {middle}H{CHART_WIDTH}M0 {LATENCY_HEIGHT}H{CHART_WIDTH}\"/>{markers}{}</svg>\n\
         <div class=\"times\"><span>{}</span><span>{}</span><span>{}</span></div>\n\
         </div>\n</figure>\n",
        samples.len(),
        label(axis.top),
        label(axis.top / 2.0),
        plot(&samples, &axis),
        time(first.column),
        time(half_way),
        time(last.column),
    )
}

fn hop_table(context: &Context<'_>, fault_start: Option<usize>) -> String {
    let path = Path::new(context.trace);
    let histories: Vec<Vec<Sample>> = context
        .trace
        .visible()
        .map(|at| context.trace.history(at))
        .collect();
    let columns = || histories.iter().flatten().map(|sample| sample.column);
    // One scale for all rows, so that they can be compared.
    let axis = Axis {
        first: columns().min().unwrap_or_default(),
        last: columns().max().unwrap_or_default(),
        top: round_top(
            histories
                .iter()
                .map(|samples| highest_ping(samples))
                .max()
                .unwrap_or_default(),
        ),
    };
    let titles: String = COLUMNS
        .iter()
        .map(|(title, _)| format!("<th scope=\"col\">{title}</th>"))
        .collect();
    let rows: String = context
        .trace
        .visible()
        .zip(&histories)
        .map(|(at, samples)| {
            let row = Row {
                at,
                samples,
                is_fault_start: fault_start == Some(at),
            };
            hop_row(context, &path, &row, &axis)
        })
        .collect();

    format!(
        "<h2>Hops on the way</h2>\n\
         <p class=\"note hint\">Scroll sideways for network, latency and history.</p>\n\
         <div class=\"scroll\">\n<table>\n\
         <thead><tr><th scope=\"col\">Hop</th><th scope=\"col\" class=\"name\">Router</th><th scope=\"col\">Loss</th><th scope=\"col\" class=\"name\">Network</th><th scope=\"col\" class=\"sent\">Sent</th>{titles}<th scope=\"col\" class=\"name\">History</th></tr></thead>\n\
         <tbody>\n{rows}</tbody>\n</table>\n</div>\n\
         <p class=\"note\">Times are in milliseconds. A router that skips replies is harmless when the hops after it answer; only values that persist to the destination are highlighted.</p>\n"
    )
}

struct Row<'a> {
    at: usize,
    samples: &'a [Sample],
    is_fault_start: bool,
}

fn hop_row(context: &Context<'_>, path: &Path<'_>, row: &Row<'_>, axis: &Axis) -> String {
    let at = row.at;
    let hop = context.trace.hop(at);
    // A hop that never answers has no history worth drawing.
    let history = if hop.received == 0 {
        String::new()
    } else {
        plot(row.samples, axis)
    };
    let (row_class, fault) = if row.is_fault_start {
        (" class=\"fault\"", "<em>The fault starts here</em>")
    } else {
        ("", "")
    };
    let is_harmless = path.cell(at, Metric::Loss) == Some(Severity::Benign);
    let quiet = if is_harmless { " quiet" } else { "" };
    let cells: String = COLUMNS
        .iter()
        .map(|&(_, metric)| cell(hop, metric, path.cell(at, metric)))
        .collect();

    format!(
        "<tr{row_class}><td>{}</td><td class=\"name\">{}{fault}</td>{}<td class=\"network\">{}</td><td class=\"sent\">{}</td>{cells}<td class=\"spark{quiet}\">\
         <svg viewBox=\"0 0 {CHART_WIDTH} {CHART_HEIGHT}\" preserveAspectRatio=\"none\" aria-hidden=\"true\">{history}</svg></td></tr>\n",
        at + 1,
        router(context, hop),
        cell(hop, Metric::Loss, path.cell(at, Metric::Loss)),
        networks(context, hop),
        hop.sent
    )
}

/// Networks that own the routers of a hop, each named once.
fn networks(context: &Context<'_>, hop: &Hop) -> String {
    let mut names: Vec<String> = Vec::new();

    for &address in &hop.addresses {
        let name = match context.names.asn(address) {
            Some(asn) => format!("AS{asn}"),
            None if is_private(address) => "Private".to_owned(),
            None => "Unknown".to_owned(),
        };

        if !names.contains(&name) {
            names.push(name);
        }
    }

    escape(&names.join(", "))
}

fn cell(hop: &Hop, metric: Metric, severity: Option<Severity>) -> String {
    let value = ratio(metric.value(hop));

    if metric == Metric::Loss {
        let class = highlight(severity);
        return format!("<td class=\"{class}\">{value:.1}%</td>");
    }

    if hop.received == 0 {
        return "<td class=\"muted\">-</td>".to_owned();
    }

    format!("<td class=\"{}\">{value:.1}</td>", highlight(severity))
}

/// Only problems get a colour.
fn highlight(severity: Option<Severity>) -> &'static str {
    match severity {
        Some(Severity::Critical) => "critical",
        Some(Severity::Warning) => "warning",
        _ => "",
    }
}

/// Every address that answered at a hop, with its name.
fn router(context: &Context<'_>, hop: &Hop) -> String {
    if hop.addresses.is_empty() {
        return "No answer".to_owned();
    }

    let mut text = String::new();

    if hop.unreachable {
        text.push_str(hop_state(hop));
        text.push_str(" from ");
    }

    for &address in &hop.addresses {
        // Writing to a string cannot fail.
        let _ = match context.name(address) {
            Some(name) => {
                // Long names may break after a dot, not inside a label.
                let name = escape(name).replace('.', ".<wbr>");
                write!(text, "<div>{name}<span>{address}</span></div>")
            }
            None => write!(text, "<div>{address}</div>"),
        };
    }

    text
}

fn raw_data(context: &Context<'_>, findings: &[Finding]) -> serde_json::Result<String> {
    let mut options = context.options.clone();
    options.wide = true;
    options.show_ips = true;
    let report = report::render(
        &Context {
            options: &options,
            ..*context
        },
        false,
    );

    options.order = FIELDS
        .iter()
        .filter(|field| !field.is_gap())
        .map(|field| field.key)
        .collect();
    let statistics = json::to_text(&json::report(
        &Context {
            options: &options,
            ..*context
        },
        Some(findings),
    ))?;

    Ok(format!(
        "<h2>Raw data</h2>\n\
         <details><summary>Text report</summary><pre tabindex=\"0\">{}</pre></details>\n\
         <details><summary>All statistics as JSON</summary><pre tabindex=\"0\">{}</pre></details>\n",
        escape(&report),
        escape(&statistics)
    ))
}

/// Maps history columns and pings to drawing units.
struct Axis {
    first: u64,
    last: u64,
    /// Value at the upper edge in milliseconds.
    top: f64,
}

impl Axis {
    fn x(&self, column: u64) -> f64 {
        let span = (self.last - self.first).max(1) as f64;

        column.saturating_sub(self.first) as f64 / span * CHART_WIDTH
    }

    fn y(&self, ping: i32) -> f64 {
        let share = ratio(ping) / self.top;

        LATENCY_HEIGHT * (1.0 - share)
    }
}

/// Smallest round number of milliseconds that fits a time in microseconds.
fn round_top(highest: i32) -> f64 {
    let milliseconds = ratio(highest.max(100));
    let magnitude = 10f64.powf(milliseconds.log10().floor());

    ROUND_TOPS
        .iter()
        .map(|lead| lead * magnitude)
        .find(|top| *top >= milliseconds)
        .unwrap_or(10.0 * magnitude)
}

fn highest_ping(samples: &[Sample]) -> i32 {
    samples
        .iter()
        .map(|sample| sample.ping)
        .max()
        .unwrap_or_default()
        .max(0)
}

/// Lines through consecutive replies, interrupted by a mark for every lost probe.
fn plot(samples: &[Sample], axis: &Axis) -> String {
    let mut output = String::new();

    for run in samples.chunk_by(|left, right| left.is_lost() == right.is_lost()) {
        if run[0].is_lost() {
            output.extend(
                run.iter()
                    .map(|sample| vertical_line("lost", axis.x(sample.column), LOST_LANE_TOP)),
            );
            continue;
        }

        let mut points: Vec<String> = run
            .iter()
            .map(|sample| format!("{:.1},{:.1}", axis.x(sample.column), axis.y(sample.ping)))
            .collect();

        if points.len() == 1 {
            // A line needs two points; this short one keeps a lone reply visible.
            points.push(format!(
                "{:.1},{:.1}",
                axis.x(run[0].column) + 2.0,
                axis.y(run[0].ping)
            ));
        }

        output.push_str(&format!("<polyline points=\"{}\"/>", points.join(" ")));
    }

    output
}

fn vertical_line(class: &str, x: f64, top: f64) -> String {
    format!("<path class=\"{class}\" d=\"M{x:.1} {top}V{CHART_HEIGHT}\"/>")
}

fn class(severity: Severity) -> &'static str {
    severity.name()
}

fn ratio(thousandths: i32) -> f64 {
    f64::from(thousandths) / 1000.0
}

fn local_time(time: SystemTime, format: &str) -> String {
    chrono::DateTime::<chrono::Local>::from(time)
        .format(format)
        .to_string()
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(bytes.len().div_ceil(3) * 4);

    for chunk in bytes.chunks(3) {
        let mut group = [0; 3];
        group[..chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes([0, group[0], group[1], group[2]]);

        for position in 0..4 {
            let index = (bits >> (18 - 6 * position)) & 0x3f;
            let is_padding = position > chunk.len();
            output.push(if is_padding {
                '='
            } else {
                char::from(ALPHABET[index as usize])
            });
        }
    }

    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::Options;
    use crate::resolve::LookupCache;
    use crate::trace::fixture::{TARGET, clean, router, run, trace_with};
    use crate::trace::{Outcome, TraceSettings};

    #[test]
    fn chart_tops_are_round() {
        let tops: Vec<f64> = [114_000, 24_400, 400, 95_000, 0]
            .into_iter()
            .map(round_top)
            .collect();

        for (top, expected) in tops.into_iter().zip([120.0, 30.0, 0.4, 100.0, 0.1]) {
            assert!((top - expected).abs() < 1e-9, "{top} is not {expected}");
        }
    }

    #[test]
    fn base64_pads_short_groups() {
        assert_eq!(base64(b"Man"), "TWFu");
        assert_eq!(base64(b"Ma"), "TWE=");
        assert_eq!(base64(b"M"), "TQ==");
    }

    #[test]
    fn the_file_is_standalone_and_escapes_names() {
        let mut trace = trace_with(TraceSettings::default());
        run(&mut trace, 40, |round, ttl| match ttl {
            2.. if round % 5 == 1 => (Outcome::TimedOut, 0),
            _ => clean(4, ttl),
        });
        let mut names = LookupCache::default();
        names.store_name(router(1), Some("<script>alert(1)</script>".to_owned()));
        let options = Options::default();
        let context = Context {
            options: &options,
            trace: &trace,
            names: &names,
            target_name: "a&b",
            local_host: "pc",
            local_address: TARGET,
        };
        let findings = context.diagnose();
        let page = document(&[section(&context, &findings).unwrap()], None);

        assert!(page.contains("Packet loss from hop 2"));
        assert!(page.contains("a&amp;b</p>"));
        assert_eq!(page.matches("The fault starts here").count(), 1);
        assert!(!page.contains("<script"));
        assert!(!page.contains("http://") && !page.contains("https://"));
        // Eight lost probes to the destination in the large chart and in its table row.
        assert_eq!(page.matches("class=\"lost\"").count(), 8 + 3 * 8);
        assert!(page.contains("&quot;P99&quot;"));
    }
}
