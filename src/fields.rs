// SPDX-License-Identifier: GPL-2.0-only
// Based on ui/mtr.c and ui/format.c of mtr, rewritten in Rust and changed for mtr-windows in 2026.
// Copyright (C) 1997,1998 Matt Kimball
// Copyright (C) 2026 Darafei Praliaskouski

//! The statistics columns shared by every output.

use crate::trace::Hop;

/// Largest number of fields accepted by `-o`.
pub const MAX_FIELDS: usize = 20;
pub const DEFAULT_ORDER: &str = "LS NABWV";
pub const JITTER_ORDER: &str = "DR AGJMXI";
pub const PERCENTILE_ORDER: &str = "LS BPQTW";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Metric {
    Gap,
    Loss,
    Dropped,
    Received,
    Sent,
    Last,
    Best,
    Average,
    Worst,
    StandardDeviation,
    GeometricMean,
    Jitter,
    MeanJitter,
    WorstJitter,
    InterarrivalJitter,
    Median,
    Percentile95,
    Percentile99,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    Gap,
    Percent,
    Integer,
    /// Integer that the live screen abbreviates to five characters.
    Count,
    Millis,
}

#[derive(Debug)]
pub struct Field {
    pub key: char,
    pub description: &'static str,
    pub title: &'static str,
    pub width: usize,
    pub metric: Metric,
    format: Format,
}

const fn field(
    key: char,
    description: &'static str,
    title: &'static str,
    width: usize,
    metric: Metric,
    format: Format,
) -> Field {
    Field {
        key,
        description,
        title,
        width,
        metric,
        format,
    }
}

pub static FIELDS: [Field; 18] = [
    field(
        ' ',
        "<sp>: Space between fields",
        " ",
        1,
        Metric::Gap,
        Format::Gap,
    ),
    field(
        'L',
        "L: Loss Ratio",
        "Loss%",
        8,
        Metric::Loss,
        Format::Percent,
    ),
    field(
        'D',
        "D: Dropped Packets",
        "Drop",
        5,
        Metric::Dropped,
        Format::Integer,
    ),
    field(
        'R',
        "R: Received Packets",
        "Rcv",
        6,
        Metric::Received,
        Format::Count,
    ),
    field(
        'S',
        "S: Sent Packets",
        "Snt",
        6,
        Metric::Sent,
        Format::Count,
    ),
    field(
        'N',
        "N: Newest RTT(ms)",
        "Last",
        6,
        Metric::Last,
        Format::Millis,
    ),
    field(
        'B',
        "B: Min/Best RTT(ms)",
        "Best",
        6,
        Metric::Best,
        Format::Millis,
    ),
    field(
        'A',
        "A: Average RTT(ms)",
        "Avg",
        6,
        Metric::Average,
        Format::Millis,
    ),
    field(
        'W',
        "W: Max/Worst RTT(ms)",
        "Wrst",
        6,
        Metric::Worst,
        Format::Millis,
    ),
    field(
        'V',
        "V: Standard Deviation",
        "StDev",
        6,
        Metric::StandardDeviation,
        Format::Millis,
    ),
    field(
        'G',
        "G: Geometric Mean",
        "Gmean",
        6,
        Metric::GeometricMean,
        Format::Millis,
    ),
    field(
        'J',
        "J: Current Jitter",
        "Jttr",
        5,
        Metric::Jitter,
        Format::Millis,
    ),
    field(
        'M',
        "M: Jitter Mean/Avg.",
        "Javg",
        5,
        Metric::MeanJitter,
        Format::Millis,
    ),
    field(
        'X',
        "X: Worst Jitter",
        "Jmax",
        5,
        Metric::WorstJitter,
        Format::Millis,
    ),
    field(
        'I',
        "I: Interarrival Jitter",
        "Jint",
        5,
        Metric::InterarrivalJitter,
        Format::Millis,
    ),
    field(
        'P',
        "P: Median RTT(ms)",
        "P50",
        6,
        Metric::Median,
        Format::Millis,
    ),
    field(
        'Q',
        "Q: 95th Percentile RTT(ms)",
        "P95",
        6,
        Metric::Percentile95,
        Format::Millis,
    ),
    field(
        'T',
        "T: 99th Percentile RTT(ms)",
        "P99",
        6,
        Metric::Percentile99,
        Format::Millis,
    ),
];

impl Metric {
    /// Times are microseconds; loss is thousandths of a percent.
    pub fn value(self, hop: &Hop) -> i32 {
        match self {
            Metric::Gap | Metric::Dropped => hop.dropped(),
            Metric::Loss => hop.loss(),
            Metric::Received => hop.received,
            Metric::Sent => hop.sent,
            Metric::Last => hop.last,
            Metric::Best => hop.best,
            Metric::Average => hop.average,
            Metric::Worst => hop.worst,
            Metric::StandardDeviation => hop.standard_deviation(),
            Metric::GeometricMean => hop.geometric_mean,
            Metric::Jitter => hop.jitter,
            Metric::MeanJitter => hop.mean_jitter,
            Metric::WorstJitter => hop.worst_jitter,
            Metric::InterarrivalJitter => hop.interarrival_jitter,
            Metric::Median => hop.percentile(50),
            Metric::Percentile95 => hop.percentile(95),
            Metric::Percentile99 => hop.percentile(99),
        }
    }
}

impl Field {
    pub fn is_gap(&self) -> bool {
        self.format == Format::Gap
    }

    /// Fields stored in thousandths and shown with a fraction.
    pub fn is_fractional(&self) -> bool {
        matches!(self.format, Format::Percent | Format::Millis)
    }

    /// The cell as the text report prints it, at least `width` wide.
    pub fn report_cell(&self, hop: &Hop) -> String {
        let value = self.metric.value(hop);
        let thousandths = f64::from(value) / 1000.0;
        let digits = self.width - 1;

        match self.format {
            Format::Gap => " ".to_owned(),
            Format::Percent => format!(" {thousandths:6.2}%"),
            Format::Integer | Format::Count => format!(" {value:digits$}"),
            Format::Millis => format!(" {thousandths:digits$.1}"),
        }
    }

    /// The cell as the live screen prints it.
    pub fn live_cell(&self, hop: &Hop) -> String {
        if self.format == Format::Count {
            return format!(" {}", format_count(self.metric.value(hop)));
        }

        self.report_cell(hop)
    }
}

pub fn is_known_key(key: char) -> bool {
    key == '_' || find(key).is_some()
}

fn find(key: char) -> Option<&'static Field> {
    FIELDS.iter().find(|field| field.key == key)
}

/// The columns selected by an `-o` string, in order.
pub fn active(order: &str) -> impl Iterator<Item = &'static Field> + '_ {
    order.chars().filter_map(find)
}

/// Lays cells out on fixed columns: only the last one may be wider than its field.
pub fn columns<'a>(
    order: &'a str,
    mut cell: impl FnMut(&'static Field) -> String + 'a,
) -> impl Iterator<Item = (&'static Field, String)> + 'a {
    let mut fields = active(order).peekable();

    std::iter::from_fn(move || {
        let field = fields.next()?;
        let mut text = cell(field);

        if fields.peek().is_some() {
            text.truncate(field.width);
        }

        Some((field, text))
    })
}

pub fn header(order: &str) -> String {
    active(order)
        .map(|field| format!("{:>width$}", field.title, width = field.width))
        .collect()
}

pub fn total_width(order: &str) -> usize {
    active(order).map(|field| field.width).sum()
}

/// Abbreviates a count to five characters.
pub fn format_count(count: i32) -> String {
    match count {
        ..0 => "  n/a".to_owned(),
        0..100_000 => format!("{count:5}"),
        100_000..1_000_000 => format!("{:3}k{}", count / 1000, count % 1000 / 100),
        1_000_000..10_000_000 => {
            format!("{}M{:03}", count / 1_000_000, count % 1_000_000 / 1000)
        }
        10_000_000..100_000_000 => {
            format!("{:2}M{:02}", count / 1_000_000, count % 1_000_000 / 10_000)
        }
        100_000_000..1_000_000_000 => {
            format!("{:3}M{}", count / 1_000_000, count % 1_000_000 / 100_000)
        }
        _ => format!(
            "{}G{:03}",
            count / 1_000_000_000,
            count % 1_000_000_000 / 1_000_000
        ),
    }
}

/// Milliseconds with one decimal only where it carries information.
pub fn format_latency(microseconds: i32) -> String {
    let magnitude = microseconds.unsigned_abs();
    let has_fraction = magnitude < 1000 || (magnitude < 10_000 && !magnitude.is_multiple_of(1000));

    if has_fraction {
        return format!("{:.1}", f64::from(microseconds) / 1000.0);
    }

    (microseconds / 1000).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_fit_five_characters() {
        assert_eq!(format_count(99_999), "99999");
        assert_eq!(format_count(123_456), "123k4");
        assert_eq!(format_count(1_234_567), "1M234");
        assert_eq!(format_count(12_345_678), "12M34");
        assert_eq!(format_count(123_456_789), "123M4");
        assert_eq!(format_count(1_234_567_890), "1G234");
        assert_eq!(format_count(-1), "  n/a");
    }

    #[test]
    fn latency_drops_useless_decimals() {
        assert_eq!(format_latency(700), "0.7");
        assert_eq!(format_latency(1500), "1.5");
        assert_eq!(format_latency(2000), "2");
        assert_eq!(format_latency(12_300), "12");
    }

    #[test]
    fn wide_cells_do_not_shift_later_columns() {
        let mut hop = Hop::default();
        hop.last = 123_456_789;
        hop.best = 5000;
        let row: String = columns("NB", |field| field.report_cell(&hop))
            .map(|(_, text)| text)
            .collect();

        assert_eq!(row, " 12345   5.0");
    }
}
