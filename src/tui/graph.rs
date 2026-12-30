// SPDX-License-Identifier: GPL-2.0-only
// Based on ui/curses.c of mtr, rewritten in Rust and changed for mtr-windows in 2026.
// Copyright (C) 1997,1998 Matt Kimball

//! Ping history charts: scales, characters and colours from upstream `ui/curses.c`.

use ratatui::style::{Color, Modifier, Style};

use crate::cli::SCALE_THRESHOLDS;
use crate::trace::{PING_UNANSWERED, PING_UNUSED};

const FACTORS: usize = SCALE_THRESHOLDS + 1;
const BLOCKS: [char; FACTORS] = ['.', '1', '2', '3', '4', '5', 'a', 'b', 'c', '>'];
const BRAILLE_LEGEND: [char; FACTORS] = ['⣀', '⣀', '⣤', '⣤', '⣦', '⣦', '⣶', '⣶', '⣿', '⣿'];
const BRAILLE_FULL: char = '⣿';
const BRAILLE_LEFT: [char; 4] = ['⡀', '⡄', '⡆', '⡇'];
const BRAILLE_RIGHT: [char; 4] = ['⢀', '⢠', '⢰', '⢸'];
const BRAILLE_BOTH: [[char; 4]; 4] = [
    ['⣀', '⣠', '⣰', '⣸'],
    ['⣄', '⣤', '⣴', '⣼'],
    ['⣆', '⣦', '⣶', '⣾'],
    ['⣇', '⣧', '⣷', '⣿'],
];

/// The first entry marks lost probes; the others follow the scale factors.
const COLORS: [(Color, bool); FACTORS + 1] = [
    (Color::Red, true),
    (Color::Green, true),
    (Color::Green, true),
    (Color::Green, true),
    (Color::Yellow, true),
    (Color::Yellow, true),
    (Color::Magenta, true),
    (Color::Red, true),
    (Color::Red, true),
    (Color::Red, false),
    (Color::Red, false),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chart {
    /// Dots, with `>` for slow replies.
    Dots,
    Blocks,
    /// Two pings per character.
    Braille,
}

impl Chart {
    /// The chart of a display mode; mode 0 is the statistics table.
    pub fn from_mode(mode: u8) -> Option<Self> {
        match mode {
            0 => None,
            1 => Some(Chart::Dots),
            2 => Some(Chart::Blocks),
            _ => Some(Chart::Braille),
        }
    }

    pub fn pings_per_column(self) -> usize {
        match self {
            Chart::Dots | Chart::Blocks => 1,
            Chart::Braille => 2,
        }
    }

    pub fn legend(self) -> [char; FACTORS] {
        match self {
            Chart::Dots | Chart::Blocks => BLOCKS,
            Chart::Braille => BRAILLE_LEGEND,
        }
    }
}

/// Upper bounds of the scale factors in microseconds.
pub struct Scale {
    pub bounds: [i32; FACTORS],
}

impl Scale {
    pub fn fixed(thresholds: &[i32; SCALE_THRESHOLDS]) -> Self {
        let mut bounds = [i32::MAX; FACTORS];
        bounds[..SCALE_THRESHOLDS].copy_from_slice(thresholds);

        Self { bounds }
    }

    /// Spreads the bounds quadratically over the range of the shown pings.
    pub fn from_pings(pings: impl Iterator<Item = i32>) -> Self {
        let mut bounds = [0; FACTORS];

        if let Some((low, high)) = range(pings) {
            let span = f64::from(high) - f64::from(low);

            for (index, bound) in bounds.iter_mut().enumerate() {
                let factor = (index + 1) as f64 / FACTORS as f64;
                *bound = (f64::from(low) + span * factor * factor) as i32;
            }
        }

        Self { bounds }
    }

    fn factor(&self, ping: i32) -> Option<usize> {
        self.bounds.iter().position(|&bound| ping <= bound)
    }
}

fn range(pings: impl Iterator<Item = i32>) -> Option<(i32, i32)> {
    pings
        .filter(|&ping| ping >= 0)
        .fold(None, |range, ping| match range {
            None => Some((ping, ping)),
            Some((low, high)) => Some((ping.min(low), ping.max(high))),
        })
}

/// Style of a scale factor.
pub fn factor_style(factor: usize, color: bool) -> Style {
    style(factor + 1, color)
}

fn style(index: usize, color: bool) -> Style {
    let (foreground, is_bold) = COLORS[index];
    let mut style = Style::new();

    if is_bold {
        style = style.add_modifier(Modifier::BOLD);
    }

    if color {
        style = style.fg(foreground);
    }

    style
}

/// Draws the newest pings of one hop as styled characters, oldest first.
pub fn draw(
    chart: Chart,
    pings: &[i32],
    columns: usize,
    scale: &Scale,
    color: bool,
) -> Vec<(char, Style)> {
    let shown = (columns * chart.pings_per_column()).min(pings.len());
    let newest = &pings[pings.len() - shown..];

    match chart {
        Chart::Dots => newest.iter().map(|&ping| dot(ping, scale, color)).collect(),
        Chart::Blocks => newest
            .iter()
            .map(|&ping| block(ping, scale, color))
            .collect(),
        Chart::Braille => {
            // Each hop uses its own range for the height; the shared scale sets the colour.
            let range = range(pings.iter().copied());

            newest
                .chunks(2)
                .map(|pair| {
                    let right = pair.get(1).copied().unwrap_or(PING_UNUSED);
                    braille(pair[0], right, range, scale, color)
                })
                .collect()
        }
    }
}

fn dot(ping: i32, scale: &Scale, color: bool) -> (char, Style) {
    match ping {
        PING_UNUSED => (' ', Style::new()),
        PING_UNANSWERED => ('?', style(0, color)),
        _ if ping > scale.bounds[FACTORS - 2] => (BLOCKS[FACTORS - 1], Style::new()),
        _ => ('.', Style::new()),
    }
}

fn block(ping: i32, scale: &Scale, color: bool) -> (char, Style) {
    match ping {
        PING_UNUSED => (' ', Style::new()),
        PING_UNANSWERED => ('?', style(0, color)),
        _ => match scale.factor(ping) {
            Some(factor) => (BLOCKS[factor], factor_style(factor, color)),
            None => ('>', Style::new()),
        },
    }
}

fn braille(
    left: i32,
    right: i32,
    range: Option<(i32, i32)>,
    scale: &Scale,
    color: bool,
) -> (char, Style) {
    if left == PING_UNUSED && right == PING_UNUSED {
        return (' ', Style::new());
    }

    if left == PING_UNANSWERED || right == PING_UNANSWERED {
        return ('?', style(0, color));
    }

    let height = |ping: i32| braille_height(ping, range);
    let character = match (left > 0, right > 0) {
        (true, true) => BRAILLE_BOTH
            .get(height(left))
            .and_then(|row| row.get(height(right)))
            .copied()
            .unwrap_or(BRAILLE_FULL),
        (true, false) => BRAILLE_LEFT
            .get(height(left))
            .copied()
            .unwrap_or(BRAILLE_FULL),
        (false, true) => BRAILLE_RIGHT
            .get(height(right))
            .copied()
            .unwrap_or(BRAILLE_FULL),
        (false, false) => '▁',
    };
    let factor = scale.factor(left.max(right)).unwrap_or(FACTORS - 1);

    (character, factor_style(factor, color))
}

fn braille_height(ping: i32, range: Option<(i32, i32)>) -> usize {
    match range {
        Some((low, high)) if high > low && ping > low => {
            ((i64::from(ping) - i64::from(low)) * 4 / (i64::from(high) - i64::from(low))) as usize
        }
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drawn(chart: Chart, pings: &[i32], scale: &Scale) -> String {
        draw(chart, pings, 10, scale, true)
            .into_iter()
            .map(|(character, _)| character)
            .collect()
    }

    #[test]
    fn blocks_follow_the_fixed_scale() {
        let scale = Scale::fixed(&[1, 2, 3, 4, 5, 6, 7, 8, 9]);
        let pings = [PING_UNUSED, PING_UNANSWERED, 1, 2, 6, 7, 9, 100];

        assert_eq!(drawn(Chart::Blocks, &pings, &scale), " ?.15ac>");
        assert_eq!(drawn(Chart::Dots, &pings, &scale), " ?.....>");
    }

    #[test]
    fn dynamic_scale_is_quadratic() {
        let scale = Scale::from_pings([1000, PING_UNANSWERED, 101_000].into_iter());

        assert_eq!(scale.bounds[0], 2000);
        assert_eq!(scale.bounds[4], 26_000);
        assert_eq!(scale.bounds[9], 101_000);
    }

    #[test]
    fn braille_packs_two_pings() {
        let scale = Scale::from_pings([1, 401].into_iter());
        let pings = [PING_UNUSED, PING_UNUSED, PING_UNUSED, 1, 1, 401, 101, 201];

        assert_eq!(drawn(Chart::Braille, &pings, &scale), " ⢀⣿⣴");
    }
}
