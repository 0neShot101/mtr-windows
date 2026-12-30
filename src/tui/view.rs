// SPDX-License-Identifier: GPL-2.0-only
// Based on ui/curses.c of mtr, rewritten in Rust and changed for mtr-windows in 2026.
// Copyright (C) 1997,1998 Matt Kimball

//! Draws the live screen.

use std::net::IpAddr;

use ratatui::Frame;
use ratatui::buffer::Buffer;
use ratatui::layout::Position;
use ratatui::style::{Color, Modifier, Style};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use crate::analysis::{Finding, Names, Path, Severity, Status};
use crate::cli::{Options, VERSION};
use crate::fields::{self, FIELDS};
use crate::monitor::{Diagnosis, Monitor};
use crate::output::{address_label, hop_state};
use crate::probe;
use crate::resolve::{LookupCache, ipinfo_width};
use crate::trace::{Hop, SAVED_PINGS, Trace};

use super::Screen;
use super::graph::{self, Chart, Scale};
use super::prompt::{Prompt, PromptKind};

const CLOCK_WIDTH: u16 = 25;
/// Screens narrower than this have no room for the clock.
const MIN_CLOCK_SCREEN: u16 = 60;
const PROMPT_ROW: u16 = 2;
const NAME_COLUMN: u16 = 5;
/// Names keep at least this many columns when the statistics do not fit.
const MIN_NAME_WIDTH: u16 = 12;
const GRAPH_PADDING: usize = 30;
const MIN_PANEL_SCREEN: u16 = 15;
const MAX_PANEL_ROWS: u16 = 10;
/// Title row of the target overview.
const OVERVIEW_ROW: u16 = 3;
/// Rows that must remain for the hops of the selected target below the overview.
const MIN_HOP_ROWS: u16 = 8;
const OVERVIEW_WIDTH: u16 = 46;
const TARGET_HINT: &str = "Tab or 1-9 to switch";
const HOP_HINT: &str = "Up/Down for more hops";
/// The hint for hidden hops follows the title of the host column.
const HOP_HINT_COLUMN: u16 = 7;
const ELLIPSIS: char = '…';

const BOLD: Style = Style::new().add_modifier(Modifier::BOLD);

/// Key line; the letters between bars are bold.
const KEY_LINE: &str = "Keys:  |H|elp   |D|isplay mode   |R|estart statistics   |O|rder of fields   |W|rite report   |q|uit";

const HELP: &str = "Command:
  ?|h     help
  p       pause (SPACE to resume)
  d       switching display mode
  c       switching compact mode
  a       toggle diagnosis on/off
  n       toggle DNS on/off
  r       reset all counters
  o str   set the columns to display, default str='LS NABWV'
  j       cycle latency, jitter and percentile stats
  i <n>   set the ping interval to n seconds, default n=1
  f <n>   set the initial time-to-live(ttl), default n=1
  m <n>   set the max time-to-live, default n=30
  s <n>   set the packet size to n or random(n<0)
  b <c>   set ping bit pattern to c(0..255) or random(c=-1)
  Q <t>   set ping packet's TOS to t
  u       switch between ICMP ECHO and UDP datagrams
  t       switch between ICMP ECHO and TCP
  y       switching IP info
  z       toggle ASN info on/off
  w       write an HTML report to the current directory
  Tab     show the next target (also 1-9)
  + -     scroll by 5 hops (also arrows)
  PgUp    scroll the diagnosis up (PgDn: down)
  q       quit

 press any key to go back...";

/// Everything shown in one frame.
pub struct View<'a> {
    pub screen: &'a Screen,
    pub options: &'a Options,
    pub monitors: &'a [Monitor],
    pub names: &'a LookupCache,
    pub local_host: &'a str,
    pub time: &'a str,
    pub color: bool,
}

pub fn draw(frame: &mut Frame<'_>, view: &View<'_>) {
    let cursor = render(frame.buffer_mut(), view);

    if let Some(cursor) = cursor {
        frame.set_cursor_position(cursor);
    }
}

/// Returns where the cursor belongs while a prompt is open.
fn render(buffer: &mut Buffer, view: &View<'_>) -> Option<Position> {
    let mut canvas = Canvas { buffer };

    if view.screen.is_help_open {
        view.draw_help(&mut canvas);
        return None;
    }

    let path = Path::new(view.trace());
    let diagnosis = view.diagnose(canvas.height());
    let bottom = view.draw_panel(&mut canvas, &diagnosis);

    view.draw_heading(&mut canvas);
    let top = view.draw_overview(&mut canvas, &diagnosis, bottom);

    match Chart::from_mode(view.options.display_mode) {
        None => view.draw_table(&mut canvas, &path, top, bottom),
        Some(chart) => view.draw_graph(&mut canvas, &path, chart, top, bottom),
    }

    let prompt = view.screen.prompt.as_ref()?;
    Some(view.draw_prompt(&mut canvas, prompt))
}

/// Writes clipped text at absolute positions.
struct Canvas<'a> {
    buffer: &'a mut Buffer,
}

impl Canvas<'_> {
    fn width(&self) -> u16 {
        self.buffer.area.width
    }

    fn height(&self) -> u16 {
        self.buffer.area.height
    }

    /// Writes up to the exclusive column `limit` and returns the next free column.
    fn put(&mut self, x: u16, y: u16, limit: u16, text: &str, style: Style) -> u16 {
        let limit = limit.min(self.width());

        if y >= self.height() || x >= limit {
            return x;
        }

        let room = usize::from(limit - x);
        self.buffer.set_stringn(x, y, text, room, style).0
    }

    /// Writes to the end of the row.
    fn line(&mut self, x: u16, y: u16, text: &str, style: Style) -> u16 {
        self.put(x, y, u16::MAX, text, style)
    }

    fn clear_row(&mut self, y: u16) {
        let blank = " ".repeat(usize::from(self.width()));
        self.line(0, y, &blank, Style::reset());
    }
}

impl View<'_> {
    fn selected(&self) -> usize {
        self.screen.selected.min(self.monitors.len() - 1)
    }

    fn monitor(&self) -> &Monitor {
        &self.monitors[self.selected()]
    }

    fn trace(&self) -> &Trace {
        &self.monitor().trace
    }

    fn shows_panel(&self, height: u16) -> bool {
        self.screen.shows_diagnosis && !self.options.compact && height >= MIN_PANEL_SCREEN
    }

    /// Explains the traces, unless nothing on the screen would show it.
    fn diagnose(&self, height: u16) -> Diagnosis {
        if !self.shows_panel(height) && self.monitors.len() < 2 {
            return Diagnosis::default();
        }

        let names = Names {
            label: &|address| self.label(address),
            asn: &|address| self.names.asn(address).map(str::to_owned),
        };

        Diagnosis::new(self.monitors, &names)
    }

    /// Draws one row per target if there are several, and returns the first row for hops.
    fn draw_overview(&self, canvas: &mut Canvas<'_>, diagnosis: &Diagnosis, bottom: u16) -> u16 {
        if self.options.compact {
            return 1;
        }

        let room = usize::from(bottom.saturating_sub(OVERVIEW_ROW + 1 + MIN_HOP_ROWS));
        let shown = self.monitors.len().min(room);

        if self.monitors.len() < 2 || shown == 0 {
            return 5;
        }

        let start = canvas
            .width()
            .saturating_sub(OVERVIEW_WIDTH)
            .max(NAME_COLUMN + MIN_NAME_WIDTH);
        let titles = format!(
            "{:>5}{:>8}{:>6}{:>8}{:>8}  Status",
            "Hops", "Loss%", "Snt", "Avg", "P95"
        );
        let x = canvas.put(0, OVERVIEW_ROW, start, "   Target", BOLD);
        canvas.put(x + 2, OVERVIEW_ROW, start, TARGET_HINT, Style::new());
        canvas.line(start, OVERVIEW_ROW, &titles, BOLD);

        // Scroll just far enough to keep the selected target visible.
        let first = (self.selected() + 1).saturating_sub(shown);

        for (row, index) in (OVERVIEW_ROW + 1..).zip(first..first + shown) {
            let status = Status::of(&diagnosis.findings[index]);
            self.draw_overview_row(canvas, index, status, start, row);
        }

        // A blank row and the two title rows of the hop table follow.
        OVERVIEW_ROW + 1 + shown as u16 + 3
    }

    fn draw_overview_row(
        &self,
        canvas: &mut Canvas<'_>,
        index: usize,
        status: Status,
        start: u16,
        row: u16,
    ) {
        let monitor = &self.monitors[index];
        let is_selected = index == self.selected();
        let style = if is_selected { BOLD } else { Style::new() };
        let marker = if is_selected { '>' } else { ' ' };
        let name = format!("{marker}{} {}", index + 1, monitor.name);
        let numbers = match monitor.trace.destination_hop() {
            Some(at) => {
                let hop = monitor.trace.hop(at);
                let thousandths = |value: i32| f64::from(value) / 1000.0;

                format!(
                    "{:5}{:7.2}%{:6}{:8.1}{:8.1}  ",
                    at + 1,
                    thousandths(hop.loss()),
                    hop.sent,
                    thousandths(hop.average),
                    thousandths(hop.percentile(95))
                )
            }
            None => format!("{:>5}{:>8}{:>6}{:>8}{:>8}  ", "-", "-", "-", "-", "-"),
        };

        canvas.put(
            0,
            row,
            start,
            &shorten(&name, start.min(canvas.width())),
            style,
        );
        let x = canvas.line(start, row, &numbers, style);
        canvas.line(
            x,
            row,
            status.name(),
            self.severity_style(status.severity()),
        );
    }

    fn severity_style(&self, severity: Severity) -> Style {
        let style = match severity {
            Severity::Critical => BOLD,
            _ => Style::new(),
        };

        if !self.color {
            return style;
        }

        style.fg(match severity {
            Severity::Good => Color::Green,
            Severity::Benign => Color::Cyan,
            Severity::Warning => Color::Yellow,
            Severity::Critical => Color::Red,
        })
    }

    fn label(&self, address: IpAddr) -> String {
        let dns = self.options.dns && self.screen.shows_names;
        address_label(self.names, dns, self.options.show_ips, address)
    }

    /// AS information, if selected, and the name of an address.
    fn full_label(&self, address: IpAddr) -> String {
        let ipinfo = self.names.ipinfo(Some(address), &self.options.ipinfo);
        ipinfo + &self.label(address)
    }

    fn shown_hops(&self) -> std::ops::Range<usize> {
        let visible = self.trace().visible();
        let last = visible.end.saturating_sub(1).max(visible.start);
        let start = (visible.start + self.screen.offset).min(last);

        start..visible.end
    }

    fn draw_help(&self, canvas: &mut Canvas<'_>) {
        self.draw_title(canvas);

        for (row, line) in (PROMPT_ROW..).zip(HELP.lines()) {
            canvas.line(0, row, line, Style::new());
        }
    }

    fn draw_title(&self, canvas: &mut Canvas<'_>) {
        let title = format!(
            "My traceroute on {}  [v{VERSION}] {}",
            self.local_host,
            self.trace().settings.protocol.name()
        );
        let margin = usize::from(canvas.width()).saturating_sub(title.width()) / 2;
        canvas.line(margin as u16, 0, &title, BOLD);
    }

    /// Title, hosts, clock and key line. Compact mode has a single row for all of them.
    fn draw_heading(&self, canvas: &mut Canvas<'_>) {
        let is_table = self.options.display_mode == 0;
        let hosts = format!(
            "{} ({}) -> {} ({})",
            self.local_host,
            self.monitor().local_address,
            self.monitor().name,
            self.trace().target()
        );

        if self.options.compact
            && let Some(status) = &self.screen.status
        {
            canvas.line(0, 0, status, self.severity_style(Severity::Warning));
            return;
        }

        if self.options.compact && is_table {
            let limit = self.statistics_column(canvas.width());
            canvas.put(0, 0, limit, &shorten(&hosts, limit.saturating_sub(1)), BOLD);
            return;
        }

        let row = if self.options.compact { 0 } else { 1 };
        let width = canvas.width();
        let clock = width.saturating_sub(CLOCK_WIDTH);

        if width >= MIN_CLOCK_SCREEN {
            canvas.line(0, row, &shorten(&hosts, clock - 1), Style::new());
            canvas.line(clock, row, self.time, Style::new());
        } else {
            canvas.line(0, row, &shorten(&hosts, width), Style::new());
        }

        if !self.options.compact {
            self.draw_title(canvas);
            self.draw_status_line(canvas);
        }
    }

    fn draw_status_line(&self, canvas: &mut Canvas<'_>) {
        if let Some(status) = &self.screen.status {
            let style = self.severity_style(Severity::Warning);
            canvas.line(0, PROMPT_ROW, status, style);
            return;
        }

        if let Some(error) = self.trace().send_error().map(probe::error_text) {
            let text = format!("Cannot send probes: {error}");
            let style = self.severity_style(Severity::Critical);
            canvas.line(0, PROMPT_ROW, &text, style);
            return;
        }

        let mut x = 0;

        for (index, part) in KEY_LINE.split('|').enumerate() {
            let style = if index % 2 == 1 { BOLD } else { Style::new() };
            x = canvas.line(x, PROMPT_ROW, part, style);
        }
    }

    fn statistics_column(&self, width: u16) -> u16 {
        let statistics = fields::total_width(&self.options.order) as u16;

        width
            .saturating_sub(statistics + 1)
            .max(NAME_COLUMN + MIN_NAME_WIDTH)
    }

    fn draw_table(&self, canvas: &mut Canvas<'_>, path: &Path<'_>, top: u16, bottom: u16) {
        let start = self.statistics_column(canvas.width());
        let titles = fields::header(&self.options.order);

        canvas.line(start, top - 1, &titles, BOLD);

        if top > 1 {
            canvas.line(0, top - 1, " Host", BOLD);
            canvas.line(start, top - 2, "   Packets               Pings", BOLD);
        }

        let mut row = top;
        let mut is_cut = false;

        for at in self.shown_hops() {
            if row >= bottom {
                is_cut = true;
                break;
            }

            row = self.draw_table_hop(canvas, path, at, start, row, bottom);
        }

        self.draw_hop_hint(canvas, top, start, is_cut);
    }

    /// Tells how to reach hops that are not on the screen.
    fn draw_hop_hint(&self, canvas: &mut Canvas<'_>, top: u16, limit: u16, is_cut: bool) {
        if top > 1 && (is_cut || self.screen.offset > 0) {
            canvas.put(HOP_HINT_COLUMN, top - 1, limit, HOP_HINT, Style::new());
        }
    }

    /// Returns the next free row.
    fn draw_table_hop(
        &self,
        canvas: &mut Canvas<'_>,
        path: &Path<'_>,
        at: usize,
        start: u16,
        row: u16,
        bottom: u16,
    ) -> u16 {
        let hop = self.trace().hop(at);
        self.draw_marker(canvas, path, at, row);

        let first = hop.addresses.first().filter(|_| !hop.unreachable);
        let Some(&first) = first else {
            self.draw_name(canvas, &format!("({})", hop_state(hop)), start, row, BOLD);
            return row + 1;
        };

        let style = name_style(hop);
        self.draw_name(canvas, &self.full_label(first), start, row, style);

        let mut x = start;

        for (field, cell) in fields::columns(&self.options.order, |field| field.live_cell(hop)) {
            let style = path
                .cell(at, field.metric)
                .map_or(Style::new(), |severity| self.severity_style(severity));
            x = canvas.line(x, row, &cell, style);
        }

        let others = hop.addresses.iter().skip(1);
        let shown = self.options.max_display_paths.saturating_sub(1);
        let mut next = row + 1;

        for &address in others.take(shown) {
            if next >= bottom {
                break;
            }

            self.draw_name(canvas, &self.full_label(address), start, next, style);
            next += 1;
        }

        next
    }

    /// Hop number with a marker, so that problems show without colour.
    fn draw_marker(&self, canvas: &mut Canvas<'_>, path: &Path<'_>, at: usize, row: u16) {
        let severity = path.hop_severity(at, &self.options.order);
        let marker = match severity {
            Severity::Good => ' ',
            _ => severity.symbol(),
        };

        canvas.line(0, row, &marker.to_string(), self.severity_style(severity));
        canvas.line(1, row, &format!("{:2}. ", at + 1), Style::new());
    }

    fn draw_name(&self, canvas: &mut Canvas<'_>, name: &str, limit: u16, row: u16, style: Style) {
        let name = shorten(name, limit.min(canvas.width()).saturating_sub(NAME_COLUMN));
        canvas.put(NAME_COLUMN, row, limit, &name, style);
    }

    fn draw_graph(
        &self,
        canvas: &mut Canvas<'_>,
        path: &Path<'_>,
        chart: Chart,
        top: u16,
        bottom: u16,
    ) {
        let padding = GRAPH_PADDING + ipinfo_width(&self.options.ipinfo);
        let columns = usize::from(canvas.width())
            .saturating_sub(padding)
            .min(SAVED_PINGS);
        let start = (padding - 2) as u16;
        let scale = self.scale();

        if top > 1 {
            let pings = (columns * chart.pings_per_column()).min(SAVED_PINGS);
            canvas.line(start, top - 1, &format!(" Last {pings:3} pings"), BOLD);
        }

        // The scale needs a blank row and its own row below the hops.
        let hops_end = bottom.saturating_sub(2);
        let mut row = top;
        let mut is_cut = false;

        for at in self.shown_hops() {
            if row >= hops_end {
                is_cut = true;
                break;
            }

            self.draw_marker(canvas, path, at, row);
            self.draw_graph_name(canvas, at, start, row);

            let pings: Vec<i32> = self.trace().saved_pings(at).collect();
            let mut x = start + 1;

            for (character, style) in graph::draw(chart, &pings, columns, &scale, self.color) {
                x = canvas.line(x, row, character.encode_utf8(&mut [0; 4]), style);
            }

            row += 1;
        }

        self.draw_hop_hint(canvas, top, start, is_cut);

        if row + 1 < bottom {
            self.draw_scale(canvas, chart, &scale, row + 1);
        }
    }

    fn draw_graph_name(&self, canvas: &mut Canvas<'_>, at: usize, limit: u16, row: u16) {
        let hop = self.trace().hop(at);

        match hop.address.filter(|_| !hop.unreachable) {
            Some(address) => {
                let label = self.full_label(address);
                self.draw_name(canvas, &label, limit, row, name_style(hop));
            }
            None => self.draw_name(canvas, &format!("({})", hop_state(hop)), limit, row, BOLD),
        }
    }

    fn scale(&self) -> Scale {
        match &self.options.scale {
            Some(thresholds) => Scale::fixed(thresholds),
            None => {
                let pings = self
                    .shown_hops()
                    .flat_map(|at| self.trace().saved_pings(at));
                Scale::from_pings(pings)
            }
        }
    }

    fn draw_scale(&self, canvas: &mut Canvas<'_>, chart: Chart, scale: &Scale, row: u16) {
        let mut x = canvas.line(0, row, "Scale:", BOLD);
        let last = scale.bounds.len() - 1;

        for (factor, (symbol, bound)) in chart.legend().into_iter().zip(scale.bounds).enumerate() {
            let style = graph::factor_style(factor, self.color);
            x = canvas.line(x + 2, row, &symbol.to_string(), style);

            if factor < last {
                let text = format!(":{} ms", fields::format_latency(bound));
                x = canvas.line(x, row, &text, Style::new());
            }
        }
    }

    /// Draws the diagnosis at the bottom and returns the first row it uses.
    fn draw_panel(&self, canvas: &mut Canvas<'_>, diagnosis: &Diagnosis) -> u16 {
        let height = canvas.height();

        if !self.shows_panel(height) {
            return height;
        }

        let findings = diagnosis
            .comparison
            .iter()
            .chain(&diagnosis.findings[self.selected()]);
        let lines = panel_lines(findings, usize::from(canvas.width()));
        let room = usize::from(MAX_PANEL_ROWS.min(height / 3) - 1);
        let shown = lines.len().min(room);
        self.screen.panel_end.set(lines.len() - shown);
        let first = self.screen.panel_start();

        let top = height - shown as u16 - 1;
        let rule = "─".repeat(usize::from(canvas.width()));
        canvas.line(0, top, &rule, Style::new());
        let x = canvas.line(2, top, " Diagnosis ", BOLD);

        if shown < lines.len() {
            let position = format!(
                "{}-{} of {} lines, PgUp/PgDn to scroll ",
                first + 1,
                first + shown,
                lines.len()
            );
            canvas.line(x, top, &position, Style::new());
        }

        for (row, (severity, text)) in (top + 1..).zip(&lines[first..first + shown]) {
            canvas.line(0, row, text, self.severity_style(*severity));
        }

        top
    }

    fn draw_prompt(&self, canvas: &mut Canvas<'_>, prompt: &Prompt) -> Position {
        canvas.clear_row(PROMPT_ROW);
        canvas.clear_row(PROMPT_ROW + 1);

        let start = canvas.line(0, PROMPT_ROW, prompt.label(), Style::new());
        canvas.line(0, PROMPT_ROW + 1, &prompt.hint(), Style::new());

        if prompt.kind == PromptKind::Order {
            self.draw_field_list(canvas);
        }

        let x = if prompt.buffer.is_empty() {
            let current = prompt.current(self.options, self.trace());
            canvas.line(start, PROMPT_ROW, &current, Style::new());
            start
        } else {
            canvas.line(start, PROMPT_ROW, &prompt.buffer, BOLD)
        };

        Position::new(x.min(canvas.width().saturating_sub(1)), PROMPT_ROW)
    }

    fn draw_field_list(&self, canvas: &mut Canvas<'_>) {
        let first = PROMPT_ROW + 2;

        for row in first..canvas.height() {
            canvas.clear_row(row);
        }

        for (row, field) in (first..).zip(&FIELDS) {
            canvas.line(2, row, field.description, Style::new());
        }
    }
}

fn name_style(hop: &Hop) -> Style {
    if hop.up { Style::new() } else { BOLD }
}

/// Cuts text to a width, marking the cut with an ellipsis.
fn shorten(text: &str, width: u16) -> String {
    let width = usize::from(width);

    if text.width() <= width {
        return text.to_owned();
    }

    let mut used = 1;
    let mut short: String = text
        .chars()
        .take_while(|character| {
            used += character.width().unwrap_or(0);
            used <= width
        })
        .collect();

    if width > 0 {
        short.push(ELLIPSIS);
    }

    short
}

/// Findings wrapped to the screen, with following lines indented under the text.
fn panel_lines<'a>(
    findings: impl Iterator<Item = &'a Finding>,
    width: usize,
) -> Vec<(Severity, String)> {
    let mut lines = Vec::new();

    for finding in findings {
        let mut start = format!("[{}] ", finding.severity.symbol());

        for text in wrap(&finding.to_string(), width.saturating_sub(start.len())) {
            lines.push((finding.severity, start + &text));
            start = "    ".to_owned();
        }
    }

    lines
}

fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = vec![String::new()];

    for word in text.split(' ') {
        let last = lines.len() - 1;
        let line = &mut lines[last];

        if line.is_empty() {
            line.push_str(word);
        } else if line.width() + 1 + word.width() <= width {
            line.push(' ');
            line.push_str(word);
        } else {
            lines.push(word.to_owned());
        }
    }

    lines
}

#[cfg(test)]
mod tests {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use ratatui::crossterm::event::KeyCode;

    use super::*;
    use crate::trace::fixture::{TARGET, clean, run, trace_with};
    use crate::trace::{Outcome, TraceSettings};

    /// Hops 4 to 6 lose every fourth probe, so the loss reaches the destination.
    fn lossy_monitor() -> Vec<Monitor> {
        let mut trace = trace_with(TraceSettings::default());
        run(&mut trace, 20, |round, ttl| match ttl {
            2 => (Outcome::TimedOut, 0),
            4.. if round % 4 == 1 => (Outcome::TimedOut, 0),
            _ => clean(6, ttl),
        });
        vec![Monitor::new("target.example".to_owned(), TARGET, trace)]
    }

    fn healthy_monitor() -> Monitor {
        let mut trace = trace_with(TraceSettings::default());
        run(&mut trace, 20, |_, ttl| clean(6, ttl));
        Monitor::new("other.example".to_owned(), TARGET, trace)
    }

    fn drawn(
        width: u16,
        height: u16,
        screen: &Screen,
        options: &Options,
        monitors: &[Monitor],
    ) -> Vec<String> {
        let mut names = LookupCache::default();
        let long = "an-extremely-long-host-name.with-many-labels.example-provider.example.net";
        names.store_name(TARGET, Some(long.to_owned()));
        let view = View {
            screen,
            options,
            monitors,
            names: &names,
            local_host: "pc",
            time: "2026-01-02T03:04:05+0100",
            color: true,
        };
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| draw(frame, &view)).unwrap();

        terminal
            .backend()
            .buffer()
            .content()
            .chunks(usize::from(width))
            .map(|row| row.iter().map(|cell| cell.symbol()).collect())
            .collect()
    }

    #[test]
    fn table_marks_problems_and_explains_them() {
        let screen = Screen::new(true);
        let rows = drawn(100, 30, &screen, &Options::default(), &lossy_monitor());

        assert!(rows[4].starts_with(" Host"));
        assert!(rows[4].contains("Loss%   Snt"));
        assert!(rows[5].starts_with("  1. 80.0.0.1"));
        assert!(rows[6].starts_with("~ 2. (waiting for reply)"));
        assert!(rows[8].starts_with("X 4. 80.0.0.4"));
        assert!(rows[8].contains("25.00%"));
        assert!(rows[10].starts_with("X 6. an-extremely-long"));
        assert!(rows[10].contains('…'));
        assert!(rows.iter().any(|row| row.contains(" Diagnosis ")));
        assert!(
            rows.iter()
                .any(|row| row.starts_with("[X] 25% packet loss (95% range"))
        );
    }

    #[test]
    fn every_mode_fits_any_screen() {
        let mut monitors = lossy_monitor();
        monitors.push(healthy_monitor());

        for (width, height) in [(100, 30), (40, 10), (20, 15), (3, 2), (1, 1)] {
            for display_mode in 0..4 {
                for compact in [false, true] {
                    let options = Options {
                        display_mode,
                        compact,
                        ipinfo: vec![0, 1],
                        ..Options::default()
                    };
                    drawn(width, height, &Screen::new(true), &options, &monitors);
                }
            }
        }
    }

    #[test]
    fn graph_shows_history_and_scale() {
        let options = Options {
            display_mode: 2,
            ..Options::default()
        };
        let rows = drawn(100, 30, &Screen::new(false), &options, &lossy_monitor());

        assert!(rows[4].contains("Last  70 pings"));
        assert!(rows[8].starts_with("X 4. 80.0.0.4"));
        assert!(rows[8].contains('?'));
        assert!(rows[12].starts_with("Scale:  .:"));
    }

    #[test]
    fn prompts_and_help_replace_the_key_line() {
        let mut monitors = lossy_monitor();
        let mut options = Options::default();
        let mut screen = Screen::new(true);

        for code in [KeyCode::Char('s'), KeyCode::Char('9')] {
            screen.handle_key(code.into(), &mut options, &mut monitors);
        }

        let rows = drawn(100, 30, &screen, &options, &monitors);
        assert!(rows[2].starts_with("Change Packet Size: 9 "));

        for code in [KeyCode::Esc, KeyCode::Char('?')] {
            screen.handle_key(code.into(), &mut options, &mut monitors);
        }

        let rows = drawn(100, 30, &screen, &options, &monitors);
        assert!(rows[2].starts_with("Command:"));
        assert!(rows.iter().any(|row| row.contains("toggle diagnosis")));
    }

    #[test]
    fn long_diagnosis_scrolls_to_its_last_line_and_back() {
        let mut monitors = lossy_monitor();
        let mut options = Options::default();
        let mut screen = Screen::new(true);
        let (width, height) = (60, 15);
        let panel = |screen: &Screen, options: &Options, monitors: &[Monitor]| {
            drawn(width, height, screen, options, monitors).split_off(10)
        };

        let start = panel(&screen, &options, &monitors);
        let total = screen.panel_end.get() + 4;
        assert!(total > 4);
        assert!(start[0].contains(&format!("1-4 of {total} lines")));

        let mut seen = start[1..].to_vec();

        for _ in 0..total {
            screen.handle_key(KeyCode::PageDown.into(), &mut options, &mut monitors);
            seen.extend_from_slice(&panel(&screen, &options, &monitors)[1..]);
        }

        let findings = Diagnosis::new(
            &monitors,
            &Names {
                label: &|address| address.to_string(),
                asn: &|_| None,
            },
        );
        let end = panel(&screen, &options, &monitors);
        assert!(end[0].contains(&format!("{}-{total} of {total} lines", total - 3)));

        // The start of every finding was on the screen at some point.
        for finding in &findings.findings[0] {
            let text = finding.to_string();
            let words: Vec<&str> = text.split(' ').take(3).collect();
            assert!(
                seen.iter().any(|row| row.contains(&words.join(" "))),
                "{text}"
            );
        }

        // One key press is enough to leave the end, however often PgDn was pressed.
        screen.handle_key(KeyCode::PageUp.into(), &mut options, &mut monitors);
        assert_ne!(panel(&screen, &options, &monitors), end);

        // A window with room for all lines ignores the old position.
        let rows = drawn(200, 60, &screen, &options, &monitors);
        assert!(!rows.iter().any(|row| row.contains("PgDn")));
    }

    #[test]
    fn several_targets_share_the_screen() {
        let mut monitors = lossy_monitor();
        monitors.push(healthy_monitor());
        let rows = drawn(110, 36, &Screen::new(true), &Options::default(), &monitors);

        assert!(rows[4].starts_with(">1 target.example"));
        assert!(rows[4].contains("25.00%") && rows[4].trim_end().ends_with("critical"));
        assert!(rows[5].starts_with(" 2 other.example"));
        assert!(rows[5].trim_end().ends_with("ok"));
        assert!(rows[8].starts_with(" Host"));
        assert!(rows[9].starts_with("  1. 80.0.0.1"));
        assert!(
            rows.iter()
                .any(|row| row.contains("Only target.example has problems"))
        );
    }

    #[test]
    fn hints_appear_only_when_they_help() {
        let shows = |rows: &[String], hint: &str| rows.iter().any(|row| row.contains(hint));
        let screen = Screen::new(true);
        let one = lossy_monitor();
        let mut two = lossy_monitor();
        two.push(healthy_monitor());

        for display_mode in [0, 1] {
            let options = Options {
                display_mode,
                ..Options::default()
            };
            let tall = drawn(100, 40, &screen, &options, &one);
            assert!(!shows(&tall, HOP_HINT) && !shows(&tall, TARGET_HINT));
            assert!(shows(&drawn(100, 15, &screen, &options, &one), HOP_HINT));
            assert!(shows(&drawn(100, 40, &screen, &options, &two), TARGET_HINT));
        }
    }

    #[test]
    fn wrapping_keeps_words_whole() {
        assert_eq!(wrap("one two three", 7), ["one two", "three"]);
        assert_eq!(shorten("abcdef", 4), "abc…");
        assert_eq!(shorten("abc", 0), "");
    }
}
