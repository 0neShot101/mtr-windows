// SPDX-License-Identifier: GPL-2.0-only
// Based on ui/curses.c of mtr, rewritten in Rust and changed for mtr-windows in 2026.
// Copyright (C) 1997,1998 Matt Kimball

//! State and keys of the live screen.

mod graph;
mod prompt;
pub mod view;

use std::cell::Cell;

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::cli::{DISPLAY_MODES, Options};
use crate::fields;
use crate::monitor::Monitor;
use crate::probe;
use crate::resolve::IPINFO_FIELDS;
use crate::trace::{Protocol, Trace};

use prompt::{Prompt, PromptKind};

pub const TCP_UNSUPPORTED: &str = "TCP mode requires Windows 10 version 2004 or later";
pub const TOS_WARNING: &str = "Windows may ignore -Q and send probes with TOS 0";

const SCROLL_STEP: usize = 5;
/// Less than the smallest panel shows, so that no line is skipped.
const PANEL_SCROLL_STEP: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    None,
    Quit,
    Clear,
    Pause,
    Resume,
    Bell,
    /// Restart the statistics of every target.
    Reset,
    /// Save the HTML report.
    Export,
}

pub struct Screen {
    /// Target whose hops are shown.
    selected: usize,
    /// First shown hop, counted from the first traced one.
    offset: usize,
    /// First shown line of the diagnosis.
    panel_offset: usize,
    /// Highest useful `panel_offset`. Only drawing knows how the text wraps.
    panel_end: Cell<usize>,
    prompt: Option<Prompt>,
    is_help_open: bool,
    shows_diagnosis: bool,
    /// Whether names replace addresses, if lookups are on at all.
    shows_names: bool,
    /// Message shown in place of the key line until the next key.
    status: Option<String>,
}

impl Screen {
    pub fn new(shows_diagnosis: bool) -> Self {
        Self {
            selected: 0,
            offset: 0,
            panel_offset: 0,
            panel_end: Cell::new(0),
            prompt: None,
            is_help_open: false,
            shows_diagnosis,
            shows_names: true,
            status: None,
        }
    }

    pub fn show_status(&mut self, status: String) {
        self.status = Some(status);
    }

    /// Applies a key. Settings changed by it are the same for all targets.
    pub fn handle_key(
        &mut self,
        key: KeyEvent,
        options: &mut Options,
        monitors: &mut [Monitor],
    ) -> Action {
        if self.prompt.is_none() && !self.is_help_open && self.select(key.code, monitors.len()) {
            return Action::None;
        }

        let Some(monitor) = monitors.get_mut(self.selected) else {
            return Action::None;
        };
        let action = self.handle_trace_key(key, options, &mut monitor.trace);
        let settings = monitor.trace.settings.clone();

        for monitor in monitors.iter_mut() {
            let port = monitor.trace.settings.port;
            monitor.trace.settings = settings.clone();
            monitor.trace.settings.port = port;

            if action == Action::Reset {
                monitor.trace.reset();
            }
        }

        action
    }

    /// Handles the keys that switch between targets.
    fn select(&mut self, code: KeyCode, count: usize) -> bool {
        let selected = match code {
            _ if count < 2 => return false,
            KeyCode::Tab => (self.selected + 1) % count,
            KeyCode::BackTab => (self.selected + count - 1) % count,
            KeyCode::Char(digit @ '1'..='9') => digit as usize - '1' as usize,
            _ => return false,
        };

        if selected < count {
            self.selected = selected;
            self.offset = 0;
            self.panel_offset = 0;
        }

        true
    }

    fn handle_trace_key(
        &mut self,
        key: KeyEvent,
        options: &mut Options,
        trace: &mut Trace,
    ) -> Action {
        self.status = None;

        if key.modifiers.contains(KeyModifiers::CONTROL)
            && !key.modifiers.contains(KeyModifiers::ALT)
        {
            return control_action(key.code);
        }

        if self.is_help_open {
            self.is_help_open = false;
            return Action::None;
        }

        if self.prompt.is_some() {
            return self.handle_prompt_key(key.code, options, trace);
        }

        match key.code {
            KeyCode::Char('Q') => self.open(PromptKind::Tos),
            KeyCode::Char(character) => {
                return self.handle_command(character.to_ascii_lowercase(), options, trace);
            }
            KeyCode::Down => self.scroll_down(trace),
            KeyCode::Up => self.scroll_up(),
            KeyCode::PageDown => {
                self.panel_offset =
                    (self.panel_offset + PANEL_SCROLL_STEP).min(self.panel_end.get());
            }
            KeyCode::PageUp => {
                self.panel_offset = self.panel_start().saturating_sub(PANEL_SCROLL_STEP);
            }
            _ => {}
        }

        Action::None
    }

    fn handle_command(
        &mut self,
        command: char,
        options: &mut Options,
        trace: &mut Trace,
    ) -> Action {
        match command {
            'q' => return Action::Quit,
            'p' => return Action::Pause,
            ' ' => return Action::Resume,
            'r' => return Action::Reset,
            'w' => return Action::Export,
            'd' => options.display_mode = (options.display_mode + 1) % DISPLAY_MODES,
            'c' => options.compact = !options.compact,
            'a' => self.shows_diagnosis = !self.shows_diagnosis,
            'n' => self.shows_names = !self.shows_names,
            'y' => {
                let next = options.ipinfo.first().map_or(0, |field| field + 1);
                options.ipinfo = vec![next % IPINFO_FIELDS];
            }
            'z' if options.ipinfo.first() == Some(&0) => options.ipinfo.clear(),
            'z' => options.ipinfo = vec![0],
            'j' => {
                let order = if options.order.contains('N') {
                    fields::JITTER_ORDER
                } else if options.order == fields::JITTER_ORDER {
                    fields::PERCENTILE_ORDER
                } else {
                    fields::DEFAULT_ORDER
                };
                options.order = order.to_owned();
            }
            'u' => toggle_protocol(trace, Protocol::Udp),
            't' if probe::check_tcp_support().is_err() => {
                self.show_status(TCP_UNSUPPORTED.to_owned())
            }
            't' => toggle_protocol(trace, Protocol::Tcp),
            '+' => self.scroll_down(trace),
            '-' => self.scroll_up(),
            's' => self.open(PromptKind::Size),
            'b' => self.open(PromptKind::BitPattern),
            'i' => self.open(PromptKind::Interval),
            'f' => self.open(PromptKind::FirstTtl),
            'm' => self.open(PromptKind::MaxTtl),
            'o' => self.open(PromptKind::Order),
            'h' | '?' => self.is_help_open = true,
            _ => {}
        }

        Action::None
    }

    fn handle_prompt_key(
        &mut self,
        code: KeyCode,
        options: &mut Options,
        trace: &mut Trace,
    ) -> Action {
        let Some(mut prompt) = self.prompt.take() else {
            return Action::None;
        };

        let is_accepted = match code {
            KeyCode::Esc => return Action::None,
            KeyCode::Enter => {
                let is_tos = prompt.kind == PromptKind::Tos;
                let is_accepted = prompt.apply(options, trace);

                if is_tos && trace.settings.tos != 0 {
                    self.show_status(TOS_WARNING.to_owned());
                }

                return bell_unless(is_accepted);
            }
            KeyCode::Backspace => {
                prompt.buffer.pop();
                true
            }
            KeyCode::Char(character) => prompt.push(character),
            _ => true,
        };

        self.prompt = Some(prompt);
        bell_unless(is_accepted)
    }

    fn open(&mut self, kind: PromptKind) {
        self.prompt = Some(Prompt::new(kind));
    }

    /// First diagnosis line to show. The text may have become shorter since the last key.
    fn panel_start(&self) -> usize {
        self.panel_offset.min(self.panel_end.get())
    }

    fn scroll_down(&mut self, trace: &Trace) {
        let last = trace.visible().len().saturating_sub(1);
        self.offset = (self.offset + SCROLL_STEP).min(last);
    }

    fn scroll_up(&mut self) {
        self.offset = self.offset.saturating_sub(SCROLL_STEP);
    }
}

fn control_action(code: KeyCode) -> Action {
    match code {
        KeyCode::Char('c') => Action::Quit,
        KeyCode::Char('l') => Action::Clear,
        KeyCode::Char('s') => Action::Pause,
        KeyCode::Char('q') => Action::Resume,
        _ => Action::None,
    }
}

fn bell_unless(is_accepted: bool) -> Action {
    if is_accepted {
        Action::None
    } else {
        Action::Bell
    }
}

/// Switches to `protocol`, or back to ICMP if it is already in use.
fn toggle_protocol(trace: &mut Trace, protocol: Protocol) {
    trace.settings.protocol = if trace.settings.protocol == protocol {
        Protocol::Icmp
    } else {
        protocol
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trace::TraceSettings;
    use crate::trace::fixture::{TARGET, clean, run, trace_with};

    struct Fixture {
        screen: Screen,
        options: Options,
        monitors: Vec<Monitor>,
    }

    impl Fixture {
        fn new() -> Self {
            let monitor = |name: &str| {
                let mut trace = trace_with(TraceSettings::default());
                run(&mut trace, 1, |_, ttl| clean(8, ttl));
                Monitor::new(name.to_owned(), TARGET, trace)
            };

            Self {
                screen: Screen::new(true),
                options: Options::default(),
                monitors: vec![monitor("a"), monitor("b")],
            }
        }

        fn settings(&self) -> &TraceSettings {
            &self.monitors[0].trace.settings
        }

        fn press(&mut self, code: KeyCode) -> Action {
            self.screen
                .handle_key(code.into(), &mut self.options, &mut self.monitors)
        }

        fn enter(&mut self, text: &str) -> Action {
            for character in text.chars() {
                self.press(KeyCode::Char(character));
            }

            self.press(KeyCode::Enter)
        }
    }

    #[test]
    fn prompts_validate_before_applying() {
        let mut fixture = Fixture::new();

        assert_eq!(fixture.enter("s1000"), Action::None);
        assert_eq!(fixture.settings().packet_size, 1000);
        assert_eq!(fixture.enter("s5"), Action::Bell);
        assert_eq!(fixture.settings().packet_size, 1000);
        assert_eq!(fixture.enter("m0"), Action::Bell);
        assert_eq!(fixture.enter("f31"), Action::Bell);
        assert_eq!(fixture.enter("i0"), Action::Bell);
        assert_eq!(fixture.enter("b"), Action::None);
        assert_eq!(fixture.enter("Q16"), Action::None);
        assert_eq!(fixture.settings().tos, 16);
    }

    #[test]
    fn prompts_can_be_edited_and_cancelled() {
        let mut fixture = Fixture::new();
        fixture.press(KeyCode::Char('o'));

        assert_eq!(fixture.press(KeyCode::Char('?')), Action::Bell);
        fixture.press(KeyCode::Char('L'));
        fixture.press(KeyCode::Char('S'));
        fixture.press(KeyCode::Backspace);
        fixture.press(KeyCode::Enter);
        assert_eq!(fixture.options.order, "L");

        fixture.press(KeyCode::Char('o'));
        fixture.press(KeyCode::Char('S'));
        fixture.press(KeyCode::Esc);
        assert_eq!(fixture.options.order, "L");
        assert_eq!(fixture.press(KeyCode::Char('q')), Action::Quit);
    }

    #[test]
    fn keys_switch_targets_and_settings_reach_all_of_them() {
        let mut fixture = Fixture::new();
        fixture.monitors[1].trace.settings.port = Some(443);

        fixture.press(KeyCode::Tab);
        assert_eq!(fixture.screen.selected, 1);
        fixture.enter("m20");
        fixture.press(KeyCode::Char('1'));
        fixture.press(KeyCode::Char('9'));
        assert_eq!(fixture.screen.selected, 0);

        assert_eq!(fixture.settings().max_ttl, 20);
        assert_eq!(fixture.settings().port, None);
        assert_eq!(fixture.monitors[1].trace.settings.port, Some(443));

        fixture.press(KeyCode::Char('?'));
        fixture.press(KeyCode::Tab);
        assert_eq!(fixture.screen.selected, 0);
        assert!(!fixture.screen.is_help_open);

        assert_eq!(fixture.press(KeyCode::Char('r')), Action::Reset);
        assert!(fixture.monitors.iter().all(|m| m.trace.rounds() == 0));
    }

    #[test]
    fn scrolling_stops_at_the_last_hop() {
        let mut fixture = Fixture::new();

        for _ in 0..5 {
            fixture.press(KeyCode::Down);
        }

        assert_eq!(fixture.screen.offset, 7);
        fixture.press(KeyCode::Up);
        fixture.press(KeyCode::Char('-'));
        assert_eq!(fixture.screen.offset, 0);
    }

    #[test]
    fn as_information_cycles_and_switches_off() {
        let mut fixture = Fixture::new();

        for expected in [0, 1, 2, 3, 4, 0] {
            fixture.press(KeyCode::Char('y'));
            assert_eq!(fixture.options.ipinfo, [expected]);
        }

        fixture.press(KeyCode::Char('z'));
        assert!(fixture.options.ipinfo.is_empty());
    }
}
