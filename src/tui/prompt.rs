// SPDX-License-Identifier: GPL-2.0-only
// Based on ui/curses.c of mtr, rewritten in Rust and changed for mtr-windows in 2026.
// Copyright (C) 1997,1998 Matt Kimball

//! One-line prompts that change settings while the trace keeps running.

use crate::cli::{Options, is_valid_size};
use crate::fields;
use crate::trace::{MAX_PACKET, MIN_PACKET, Trace};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PromptKind {
    Tos,
    Size,
    BitPattern,
    Interval,
    FirstTtl,
    MaxTtl,
    Order,
}

#[derive(Clone, Debug)]
pub struct Prompt {
    pub kind: PromptKind,
    pub buffer: String,
}

impl Prompt {
    pub fn new(kind: PromptKind) -> Self {
        Self {
            kind,
            buffer: String::new(),
        }
    }

    pub fn label(&self) -> &'static str {
        match self.kind {
            PromptKind::Tos => "Type of Service(tos): ",
            PromptKind::Size => "Change Packet Size: ",
            PromptKind::BitPattern => "Ping Bit Pattern: ",
            PromptKind::Interval => "Interval : ",
            PromptKind::FirstTtl => "First TTL: ",
            PromptKind::MaxTtl => "Max TTL: ",
            PromptKind::Order => "Fields: ",
        }
    }

    pub fn hint(&self) -> String {
        match self.kind {
            PromptKind::Tos => {
                "default 0x00, min cost 0x02, rel 0x04, thr 0x08, low del 0x10...".to_owned()
            }
            PromptKind::Size => format!("Size Range: {MIN_PACKET}-{MAX_PACKET}, < 0:random."),
            PromptKind::BitPattern => "Pattern Range: 0(0x00)-255(0xff), -1 random.".to_owned(),
            _ => String::new(),
        }
    }

    /// The setting's present value, shown until the user types.
    pub fn current(&self, options: &Options, trace: &Trace) -> String {
        let settings = &trace.settings;

        match self.kind {
            PromptKind::Tos => settings.tos.to_string(),
            PromptKind::Size => settings.packet_size.to_string(),
            PromptKind::BitPattern => settings.bit_pattern.to_string(),
            PromptKind::Interval => options.interval.to_string(),
            PromptKind::FirstTtl => settings.first_ttl.to_string(),
            PromptKind::MaxTtl => settings.max_ttl.to_string(),
            PromptKind::Order => options.order.clone(),
        }
    }

    /// Adds a typed character. Returns `false` if it is not accepted.
    pub fn push(&mut self, character: char) -> bool {
        let is_allowed = match self.kind {
            PromptKind::Order => fields::is_known_key(character),
            _ => !character.is_control(),
        };
        let fits = self.buffer.chars().count() < fields::MAX_FIELDS;

        if is_allowed && fits {
            self.buffer.push(character);
        }

        is_allowed && fits
    }

    /// Applies the typed value. Returns `false` if it is invalid; empty input changes nothing.
    pub fn apply(self, options: &mut Options, trace: &mut Trace) -> bool {
        if self.buffer.is_empty() {
            return true;
        }

        self.try_apply(options, trace).is_some()
    }

    fn try_apply(self, options: &mut Options, trace: &mut Trace) -> Option<()> {
        let settings = &mut trace.settings;
        let text = self.buffer.trim();

        match self.kind {
            PromptKind::Tos => settings.tos = text.parse().ok()?,
            PromptKind::Size => {
                settings.packet_size = text.parse().ok().filter(|&size| is_valid_size(size))?;
            }
            PromptKind::BitPattern => {
                settings.bit_pattern = text
                    .parse()
                    .ok()
                    .filter(|pattern| (-1..=255).contains(pattern))?;
            }
            PromptKind::Interval => {
                options.interval = text
                    .parse()
                    .ok()
                    .filter(|seconds: &f64| seconds.is_finite() && *seconds > 0.0)?;
            }
            PromptKind::FirstTtl => {
                settings.first_ttl = text
                    .parse()
                    .ok()
                    .filter(|ttl| (1..=settings.max_ttl).contains(ttl))?;
            }
            PromptKind::MaxTtl => {
                settings.max_ttl = text.parse().ok().filter(|&ttl| ttl >= settings.first_ttl)?;
            }
            PromptKind::Order => options.order = self.buffer,
        }

        Some(())
    }
}
