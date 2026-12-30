// SPDX-License-Identifier: GPL-2.0-only
// Based on ui/raw.c of mtr, rewritten in Rust and changed for mtr-windows in 2026.
// Copyright (C) 1998 R.E.Wolff@BitWizard.nl

//! Raw output: one line per event, for logging.

use std::collections::HashSet;

use crate::trace::Recorded;

use super::Context;

pub fn sent(hop: usize, sequence: u16) -> String {
    format!("x {hop} {sequence}\n")
}

#[derive(Default)]
pub struct Log {
    /// Hops whose name was already printed.
    named: HashSet<usize>,
}

impl Log {
    pub fn answered(
        &mut self,
        context: &Context<'_>,
        recorded: &Recorded,
        sequence: u16,
    ) -> String {
        let hop = recorded.hop;
        let mut output = String::new();

        // Upstream logs both a new address and a change of the latest one.
        for is_logged in [recorded.new_address, recorded.latest_changed] {
            if is_logged {
                output.push_str(&format!("h {hop} {}\n", recorded.address));
            }
        }

        let latest = context.trace.hop(hop).address;

        if let Some(name) = latest.and_then(|address| context.name(address))
            && self.named.insert(hop)
        {
            output.push_str(&format!("d {hop} {name}\n"));
        }

        output.push_str(&format!("p {hop} {} {sequence}\n", recorded.microseconds));
        output
    }
}
