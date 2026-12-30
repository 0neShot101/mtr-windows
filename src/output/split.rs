// SPDX-License-Identifier: GPL-2.0-only
// Based on ui/split.c of mtr, rewritten in Rust and changed for mtr-windows in 2026.
// Copyright (C) 1997 Matt Kimball
// Copyright (C) 1998 Bertrand Leconte

//! Split output: prints only the lines that changed, for use by other programs.

use crate::trace::Hop;

use super::Context;

#[derive(Default)]
pub struct Log {
    lines: Vec<String>,
}

impl Log {
    /// Returns the changes since the last call.
    pub fn update(&mut self, context: &Context<'_>) -> String {
        let count = context.trace.visible().end;
        let mut output = String::new();

        for removed in (count..self.lines.len()).rev() {
            output.push_str(&format!("-{}\n", removed + 1));
        }

        self.lines.resize(count, String::new());

        for (at, shown) in self.lines.iter_mut().enumerate() {
            let line = hop_line(context, context.trace.hop(at));

            if line != *shown {
                output.push_str(&format!("{} {line}\n", at + 1));
                *shown = line;
            }
        }

        output
    }
}

fn hop_line(context: &Context<'_>, hop: &Hop) -> String {
    let Some(address) = hop.address else {
        return "???".to_owned();
    };
    let milliseconds = |time: i32| f64::from(time) / 1000.0;
    let mut name = context
        .name(address)
        .map_or_else(|| address.to_string(), str::to_owned);

    if context.options.show_ips {
        name.push_str(&format!(" {address}"));
    }

    format!(
        "{name} {} {} {} {:.1} {:.1} {:.1}",
        hop.loss(),
        hop.received,
        hop.sent,
        milliseconds(hop.best),
        milliseconds(hop.average),
        milliseconds(hop.worst)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::Options;
    use crate::resolve::LookupCache;
    use crate::trace::TraceSettings;
    use crate::trace::fixture::{clean, run, trace_with};

    #[test]
    fn prints_changes_and_removals_only() {
        let options = Options::default();
        let names = LookupCache::default();
        let mut log = Log::default();
        let mut update = |length: u8| {
            let mut trace = trace_with(TraceSettings::default());
            run(&mut trace, 1, |_, ttl| clean(length, ttl));
            log.update(&Context {
                options: &options,
                trace: &trace,
                names: &names,
                target_name: "",
                local_host: "",
                local_address: crate::trace::fixture::TARGET,
            })
        };

        assert_eq!(update(3).lines().count(), 3);
        assert_eq!(update(3), "");
        assert_eq!(update(2), "-3\n2 9.9.9.9 0 1 1 2.0 2.0 2.0\n");
    }
}
