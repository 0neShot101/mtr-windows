// SPDX-License-Identifier: GPL-2.0-only
// Based on ui/report.c of mtr, rewritten in Rust and changed for mtr-windows in 2026.
// Copyright (C) 1997,1998 Matt Kimball

//! XML with upstream's elements and attributes.

use crate::fields;

use super::Context;

pub fn render(context: &Context<'_>) -> String {
    let mut output = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
         <MTR SRC=\"{}\" DST=\"{}\" TOS=\"0x{:X}\" PSIZE=\"{}\" BITPATTERN=\"{}\" TESTS=\"{}\">\n",
        escape(context.local_host),
        escape(context.target_name),
        context.trace.settings.tos,
        context.packet_size_text(),
        context.bit_pattern_text(),
        context.options.cycles,
    );

    for at in context.trace.visible() {
        output.push_str(&hub(context, at));
    }

    output.push_str("</MTR>\n");
    output
}

fn hub(context: &Context<'_>, at: usize) -> String {
    let hop = context.trace.hop(at);
    let address = hop
        .address
        .map_or_else(|| "???".to_owned(), |address| address.to_string());
    let mut output = format!(
        "    <HUB COUNT=\"{}\" HOST=\"{}\" ADDR=\"{address}\"",
        at + 1,
        escape(&context.address_text(hop.address)),
    );

    if let Some(name) = hop.address.and_then(|address| context.name(address)) {
        output.push_str(&format!(" HOSTNAME=\"{}\"", escape(name)));
    }

    output.push_str(">\n");

    for field in fields::active(&context.options.order).filter(|field| !field.is_gap()) {
        // A percent sign is not allowed in a tag name.
        let title = field.title.trim_end_matches('%');
        let cell = field.report_cell(hop);
        output.push_str(&format!("        <{title}>{}</{title}>\n", cell.trim()));
    }

    output.push_str("    </HUB>\n");
    output
}

pub fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
