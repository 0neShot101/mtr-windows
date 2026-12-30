// SPDX-License-Identifier: GPL-2.0-only
// Based on ui/report.c of mtr, rewritten in Rust and changed for mtr-windows in 2026.
// Copyright (C) 1997,1998 Matt Kimball

//! Text outputs. Each renders into a string that the session writes out.

pub mod check;
pub mod csv;
pub mod html;
pub mod json;
pub mod log;
pub mod raw;
pub mod report;
pub mod split;
pub mod xml;

use std::net::IpAddr;

#[cfg(test)]
use crate::analysis::{Finding, Names, Path};
use crate::cli::Options;
use crate::resolve::LookupCache;
use crate::trace::{Hop, MIN_PACKET, Trace};

/// Everything an output needs to know about one traced target.
#[derive(Clone, Copy)]
pub struct Context<'a> {
    pub options: &'a Options,
    pub trace: &'a Trace,
    pub names: &'a LookupCache,
    pub target_name: &'a str,
    pub local_host: &'a str,
    pub local_address: IpAddr,
}

impl Context<'_> {
    #[cfg(test)]
    pub fn diagnose(&self) -> Vec<Finding> {
        let names = Names {
            label: &|address| self.address_text(Some(address)),
            asn: &|address| self.names.asn(address).map(str::to_owned),
        };

        Path::new(self.trace).findings(&names, None)
    }

    fn name(&self, address: IpAddr) -> Option<&str> {
        self.names.name(address).filter(|_| self.options.dns)
    }

    /// Name, address or both, depending on the options.
    pub fn address_text(&self, address: Option<IpAddr>) -> String {
        address.map_or_else(
            || "???".to_owned(),
            |address| address_label(self.names, self.options.dns, self.options.show_ips, address),
        )
    }

    fn hop_text(&self, hop: &Hop) -> String {
        if hop.unreachable {
            return format!("({})", hop_state(hop));
        }

        self.address_text(hop.address)
    }

    /// Other addresses that answered at a hop.
    fn alternates<'h>(&self, hop: &'h Hop) -> impl Iterator<Item = IpAddr> + 'h {
        hop.addresses
            .iter()
            .copied()
            .take(self.options.max_display_paths)
            .filter(|address| Some(*address) != hop.address)
    }

    fn packet_size_text(&self) -> String {
        match self.trace.settings.packet_size {
            size @ 0.. => size.to_string(),
            size => format!("rand({MIN_PACKET}-{})", -size),
        }
    }

    fn bit_pattern_text(&self) -> String {
        match self.trace.settings.bit_pattern {
            pattern @ 0.. => format!("0x{pattern:02X}"),
            _ => "rand(0x00-FF)".to_owned(),
        }
    }
}

/// Why a hop shows no name.
pub fn hop_state(hop: &Hop) -> &'static str {
    if hop.unreachable {
        "no route to host"
    } else {
        "waiting for reply"
    }
}

/// Name, address or both; the address alone until a name is known.
pub fn address_label(names: &LookupCache, dns: bool, show_ips: bool, address: IpAddr) -> String {
    match names.name(address).filter(|_| dns) {
        Some(name) if show_ips => format!("{name} ({address})"),
        Some(name) => name.to_owned(),
        None => address.to_string(),
    }
}

/// The time in the format of upstream's `iso_time`.
pub fn timestamp() -> String {
    chrono::Local::now()
        .format("%Y-%m-%dT%H:%M:%S%z")
        .to_string()
}
