// SPDX-License-Identifier: GPL-2.0-only
// Based on ui/asn.c and ui/dns.c of mtr, rewritten in Rust and changed for mtr-windows in 2026.
// Copyright (C) 1997,1998 Matt Kimball

//! Host names and AS information, looked up on background threads and cached.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

use windows_sys::Win32::NetworkManagement::Dns::{
    DNS_QUERY_STANDARD, DNS_RECORDA, DNS_TYPE_TEXT, DnsFree, DnsFreeRecordList, DnsQuery_W,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, GetNameInfoW, NI_MAXHOST, NI_NAMEREQD, SOCKADDR_INET,
};

use crate::address::wide_string;
use crate::session::Event;

const WORKERS: usize = 8;
const UNKNOWN: &str = "???";
/// Column widths of ASN, route, country, registry and allocation date.
const IPINFO_WIDTHS: [usize; 5] = [12, 19, 4, 8, 11];
pub const IPINFO_FIELDS: u8 = IPINFO_WIDTHS.len() as u8;

enum Job {
    Name(IpAddr),
    Asn { address: IpAddr, query: String },
}

/// Answers received so far. `None` means that a lookup is running or found nothing.
#[derive(Default)]
pub struct LookupCache {
    names: HashMap<IpAddr, Option<String>>,
    ipinfo: HashMap<IpAddr, Option<Vec<String>>>,
}

impl LookupCache {
    pub fn name(&self, address: IpAddr) -> Option<&str> {
        self.names.get(&address)?.as_deref()
    }

    /// Number of the network that owns an address, if the lookup found it.
    pub fn asn(&self, address: IpAddr) -> Option<&str> {
        let items = self.ipinfo.get(&address)?.as_ref()?;

        // Some addresses are announced by several networks; the first one is enough here.
        items.first()?.split(' ').next()
    }

    /// One AS information field, padded to its column.
    pub fn ipinfo_field(&self, address: Option<IpAddr>, field: u8) -> String {
        let text = address
            .and_then(|address| self.ipinfo.get(&address)?.as_ref())
            .and_then(|items| items.get(usize::from(field)).or_else(|| items.first()))
            .map_or(UNKNOWN, String::as_str);
        let prefix = if field == 0 { "AS" } else { "" };
        let width = IPINFO_WIDTHS[usize::from(field)];

        format!("{prefix}{text:<width$}")
    }

    /// The selected AS information fields, padded to their columns.
    pub fn ipinfo(&self, address: Option<IpAddr>, fields: &[u8]) -> String {
        fields
            .iter()
            .map(|&field| self.ipinfo_field(address, field))
            .collect::<Vec<_>>()
            .join(" ")
    }

    pub fn store_name(&mut self, address: IpAddr, name: Option<String>) {
        self.names.insert(address, name);
    }

    pub fn store_ipinfo(&mut self, address: IpAddr, items: Option<Vec<String>>) {
        self.ipinfo.insert(address, items);
    }
}

/// Width of the selected AS information columns.
pub fn ipinfo_width(fields: &[u8]) -> usize {
    let columns: usize = fields
        .iter()
        .map(|&field| IPINFO_WIDTHS[usize::from(field)] + if field == 0 { 2 } else { 0 })
        .sum();

    columns + fields.len().saturating_sub(1)
}

pub struct Resolver {
    pub cache: LookupCache,
    jobs: Sender<Job>,
    pending: usize,
    provider4: String,
    provider6: String,
}

impl Resolver {
    pub fn start(events: &Sender<Event>, provider4: &str, provider6: &str) -> io::Result<Self> {
        let (jobs, queue) = mpsc::channel();
        let queue = Arc::new(Mutex::new(queue));

        for _ in 0..WORKERS {
            let queue = Arc::clone(&queue);
            let events = events.clone();
            thread::Builder::new()
                .name("lookups".to_owned())
                .spawn(move || work(&queue, &events))?;
        }

        Ok(Self {
            cache: LookupCache::default(),
            jobs,
            pending: 0,
            provider4: provider4.to_owned(),
            provider6: provider6.to_owned(),
        })
    }

    /// Lookups that have not answered yet.
    pub fn pending(&self) -> usize {
        self.pending
    }

    pub fn request_name(&mut self, address: IpAddr) {
        if self.cache.names.contains_key(&address) {
            return;
        }

        self.cache.names.insert(address, None);
        self.submit(Job::Name(address));
    }

    pub fn request_ipinfo(&mut self, address: IpAddr) {
        if self.cache.ipinfo.contains_key(&address) {
            return;
        }

        self.cache.ipinfo.insert(address, None);
        let query = ipinfo_query(address, &self.provider4, &self.provider6);
        self.submit(Job::Asn { address, query });
    }

    fn submit(&mut self, job: Job) {
        // The workers hold the receiver until this sender is dropped.
        if self.jobs.send(job).is_ok() {
            self.pending += 1;
        }
    }

    pub fn finish_name(&mut self, address: IpAddr, name: Option<String>) {
        self.pending = self.pending.saturating_sub(1);
        self.cache.store_name(address, name);
    }

    pub fn finish_ipinfo(&mut self, address: IpAddr, items: Option<Vec<String>>) {
        self.pending = self.pending.saturating_sub(1);
        self.cache.store_ipinfo(address, items);
    }
}

/// Runs until the resolver or the event channel is gone.
fn work(queue: &Mutex<Receiver<Job>>, events: &Sender<Event>) {
    loop {
        // The guard is released before the lookup, so the workers run in parallel.
        let job = queue.lock().unwrap_or_else(PoisonError::into_inner).recv();
        let Ok(job) = job else {
            return;
        };

        let event = match job {
            Job::Name(address) => Event::Name {
                address,
                name: reverse_lookup(address),
            },
            Job::Asn { address, query } => Event::Asn {
                address,
                items: text_record(&query).map(|record| split_record(&record)),
            },
        };

        if events.send(event).is_err() {
            return;
        }
    }
}

fn reverse_lookup(address: IpAddr) -> Option<String> {
    let mut raw = SOCKADDR_INET::default();

    match address {
        IpAddr::V4(address) => {
            raw.Ipv4.sin_family = AF_INET;
            raw.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(address.octets());
        }
        IpAddr::V6(address) => {
            raw.Ipv6.sin6_family = AF_INET6;
            raw.Ipv6.sin6_addr.u.Byte = address.octets();
        }
    }

    let mut buffer = [0u16; NI_MAXHOST as usize];

    // SAFETY: `raw` is an initialised address at least as large as its family needs, and
    // `buffer` is writable for the length given. No service name is requested.
    let status = unsafe {
        GetNameInfoW(
            (&raw const raw).cast(),
            size_of::<SOCKADDR_INET>() as i32,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            ptr::null_mut(),
            0,
            NI_NAMEREQD as i32,
        )
    };

    if status != 0 {
        return None;
    }

    let end = buffer.iter().position(|&unit| unit == 0)?;
    let name = String::from_utf16_lossy(&buffer[..end]);

    (!name.is_empty() && name != ".").then_some(name)
}

/// First string of the first TXT record of a domain.
fn text_record(domain: &str) -> Option<String> {
    let name: Vec<u16> = domain.encode_utf16().chain([0]).collect();
    let mut records: *mut DNS_RECORDA = ptr::null_mut();

    // SAFETY: `name` is null-terminated and `records` receives a list that is freed below.
    let status = unsafe {
        DnsQuery_W(
            name.as_ptr(),
            DNS_TYPE_TEXT,
            DNS_QUERY_STANDARD,
            ptr::null_mut(),
            &mut records,
            ptr::null_mut(),
        )
    };

    if status != 0 || records.is_null() {
        return None;
    }

    // SAFETY: the call succeeded, so `records` is a valid list.
    let text = unsafe { first_text(records) };

    // SAFETY: the list came from `DnsQuery_W`, is freed once and is not used afterwards.
    unsafe { DnsFree(records.cast(), DnsFreeRecordList) };

    text
}

/// # Safety
///
/// `record` must be null or a valid record list from `DnsQuery_W`.
unsafe fn first_text(mut record: *const DNS_RECORDA) -> Option<String> {
    while !record.is_null() {
        // SAFETY: the caller guarantees that every node of the list is valid.
        let current = unsafe { &*record };
        record = current.pNext;

        if current.wType != DNS_TYPE_TEXT {
            continue;
        }

        // SAFETY: the record type says that the TXT variant is active.
        let text = unsafe { &current.Data.TXT };

        if text.dwStringCount == 0 {
            continue;
        }

        // SAFETY: there is at least one string. The wide call returns UTF-16 strings, although
        // the shared structure declares them as bytes.
        return Some(unsafe { wide_string(text.pStringArray[0].cast()) });
    }

    None
}

/// Splits an answer such as `13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11`.
fn split_record(record: &str) -> Vec<String> {
    record
        .split('|')
        .map(|item| item.trim().to_owned())
        .collect()
}

fn ipinfo_query(address: IpAddr, provider4: &str, provider6: &str) -> String {
    match address {
        IpAddr::V4(address) => format!("{}.{provider4}", reverse_v4(address)),
        IpAddr::V6(address) => match nat64_address(address) {
            Some(embedded) => format!("{}.{provider4}", reverse_v4(embedded)),
            None => format!("{}.{provider6}", reverse_v6(address)),
        },
    }
}

fn reverse_v4(address: Ipv4Addr) -> String {
    let [a, b, c, d] = address.octets();

    format!("{d}.{c}.{b}.{a}")
}

/// Reversed nibbles of the network half.
fn reverse_v6(address: Ipv6Addr) -> String {
    address.octets()[..8]
        .iter()
        .rev()
        .map(|byte| format!("{:x}.{:x}", byte & 0xf, byte >> 4))
        .collect::<Vec<_>>()
        .join(".")
}

/// The IPv4 address inside the well-known NAT64 prefix `64:ff9b::`.
fn nat64_address(address: Ipv6Addr) -> Option<Ipv4Addr> {
    let octets = address.octets();
    let is_nat64 = octets.starts_with(&[0x00, 0x64, 0xff, 0x9b]);

    is_nat64.then(|| Ipv4Addr::new(octets[12], octets[13], octets[14], octets[15]))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDRESS: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));

    fn query(address: &str) -> String {
        ipinfo_query(address.parse().unwrap(), "v4", "v6")
    }

    #[test]
    fn lookup_names_match_the_provider_format() {
        assert_eq!(query("1.2.3.4"), "4.3.2.1.v4");
        assert_eq!(query("64:ff9b::102:304"), "4.3.2.1.v4");
        assert_eq!(
            query("2606:4700:4700::1111"),
            "0.0.0.0.0.0.7.4.0.0.7.4.6.0.6.2.v6"
        );
    }

    #[test]
    fn ipinfo_columns_have_fixed_widths() {
        let mut cache = LookupCache::default();
        let record = "13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11";
        cache.store_ipinfo(ADDRESS, Some(split_record(record)));

        assert_eq!(cache.ipinfo(Some(ADDRESS), &[0]), "AS13335       ");
        assert_eq!(cache.ipinfo(Some(ADDRESS), &[0, 2]), "AS13335        AU  ");
        assert_eq!(cache.ipinfo(None, &[0]), "AS???         ");

        for fields in [&[0][..], &[1, 2], &[0, 1, 2, 3, 4]] {
            assert_eq!(
                cache.ipinfo(Some(ADDRESS), fields).len(),
                ipinfo_width(fields)
            );
        }
    }
}
