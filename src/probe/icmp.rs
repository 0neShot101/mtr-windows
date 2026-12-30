// SPDX-License-Identifier: GPL-2.0-only
// Based on packet/probe_cygwin.c of mtr, rewritten in Rust and changed for mtr-windows in 2026.
// Copyright (C) 2016 Matt Kimball

//! ICMP echo through the IP Helper API, which needs no administrator rights.

use std::ffi::c_void;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr;
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_IO_PENDING, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ICMP_ECHO_REPLY, ICMPV6_ECHO_REPLY_LH, IP_OPTION_INFORMATION, Icmp6CreateFile,
    Icmp6ParseReplies, Icmp6SendEcho2, IcmpCreateFile, IcmpParseReplies, IcmpSendEcho2Ex,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET6, SOCKADDR_IN6};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use super::source_scope;
use crate::session::Event;
use crate::trace::{Outcome, ProbeRequest, ProbeResult, ProbeToken};

const IP_SUCCESS: u32 = 0;
const IP_DEST_NET_UNREACHABLE: u32 = 11_002;
const IP_DEST_PORT_UNREACHABLE: u32 = 11_005;
const IP_REQ_TIMED_OUT: u32 = 11_010;
const IP_BAD_ROUTE: u32 = 11_012;
const IP_TTL_EXPIRED_TRANSIT: u32 = 11_013;
const IP_TTL_EXPIRED_REASSEMBLY: u32 = 11_014;
const IP_SOURCE_QUENCH: u32 = 11_016;
const IP_BAD_DESTINATION: u32 = 11_018;
const IP_DEST_UNREACHABLE: u32 = 11_040;
const IP_DEST_NO_ROUTE: u32 = 11_045;

const HEADERS_V4: u16 = 28;
const HEADERS_V6: u16 = 48;
/// Room the API needs after the reply for an ICMP error and an `IO_STATUS_BLOCK`.
const REPLY_EXTRA: usize = 8 + 16;

/// The handles stay open for the life of the process. They are integers so that the prober can
/// move to the probe thread.
pub struct Prober {
    v4: isize,
    v6: isize,
    events: Sender<Event>,
}

/// Everything Windows may access while a probe is outstanding.
struct Echo {
    token: ProbeToken,
    is_v6: bool,
    started: Instant,
    events: Sender<Event>,
    options: IP_OPTION_INFORMATION,
    payload: Vec<u8>,
    /// `u64` elements give the reply structures their alignment.
    reply: Vec<u64>,
}

impl Prober {
    pub fn open(events: Sender<Event>) -> io::Result<Self> {
        // SAFETY: the call has no preconditions.
        let v4 = unsafe { IcmpCreateFile() };

        if v4 == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }

        // SAFETY: the call has no preconditions. If IPv6 is missing, sending reports the error.
        let v6 = unsafe { Icmp6CreateFile() };

        Ok(Self {
            v4: v4 as isize,
            v6: v6 as isize,
            events,
        })
    }

    pub fn send(&self, request: &ProbeRequest) -> io::Result<()> {
        let is_v6 = request.target.is_ipv6();
        let headers = if is_v6 { HEADERS_V6 } else { HEADERS_V4 };
        let payload = vec![request.pattern; usize::from(request.size.saturating_sub(headers))];
        let reply_struct = if is_v6 {
            size_of::<ICMPV6_ECHO_REPLY_LH>()
        } else {
            size_of::<ICMP_ECHO_REPLY>()
        };
        let reply_bytes = reply_struct + payload.len() + REPLY_EXTRA;

        let echo = Box::into_raw(Box::new(Echo {
            token: request.token,
            is_v6,
            started: Instant::now(),
            events: self.events.clone(),
            options: IP_OPTION_INFORMATION {
                Ttl: request.ttl,
                Tos: request.tos,
                ..Default::default()
            },
            payload,
            reply: vec![0; reply_bytes.div_ceil(size_of::<u64>())],
        }));
        let timeout = u32::try_from(request.timeout.as_millis())
            .unwrap_or(u32::MAX - 1)
            .max(1);

        // SAFETY: `echo` was just allocated and is passed on exactly once.
        let accepted = unsafe { self.start(request, echo, timeout) };

        if accepted != 0 {
            return Ok(());
        }

        // SAFETY: reads a thread-local value and has no preconditions.
        let code = unsafe { GetLastError() };

        if code == ERROR_IO_PENDING {
            return Ok(());
        }

        // SAFETY: the call failed at once, so no callback will run and we still own `echo`.
        drop(unsafe { Box::from_raw(echo) });
        Err(io::Error::from_raw_os_error(code as i32))
    }

    /// Starts the echo and returns what the API returned.
    ///
    /// # Safety
    ///
    /// `echo` must come from `Box::into_raw` and must not be used by anything else. Unless the
    /// call fails with an error other than `ERROR_IO_PENDING`, the callback frees it.
    unsafe fn start(&self, request: &ProbeRequest, echo: *mut Echo, timeout: u32) -> u32 {
        // SAFETY: the caller guarantees that `echo` is valid and unaliased. The borrow ends
        // before the callback can run, because callbacks need an alertable wait on this thread.
        let buffers = unsafe { &mut *echo };
        let payload = buffers.payload.as_ptr().cast::<c_void>();
        let payload_size = buffers.payload.len() as u16;
        let options = &raw const buffers.options;
        let reply = buffers.reply.as_mut_ptr().cast::<c_void>();
        let reply_size = size_of_val(buffers.reply.as_slice()) as u32;
        let context = echo.cast_const().cast::<c_void>();

        buffers.started = Instant::now();

        match (request.source, request.target) {
            (IpAddr::V6(source), IpAddr::V6(target)) => {
                let source = sockaddr_v6(source, source_scope(request));
                let target = sockaddr_v6(target, request.scope_id);

                // SAFETY: the handle is never closed. The payload, options and reply buffer
                // live in `echo` until the callback frees it; the addresses are copied.
                unsafe {
                    Icmp6SendEcho2(
                        self.v6 as HANDLE,
                        ptr::null_mut(),
                        Some(on_reply),
                        context,
                        &source,
                        &target,
                        payload,
                        payload_size,
                        options,
                        reply,
                        reply_size,
                        timeout,
                    )
                }
            }
            (source, target) => {
                // SAFETY: as above.
                unsafe {
                    IcmpSendEcho2Ex(
                        self.v4 as HANDLE,
                        ptr::null_mut(),
                        Some(on_reply),
                        context,
                        raw_v4(source),
                        raw_v4(target),
                        payload,
                        payload_size,
                        options,
                        reply,
                        reply_size,
                        timeout,
                    )
                }
            }
        }
    }
}

/// An IPv4 address as the API wants it: network byte order in memory.
fn raw_v4(address: IpAddr) -> u32 {
    match address {
        IpAddr::V4(address) => u32::from_ne_bytes(address.octets()),
        IpAddr::V6(_) => 0,
    }
}

fn sockaddr_v6(address: Ipv6Addr, scope_id: u32) -> SOCKADDR_IN6 {
    let mut raw = SOCKADDR_IN6 {
        sin6_family: AF_INET6,
        ..Default::default()
    };
    raw.sin6_addr.u.Byte = address.octets();
    raw.Anonymous.sin6_scope_id = scope_id;
    raw
}

/// Runs on the probe thread during its alertable wait. It must not panic, because unwinding
/// into Windows would abort the process.
///
/// # Safety
///
/// `context` must be the pointer that `Prober::send` leaked, and it must be passed only once.
unsafe extern "system" fn on_reply(
    context: *mut c_void,
    _status: *mut IO_STATUS_BLOCK,
    _reserved: u32,
) {
    let now = Instant::now();
    // SAFETY: `context` is the pointer that `send` leaked, and Windows calls this only once.
    let mut echo = unsafe { Box::from_raw(context.cast::<Echo>()) };
    let (status, address) = read_reply(&mut echo);
    let result = ProbeResult {
        token: echo.token,
        outcome: classify(status, address),
        rtt: now
            .checked_duration_since(echo.started)
            .unwrap_or(Duration::ZERO),
    };

    // The channel closes only when the program is ending.
    let _ = echo.events.send(Event::Probe(result));
}

/// Returns the status of the probe and the address that answered, if any.
fn read_reply(echo: &mut Echo) -> (u32, IpAddr) {
    let size = size_of_val(echo.reply.as_slice()) as u32;
    let buffer = echo.reply.as_mut_ptr();

    // SAFETY: the buffer is the one given to the send call, with its full size.
    let count = unsafe {
        if echo.is_v6 {
            Icmp6ParseReplies(buffer.cast(), size)
        } else {
            IcmpParseReplies(buffer.cast(), size)
        }
    };

    if count == 0 {
        // SAFETY: reads a thread-local value and has no preconditions.
        let code = unsafe { GetLastError() };
        return (code, Ipv4Addr::UNSPECIFIED.into());
    }

    if echo.is_v6 {
        // SAFETY: one reply was parsed, so the buffer starts with an initialised structure. It
        // is large enough, and an unaligned read places no demand on the packed layout.
        let reply = unsafe { buffer.cast::<ICMPV6_ECHO_REPLY_LH>().read_unaligned() };
        let words = reply.Address.sin6_addr;
        return (reply.Status, Ipv6Addr::from(words.map(u16::from_be)).into());
    }

    // SAFETY: as above, for the IPv4 structure.
    let reply = unsafe { buffer.cast::<ICMP_ECHO_REPLY>().read_unaligned() };
    let address = Ipv4Addr::from(reply.Address.to_ne_bytes());

    (reply.Status, address.into())
}

fn classify(status: u32, address: IpAddr) -> Outcome {
    match status {
        IP_SUCCESS => Outcome::Reply(address),
        IP_TTL_EXPIRED_TRANSIT | IP_TTL_EXPIRED_REASSEMBLY => Outcome::TtlExpired(address),
        IP_DEST_NET_UNREACHABLE..=IP_DEST_PORT_UNREACHABLE
        | IP_BAD_ROUTE
        | IP_BAD_DESTINATION
        | IP_DEST_UNREACHABLE
        | IP_DEST_NO_ROUTE => Outcome::Unreachable(address),
        IP_REQ_TIMED_OUT | IP_SOURCE_QUENCH => Outcome::TimedOut,
        _ => Outcome::SendFailed(status),
    }
}
