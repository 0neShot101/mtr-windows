// SPDX-License-Identifier: GPL-2.0-only

//! Sends probes and reports their results from one thread that owns every socket.

mod icmp;
mod tcp;
mod udp;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::windows::io::{AsRawHandle, AsRawSocket, FromRawHandle, OwnedHandle};
use std::ptr;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol as SocketProtocol, SockAddr, Socket, Type};
use windows_sys::Win32::Foundation::{ERROR_INVALID_NETNAME, HANDLE};
use windows_sys::Win32::NetworkManagement::IpHelper::GetIpErrorString;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, SOCKADDR_INET, WSAEventSelect, WSAGetLastError,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, INFINITE, SetEvent, WaitForSingleObjectEx,
};

use crate::session::Event;
use crate::trace::{Outcome, ProbeRequest, ProbeResult, ProbeToken, Protocol};

pub use tcp::check_support as check_tcp_support;

/// `SendFailed` code for UDP errors that arrive without the sender's address.
pub const UDP_UNSUPPORTED: u32 = u32::MAX;

/// Status range of the ICMP API, which overlaps unrelated Winsock codes.
const IP_STATUS_CODES: std::ops::RangeInclusive<u32> = 11_000..=11_050;

/// Describes a `SendFailed` code.
pub fn error_text(code: u32) -> String {
    if code == UDP_UNSUPPORTED {
        return "UDP mode is not supported by this Windows version".to_owned();
    }

    // The system text talks about network names, which hides the cause.
    if code == ERROR_INVALID_NETNAME {
        return "the source address is not available on this computer".to_owned();
    }

    if IP_STATUS_CODES.contains(&code)
        && let Some(text) = ip_status_text(code)
    {
        return text;
    }

    io_error_text(&io::Error::from_raw_os_error(code as i32))
}

/// The system's message without Rust's `(os error N)` suffix.
pub fn io_error_text(error: &io::Error) -> String {
    let text = error.to_string();
    let message = match text.rsplit_once(" (os error ") {
        Some((message, _)) => message,
        None => &text,
    };

    message.trim_end().trim_end_matches('.').to_owned()
}

fn ip_status_text(code: u32) -> Option<String> {
    let mut buffer = [0u16; 256];
    let mut length = buffer.len() as u32;

    // SAFETY: `buffer` is writable for `length` UTF-16 units and both outlive the call.
    let status = unsafe { GetIpErrorString(code, buffer.as_mut_ptr(), &mut length) };

    if status != 0 {
        return None;
    }

    let end = buffer.iter().position(|&unit| unit == 0)?;
    let text = String::from_utf16_lossy(&buffer[..end]);
    let text = text.trim().trim_end_matches('.');

    (!text.is_empty()).then(|| text.to_owned())
}

/// Handle to the probe thread, which runs until the process ends so that Windows never writes
/// a late ICMP reply into freed memory.
pub struct Engine {
    requests: Sender<ProbeRequest>,
    wake: Arc<OwnedHandle>,
}

impl Engine {
    pub fn start(events: Sender<Event>) -> io::Result<Self> {
        let wake = Arc::new(create_event()?);
        let icmp = icmp::Prober::open(events.clone())?;
        let (requests, queue) = mpsc::channel();

        let worker = Worker {
            queue,
            wake: Arc::clone(&wake),
            icmp,
            udp: udp::Prober::default(),
            tcp: tcp::Prober::default(),
            sink: Sink { events },
        };
        thread::Builder::new()
            .name("probes".to_owned())
            .spawn(move || worker.run())?;

        Ok(Self { requests, wake })
    }

    pub fn send(&self, request: ProbeRequest) {
        // The probe thread never exits, so the queue cannot be closed.
        if self.requests.send(request).is_err() {
            return;
        }

        // SAFETY: `wake` owns a valid event handle for as long as `self` lives.
        unsafe { SetEvent(self.wake.as_raw_handle()) };
    }
}

fn create_event() -> io::Result<OwnedHandle> {
    // SAFETY: null attributes and name are allowed; this creates an unnamed auto-reset event.
    let handle = unsafe { CreateEventW(ptr::null(), 0, 0, ptr::null()) };

    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: the call succeeded, so `handle` is a valid handle that nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// Delivers results; a closed channel only means that the program is ending.
struct Sink {
    events: Sender<Event>,
}

impl Sink {
    fn finish(&self, token: ProbeToken, outcome: Outcome, rtt: Duration) {
        let result = ProbeResult {
            token,
            outcome,
            rtt,
        };
        let _ = self.events.send(Event::Probe(result));
    }

    fn fail(&self, token: ProbeToken, code: u32) {
        self.finish(token, Outcome::SendFailed(code), Duration::ZERO);
    }
}

/// A probe waiting for its answer on a socket.
#[derive(Clone, Copy)]
struct Pending {
    token: ProbeToken,
    started: Instant,
    deadline: Instant,
}

struct Worker {
    queue: Receiver<ProbeRequest>,
    wake: Arc<OwnedHandle>,
    icmp: icmp::Prober,
    udp: udp::Prober,
    tcp: tcp::Prober,
    sink: Sink,
}

impl Worker {
    fn run(mut self) {
        loop {
            while let Ok(request) = self.queue.try_recv() {
                self.send(&request);
            }

            self.udp.receive(&self.sink);
            self.tcp.receive(&self.sink);

            let now = Instant::now();
            self.udp.expire(now, &self.sink);
            self.tcp.expire(now, &self.sink);
            self.wait(now);
        }
    }

    fn send(&mut self, request: &ProbeRequest) {
        let event = self.wake.as_raw_handle();
        let sent = match request.protocol {
            Protocol::Icmp => self.icmp.send(request),
            Protocol::Udp => self.udp.send(request, event),
            Protocol::Tcp => self.tcp.send(request, event, &self.sink),
        };

        if let Err(error) = sent {
            self.sink.fail(request.token, os_code(&error));
        }
    }

    fn wait(&self, now: Instant) {
        let deadline = [self.udp.next_deadline(), self.tcp.next_deadline()]
            .into_iter()
            .flatten()
            .min();
        let milliseconds = match deadline {
            Some(deadline) => wait_milliseconds(deadline.saturating_duration_since(now)),
            None => INFINITE,
        };

        // SAFETY: `wake` is a valid event handle. The wait is alertable, which lets the ICMP
        // callbacks run here; they only touch their own context and a channel.
        unsafe { WaitForSingleObjectEx(self.wake.as_raw_handle(), milliseconds, 1) };
    }
}

/// Rounds up so that the wait never ends just before the deadline.
fn wait_milliseconds(duration: Duration) -> u32 {
    u32::try_from(duration.as_millis() + 1)
        .unwrap_or(INFINITE)
        .min(INFINITE - 1)
}

fn os_code(error: &io::Error) -> u32 {
    error.raw_os_error().unwrap_or_default() as u32
}

fn last_socket_error() -> i32 {
    // SAFETY: reads a thread-local value and has no preconditions.
    unsafe { WSAGetLastError() }
}

/// Opens a socket whose events signal `event`, with the TTL and source of the request.
fn open_socket(
    request: &ProbeRequest,
    kind: Type,
    protocol: SocketProtocol,
    event: HANDLE,
    interest: u32,
) -> io::Result<Socket> {
    let domain = match request.target {
        IpAddr::V4(_) => Domain::IPV4,
        IpAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, kind, Some(protocol))?;

    // SAFETY: the socket is open and `event` outlives it, because both belong to the probe
    // thread. The call also makes the socket non-blocking.
    let status = unsafe {
        WSAEventSelect(
            socket.as_raw_socket() as usize,
            event as isize,
            interest as i32,
        )
    };

    if status != 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(socket)
}

fn set_route_options(socket: &Socket, request: &ProbeRequest) -> io::Result<()> {
    let ttl = u32::from(request.ttl);

    if request.target.is_ipv6() {
        return socket.set_unicast_hops_v6(ttl);
    }

    if request.tos != 0 {
        // Windows may refuse or ignore this; the startup warning for -Q covers both.
        let _ = socket.set_tos_v4(u32::from(request.tos));
    }

    socket.set_ttl_v4(ttl)
}

fn socket_address(address: IpAddr, port: u16, scope_id: u32) -> SockAddr {
    match address {
        IpAddr::V4(address) => SocketAddrV4::new(address, port).into(),
        IpAddr::V6(address) => SocketAddrV6::new(address, port, 0, scope_id).into(),
    }
}

fn source_address(request: &ProbeRequest, port: u16) -> SockAddr {
    socket_address(request.source, port, source_scope(request))
}

/// A link-local source sits on the interface of the target.
fn source_scope(request: &ProbeRequest) -> u32 {
    match request.source {
        IpAddr::V6(source) if source.is_unicast_link_local() => request.scope_id,
        _ => 0,
    }
}

/// Reads an address filled in by Winsock; `None` if it was left empty.
pub fn from_sockaddr(address: &SOCKADDR_INET) -> Option<SocketAddr> {
    // SAFETY: every variant starts with the family, and the union is always initialised.
    let family = unsafe { address.si_family };

    match family {
        AF_INET => {
            // SAFETY: the family says that the IPv4 variant is active.
            let v4 = unsafe { address.Ipv4 };
            // SAFETY: every bit pattern is a valid `u32`.
            let raw = unsafe { v4.sin_addr.S_un.S_addr };
            let ip = Ipv4Addr::from(raw.to_ne_bytes());

            Some((ip, u16::from_be(v4.sin_port)).into())
        }
        AF_INET6 => {
            // SAFETY: the family says that the IPv6 variant is active.
            let v6 = unsafe { address.Ipv6 };
            // SAFETY: every bit pattern is a valid byte array.
            let ip = Ipv6Addr::from(unsafe { v6.sin6_addr.u.Byte });

            Some((ip, u16::from_be(v6.sin6_port)).into())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_text_has_no_suffix_or_final_period() {
        let text = error_text(1231);

        assert!(!text.is_empty());
        assert!(!text.contains("os error"));
        assert!(!text.ends_with('.'));
    }

    #[test]
    fn waits_are_rounded_up_and_never_infinite() {
        assert_eq!(wait_milliseconds(Duration::ZERO), 1);
        assert_eq!(wait_milliseconds(Duration::from_micros(1500)), 2);
        assert_eq!(wait_milliseconds(Duration::MAX), INFINITE - 1);
    }
}
