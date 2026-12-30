// SPDX-License-Identifier: GPL-2.0-only

//! TCP connection probes. Windows 10 version 2004 can report the router behind a failure.

use std::io;
use std::net::IpAddr;
use std::os::windows::io::AsRawSocket;
use std::ptr;
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol as SocketProtocol, Socket, Type};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Networking::WinSock::{
    FD_CONNECT, FD_CONNECT_BIT, ICMP_ERROR_INFO, IPPROTO_TCP, SIO_TCP_INITIAL_RTO,
    TCP_FAIL_CONNECT_ON_ICMP_ERROR, TCP_ICMP_ERROR_INFO, TCP_INITIAL_RTO_PARAMETERS, WSAEACCES,
    WSAEADDRINUSE, WSAECONNREFUSED, WSAETIMEDOUT, WSAEWOULDBLOCK, WSAEnumNetworkEvents, WSAIoctl,
    WSANETWORKEVENTS, getsockopt, setsockopt,
};

use super::{
    Pending, Sink, from_sockaddr, open_socket, os_code, set_route_options, socket_address,
    source_address,
};
use crate::trace::{Outcome, ProbeRequest};

const DEFAULT_PORT: u16 = 80;
/// Windows gives up on a connection without SYN retries after this long.
const LONGEST_WAIT: Duration = Duration::from_secs(3);
const NO_SYN_RETRIES: u8 = 0xFE;
const BIND_ATTEMPTS: usize = 16;
const ICMP_TIME_EXCEEDED: u8 = 11;
const ICMPV6_TIME_EXCEEDED: u8 = 3;
/// Type and code of "port unreachable".
const ICMP_PORT_UNREACHABLE: (u8, u8) = (3, 3);
const ICMPV6_PORT_UNREACHABLE: (u8, u8) = (1, 4);

struct Connection {
    socket: Socket,
    target: IpAddr,
    pending: Pending,
}

#[derive(Default)]
pub struct Prober {
    connections: Vec<Connection>,
    /// First local port from `-L` and the next one to try.
    local_ports: Option<(u16, u16)>,
}

/// Fails on Windows versions that cannot report the routers on the path.
pub fn check_support() -> io::Result<()> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(SocketProtocol::TCP))?;
    report_icmp_errors(&socket)
}

impl Prober {
    pub fn send(&mut self, request: &ProbeRequest, event: HANDLE, sink: &Sink) -> io::Result<()> {
        let socket = open_socket(
            request,
            Type::STREAM,
            SocketProtocol::TCP,
            event,
            FD_CONNECT,
        )?;
        socket.set_linger(Some(Duration::ZERO))?;
        report_icmp_errors(&socket)?;
        disable_syn_retries(&socket)?;
        set_route_options(&socket, request)?;
        self.bind(&socket, request)?;

        let port = request.port.unwrap_or(DEFAULT_PORT);
        let target = socket_address(request.target, port, request.scope_id);
        let started = Instant::now();
        let connected = socket.connect(&target);
        let pending = Pending {
            token: request.token,
            started,
            deadline: started + request.timeout.min(LONGEST_WAIT),
        };
        let connection = Connection {
            socket,
            target: request.target,
            pending,
        };

        match connected {
            Ok(()) => connection.finish(0, sink),
            Err(error) if error.raw_os_error() == Some(WSAEWOULDBLOCK) => {
                self.connections.push(connection);
            }
            Err(error) => connection.finish(os_code(&error) as i32, sink),
        }

        Ok(())
    }

    fn bind(&mut self, socket: &Socket, request: &ProbeRequest) -> io::Result<()> {
        let Some(first) = request.local_port else {
            if request.source.is_unspecified() {
                return Ok(());
            }

            return socket.bind(&source_address(request, 0));
        };

        let mut next = match self.local_ports {
            Some((base, next)) if base == first => next,
            _ => first,
        };
        let mut result = Ok(());

        for _ in 0..BIND_ATTEMPTS {
            result = socket.bind(&source_address(request, next));
            next = next.checked_add(1).unwrap_or(first);
            self.local_ports = Some((first, next));

            let is_busy = result.as_ref().is_err_and(|error| {
                matches!(error.raw_os_error(), Some(WSAEADDRINUSE | WSAEACCES))
            });

            if !is_busy {
                return result;
            }
        }

        result
    }

    pub fn receive(&mut self, sink: &Sink) {
        self.connections
            .retain(|connection| match connection.result() {
                None => true,
                Some(code) => {
                    connection.finish(code, sink);
                    false
                }
            });
    }

    pub fn expire(&mut self, now: Instant, sink: &Sink) {
        self.connections.retain(|connection| {
            if now < connection.pending.deadline {
                return true;
            }

            connection.finish(WSAETIMEDOUT, sink);
            false
        });
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        self.connections
            .iter()
            .map(|connection| connection.pending.deadline)
            .min()
    }
}

impl Connection {
    /// The connection's error code, or zero for success, once it is decided.
    fn result(&self) -> Option<i32> {
        let mut events = WSANETWORKEVENTS::default();

        // SAFETY: the socket is open and `events` is writable. A null event handle is allowed
        // and leaves the shared event alone.
        let status =
            unsafe { WSAEnumNetworkEvents(self.socket.as_raw_socket() as usize, 0, &mut events) };
        let is_decided = status == 0 && events.lNetworkEvents & FD_CONNECT as i32 != 0;

        is_decided.then(|| events.iErrorCode[FD_CONNECT_BIT as usize])
    }

    fn finish(&self, code: i32, sink: &Sink) {
        let rtt = self.pending.started.elapsed();
        let outcome = match code {
            0 | WSAECONNREFUSED => Outcome::Reply(self.target),
            WSAETIMEDOUT => Outcome::TimedOut,
            _ => icmp_error(&self.socket, self.target).unwrap_or(Outcome::SendFailed(code as u32)),
        };

        sink.finish(self.pending.token, outcome, rtt);
    }
}

fn report_icmp_errors(socket: &Socket) -> io::Result<()> {
    let enabled = 1u32;

    // SAFETY: the socket is open and the option value is a readable `u32` of the given size.
    let status = unsafe {
        setsockopt(
            socket.as_raw_socket() as usize,
            IPPROTO_TCP,
            TCP_FAIL_CONNECT_ON_ICMP_ERROR,
            (&raw const enabled).cast(),
            size_of::<u32>() as i32,
        )
    };

    if status != 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(())
}

/// Without this, a closed port takes two seconds to answer because Windows repeats the SYN.
fn disable_syn_retries(socket: &Socket) -> io::Result<()> {
    let parameters = TCP_INITIAL_RTO_PARAMETERS {
        Rtt: LONGEST_WAIT.as_millis() as u16,
        MaxSynRetransmissions: NO_SYN_RETRIES,
    };
    let mut returned = 0;

    // SAFETY: the socket is open, the input is a readable structure of the given size, and the
    // call is synchronous because no overlapped structure is passed.
    let status = unsafe {
        WSAIoctl(
            socket.as_raw_socket() as usize,
            SIO_TCP_INITIAL_RTO,
            (&raw const parameters).cast(),
            size_of::<TCP_INITIAL_RTO_PARAMETERS>() as u32,
            ptr::null_mut(),
            0,
            &mut returned,
            ptr::null_mut(),
            None,
        )
    };

    if status != 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(())
}

/// The ICMP error that ended the connection attempt, if there was one.
fn icmp_error(socket: &Socket, target: IpAddr) -> Option<Outcome> {
    let mut info = ICMP_ERROR_INFO::default();
    let mut size = size_of::<ICMP_ERROR_INFO>() as i32;

    // SAFETY: the socket is open and `info` is writable for `size` bytes.
    let status = unsafe {
        getsockopt(
            socket.as_raw_socket() as usize,
            IPPROTO_TCP,
            TCP_ICMP_ERROR_INFO,
            (&raw mut info).cast(),
            &mut size,
        )
    };

    if status != 0 {
        return None;
    }

    let address = from_sockaddr(&info.srcaddress)?.ip();
    let (time_exceeded, port_unreachable) = if address.is_ipv6() {
        (ICMPV6_TIME_EXCEEDED, ICMPV6_PORT_UNREACHABLE)
    } else {
        (ICMP_TIME_EXCEEDED, ICMP_PORT_UNREACHABLE)
    };

    if info.r#type == time_exceeded {
        return Some(Outcome::TtlExpired(address));
    }

    // The target itself rejects the port, so the probe did arrive.
    if address == target && (info.r#type, info.code) == port_unreachable {
        return Some(Outcome::Reply(address));
    }

    Some(Outcome::Unreachable(address))
}
