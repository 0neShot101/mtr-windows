// SPDX-License-Identifier: GPL-2.0-only

//! UDP probes. Windows reports ICMP errors as receive errors that still name the router.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::windows::io::AsRawSocket;
use std::time::Instant;

use socket2::{Protocol as SocketProtocol, Socket, Type};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Networking::WinSock::{
    FD_READ, SOCKADDR_INET, WSAEACCES, WSAEADDRINUSE, WSAECONNRESET, WSAEMSGSIZE, WSAENETRESET,
    WSAEWOULDBLOCK, recvfrom,
};

use super::{
    Pending, Sink, UDP_UNSUPPORTED, from_sockaddr, last_socket_error, open_socket,
    set_route_options, socket_address, source_address,
};
use crate::trace::{Outcome, ProbeRequest};

const HEADERS_V4: u16 = 28;
const HEADERS_V6: u16 = 48;

/// Identifies which probes can share a socket.
type SharedKey = (IpAddr, Option<u16>);

/// Carries many probes, told apart by their destination port.
struct SharedSocket {
    key: SharedKey,
    socket: Socket,
    pending: HashMap<u16, Pending>,
}

/// Carries one probe, whose source port is its sequence number.
struct DedicatedSocket {
    socket: Socket,
    pending: Pending,
}

#[derive(Default)]
pub struct Prober {
    shared: Vec<SharedSocket>,
    dedicated: Vec<DedicatedSocket>,
    current: Option<SharedKey>,
    payload: Vec<u8>,
}

impl Prober {
    pub fn send(&mut self, request: &ProbeRequest, event: HANDLE) -> io::Result<()> {
        let headers = if request.target.is_ipv6() {
            HEADERS_V6
        } else {
            HEADERS_V4
        };
        self.payload.clear();
        self.payload.resize(
            usize::from(request.size.saturating_sub(headers)),
            request.pattern,
        );

        match request.port {
            Some(port) => self.send_dedicated(request, port, event),
            None => self.send_shared(request, event),
        }
    }

    fn send_dedicated(
        &mut self,
        request: &ProbeRequest,
        port: u16,
        event: HANDLE,
    ) -> io::Result<()> {
        let socket = open_udp(request, event)?;
        let bound = socket.bind(&source_address(request, request.token.sequence));

        match bound.as_ref().map_err(io::Error::raw_os_error) {
            Err(Some(WSAEADDRINUSE | WSAEACCES)) => socket.bind(&source_address(request, 0))?,
            _ => bound?,
        }

        let pending = transmit(&socket, request, port, &self.payload)?;
        self.dedicated.push(DedicatedSocket { socket, pending });
        Ok(())
    }

    fn send_shared(&mut self, request: &ProbeRequest, event: HANDLE) -> io::Result<()> {
        let key = (request.source, request.local_port);
        self.current = Some(key);

        let index = match self.shared.iter().position(|shared| shared.key == key) {
            Some(index) => index,
            None => {
                let socket = open_udp(request, event)?;
                socket.bind(&source_address(request, request.local_port.unwrap_or(0)))?;
                self.shared.push(SharedSocket {
                    key,
                    socket,
                    pending: HashMap::new(),
                });
                self.shared.len() - 1
            }
        };

        let shared = &mut self.shared[index];
        let port = request.token.sequence;
        let pending = transmit(&shared.socket, request, port, &self.payload)?;
        shared.pending.insert(port, pending);
        Ok(())
    }

    pub fn receive(&mut self, sink: &Sink) {
        for shared in &mut self.shared {
            receive_shared(shared, sink);
        }

        self.dedicated
            .retain(|dedicated| match receive(&dedicated.socket) {
                None => true,
                Some(answer) => {
                    finish(dedicated.pending, &answer, sink);
                    false
                }
            });
    }

    pub fn expire(&mut self, now: Instant, sink: &Sink) {
        let is_waiting = |pending: &Pending| {
            if now < pending.deadline {
                return true;
            }

            sink.finish(
                pending.token,
                Outcome::TimedOut,
                now.duration_since(pending.started),
            );
            false
        };

        for shared in &mut self.shared {
            shared.pending.retain(|_, pending| is_waiting(pending));
        }

        self.dedicated
            .retain(|dedicated| is_waiting(&dedicated.pending));

        let current = self.current;
        self.shared
            .retain(|shared| !shared.pending.is_empty() || Some(shared.key) == current);
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        let shared = self
            .shared
            .iter()
            .flat_map(|shared| shared.pending.values());
        let dedicated = self.dedicated.iter().map(|dedicated| &dedicated.pending);

        shared
            .chain(dedicated)
            .map(|pending| pending.deadline)
            .min()
    }
}

fn open_udp(request: &ProbeRequest, event: HANDLE) -> io::Result<Socket> {
    open_socket(request, Type::DGRAM, SocketProtocol::UDP, event, FD_READ)
}

fn transmit(
    socket: &Socket,
    request: &ProbeRequest,
    port: u16,
    payload: &[u8],
) -> io::Result<Pending> {
    set_route_options(socket, request)?;

    let target = socket_address(request.target, port, request.scope_id);
    let started = Instant::now();
    socket.send_to(payload, &target)?;

    Ok(Pending {
        token: request.token,
        started,
        deadline: started + request.timeout,
    })
}

struct Answer {
    at: Instant,
    /// Zero for a datagram, otherwise the Winsock error.
    code: i32,
    /// Address of the answering host with the port that the probe was sent to.
    from: Option<SocketAddr>,
}

/// Takes one answer from the socket's queue; `None` when it is empty.
fn receive(socket: &Socket) -> Option<Answer> {
    let mut buffer = [0u8; 2048];
    let mut from = SOCKADDR_INET::default();
    let mut from_size = size_of::<SOCKADDR_INET>() as i32;

    // SAFETY: the socket is open, and both buffers are writable for the sizes given.
    let received = unsafe {
        recvfrom(
            socket.as_raw_socket() as usize,
            buffer.as_mut_ptr(),
            buffer.len() as i32,
            0,
            (&raw mut from).cast(),
            &mut from_size,
        )
    };
    let code = if received >= 0 {
        0
    } else {
        last_socket_error()
    };

    if code == WSAEWOULDBLOCK {
        return None;
    }

    Some(Answer {
        at: Instant::now(),
        code,
        from: from_sockaddr(&from),
    })
}

fn receive_shared(shared: &mut SharedSocket, sink: &Sink) {
    while let Some(answer) = receive(&shared.socket) {
        let port = match answer.from {
            Some(from) => Some(from.port()),
            // Without an address the probe is unknown; blame the oldest one.
            None => shared
                .pending
                .iter()
                .min_by_key(|(_, pending)| pending.started)
                .map(|(&port, _)| port),
        };

        let pending = port.and_then(|port| shared.pending.remove(&port));

        if let Some(pending) = pending {
            finish(pending, &answer, sink);
        }
    }
}

fn finish(pending: Pending, answer: &Answer, sink: &Sink) {
    let Some(from) = answer.from.map(|from| from.ip()) else {
        sink.fail(pending.token, UDP_UNSUPPORTED);
        return;
    };

    let outcome = match answer.code {
        // A datagram, one too long for the buffer, or "port unreachable".
        0 | WSAEMSGSIZE | WSAECONNRESET => Outcome::Reply(from),
        WSAENETRESET => Outcome::TtlExpired(from),
        _ => Outcome::Unreachable(from),
    };

    sink.finish(
        pending.token,
        outcome,
        answer.at.duration_since(pending.started),
    );
}
