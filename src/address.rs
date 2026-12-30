// SPDX-License-Identifier: GPL-2.0-only
// Based on ui/net.c and ui/mtr.c of mtr, rewritten in Rust and changed for mtr-windows in 2026.
// Copyright (C) 1997,1998 Matt Kimball

//! Finds the target, source address and local host name.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, ToSocketAddrs, UdpSocket};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses,
    IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_UNSPEC, GetHostNameW, SOCKADDR_INET, SOCKET_ADDRESS, WSADATA, WSAStartup,
};

use crate::probe::{from_sockaddr, io_error_text};

const WINSOCK_VERSION: u16 = 0x0202;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub fn of(address: IpAddr) -> Self {
        match address {
            IpAddr::V4(_) => Family::V4,
            IpAddr::V6(_) => Family::V6,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Family::V4 => "IPv4",
            Family::V6 => "IPv6",
        }
    }

    pub fn unspecified(self) -> IpAddr {
        match self {
            Family::V4 => Ipv4Addr::UNSPECIFIED.into(),
            Family::V6 => Ipv6Addr::UNSPECIFIED.into(),
        }
    }
}

#[derive(Debug)]
pub enum AddressError {
    Lookup { name: String, source: io::Error },
    WrongFamily { name: String, family: Family },
    InvalidLocal,
    Adapters(io::Error),
    NoInterface,
    InterfaceLacks(Family),
    NoRoute(io::Error),
}

impl fmt::Display for AddressError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AddressError::Lookup { name, source } => write!(
                formatter,
                "Failed to resolve host: {name}: {}",
                io_error_text(source)
            ),
            AddressError::WrongFamily { name, family } => write!(
                formatter,
                "Failed to resolve host: {name}: it has no {} address",
                family.name()
            ),
            AddressError::InvalidLocal => formatter.write_str("invalid local address"),
            AddressError::Adapters(source) => write!(
                formatter,
                "cannot list network interfaces: {}",
                io_error_text(source)
            ),
            AddressError::NoInterface => formatter.write_str("no such interface"),
            AddressError::InterfaceLacks(family) => {
                write!(formatter, "interface missing {} address", family.name())
            }
            AddressError::NoRoute(source) => write!(
                formatter,
                "udp socket connect failed: {}",
                io_error_text(source)
            ),
        }
    }
}

impl std::error::Error for AddressError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resolved {
    pub address: IpAddr,
    pub scope_id: u32,
}

/// Winsock functions called directly need this; `std` only does it for its own calls.
pub fn start_winsock() -> io::Result<()> {
    let mut data = WSADATA::default();
    // SAFETY: `data` is writable and outlives the call.
    let status = unsafe { WSAStartup(WINSOCK_VERSION, &mut data) };

    if status != 0 {
        return Err(io::Error::from_raw_os_error(status));
    }

    Ok(())
}

/// Resolves a host name to its first address of the wanted family.
pub fn resolve(name: &str, family: Option<Family>) -> Result<Resolved, AddressError> {
    let addresses = (name, 0)
        .to_socket_addrs()
        .map_err(|source| AddressError::Lookup {
            name: name.to_owned(),
            source,
        })?;
    let wanted = family.unwrap_or(Family::V4);

    addresses
        .map(|address| unmap(address, family))
        .find(|resolved| family.is_none_or(|family| Family::of(resolved.address) == family))
        .ok_or_else(|| AddressError::WrongFamily {
            name: name.to_owned(),
            family: wanted,
        })
}

fn unmap(address: SocketAddr, family: Option<Family>) -> Resolved {
    let scope_id = match address {
        SocketAddr::V4(_) => 0,
        SocketAddr::V6(address) => address.scope_id(),
    };
    let address = match family {
        None => address.ip().to_canonical(),
        Some(_) => address.ip(),
    };

    Resolved { address, scope_id }
}

/// Source chosen by the user, if any, from `-a` or `-I`.
pub fn requested_source(
    address: Option<&str>,
    interface: Option<&str>,
    target: IpAddr,
) -> Result<Option<IpAddr>, AddressError> {
    if let Some(text) = address {
        return text
            .parse::<IpAddr>()
            .ok()
            .filter(|source| Family::of(*source) == Family::of(target))
            .map(Some)
            .ok_or(AddressError::InvalidLocal);
    }

    interface
        .map(|name| interface_address(name, target))
        .transpose()
}

/// The address Windows would send from. Fails when there is no route to the target.
pub fn default_source(target: &Resolved) -> Result<IpAddr, AddressError> {
    let local = SocketAddr::new(Family::of(target.address).unspecified(), 0);
    let remote = match target.address {
        IpAddr::V4(address) => (address, 1).into(),
        IpAddr::V6(address) => SocketAddr::V6(SocketAddrV6::new(address, 1, 0, target.scope_id)),
    };

    UdpSocket::bind(local)
        .and_then(|socket| {
            socket.connect(remote)?;
            socket.local_addr()
        })
        .map(|address| address.ip())
        .map_err(AddressError::NoRoute)
}

fn interface_address(name: &str, target: IpAddr) -> Result<IpAddr, AddressError> {
    let family = Family::of(target);
    let wanted = name.to_lowercase();
    let addresses = adapter_addresses(|adapter| adapter.to_lowercase() == wanted)?
        .ok_or(AddressError::NoInterface)?;
    let candidates = || {
        addresses
            .iter()
            .copied()
            .filter(|address| Family::of(*address) == family)
    };
    let is_link_local =
        |address: IpAddr| matches!(address, IpAddr::V6(v6) if v6.is_unicast_link_local());

    // A link-local source cannot reach other networks, so prefer the target's own kind.
    candidates()
        .find(|address| is_link_local(*address) == is_link_local(target))
        .or_else(|| candidates().next())
        .ok_or(AddressError::InterfaceLacks(family))
}

/// Addresses of the adapters whose friendly name matches; `None` if no adapter does.
fn adapter_addresses(matches: impl Fn(&str) -> bool) -> Result<Option<Vec<IpAddr>>, AddressError> {
    let buffer = adapter_table().map_err(AddressError::Adapters)?;
    let mut found = None;
    let mut next = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();

    while !next.is_null() {
        // SAFETY: the API built a list of valid, aligned nodes inside `buffer`, which is alive.
        let adapter = unsafe { &*next };
        next = adapter.Next;

        // SAFETY: the friendly name is a null-terminated string inside `buffer`.
        let name = unsafe { wide_string(adapter.FriendlyName) };

        if !matches(&name) {
            continue;
        }

        let addresses = found.get_or_insert_with(Vec::new);
        let mut unicast = adapter.FirstUnicastAddress.cast_const();

        while !unicast.is_null() {
            // SAFETY: as for the adapter list.
            let entry = unsafe { &*unicast };
            unicast = entry.Next;
            addresses.extend(entry_address(&entry.Address));
        }
    }

    Ok(found)
}

fn entry_address(address: &SOCKET_ADDRESS) -> Option<IpAddr> {
    let size = usize::try_from(address.iSockaddrLength).ok()?;
    let mut copy = SOCKADDR_INET::default();

    if address.lpSockaddr.is_null() {
        return None;
    }

    // SAFETY: the source is readable for `iSockaddrLength` bytes, the length is capped to the
    // size of `copy`, and the two do not overlap.
    unsafe {
        ptr::copy_nonoverlapping(
            address.lpSockaddr.cast::<u8>(),
            (&raw mut copy).cast::<u8>(),
            size.min(size_of::<SOCKADDR_INET>()),
        );
    }

    from_sockaddr(&copy).map(|address| address.ip())
}

/// Reads the adapter list. `u64` elements give its structures their alignment.
fn adapter_table() -> io::Result<Vec<u64>> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size = 16 * 1024u32;

    loop {
        let mut buffer = vec![0u64; (size as usize).div_ceil(size_of::<u64>())];

        // SAFETY: `buffer` is writable for at least `size` bytes and suitably aligned.
        let status = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                flags,
                ptr::null(),
                buffer.as_mut_ptr().cast(),
                &mut size,
            )
        };

        match status {
            ERROR_SUCCESS => return Ok(buffer),
            // The list grew; `size` now holds the space it needs.
            ERROR_BUFFER_OVERFLOW => {}
            code => return Err(io::Error::from_raw_os_error(code as i32)),
        }
    }
}

/// Copies a null-terminated UTF-16 string.
///
/// # Safety
///
/// `text` must be null or point to a readable, null-terminated string.
pub unsafe fn wide_string(text: *const u16) -> String {
    if text.is_null() {
        return String::new();
    }

    let mut length = 0;

    // SAFETY: the caller guarantees a terminator, so every unit up to it is readable.
    while unsafe { *text.add(length) } != 0 {
        length += 1;
    }

    // SAFETY: the loop just read these units.
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, length) })
}

pub fn local_host_name() -> String {
    let mut buffer = [0u16; 256];
    // SAFETY: `buffer` is writable for the length given.
    let status = unsafe { GetHostNameW(buffer.as_mut_ptr(), buffer.len() as i32) };
    let end = buffer
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(buffer.len());

    if status != 0 || end == 0 {
        return "UNKNOWNHOST".to_owned();
    }

    String::from_utf16_lossy(&buffer[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_literals_and_checks_the_family() {
        let resolved = resolve("127.0.0.1", None).unwrap();
        assert_eq!(resolved.address, IpAddr::V4(Ipv4Addr::LOCALHOST));

        let error = resolve("127.0.0.1", Some(Family::V6)).unwrap_err();
        assert_eq!(
            error.to_string(),
            "Failed to resolve host: 127.0.0.1: it has no IPv6 address"
        );
    }

    #[test]
    fn requested_source_must_match_the_target_family() {
        let target = IpAddr::V4(Ipv4Addr::LOCALHOST);

        assert!(matches!(
            requested_source(Some("::1"), None, target),
            Err(AddressError::InvalidLocal)
        ));
        assert!(matches!(
            requested_source(None, Some("no such adapter"), target),
            Err(AddressError::NoInterface)
        ));
    }
}
