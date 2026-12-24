//! IP to MAC address mapping from the system's neighbour table.

use std::{collections::HashMap, net::IpAddr};

pub type Table = HashMap<IpAddr, [u8; 6]>;

pub const SUPPORTED: bool = cfg!(any(target_os = "linux", windows));

/// The current table; empty where the system offers none.
pub fn table() -> Table {
    let mut table = imp::table().unwrap_or_default();
    table.retain(|_, mac| *mac != [0; 6]);
    table
}

#[cfg(target_os = "linux")]
mod imp {
    use super::Table;
    use std::{
        io,
        net::IpAddr,
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
    };

    // From linux/neighbour.h and linux/rtnetlink.h.
    const NDA_DST: u16 = 1;
    const NDA_LLADDR: u16 = 2;
    const NEIGHBOR_HEADER: usize = 12;
    const MESSAGE_HEADER: usize = 16;

    /// Asks the kernel over netlink, which covers IPv4 and IPv6 alike.
    pub fn table() -> io::Result<Table> {
        // SAFETY: the result is checked before it becomes an owned descriptor.
        let socket = unsafe {
            let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            OwnedFd::from_raw_fd(fd)
        };
        const REQUEST: usize = MESSAGE_HEADER + NEIGHBOR_HEADER;
        let mut request = [0u8; REQUEST];
        request[..4].copy_from_slice(&(REQUEST as u32).to_ne_bytes());
        request[4..6].copy_from_slice(&libc::RTM_GETNEIGH.to_ne_bytes());
        request[6..8].copy_from_slice(&((libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16).to_ne_bytes());
        // SAFETY: the pointer and length describe `request`.
        if unsafe { libc::send(socket.as_raw_fd(), request.as_ptr().cast(), request.len(), 0) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut table = Table::new();
        let mut buffer = vec![0u8; 32 << 10];
        loop {
            // SAFETY: the pointer and length describe `buffer`.
            let received =
                unsafe { libc::recv(socket.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len(), 0) };
            let Ok(received) = usize::try_from(received) else { return Err(io::Error::last_os_error()) };
            if received == 0 || !read_messages(&buffer[..received], &mut table) {
                return Ok(table);
            }
        }
    }

    /// Returns `false` after the last message of the dump.
    pub(super) fn read_messages(mut messages: &[u8], table: &mut Table) -> bool {
        while messages.len() >= MESSAGE_HEADER {
            let length = u32::from_ne_bytes([messages[0], messages[1], messages[2], messages[3]]) as usize;
            let kind = u16::from_ne_bytes([messages[4], messages[5]]);
            if i32::from(kind) == libc::NLMSG_DONE || i32::from(kind) == libc::NLMSG_ERROR {
                return false;
            }
            let Some(message) = messages.get(MESSAGE_HEADER..length) else { return false };
            if kind == libc::RTM_NEWNEIGH {
                read_neighbor(message, table);
            }
            messages = messages.get(length.next_multiple_of(4)..).unwrap_or_default();
        }
        true
    }

    fn read_neighbor(message: &[u8], table: &mut Table) {
        let mut attributes = message.get(NEIGHBOR_HEADER..).unwrap_or_default();
        let (mut ip, mut mac) = (None, None);
        while attributes.len() >= 4 {
            let length = usize::from(u16::from_ne_bytes([attributes[0], attributes[1]]));
            let kind = u16::from_ne_bytes([attributes[2], attributes[3]]);
            let Some(value) = attributes.get(4..length) else { return };
            match kind {
                NDA_DST => {
                    ip = <[u8; 4]>::try_from(value)
                        .map(IpAddr::from)
                        .or_else(|_| <[u8; 16]>::try_from(value).map(IpAddr::from))
                        .ok();
                }
                NDA_LLADDR => mac = <[u8; 6]>::try_from(value).ok(),
                _ => {}
            }
            attributes = attributes.get(length.next_multiple_of(4)..).unwrap_or_default();
        }
        if let (Some(ip), Some(mac)) = (ip, mac) {
            table.insert(ip, mac);
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parses_a_neighbour_message_and_survives_damage() {
            let mut message = Vec::new();
            message.extend_from_slice(&[0; MESSAGE_HEADER + NEIGHBOR_HEADER]);
            message.extend_from_slice(&[8, 0, 1, 0, 192, 168, 1, 9]);
            message.extend_from_slice(&[10, 0, 2, 0, 1, 2, 3, 4, 5, 6, 0, 0]);
            let length = message.len() as u32;
            message[..4].copy_from_slice(&length.to_ne_bytes());
            message[4..6].copy_from_slice(&libc::RTM_NEWNEIGH.to_ne_bytes());
            let mut table = Table::new();
            assert!(read_messages(&message, &mut table));
            assert_eq!(table[&IpAddr::from([192, 168, 1, 9])], [1, 2, 3, 4, 5, 6]);
            for at in 0..message.len() {
                read_messages(&message[..at], &mut table);
            }
        }

        #[test]
        fn kernel_answers() {
            table().unwrap();
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::Table;
    use std::{io, net::IpAddr};
    use windows_sys::Win32::{
        NetworkManagement::IpHelper::{FreeMibTable, GetIpNetTable2, MIB_IPNET_TABLE2},
        Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC},
    };

    pub fn table() -> io::Result<Table> {
        let mut raw: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
        // SAFETY: on success `raw` points to a table that is freed below.
        let status = unsafe { GetIpNetTable2(AF_UNSPEC, &mut raw) };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let mut table = Table::new();
        // SAFETY: the system returned `NumEntries` rows after the header, and
        // the address family says which union member is set.
        unsafe {
            let rows =
                std::slice::from_raw_parts((&raw const (*raw).Table).cast(), (*raw).NumEntries as usize);
            for row in rows {
                let row: &windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPNET_ROW2 = row;
                let ip = match row.Address.si_family {
                    AF_INET => IpAddr::from(row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()),
                    AF_INET6 => IpAddr::from(row.Address.Ipv6.sin6_addr.u.Byte),
                    _ => continue,
                };
                if row.PhysicalAddressLength == 6 {
                    let mut mac = [0; 6];
                    mac.copy_from_slice(&row.PhysicalAddress[..6]);
                    table.insert(ip, mac);
                }
            }
            FreeMibTable(raw.cast());
        }
        Ok(table)
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn system_answers() {
            super::table().unwrap();
        }
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod imp {
    pub fn table() -> std::io::Result<super::Table> {
        Ok(super::Table::new())
    }
}
