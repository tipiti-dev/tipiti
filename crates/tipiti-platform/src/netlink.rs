//! Netlink, and the two questions to the kernel that transparent mode repeats
//! all the time, without starting a program or reading a whole table of
//! connections.
//!
//! Numbers in the headers of netlink are in the byte order of the machine.
//! Ports, and all numbers that belong to nf_tables, are big-endian.
//!
//! Only the kernel can answer: sending to another process over these protocols
//! needs `CAP_NET_ADMIN`. The lengths in an answer are checked nevertheless.
//! Whoever calls this needs another way for when the kernel refuses.

use socket2::{Domain, Protocol, Socket, Type};
use std::io::{self, Read};

/// Space for an answer. A longer one is cut off, which counts as an error.
const ANSWER: usize = 8192;
/// Length of `struct nlmsghdr`.
pub(crate) const HEADER: usize = 16;

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("invalid netlink message: {what}"))
}

/// Sockets do not block, because the kernel answers before `send` returns.
pub(crate) fn open(protocol: libc::c_int) -> io::Result<Socket> {
    Socket::new(Domain::from(libc::AF_NETLINK), Type::RAW.nonblocking(), Some(Protocol::from(protocol)))
}

pub(crate) fn send(socket: &Socket, message: &[u8]) -> io::Result<()> {
    match socket.send(message)? {
        sent if sent == message.len() => Ok(()),
        sent => Err(io::Error::other(format!("sent {sent} bytes | expected: {}", message.len()))),
    }
}

/// `struct nlmsghdr` and what follows it. `body` has to be aligned.
pub(crate) fn message(kind: u16, flags: libc::c_int, sequence: u32, body: &[u8]) -> io::Result<Vec<u8>> {
    let length = u32::try_from(HEADER + body.len()).map_err(|_| invalid("too long"))?;
    let flags = u16::try_from(flags | libc::NLM_F_REQUEST).map_err(|_| invalid("unknown flags"))?;
    let sender = 0u32;
    Ok([
        &length.to_ne_bytes()[..],
        &kind.to_ne_bytes(),
        &flags.to_ne_bytes(),
        &sequence.to_ne_bytes(),
        &sender.to_ne_bytes(),
        body,
    ]
    .concat())
}

#[derive(Debug, PartialEq)]
pub(crate) struct Message<'a> {
    pub(crate) kind: libc::c_int,
    sequence: u32,
    pub(crate) body: &'a [u8],
}

fn number(bytes: &[u8], at: usize) -> io::Result<u32> {
    let field = bytes.get(at..).and_then(|rest| rest.first_chunk());
    field.copied().map(u32::from_ne_bytes).ok_or_else(|| invalid("too short"))
}

/// Takes the first message off `bytes`.
pub(crate) fn take_message<'a>(bytes: &mut &'a [u8]) -> io::Result<Option<Message<'a>>> {
    if bytes.is_empty() {
        return Ok(None);
    }
    let length = number(bytes, 0)? as usize;
    let kind = number(bytes, 4)?.to_ne_bytes();
    let sequence = number(bytes, 8)?;
    let body = bytes.get(HEADER..length).ok_or_else(|| invalid("its length does not fit"))?;
    // The last message may come without the bytes that align the next one.
    *bytes = bytes.get(length.next_multiple_of(4)..).unwrap_or_default();
    Ok(Some(Message { kind: u16::from_ne_bytes([kind[0], kind[1]]).into(), sequence, body }))
}

/// The error in a message of type `NLMSG_ERROR`, where 0 means success.
fn result(body: &[u8]) -> io::Result<()> {
    match number(body, 0)?.cast_signed() {
        0 => Ok(()),
        code => Err(io::Error::from_raw_os_error(code.checked_neg().unwrap_or(libc::EIO))),
    }
}

// From linux/netfilter/nfnetlink.h and nf_tables.h.
const SUBSYSTEM: u16 = 10;
const BATCH_BEGIN: u16 = 16;
const BATCH_END: u16 = 17;
const NEW_ELEMENTS: u16 = SUBSYSTEM << 8 | 12;
const DELETE_ELEMENTS: u16 = SUBSYSTEM << 8 | 14;
const FAMILY_NONE: u8 = 0;
const FAMILY_INET: u8 = 1;
/// Marks an attribute that contains attributes.
const NESTED: u16 = 1 << 15;
const LIST_TABLE: u16 = 1;
const LIST_SET: u16 = 2;
const LIST_ELEMENTS: u16 = 3;
const LIST_ITEM: u16 = 1;
const ELEMENT_KEY: u16 = 1;
const DATA_VALUE: u16 = 1;
/// Length of an interface name with the zero at its end.
const INTERFACE_NAME: usize = 16;

fn attribute(kind: u16, value: &[u8]) -> io::Result<Vec<u8>> {
    let length = u16::try_from(4 + value.len()).map_err(|_| invalid("an attribute is too long"))?;
    let mut bytes = [&length.to_ne_bytes()[..], &kind.to_ne_bytes(), value].concat();
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    Ok(bytes)
}

/// A message for netfilter. `resource` is a subsystem or 0.
fn netfilter_message(
    kind: u16,
    flags: libc::c_int,
    sequence: u32,
    family: u8,
    resource: u16,
    attributes: &[u8],
) -> io::Result<Vec<u8>> {
    let version = 0;
    let [high, low] = resource.to_be_bytes();
    message(kind, flags, sequence, &[&[family, version, high, low], attributes].concat())
}

/// The sequence number of the message whose success is reported.
const LAST_CHANGE: u32 = 3;

/// One transaction that restarts the timeout of interface names in a set of
/// the family `inet`: adds them, deletes them and adds them again.
fn renewal(table: &str, set: &str, interfaces: &[String]) -> io::Result<Vec<u8>> {
    let mut elements = Vec::new();
    for name in interfaces {
        let mut key = [0; INTERFACE_NAME];
        if name.is_empty() || name.len() >= key.len() {
            return Err(invalid(&format!("{name:?} is no interface name")));
        }
        key[..name.len()].copy_from_slice(name.as_bytes());
        let key = attribute(ELEMENT_KEY | NESTED, &attribute(DATA_VALUE, &key)?)?;
        elements.extend(attribute(LIST_ITEM | NESTED, &key)?);
    }
    let text = |kind, text: &str| attribute(kind, &[text.as_bytes(), &[0]].concat());
    let list =
        [text(LIST_TABLE, table)?, text(LIST_SET, set)?, attribute(LIST_ELEMENTS | NESTED, &elements)?]
            .concat();
    let add = libc::NLM_F_CREATE;
    Ok([
        netfilter_message(BATCH_BEGIN, 0, 0, FAMILY_NONE, SUBSYSTEM, &[])?,
        netfilter_message(NEW_ELEMENTS, add, 1, FAMILY_INET, 0, &list)?,
        netfilter_message(DELETE_ELEMENTS, 0, 2, FAMILY_INET, 0, &list)?,
        netfilter_message(NEW_ELEMENTS, add | libc::NLM_F_ACK, LAST_CHANGE, FAMILY_INET, 0, &list)?,
        netfilter_message(BATCH_END, 0, LAST_CHANGE + 1, FAMILY_NONE, SUBSYSTEM, &[])?,
    ]
    .concat())
}

/// Looks for the answer to the last change. The errors of a transaction come
/// first, and one is enough to undo all of it.
fn is_confirmed(mut answer: &[u8]) -> io::Result<bool> {
    while let Some(message) = take_message(&mut answer)? {
        if message.kind == libc::NLMSG_ERROR {
            result(message.body)?;
            if message.sequence == LAST_CHANGE {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Restarts the timeout of `interfaces` in a set. Fails if the set is gone.
pub fn renew_interfaces(table: &str, set: &str, interfaces: &[String]) -> io::Result<()> {
    let batch = renewal(table, set, interfaces)?;
    let socket = open(libc::NETLINK_NETFILTER)?;
    send(&socket, &batch)?;
    let mut answer = [0; ANSWER];
    loop {
        let length = (&socket).read(&mut answer)?;
        if is_confirmed(&answer[..length])? {
            return Ok(());
        }
    }
}

// From linux/sock_diag.h, inet_diag.h and net/tcp_states.h.
const BY_FAMILY: u16 = 20;
const STATE_LISTEN: u8 = 10;
/// Where `struct inet_diag_msg` has the state, the port and the user.
const STATE_AT: usize = 1;
const PORT_AT: usize = 4;
const USER_AT: usize = 64;

/// Asks for all sockets that listen on a TCP port.
fn listener_question(family: u8, sequence: u32, port: u16) -> io::Result<Vec<u8>> {
    let (extensions, padding) = (0, 0);
    let states = 1u32 << STATE_LISTEN;
    let any_other_end_address_interface_and_cookie = [0; 46];
    let body = [
        &[family, libc::IPPROTO_TCP as u8, extensions, padding][..],
        &states.to_ne_bytes(),
        &port.to_be_bytes(),
        &any_other_end_address_interface_and_cookie,
    ]
    .concat();
    message(BY_FAMILY, libc::NLM_F_DUMP, sequence, &body)
}

/// Adds the users in one part of an answer. Returns whether it was the last.
fn read_owners(mut answer: &[u8], sequence: u32, port: u16, owners: &mut Vec<u32>) -> io::Result<bool> {
    while let Some(message) = take_message(&mut answer)? {
        if message.sequence != sequence {
            return Err(invalid("it answers another question"));
        }
        match message.kind {
            libc::NLMSG_DONE => return Ok(true),
            libc::NLMSG_ERROR => {
                result(message.body)?;
                return Err(invalid("a confirmation instead of an answer"));
            }
            _ => {
                let user = number(message.body, USER_AT)?;
                // The kernel filters by both already.
                let is_asked_for = message.body[STATE_AT] == STATE_LISTEN
                    && message.body[PORT_AT..PORT_AT + 2] == port.to_be_bytes();
                if is_asked_for {
                    owners.push(user);
                }
            }
        }
    }
    Ok(false)
}

/// The users who listen on a TCP port, over IPv4 or IPv6. The kernel looks only
/// at listening sockets here.
pub fn listener_owners(port: u16) -> io::Result<Vec<u32>> {
    let socket = open(libc::NETLINK_SOCK_DIAG)?;
    let mut owners = Vec::new();
    let mut answer = [0; ANSWER];
    for (sequence, family) in [(1, libc::AF_INET), (2, libc::AF_INET6)] {
        send(&socket, &listener_question(family as u8, sequence, port)?)?;
        loop {
            let length = (&socket).read(&mut answer)?;
            if read_owners(&answer[..length], sequence, port, &mut owners)? {
                break;
            }
        }
    }
    Ok(owners)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Waits until `is_so`. A closed socket can stay open for a moment, because
    /// a process that another test starts has it until its program runs.
    pub(crate) fn within_seconds(mut is_so: impl FnMut() -> bool) -> bool {
        for _ in 0..500 {
            if is_so() {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        false
    }

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(ToString::to_string).collect()
    }

    #[cfg(target_endian = "little")]
    #[test]
    fn a_renewal_has_the_bytes_that_the_kernel_expects() {
        let hex = |bytes: Vec<u8>| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        // Table "tipiti", set "active", then the elements with "br-lan".
        let list = "0b00010074697069746900000b0002006163746976650000\
                    200003801c000180180001801400010062722d6c616e00000000000000000000";
        let expected = [
            "140000001000010000000000000000000000000a".to_owned(),
            format!("4c0000000c0a0104010000000000000001000000{list}"),
            format!("4c0000000e0a0100020000000000000001000000{list}"),
            format!("4c0000000c0a0504030000000000000001000000{list}"),
            "140000001100010004000000000000000000000a".to_owned(),
        ];
        assert_eq!(hex(renewal("tipiti", "active", &names(&["br-lan"])).unwrap()), expected.concat());
    }

    #[cfg(target_endian = "little")]
    #[test]
    fn a_question_about_listeners_has_the_bytes_that_the_kernel_expects() {
        let question = listener_question(libc::AF_INET as u8, 1, 8443).unwrap();
        let mut expected = vec![72, 0, 0, 0, 20, 0, 1, 3, 1, 0, 0, 0, 0, 0, 0, 0];
        // Family, TCP, the state LISTEN as a bit, and the port in network order.
        expected.extend([2, 6, 0, 0, 0, 4, 0, 0, 0x20, 0xfb]);
        expected.resize(72, 0);
        assert_eq!(question, expected);
    }

    #[test]
    fn what_does_not_fit_is_refused() {
        assert!(renewal("tipiti", "active", &names(&["a-name-15-chars"])).is_ok());
        for bad in ["", "a-name-16-chars-", "a-name-that-is-much-longer"] {
            let error = renewal("tipiti", "active", &names(&[bad])).unwrap_err();
            assert!(error.to_string().contains("no interface name"), "{bad:?}: {error}");
        }
        // The elements are one attribute, whose length has 16 bits.
        let most = (usize::from(u16::MAX) - 4) / 28;
        assert!(renewal("tipiti", "active", &vec!["lan".to_owned(); most]).is_ok());
        let error = renewal("tipiti", "active", &vec!["lan".to_owned(); most + 1]).unwrap_err();
        assert!(error.to_string().contains("too long"), "{error}");
    }

    fn answer(kind: libc::c_int, sequence: u32, body: &[u8]) -> Vec<u8> {
        message(kind as u16, 0, sequence, body).unwrap()
    }

    fn verdict(sequence: u32, error: i32) -> Vec<u8> {
        answer(libc::NLMSG_ERROR, sequence, &[&error.to_ne_bytes()[..], &[0; HEADER]].concat())
    }

    #[test]
    fn a_transaction_counts_only_when_all_of_it_succeeded() {
        assert!(is_confirmed(&verdict(LAST_CHANGE, 0)).unwrap());
        assert!(!is_confirmed(&[]).unwrap());
        assert!(!is_confirmed(&verdict(1, 0)).unwrap(), "only the first message was confirmed");
        // An error of the whole transaction, then the success of its last part.
        let mixed = [verdict(0, -libc::EPERM), verdict(LAST_CHANGE, 0)].concat();
        assert_eq!(is_confirmed(&mixed).unwrap_err().raw_os_error(), Some(libc::EPERM));
        let extreme = is_confirmed(&verdict(LAST_CHANGE, i32::MIN)).unwrap_err();
        assert_eq!(extreme.raw_os_error(), Some(libc::EIO));
    }

    fn listener(state: u8, port: u16, user: u32) -> Vec<u8> {
        let mut body = vec![0; 72];
        body[STATE_AT] = state;
        body[PORT_AT..PORT_AT + 2].copy_from_slice(&port.to_be_bytes());
        body[USER_AT..USER_AT + 4].copy_from_slice(&user.to_ne_bytes());
        body
    }

    #[test]
    fn owners_are_read_from_all_listeners_of_the_port() {
        let parts = [
            answer(20, 1, &listener(STATE_LISTEN, 8443, 954)),
            answer(20, 1, &listener(STATE_LISTEN, 8444, 1)),
            answer(20, 1, &listener(1, 8443, 2)),
            answer(20, 1, &listener(STATE_LISTEN, 8443, 953)),
        ];
        let mut owners = Vec::new();
        assert!(!read_owners(&parts.concat(), 1, 8443, &mut owners).unwrap());
        assert_eq!(owners, [954, 953]);
        assert!(read_owners(&answer(libc::NLMSG_DONE, 1, &[0; 4]), 1, 8443, &mut owners).unwrap());
        let error = read_owners(&verdict(1, -libc::ENOENT), 1, 8443, &mut owners).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ENOENT));
        assert!(read_owners(&parts[0], 2, 8443, &mut owners).is_err(), "the answer to another question");
        assert!(read_owners(&verdict(1, 0), 1, 8443, &mut owners).is_err(), "no listeners, only a success");
        assert_eq!(owners.len(), 2);
    }

    #[test]
    fn damaged_answers_are_errors() {
        let whole = answer(20, 1, &listener(STATE_LISTEN, 8443, 954));
        for length in 1..whole.len() {
            assert!(read_owners(&whole[..length], 1, 8443, &mut Vec::new()).is_err(), "{length} bytes");
        }
        let whole = verdict(LAST_CHANGE, 0);
        for length in 1..whole.len() {
            assert!(is_confirmed(&whole[..length]).is_err(), "{length} bytes");
        }
        for length in [0, 1, HEADER as u32 - 1, whole.len() as u32 + 1, u32::MAX] {
            let mut lying = whole.clone();
            lying[..4].copy_from_slice(&length.to_ne_bytes());
            assert!(is_confirmed(&lying).is_err(), "a length of {length}");
        }
        // Too short for its type, although its own length is right.
        assert!(is_confirmed(&answer(libc::NLMSG_ERROR, LAST_CHANGE, &[0; 3])).is_err());
        assert!(read_owners(&answer(20, 1, &[0; 67]), 1, 8443, &mut Vec::new()).is_err());
    }

    #[test]
    fn the_kernel_names_the_owner_of_a_port() {
        use std::net::{TcpListener, TcpStream};
        // SAFETY: getuid has no preconditions.
        let me = unsafe { libc::getuid() };
        for address in ["127.0.0.1:0", "0.0.0.0:0", "[::]:0", "[::1]:0"] {
            let listener = TcpListener::bind(address).unwrap();
            let address = listener.local_addr().unwrap();
            let _client = TcpStream::connect(address).unwrap();
            assert_eq!(listener_owners(address.port()).unwrap(), [me], "{address}");
            drop(listener);
            let is_closed = within_seconds(|| listener_owners(address.port()).unwrap().is_empty());
            assert!(is_closed, "{address} is closed");
        }
    }
}
