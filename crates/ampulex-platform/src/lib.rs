//! Everything that differs between operating systems. Other crates call these
//! functions and contain no `cfg(target_os)` of their own.

#[cfg(windows)]
mod access;
pub mod activity;
pub mod files;
pub mod firewall;
mod forward;
pub mod interfaces;
pub mod listen;
pub mod machine;
pub mod memory;
pub mod neighbors;
#[cfg(target_os = "linux")]
mod netlink;
pub mod pipe;
pub mod privileges;
pub mod redirect;
#[cfg(windows)]
pub mod service;
#[cfg(target_os = "linux")]
pub mod shared_address;
pub mod shares;
pub mod udp;

#[cfg(test)]
#[path = "../../ampulex-proxy/tests/ports/mod.rs"]
mod test_ports;

use std::sync::{Mutex, MutexGuard, PoisonError};

/// Locks a mutex, also after a panic of someone who held it: one failed task
/// must not stop the others.
pub fn lock<T: ?Sized>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
