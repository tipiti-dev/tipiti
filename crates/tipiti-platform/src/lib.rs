//! Everything that differs between operating systems. Other crates call these
//! functions and contain no `cfg(target_os)` of their own.

pub mod activity;
pub mod files;
pub mod firewall;
pub mod interfaces;
pub mod listen;
pub mod memory;
pub mod neighbors;
#[cfg(target_os = "linux")]
mod netlink;
pub mod pipe;
pub mod privileges;
pub mod redirect;
pub mod udp;
