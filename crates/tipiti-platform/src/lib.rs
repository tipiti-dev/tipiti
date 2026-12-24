//! Everything that differs between operating systems. Other crates call these
//! functions and contain no `cfg(target_os)` of their own.

pub mod files;
pub mod interfaces;
pub mod listen;
pub mod memory;
pub mod neighbors;
pub mod redirect;
pub mod udp;
