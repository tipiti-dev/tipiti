//! Moves data from one TCP connection to another inside the kernel. On Linux
//! it goes through a pipe that refers to the pages of the receive buffer, so
//! nothing is copied. Other systems never have data in transit.
//!
//! A pipe that still holds data must never serve another connection, or the
//! bytes of one user would reach another. So only [`InTransit`] owns a pipe
//! with data, and dropping it closes the pipe.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::{InTransit, look, poll_fill, report_from};

#[cfg(not(target_os = "linux"))]
mod unsupported;
#[cfg(not(target_os = "linux"))]
pub use unsupported::{InTransit, look, poll_fill, report_from};

/// What [`InTransit::poll_drain`] did.
#[derive(Debug)]
pub enum Drained {
    /// The connection took some data, perhaps all.
    Sent,
    /// The system refused, so this is the data. Nothing is in transit now.
    Returned(Vec<u8>),
}

#[cfg(all(target_os = "linux", any(test, feature = "test-util")))]
pub use linux::testing;
