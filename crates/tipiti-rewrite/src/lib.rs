//! Changes to pages of inspected devices. Everything works on a stream; a page
//! is never held in memory as a whole.

pub mod csp;
mod inject;
pub mod scriptlets;

pub use inject::{Encoding, Injection, PageRewriter, charset};
