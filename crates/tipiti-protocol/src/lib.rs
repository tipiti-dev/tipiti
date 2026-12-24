//! Types that cross a Tipiti process or network boundary: the configuration
//! file, the HTTP API and its route table.

pub mod api;
pub mod config;
pub mod net;
pub mod routes;
mod size;

pub use config::Config;
pub use size::ByteSize;

/// Prefix of every API route. A breaking change needs a new prefix.
pub const API_PREFIX: &str = "/api/v1";
