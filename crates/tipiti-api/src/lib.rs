//! The HTTP side of the daemon. [`Backend`] supplies the data, so nothing here
//! knows about DNS or the proxy.

mod assets;
pub mod auth;
mod backend;
mod pace;
mod server;

pub use assets::Assets;
pub use auth::Auth;
pub use backend::{ApiFailure, ApiResult, Backend, QueryFilter};
pub use server::{Access, Panel, serve};
