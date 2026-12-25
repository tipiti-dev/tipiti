//! For systems on which data is always copied.

use super::Drained;
use std::{
    io,
    task::{Context, Poll},
};
use tokio::net::TcpStream;

/// Never exists here.
#[derive(Debug)]
pub enum InTransit {}

impl InTransit {
    pub fn held(&self) -> usize {
        match *self {}
    }

    pub fn poll_drain(&mut self, _: &mut Context<'_>, _: &TcpStream) -> Poll<io::Result<Drained>> {
        match *self {}
    }
}

/// Always asks for an ordinary read.
pub fn poll_fill(_: &mut Context<'_>, _: &TcpStream) -> Poll<io::Result<Option<InTransit>>> {
    Poll::Ready(Ok(None))
}
