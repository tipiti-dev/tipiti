//! Stands in for the proxy module in builds without it, such as OpenWrt minimal.

use crate::{journal::Journal, lists::Lists};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use tipiti_dns::Resolver;
use tipiti_protocol::{api::ProxyStatus, config::Config, net::InterfaceAddress};
use tokio::sync::Notify;

pub const IS_BUILT: bool = false;
const MISSING: &str = "this build has no proxy";

pub struct Launcher;

impl Launcher {
    pub fn direct(_: PathBuf) -> Self {
        Self
    }
}

#[derive(Default)]
pub struct Abilities {
    pub isolated_ca: bool,
    pub firewall: bool,
}

pub struct ProxyModule {
    pub rules_changed: Notify,
}

impl ProxyModule {
    pub fn new(_: Launcher, _: Arc<Resolver>, _: Arc<Journal>, _: &Path) -> Arc<Self> {
        Arc::new(Self { rules_changed: Notify::new() })
    }
    pub fn abilities(&self) -> Abilities {
        Abilities::default()
    }
    pub fn configure(&self, _: &Config, _: &[InterfaceAddress]) {}
    pub fn status(&self) -> ProxyStatus {
        ProxyStatus { error: Some(MISSING.into()), ..ProxyStatus::default() }
    }
    pub fn warnings(&self, config: &Config) -> Vec<String> {
        if config.proxy.enabled {
            vec![format!("proxy.enabled has no effect: {MISSING}")]
        } else {
            Vec::new()
        }
    }
    pub fn ca_pem(&self) -> Option<String> {
        None
    }
    pub async fn rotate_ca(&self) -> Result<(), String> {
        Err(MISSING.into())
    }
    pub fn clear_passthrough(&self) {}
    pub async fn run(self: Arc<Self>, _: Arc<Lists>, _: impl Fn() -> Arc<Config> + Send + Sync + 'static) {}
}
