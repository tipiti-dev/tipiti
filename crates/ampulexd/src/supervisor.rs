//! Separation of privileges on Linux.
//!
//! When started as root, `ampulexd` stays behind as a small supervisor. It
//! starts the core as user `ampulex` and the proxy as `ampulex-proxy`, and it is
//! the only process that touches the firewall and the addresses of this
//! machine. So the core, which parses packets from the whole network, can neither
//! read the CA key nor change rules other than the redirection to the proxy.

use ampulex_platform::firewall::Plan;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// What the core may ask for. The supervisor treats it as untrusted.
#[derive(Debug, Serialize, Deserialize)]
pub enum Request {
    /// The proxy connects back to this loopback port.
    StartProxy {
        port: u16,
        token: String,
        name: String,
    },
    StopProxy,
    /// Has to be repeated every few seconds, or the redirection expires.
    Redirect(Plan),
    StopRedirect,
    /// The addresses that this machine should have for the pair. Has to be
    /// repeated every second, or they are released.
    Share {
        addresses: Vec<IpAddr>,
        /// Whether to tell the network again where they are.
        announce: bool,
    },
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Abilities {
    /// The core cannot read the CA key.
    pub isolated_ca: bool,
    pub firewall: bool,
}

#[cfg_attr(not(target_os = "linux"), expect(dead_code, reason = "there is no supervisor here"))]
#[derive(Debug, Serialize, Deserialize)]
pub enum Event {
    /// Always the first message.
    Ready(Abilities),
    ProxyExited(String),
    /// `None` when the redirection works.
    Redirect(Option<String>),
    /// The addresses of the request that this machine does not have, and why.
    Share(Vec<(IpAddr, String)>),
}

/// Largest message in either direction.
#[cfg(target_os = "linux")]
pub const MAX_MESSAGE: usize = 1 << 20;

#[cfg(target_os = "linux")]
pub use linux::{run, should_supervise};

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::app::Paths;
    use ampulex_platform::{
        firewall::Firewall,
        interfaces,
        privileges::{
            User, become_user, die_with_parent, give_config, give_directory, is_root, own_program, user,
        },
        shared_address::AddressHolder,
    };
    use ampulex_protocol::config::MAX_SHARED_ADDRESSES;
    use ampulex_proxy::ipc;
    use std::{
        net::SocketAddr,
        os::{fd::OwnedFd, unix::net::UnixStream as StdStream},
        path::PathBuf,
        process::{ExitStatus, Stdio},
    };
    use tokio::{
        io::AsyncWriteExt,
        net::UnixStream,
        process::{Child, Command},
        signal::unix::{SignalKind, signal},
    };

    pub fn should_supervise() -> bool {
        is_root()
    }

    struct Supervisor {
        core_user: Option<User>,
        proxy_user: Option<User>,
        proxy_directory: PathBuf,
        firewall: Option<Firewall>,
        proxy: Option<Child>,
        shared: AddressHolder,
    }

    /// Prepares a child: another user, and no life without the supervisor.
    fn command(arguments: &[String], user: Option<User>, bind_low_ports: bool) -> std::io::Result<Command> {
        let mut command = Command::new(own_program()?);
        command.arg0("ampulexd").args(arguments).kill_on_drop(true);
        // SAFETY: the closure only makes system calls, which is allowed
        // between fork and exec.
        unsafe {
            command.pre_exec(move || {
                if let Some(user) = user {
                    become_user(user, bind_low_ports)?;
                }
                die_with_parent()
            });
        }
        Ok(command)
    }

    /// Starts the core with `arguments` and serves it until one of them ends.
    pub fn run(paths: &Paths, arguments: &[String]) -> Result<(), String> {
        let core_user = user("ampulex");
        let proxy_user = user("ampulex-proxy").filter(|_| core_user.is_some());
        match core_user {
            None => eprintln!("ampulexd: running as root, because the user \"ampulex\" does not exist"),
            Some(user) => {
                for directory in [&paths.data, paths.cache()] {
                    give_directory(directory, user)
                        .map_err(|e| format!("cannot prepare {}: {e}", directory.display()))?;
                }
                give_config(&paths.config, user)
                    .map_err(|e| format!("cannot prepare {}: {e}", paths.config.display()))?;
            }
        }
        let supervisor = Supervisor {
            core_user,
            proxy_user,
            proxy_directory: paths.proxy(proxy_user.is_some()),
            firewall: Firewall::open(),
            proxy: None,
            shared: AddressHolder::default(),
        };
        // Children die with the thread that started them, so there is only one.
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
        runtime.map_err(|e| format!("cannot start the runtime: {e}"))?.block_on(supervisor.serve(arguments))
    }

    fn describe(status: std::io::Result<ExitStatus>) -> String {
        status.map_or_else(|e| e.to_string(), |s| s.to_string())
    }

    /// The core may only have queries sent to this machine.
    fn own_targets(plan: &Plan) -> Result<(), String> {
        let Some(names) = plan.names.as_ref().filter(|names| !names.targets.is_empty()) else {
            return Ok(());
        };
        let own = interfaces::addresses().map_err(|e| format!("cannot list network interfaces: {e}"))?;
        let is_own = |target: &SocketAddr| own.iter().any(|own| own.address == target.ip());
        match names.targets.iter().find(|(_, target)| !is_own(target)) {
            Some((_, target)) => {
                Err(format!("invalid target for DNS: {target} | expected: an address of this machine"))
            }
            None => Ok(()),
        }
    }

    impl Supervisor {
        async fn serve(mut self, arguments: &[String]) -> Result<(), String> {
            let failed = |e: std::io::Error| format!("cannot start the core process: {e}");
            let (ours, theirs) = StdStream::pair().map_err(failed)?;
            ours.set_nonblocking(true).map_err(failed)?;
            let mut core = command(arguments, self.core_user, true)
                .map_err(failed)?
                .arg("--supervised")
                .stdin(Stdio::from(OwnedFd::from(theirs)))
                .spawn()
                .map_err(failed)?;
            let (reader, mut writer) = UnixStream::from_std(ours).map_err(failed)?.into_split();
            let mut reader = ipc::buffered(reader);
            let (sender, mut requests) = tokio::sync::mpsc::channel::<Request>(16);
            tokio::spawn(async move {
                while let Ok(request) = ipc::read(&mut reader, MAX_MESSAGE).await {
                    if sender.send(request).await.is_err() {
                        return;
                    }
                }
            });
            let abilities =
                Abilities { isolated_ca: self.proxy_user.is_some(), firewall: self.firewall.is_some() };
            // A separate task and a bounded queue: a core that stops reading
            // must not stop the supervisor.
            let (events, mut queue) = tokio::sync::mpsc::channel::<Event>(16);
            tokio::spawn(async move {
                while let Some(event) = queue.recv().await {
                    if ipc::write(&mut writer, &event).await.is_err() {
                        return;
                    }
                }
            });
            let _ = events.try_send(Event::Ready(abilities));

            let signals = [SignalKind::terminate(), SignalKind::interrupt(), SignalKind::hangup()];
            let [Ok(mut terminate), Ok(mut interrupt), Ok(mut hangup)] = signals.map(signal) else {
                return Err("cannot listen for signals".into());
            };
            let forward = |core: &Child, signal| {
                if let Some(pid) = core.id().and_then(|p| i32::try_from(p).ok()) {
                    let _ = ampulex_platform::privileges::send_signal(pid, signal);
                }
            };
            use ampulex_platform::privileges::Signal;
            let mut is_stopping = false;
            let mut second = tokio::time::interval(std::time::Duration::from_secs(1));
            second.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                let event = tokio::select! {
                    status = core.wait() => {
                        self.stop_proxy().await;
                        if let Some(firewall) = &mut self.firewall {
                            firewall.clear();
                        }
                        return match status {
                            Ok(status) if status.success() || is_stopping => Ok(()),
                            status => Err(format!("the core process ended: {}", describe(status))),
                        };
                    }
                    _ = terminate.recv() => { is_stopping = true; forward(&core, Signal::Terminate); continue }
                    _ = interrupt.recv() => { is_stopping = true; forward(&core, Signal::Terminate); continue }
                    _ = hangup.recv() => { forward(&core, Signal::Reload); continue }
                    // A core that hangs must not keep the addresses from the other instance.
                    _ = second.tick(), if !self.shared.is_idle() => { self.shared.expire(); continue }
                    status = async { match &mut self.proxy {
                        Some(proxy) => proxy.wait().await,
                        None => std::future::pending().await,
                    } } => {
                        self.proxy = None;
                        Some(Event::ProxyExited(describe(status)))
                    }
                    Some(request) = requests.recv() => self.handle(request).await,
                };
                if let Some(event) = event {
                    let _ = events.try_send(event);
                }
            }
        }

        async fn handle(&mut self, request: Request) -> Option<Event> {
            match request {
                Request::StartProxy { port, token, name } => {
                    self.stop_proxy().await;
                    self.start_proxy(port, token, name).await.err().map(Event::ProxyExited)
                }
                Request::StopProxy => {
                    self.stop_proxy().await;
                    None
                }
                Request::Redirect(plan) => {
                    let firewall = self.firewall.as_mut()?;
                    // The core may only send traffic to the proxy, not to a
                    // port of its own.
                    let owner = self.proxy_user.or(self.core_user).map_or(0, |u| u.uid);
                    let result = match &self.proxy {
                        None => Err("the proxy is not running".into()),
                        Some(_) => firewall
                            .check_owner(plan.port, owner)
                            .and_then(|()| own_targets(&plan))
                            .and_then(|()| firewall.apply(plan)),
                    };
                    Some(Event::Redirect(result.err()))
                }
                Request::StopRedirect => {
                    self.firewall.as_mut()?.clear();
                    None
                }
                // The core does not get to fill an interface with addresses.
                Request::Share { addresses, .. } if addresses.len() > MAX_SHARED_ADDRESSES => {
                    let count = addresses.len();
                    let error = format!("invalid count: {count} | expected: at most {MAX_SHARED_ADDRESSES}");
                    Some(Event::Share(
                        addresses.into_iter().map(|address| (address, error.clone())).collect(),
                    ))
                }
                Request::Share { addresses, announce } => {
                    if announce {
                        self.shared.announce();
                    }
                    Some(Event::Share(self.shared.hold(&addresses)))
                }
            }
        }

        async fn start_proxy(&mut self, port: u16, token: String, name: String) -> Result<(), String> {
            let failed = |e: std::io::Error| format!("cannot start the proxy process: {e}");
            if let Some(user) = self.proxy_user {
                give_directory(&self.proxy_directory, user).map_err(failed)?;
            }
            let mut proxy = command(&["proxy".into()], self.proxy_user.or(self.core_user), false)
                .map_err(failed)?
                .env_clear()
                .current_dir("/")
                .stdin(Stdio::piped())
                .spawn()
                .map_err(failed)?;
            let ca = self.proxy_directory.to_string_lossy().into_owned();
            let line = crate::proxy::bootstrap_line(&ipc::Bootstrap { port, token, ca, name });
            if let Some(mut stdin) = proxy.stdin.take() {
                stdin.write_all(line.as_bytes()).await.map_err(failed)?;
            }
            self.proxy = Some(proxy);
            Ok(())
        }

        async fn stop_proxy(&mut self) {
            if let Some(mut proxy) = self.proxy.take() {
                let _ = proxy.kill().await;
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use ampulex_platform::firewall::NamePlan;

        #[test]
        fn queries_are_sent_only_to_addresses_of_this_machine() {
            let to = |address: &str| {
                let targets = vec![("lan".to_owned(), address.parse().unwrap())];
                own_targets(&Plan { names: Some(NamePlan { targets, exempt: vec![] }), ..Plan::default() })
            };
            assert_eq!(to("127.0.0.1:53"), Ok(()));
            assert!(to("192.0.2.1:53").unwrap_err().starts_with("invalid target for DNS: 192.0.2.1:53"));
            assert_eq!(own_targets(&Plan::default()), Ok(()));
        }
    }
}
