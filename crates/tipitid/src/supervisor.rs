//! Separation of privileges on Linux.
//!
//! When started as root, `tipitid` stays behind as a small supervisor. It
//! starts the core as user `tipiti` and the proxy as `tipiti-proxy`, and it is
//! the only process that touches the firewall. So the core, which parses
//! packets from the whole network, can neither read the CA key nor change
//! rules other than the redirection to the proxy.

use serde::{Deserialize, Serialize};
use tipiti_platform::firewall::Plan;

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
    use std::{
        os::{fd::OwnedFd, unix::net::UnixStream as StdStream},
        path::PathBuf,
        process::{ExitStatus, Stdio},
    };
    use tipiti_platform::{
        firewall::{Firewall, check_owner},
        privileges::{
            User, become_user, die_with_parent, give_config, give_directory, is_root, own_program, user,
        },
    };
    use tipiti_proxy::ipc;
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
    }

    /// Prepares a child: another user, and no life without the supervisor.
    fn command(arguments: &[String], user: Option<User>, bind_low_ports: bool) -> std::io::Result<Command> {
        let mut command = Command::new(own_program()?);
        command.arg0("tipitid").args(arguments).kill_on_drop(true);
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
        let core_user = user("tipiti");
        let proxy_user = user("tipiti-proxy").filter(|_| core_user.is_some());
        match core_user {
            None => eprintln!("tipitid: running as root, because the user \"tipiti\" does not exist"),
            Some(user) => {
                if proxy_user.is_some() {
                    keep_ca_from_core(paths, user);
                }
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
        };
        // Children die with the thread that started them, so there is only one.
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
        runtime.map_err(|e| format!("cannot start the runtime: {e}"))?.block_on(supervisor.serve(arguments))
    }

    /// Handles a CA from the time before the proxy had its own user, which is
    /// inside the data directory that the core is about to get.
    fn keep_ca_from_core(paths: &Paths, core: User) {
        use std::os::unix::fs::MetadataExt;
        let (old, new) = (paths.proxy(false), paths.proxy(true));
        if old == new || !old.is_dir() {
            return;
        }
        // Root alone could read it until now, so moving it is enough.
        let was_private = std::fs::metadata(&paths.data).is_ok_and(|m| m.uid() != core.uid);
        if was_private && !new.exists() && std::fs::rename(&old, &new).is_ok() {
            return;
        }
        eprintln!(
            "tipitid: {} contains an old CA that the DNS process can read. Remove its certificate from your \
             devices and delete the directory.",
            old.display()
        );
    }

    fn describe(status: std::io::Result<ExitStatus>) -> String {
        status.map_or_else(|e| e.to_string(), |s| s.to_string())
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
                    let _ = tipiti_platform::privileges::send_signal(pid, signal);
                }
            };
            use tipiti_platform::privileges::Signal;
            let mut is_stopping = false;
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
                        Some(_) => check_owner(plan.port, owner).and_then(|()| firewall.apply(plan)),
                    };
                    Some(Event::Redirect(result.err()))
                }
                Request::StopRedirect => {
                    self.firewall.as_mut()?.clear();
                    None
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
}
