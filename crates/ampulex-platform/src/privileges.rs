//! Running as an ordinary user after starting as root.

#[cfg(unix)]
use std::{io, path::Path};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct User {
    pub uid: u32,
    pub gid: u32,
}

/// Finds a user in the text of `/etc/passwd`.
fn find(passwd: &str, name: &str) -> Option<User> {
    let mut fields =
        passwd.lines().map(|l| l.split(':')).find_map(|mut f| (f.next() == Some(name)).then_some(f))?;
    let uid = fields.nth(1)?.parse().ok()?;
    Some(User { uid, gid: fields.next()?.parse().ok()? })
}

/// Looks up a local account. System services have no use for remote directories.
pub fn user(name: &str) -> Option<User> {
    find(&std::fs::read_to_string("/etc/passwd").ok()?, name).filter(|u| u.uid != 0)
}

pub fn is_root() -> bool {
    #[cfg(unix)]
    // SAFETY: geteuid has no preconditions.
    return unsafe { libc::geteuid() } == 0;
    #[cfg(not(unix))]
    false
}

/// Creates missing directories that every user can pass through, whatever the
/// umask is. That of the systemd unit would make them private to root.
#[cfg(target_os = "linux")]
fn create_passable(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if path.as_os_str().is_empty() || path.is_dir() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        create_passable(parent)?;
    }
    match std::fs::create_dir(path) {
        // Through the open directory, because `path` can lead elsewhere by now.
        Ok(()) => open_directory(path)?.set_permissions(std::fs::Permissions::from_mode(0o755)),
        Err(_) if path.is_dir() => Ok(()),
        Err(error) => Err(error),
    }
}

/// Opens a directory, but no link to one.
#[cfg(target_os = "linux")]
fn open_directory(path: &Path) -> io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let flags = libc::O_NOFOLLOW | libc::O_DIRECTORY;
    // With a slash at the end, the kernel follows a link in spite of the flag.
    let path: std::path::PathBuf = path.components().collect();
    std::fs::OpenOptions::new().read(true).custom_flags(flags).open(path)
}

/// The content of an open directory. The paths stay in it, whatever happens to
/// the path that led to it.
#[cfg(target_os = "linux")]
fn entries(directory: &std::fs::File) -> io::Result<std::fs::ReadDir> {
    use std::os::fd::AsRawFd;
    let held = format!("/proc/self/fd/{}", directory.as_raw_fd());
    std::fs::read_dir(&held).map_err(|e| io::Error::new(e.kind(), format!("cannot list {held}: {e}")))
}

/// Whether an open file is the one at `path` and has no other name. A second
/// name may have led to a file from elsewhere and be gone by now. One look
/// after opening that finds this file with one name, here, rules that out.
#[cfg(target_os = "linux")]
fn is_only_at(opened: &std::fs::Metadata, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path).is_ok_and(|named| {
        named.is_file() && named.nlink() == 1 && (named.dev(), named.ino()) == (opened.dev(), opened.ino())
    })
}

/// Creates a directory that belongs to `user` alone. All its content changes
/// hands only when the directory still belongs to someone else, that is,
/// before `user` could ever have planted links in it. Later only the files
/// directly in it that still belong to root do.
#[cfg(target_os = "linux")]
pub fn give_directory(path: &Path, user: User) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    // Only the directory itself is private. With a private parent of root, such
    // as a new /var/lib, the user could not reach it.
    if let Some(parent) = path.parent() {
        create_passable(parent)?;
    }
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(path)?;
    let directory = open_directory(path)
        .map_err(|e| io::Error::new(e.kind(), format!("{} is not a directory: {e}", path.display())))?;
    hand_over(&directory, path, user)
}

/// Hands an open directory over. On OpenWrt its parent belongs to `user`, who
/// can put something else at `path` at any time, so that is only for messages.
#[cfg(target_os = "linux")]
fn hand_over(directory: &std::fs::File, path: &Path, user: User) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, fchown, lchown};
    fn give_content(directory: &std::fs::File, user: User) -> io::Result<()> {
        for entry in entries(directory)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                give_content(&open_directory(&entry.path())?, user)?;
            }
            lchown(entry.path(), Some(user.uid), Some(user.gid))?;
        }
        Ok(())
    }
    if directory.metadata()?.uid() == user.uid {
        return give_restored_files(directory, path, user);
    }
    give_content(directory, user)?;
    fchown(directory, Some(user.uid), Some(user.gid))
}

/// Hands the files directly in `user`'s directory that belong to root to
/// `user`: root copied them there, from a backup for example.
///
/// `user` can change the directory while this runs, so everything goes through
/// open files, and only a file whose one name is in this directory changes
/// hands. Links, other names of a file and subdirectories stay as they are.
#[cfg(target_os = "linux")]
fn give_restored_files(directory: &std::fs::File, shown: &Path, user: User) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, fchown};
    let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY;
    for entry in entries(directory)? {
        let path = entry?.path();
        // Fails for a link, a socket or a name that is gone by now.
        let opened = std::fs::OpenOptions::new().read(true).custom_flags(flags).open(&path);
        let Ok(file) = opened else { continue };
        let opened = file.metadata()?;
        if opened.uid() == 0 && is_only_at(&opened, &path) {
            fchown(&file, Some(user.uid), Some(user.gid)).map_err(|e| {
                let name = shown.join(path.file_name().unwrap_or_default());
                io::Error::new(e.kind(), format!("cannot hand over {}: {e}", name.display()))
            })?;
        }
    }
    Ok(())
}

/// Lets `user` replace a configuration file. The directory changes hands only
/// when it is Ampulex's own, never `/etc` or a home directory.
#[cfg(target_os = "linux")]
pub fn give_config(file: &Path, user: User) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, fchown, lchown};
    let Some(directory) = file.parent().filter(|d| !d.as_os_str().is_empty()) else { return Ok(()) };
    let is_new = !directory.exists();
    if let Some(parent) = directory.parent() {
        create_passable(parent)?;
    }
    std::fs::create_dir_all(directory)?;
    if is_new || directory.file_name().is_some_and(|n| n == "ampulex") {
        lchown(directory, Some(user.uid), Some(user.gid))?;
    }
    // The user may control the directory by now. Working on the open file, and
    // refusing other names of it, keeps a link from handing over another file.
    let open =
        std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(file);
    let Ok(open) = open else { return Ok(()) };
    let metadata = open.metadata()?;
    if metadata.uid() != user.uid && is_only_at(&metadata, file) {
        fchown(&open, Some(user.uid), Some(user.gid))?;
    }
    Ok(())
}

/// How to start this program again. On Linux this is a link to the running
/// file itself, so it works after an upgrade replaced the file, and for users
/// who cannot enter the directory it is in.
pub fn own_program() -> std::io::Result<std::path::PathBuf> {
    if cfg!(target_os = "linux") { Ok("/proc/self/exe".into()) } else { std::env::current_exe() }
}

/// Sets the name that `ps` and `top` show for this process.
pub fn name_process(name: &std::ffi::CStr) {
    #[cfg(target_os = "linux")]
    // SAFETY: the name is a valid C string; the kernel cuts it to 15 bytes.
    unsafe {
        libc::prctl(libc::PR_SET_NAME, name.as_ptr(), 0, 0, 0);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = name;
}

/// Gives up root for good. With `bind_low_ports`, ports below 1024 stay
/// available, also after `exec`. Only makes system calls, so it may run
/// between `fork` and `exec`; in place, call it before starting threads.
#[cfg(target_os = "linux")]
pub fn become_user(user: User, bind_low_ports: bool) -> io::Result<()> {
    const CAP_NET_BIND_SERVICE: u32 = 10;
    const CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    fn check(result: libc::c_long) -> io::Result<()> {
        if result < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }
    let kept = if bind_low_ports { 1 << CAP_NET_BIND_SERVICE } else { 0 };
    let header = Header { version: CAPABILITY_VERSION_3, pid: 0 };
    let data = [
        Data { effective: kept, permitted: kept, inheritable: kept },
        Data { effective: 0, permitted: 0, inheritable: 0 },
    ];
    // SAFETY: plain system calls; the capability structures match the kernel's
    // version 3 layout and outlive the call.
    unsafe {
        check(libc::setgroups(0, std::ptr::null()).into())?;
        check(libc::setresgid(user.gid, user.gid, user.gid).into())?;
        check(libc::prctl(libc::PR_SET_KEEPCAPS, 1, 0, 0, 0).into())?;
        check(libc::setresuid(user.uid, user.uid, user.uid).into())?;
        check(libc::syscall(libc::SYS_capset, &raw const header, data.as_ptr()))?;
        if bind_low_ports {
            check(
                libc::prctl(
                    libc::PR_CAP_AMBIENT,
                    libc::PR_CAP_AMBIENT_RAISE,
                    libc::c_ulong::from(CAP_NET_BIND_SERVICE),
                    0,
                    0,
                )
                .into(),
            )?;
        }
        check(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0).into())
    }
}

/// Takes the rights that `user` has on files until the result is dropped, and
/// then goes on as root. What is created belongs to `user`, and a link that
/// `user` planted leads nowhere that `user` could not go. For commands with a
/// single thread: the whole process changes meanwhile.
#[cfg(target_os = "linux")]
pub fn act_as(user: User) -> io::Result<ActingAs> {
    // SAFETY: with a length of 0, the call only counts. Then the list has room
    // for that many.
    let root = unsafe {
        let count = libc::getgroups(0, std::ptr::null_mut());
        check(count)?;
        let mut groups = vec![0; count as usize];
        check(libc::getgroups(count, groups.as_mut_ptr()))?;
        ActingAs { group: libc::getegid(), groups }
    };
    // SAFETY: plain system calls. The user comes last, as only root may change
    // the groups.
    unsafe {
        check(libc::setgroups(0, std::ptr::null()))?;
        check(libc::setegid(user.gid))?;
        check(libc::seteuid(user.uid))?;
    }
    Ok(root)
}

#[cfg(target_os = "linux")]
fn check(result: libc::c_int) -> io::Result<()> {
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// What root had before [`act_as`].
#[cfg(target_os = "linux")]
pub struct ActingAs {
    group: libc::gid_t,
    groups: Vec<libc::gid_t>,
}

#[cfg(target_os = "linux")]
impl Drop for ActingAs {
    fn drop(&mut self) {
        // SAFETY: plain system calls, and the list has the given length.
        let back = unsafe {
            check(libc::seteuid(0))
                .and_then(|()| check(libc::setegid(self.group)))
                .and_then(|()| check(libc::setgroups(self.groups.len() as _, self.groups.as_ptr())))
        };
        if let Err(error) = back {
            eprintln!("ampulexd: cannot go on as root: {error}");
            std::process::abort();
        }
    }
}

/// Asks the kernel to kill this process when its parent dies. The parent
/// thread counts, so the parent must start children from its main thread.
#[cfg(target_os = "linux")]
pub fn die_with_parent() -> io::Result<()> {
    // SAFETY: a plain system call.
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Signals the supervisor sends to its children.
#[cfg(unix)]
#[derive(Clone, Copy, Debug)]
pub enum Signal {
    Terminate,
    Reload,
}

/// Ignores requests to reload, also in programs started from here, until a
/// handler is installed. Otherwise one that comes early ends the process.
#[cfg(unix)]
pub fn ignore_reload_signal() {
    // SAFETY: ignoring is a valid disposition for this signal.
    unsafe { libc::signal(libc::SIGHUP, libc::SIG_IGN) };
}

#[cfg(unix)]
pub fn send_signal(pid: i32, signal: Signal) -> io::Result<()> {
    let signal = match signal {
        Signal::Terminate => libc::SIGTERM,
        Signal::Reload => libc::SIGHUP,
    };
    // SAFETY: a plain system call.
    if unsafe { libc::kill(pid, signal) } < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn missing_parents_of_a_directory_stay_open_to_its_user() {
        use std::os::unix::fs::MetadataExt;
        // The umask counts for the whole process, so another one runs this
        // test, with the strict one of the systemd unit.
        if std::env::var_os("AMPULEX_TEST_UMASK").is_none() {
            let name = "privileges::tests::missing_parents_of_a_directory_stay_open_to_its_user";
            let output = std::process::Command::new("sh")
                .args(["-c", "umask 077; exec \"$0\" --exact \"$1\""])
                .arg(std::env::current_exe().unwrap())
                .arg(name)
                .env("AMPULEX_TEST_UMASK", "077")
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&output.stdout);
            assert!(output.status.success() && text.contains("1 passed"), "with umask 077: {text}");
            return;
        }
        let root = std::env::temp_dir().join(format!("ampulex-parents-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let own = std::fs::metadata(&root).unwrap();
        // As /var/lib/ampulex on OpenWrt, where /var is empty after each start.
        let path = root.join("lib/ampulex");
        give_directory(&path, User { uid: own.uid(), gid: own.gid() }).unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().mode() & 0o777;
        assert_eq!(mode(&path), 0o700);
        assert_eq!(mode(&root.join("lib")), 0o755, "other users can pass through the parent");
        // As with `--config` in a place that does not exist yet.
        give_config(&root.join("etc/net/own/app.toml"), User { uid: own.uid(), gid: own.gid() }).unwrap();
        for parent in ["etc", "etc/net"] {
            assert_eq!(mode(&root.join(parent)), 0o755, "{parent}");
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn finds_accounts() {
        let passwd = "root:x:0:0:root:/root:/bin/sh\nampulex-proxy:x:99:98::/:/bin/false\nampulex:x:101:102::/:/bin/false\nbad:x:a:b\n";
        assert_eq!(find(passwd, "ampulex"), Some(User { uid: 101, gid: 102 }));
        assert_eq!(find(passwd, "ampulex-proxy"), Some(User { uid: 99, gid: 98 }));
        assert_eq!(find(passwd, "bad"), None);
        assert_eq!(find(passwd, "nobody"), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_program_started_from_here_survives_an_early_reload() {
        ignore_reload_signal();
        let script = "kill -HUP $$; echo alive";
        let output = std::process::Command::new("sh").args(["-c", script]).output().unwrap();
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "alive\n",
            "a shell that got SIGHUP: {} | expected: it goes on",
            output.status
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn files_that_root_copied_back_are_handed_over() {
        use std::os::unix::fs::{MetadataExt, chown, symlink};
        if !is_root() {
            return;
        }
        let base = std::env::temp_dir().join(format!("ampulex-restored-{}", std::process::id()));
        let (data, outside) = (base.join("data"), base.join("outside"));
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let user = User { uid: 12345, gid: 12346 };
        give_directory(&data, user).unwrap();
        for name in ["auth.json", "other"] {
            std::fs::write(data.join(name), "x").unwrap();
        }
        chown(data.join("other"), Some(777), Some(777)).unwrap();
        for name in ["secret", "shared", "inside"] {
            std::fs::write(outside.join(name), "x").unwrap();
        }
        symlink(outside.join("secret"), data.join("link")).unwrap();
        symlink(&outside, data.join("directory-link")).unwrap();
        std::fs::hard_link(outside.join("shared"), data.join("second-name")).unwrap();
        std::fs::create_dir(data.join("below")).unwrap();
        std::fs::write(data.join("below/file"), "x").unwrap();
        // Opening it must neither wait for a writer nor hand it over.
        let pipe = data.join("pipe");
        assert!(std::process::Command::new("mkfifo").arg(&pipe).status().unwrap().success());

        give_directory(&data, user).unwrap();

        let owner = |path: &Path| {
            let metadata = std::fs::symlink_metadata(path).unwrap();
            (metadata.uid(), metadata.gid())
        };
        assert_eq!(owner(&data.join("auth.json")), (12345, 12346), "a file of root in the directory");
        assert_eq!(owner(&data.join("other")), (777, 777), "a file of another user");
        for name in ["secret", "shared", "inside"] {
            assert_eq!(owner(&outside.join(name)), (0, 0), "{name} outside the directory");
        }
        assert_eq!(owner(&outside), (0, 0), "the directory that a link leads to");
        for name in ["link", "directory-link", "below", "below/file", "pipe"] {
            assert_eq!(owner(&data.join(name)), (0, 0), "{name}");
        }
        std::fs::remove_dir_all(base).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_file_counts_as_ours_only_under_its_one_name() {
        let base = std::env::temp_dir().join(format!("ampulex-names-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        let (secret, name) = (base.join("secret"), base.join("app.toml"));
        std::fs::write(&secret, "x").unwrap();
        std::fs::hard_link(&secret, &name).unwrap();
        let opened = std::fs::File::open(&name).unwrap();
        let is_ours = || is_only_at(&opened.metadata().unwrap(), &name);
        assert!(!is_ours(), "with two names");
        // Now the open file has one name again, but another one.
        std::fs::remove_file(&name).unwrap();
        assert!(!is_ours(), "after the name was removed");
        std::fs::write(&name, "x").unwrap();
        assert!(!is_ours(), "with another file at the name");
        std::fs::rename(&secret, &name).unwrap();
        assert!(is_ours(), "with its only name here");
        std::fs::remove_dir_all(base).unwrap();
    }

    /// CI runs this one alone, because the whole process changes its user.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root and a process of its own"]
    fn work_as_a_user_has_the_rights_of_that_user_only() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
        let base = std::env::temp_dir().join(format!("ampulex-as-user-{}", std::process::id()));
        let data = base.join("data");
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        let user = User { uid: 12345, gid: 12346 };
        give_directory(&data, user).unwrap();
        std::fs::write(base.join("secret"), "x").unwrap();
        // For root and its group only.
        std::fs::set_permissions(base.join("secret"), std::fs::Permissions::from_mode(0o640)).unwrap();
        symlink(base.join("secret"), data.join("planted")).unwrap();
        let acting = act_as(user).unwrap();
        std::fs::write(data.join("own"), "x").unwrap();
        let read = std::fs::read(data.join("planted"));
        drop(acting);
        assert_eq!(read.unwrap_err().kind(), io::ErrorKind::PermissionDenied, "a secret of root");
        let own = std::fs::metadata(data.join("own")).unwrap();
        assert_eq!((own.uid(), own.gid()), (12345, 12346), "what was created");
        std::fs::read(data.join("planted")).expect("root again");
        std::fs::remove_dir_all(base).unwrap();
    }

    /// On OpenWrt the parent, `/etc/ampulex`, belongs to the user.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_directory_that_is_swapped_for_a_link_meanwhile_is_no_way_out() {
        use std::os::unix::fs::{MetadataExt, symlink};
        if !is_root() {
            return;
        }
        let base = std::env::temp_dir().join(format!("ampulex-swapped-{}", std::process::id()));
        let (data, moved, outside) = (base.join("data"), base.join("moved"), base.join("outside"));
        std::fs::create_dir_all(data.join("lists")).unwrap();
        std::fs::create_dir_all(outside.join("lists")).unwrap();
        for file in ["shadow", "lists/file"] {
            std::fs::write(outside.join(file), "x").unwrap();
        }
        std::fs::write(data.join("lists/file"), "x").unwrap();
        let user = User { uid: 12345, gid: 12346 };
        let owner = |path: &Path| std::fs::symlink_metadata(path).unwrap().uid();

        let opened = open_directory(&data).unwrap();
        std::fs::rename(&data, &moved).unwrap();
        symlink(&outside, &data).unwrap();
        hand_over(&opened, &data, user).unwrap();

        for file in ["", "shadow", "lists", "lists/file"] {
            assert_eq!(owner(&outside.join(file)), 0, "the owner of outside/{file} | expected: still root");
        }
        for file in ["", "lists", "lists/file"] {
            assert_eq!(owner(&moved.join(file)), 12345, "the owner of the opened directory/{file}");
        }
        for link in [data.clone(), base.join("data/"), base.join("data/.")] {
            let error = give_directory(&link, user).unwrap_err().to_string();
            assert!(error.contains("is not a directory"), "{link:?}: {error} | expected: a link is refused");
            assert_eq!(owner(&outside), 0, "the owner of outside after {link:?}");
        }
        std::fs::remove_dir_all(base).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn directories_change_hands_once() {
        use std::os::unix::fs::{MetadataExt, symlink};
        if !is_root() {
            return;
        }
        let base = std::env::temp_dir().join(format!("ampulex-privileges-{}", std::process::id()));
        let (data, outside) = (base.join("data"), base.join("outside"));
        std::fs::create_dir_all(data.join("lists")).unwrap();
        std::fs::write(&outside, "x").unwrap();
        symlink(&outside, data.join("link")).unwrap();
        let user = User { uid: 12345, gid: 12346 };
        give_directory(&data, user).unwrap();
        let owner = |path: &Path| std::fs::metadata(path).unwrap().uid();
        assert_eq!((owner(&data), owner(&data.join("lists"))), (12345, 12345));
        assert_eq!(owner(&outside), 0, "links are not followed");

        let config = base.join("shared/app.toml");
        std::fs::create_dir_all(base.join("shared")).unwrap();
        std::fs::write(&config, "").unwrap();
        give_config(&config, user).unwrap();
        assert_eq!((owner(&config), owner(&base.join("shared"))), (12345, 0));
        let linked = base.join("shared/linked.toml");
        std::fs::hard_link(&outside, &linked).unwrap();
        give_config(&linked, user).unwrap();
        assert_eq!(owner(&outside), 0, "a file with another name is left alone");
        std::fs::remove_dir_all(base).unwrap();
    }
}
