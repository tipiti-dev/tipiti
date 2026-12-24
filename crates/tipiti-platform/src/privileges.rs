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

/// Creates a directory that belongs to `user` alone. Existing content changes
/// hands only when the directory still belongs to someone else, that is,
/// before `user` could ever have planted links in it.
#[cfg(unix)]
pub fn give_directory(path: &Path, user: User) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, lchown};
    // Only the directory itself is private. With a private parent of root, such
    // as a new /var/lib, the user could not reach it.
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(path)?;
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_dir() {
        return Err(io::Error::other(format!("{} is not a directory", path.display())));
    }
    if metadata.uid() == user.uid {
        return Ok(());
    }
    fn give_content(path: &Path, user: User) -> io::Result<()> {
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                give_content(&entry.path(), user)?;
            }
            lchown(entry.path(), Some(user.uid), Some(user.gid))?;
        }
        Ok(())
    }
    give_content(path, user)?;
    lchown(path, Some(user.uid), Some(user.gid))
}

/// Lets `user` replace a configuration file. The directory changes hands only
/// when it is Tipiti's own, never `/etc` or a home directory.
#[cfg(unix)]
pub fn give_config(file: &Path, user: User) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, fchown, lchown};
    let Some(directory) = file.parent().filter(|d| !d.as_os_str().is_empty()) else { return Ok(()) };
    let is_new = !directory.exists();
    std::fs::create_dir_all(directory)?;
    if is_new || directory.file_name().is_some_and(|n| n == "tipiti") {
        lchown(directory, Some(user.uid), Some(user.gid))?;
    }
    // The user may control the directory by now. Working on the open file, and
    // refusing other names of it, keeps a link from handing over another file.
    let open =
        std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(file);
    let Ok(open) = open else { return Ok(()) };
    let metadata = open.metadata()?;
    if metadata.is_file() && metadata.nlink() == 1 && metadata.uid() != user.uid {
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
        let root = std::env::temp_dir().join(format!("tipiti-parents-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let own = std::fs::metadata(&root).unwrap();
        // As /var/lib/tipiti on OpenWrt, where /var is empty after each start.
        let path = root.join("lib/tipiti");
        give_directory(&path, User { uid: own.uid(), gid: own.gid() }).unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().mode() & 0o777;
        assert_eq!(mode(&path), 0o700);
        assert_eq!(mode(&root.join("lib")) & 0o111, 0o111, "other users can pass through the parent");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn finds_accounts() {
        let passwd = "root:x:0:0:root:/root:/bin/sh\ntipiti-proxy:x:99:98::/:/bin/false\ntipiti:x:101:102::/:/bin/false\nbad:x:a:b\n";
        assert_eq!(find(passwd, "tipiti"), Some(User { uid: 101, gid: 102 }));
        assert_eq!(find(passwd, "tipiti-proxy"), Some(User { uid: 99, gid: 98 }));
        assert_eq!(find(passwd, "bad"), None);
        assert_eq!(find(passwd, "nobody"), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn directories_change_hands_once() {
        use std::os::unix::fs::{MetadataExt, symlink};
        if !is_root() {
            return;
        }
        let base = std::env::temp_dir().join(format!("tipiti-privileges-{}", std::process::id()));
        let (data, outside) = (base.join("data"), base.join("outside"));
        std::fs::create_dir_all(data.join("lists")).unwrap();
        std::fs::write(&outside, "x").unwrap();
        symlink(&outside, data.join("link")).unwrap();
        let user = User { uid: 12345, gid: 12346 };
        give_directory(&data, user).unwrap();
        let owner = |path: &Path| std::fs::metadata(path).unwrap().uid();
        assert_eq!((owner(&data), owner(&data.join("lists"))), (12345, 12345));
        assert_eq!(owner(&outside), 0, "links are not followed");
        std::fs::write(data.join("late"), "x").unwrap();
        give_directory(&data, user).unwrap();
        assert_eq!(owner(&data.join("late")), 0, "content of the user's own directory is left alone");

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
