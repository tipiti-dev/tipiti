//! File writes that survive crashes and keep secrets private.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Seek, Write},
    path::{Path, PathBuf},
};

fn replace(path: &Path, bytes: &[u8], private: bool) -> io::Result<()> {
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(".tmp");
    let temporary = path.with_file_name(name);
    // A leftover could carry wider permissions than wanted.
    let _ = fs::remove_file(&temporary);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    // Who may read a public file is up to whoever set up the one in place.
    #[cfg(unix)]
    let kept = {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let found = fs::metadata(path).ok().filter(|_| !private);
        let kept = found.map(|file| fs::Permissions::from_mode(file.permissions().mode() & 0o777));
        let fresh = if private { 0o600 } else { 0o644 };
        options.mode(kept.as_ref().map_or(fresh, PermissionsExt::mode));
        kept
    };
    #[cfg(not(unix))]
    let _ = private;
    let result = options.open(&temporary).and_then(|mut file| {
        // The mode at creation loses the bits of the umask.
        #[cfg(unix)]
        if let Some(permissions) = kept {
            file.set_permissions(permissions)?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)
    });
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

/// Where the symbolic links at `path` lead, also to a file that is not there.
fn link_target(path: &Path) -> PathBuf {
    let mut path = path.to_owned();
    // The system gives up after some links too, so a circle ends.
    for _ in 0..40 {
        let Ok(target) = fs::read_link(&path) else { break };
        path = path.parent().unwrap_or(Path::new("")).join(target);
    }
    path
}

/// A file whose content can be replaced where it is.
trait InPlace: Write + Seek {
    /// Cuts the file off and waits until the disk has it.
    fn finish(&mut self, length: u64) -> io::Result<()>;
}

impl InPlace for File {
    fn finish(&mut self, length: u64) -> io::Result<()> {
        self.set_len(length)?;
        self.sync_all()
    }
}

/// Writes `new` over `old`, and puts `old` back if that fails.
fn overwrite(file: &mut impl InPlace, old: &[u8], new: &[u8]) -> io::Result<()> {
    fn put(file: &mut impl InPlace, bytes: &[u8]) -> io::Result<()> {
        file.rewind()?;
        file.write_all(bytes)?;
        file.finish(bytes.len() as u64)
    }
    // Nothing is cut off before the new content is there, so the old one still
    // has its room on a full disk.
    put(file, new).inspect_err(|_| {
        let _ = put(file, old);
    })
}

/// Writes into the existing file after its replacement was `refused`, if the
/// error says that only replacing is impossible, as for a single file mounted
/// into a container. Others, such as a full disk, could leave half a file.
fn write_in_place(path: &Path, bytes: &[u8], refused: io::Error) -> io::Result<()> {
    use io::ErrorKind::{CrossesDevices, PermissionDenied, ReadOnlyFilesystem, ResourceBusy};
    if !matches!(refused.kind(), ResourceBusy | PermissionDenied | ReadOnlyFilesystem | CrossesDevices) {
        return Err(refused);
    }
    // Without the old content, a failed write could not be undone.
    let Ok(old) = fs::read(path) else { return Err(refused) };
    let Ok(mut file) = OpenOptions::new().write(true).open(path) else { return Err(refused) };
    overwrite(&mut file, &old, bytes)
}

/// Replaces a file atomically; a symbolic link to it stays one, and on Unix
/// the file keeps its mode. A file that cannot be replaced is written where it
/// is. An error from behind a link names where it leads.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let target = link_target(path);
    let written = replace(&target, bytes, false);
    let written = written.or_else(|refused| write_in_place(&target, bytes, refused));
    written.map_err(|error| {
        if target == path {
            return error;
        }
        let context = format!("{} links to {}: {error}", path.display(), target.display());
        io::Error::new(error.kind(), context)
    })
}

/// Replaces a file atomically; on Unix only the owner may read it. On Windows
/// it inherits the access list of [`create_private_directory`].
pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    replace(path, bytes, true)
}

/// Creates a file that only this account may read, wherever it is. On Windows,
/// administrators and the system may too.
pub fn create_private_file(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    return crate::access::create_private_file(path);
    #[cfg(not(windows))]
    {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options.open(path)
    }
}

/// Whether files at a path take memory instead of space on a disk.
pub fn is_in_memory(path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;
        const RAMFS_MAGIC: u32 = 0x8584_58f6;
        let Ok(path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else { return false };
        // SAFETY: the structure consists of integers, for which zero is valid.
        let mut found: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: the path ends with a zero byte, and the kernel writes one structure.
        let result = unsafe { libc::statfs(path.as_ptr(), &raw mut found) };
        // The type of the field depends on the C library and the processor.
        result == 0 && [libc::TMPFS_MAGIC as u32, RAMFS_MAGIC].contains(&(found.f_type as u32))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        false
    }
}

/// Gives back the space of the first bytes of a file, which then read as zeros.
/// Does nothing where the system cannot do that.
pub fn release_start(file: &File, bytes: u64) {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let Ok(length) = libc::off64_t::try_from(bytes) else { return };
        let mode = libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE;
        // SAFETY: the call has no preconditions, and a refusal changes nothing.
        unsafe { libc::fallocate64(file.as_raw_fd(), mode, 0, length) };
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (file, bytes);
}

/// Creates a directory that only its owner may enter, or closes an existing one
/// to others. On Windows, administrators and the system keep their access.
pub fn create_private_directory(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(windows)]
    crate::access::make_private(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Sends the messages of this process, and of those that it starts from now on,
/// to a new file. The file of the previous start stays as `.old`.
#[cfg(windows)]
pub fn print_to(path: &Path) -> io::Result<()> {
    use std::os::windows::io::IntoRawHandle;
    use windows_sys::Win32::System::Console::{STD_ERROR_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle};
    match fs::rename(path, path.with_extension("old")) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    // Appending keeps the lines of several processes apart.
    let file = File::options().create(true).append(true).open(path)?;
    // Never closed, because it is in use until the process ends.
    let handle = file.into_raw_handle();
    for stream in [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: the handle is open and stays so.
        if unsafe { SetStdHandle(stream, handle) } == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_os = "linux")]
    fn a_ram_disk_is_recognized() {
        assert!(is_in_memory(Path::new("/dev/shm")), "/dev/shm is a RAM disk");
        assert!(!is_in_memory(Path::new("/proc")), "/proc is none");
        assert!(!is_in_memory(Path::new("/does/not/exist")));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn the_start_of_a_file_can_be_released() {
        use std::os::unix::fs::MetadataExt;
        let path = Path::new("/dev/shm").join(format!("ampulex-release-{}", std::process::id()));
        fs::write(&path, vec![7; 1 << 20]).unwrap();
        let file = OpenOptions::new().read(true).write(true).open(&path).unwrap();
        fs::remove_file(&path).unwrap();
        release_start(&file, 3 << 18);
        let left = file.metadata().unwrap();
        assert_eq!((left.len(), left.blocks() * 512), (1 << 20, 1 << 18), "size and space in memory");
    }

    /// A new directory for one test.
    fn scratch(name: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!("ampulex-files-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        directory
    }

    #[test]
    fn only_a_refused_replacement_leads_to_writing_in_place() {
        use io::ErrorKind::*;
        let directory = scratch("refused");
        let path = directory.join("ampulex.toml");
        for (kind, is_written) in [
            (ResourceBusy, true),
            (PermissionDenied, true),
            (ReadOnlyFilesystem, true),
            (CrossesDevices, true),
            (StorageFull, false),
            (QuotaExceeded, false),
            (Other, false),
        ] {
            fs::write(&path, "the old and longer content").unwrap();
            let result = write_in_place(&path, b"new", kind.into());
            let expected = if is_written { "new" } else { "the old and longer content" };
            assert_eq!(fs::read_to_string(&path).unwrap(), expected, "content after {kind:?}");
            assert_eq!(result.map_err(|e| e.kind()).err(), (!is_written).then_some(kind), "{kind:?}");
        }
        fs::remove_file(&path).unwrap();
        let result = write_in_place(&path, b"new", PermissionDenied.into());
        assert!(result.is_err() && !path.exists(), "a missing file after a refusal: {result:?}");
        fs::remove_dir_all(directory).unwrap();
    }

    /// A file on a disk with room for `room` bytes.
    struct FullDisk {
        content: io::Cursor<Vec<u8>>,
        room: usize,
    }

    impl Write for FullDisk {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let free = self.room.saturating_sub(self.content.position() as usize);
            if free == 0 && !bytes.is_empty() {
                return Err(io::ErrorKind::StorageFull.into());
            }
            self.content.write(&bytes[..free.min(bytes.len())])
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Seek for FullDisk {
        fn seek(&mut self, position: io::SeekFrom) -> io::Result<u64> {
            self.content.seek(position)
        }
    }

    impl InPlace for FullDisk {
        fn finish(&mut self, length: u64) -> io::Result<()> {
            self.content.get_mut().truncate(length as usize);
            Ok(())
        }
    }

    #[test]
    fn a_failed_write_in_place_puts_the_old_content_back() {
        for (new, room) in [("a much longer content", 12), ("short", 12), ("longer than it", 20)] {
            let old = b"old content.";
            let mut file = FullDisk { content: io::Cursor::new(old.to_vec()), room };
            let result = overwrite(&mut file, old, new.as_bytes());
            let fits = new.len() <= room;
            assert_eq!(result.is_ok(), fits, "{new:?} with room for {room} bytes: {result:?}");
            let expected = if fits { new.as_bytes() } else { old };
            assert_eq!(file.content.into_inner(), expected, "content, room for {room} bytes");
        }
    }

    #[test]
    #[cfg(unix)]
    fn a_symbolic_link_stays_one() {
        let directory = scratch("link");
        fs::create_dir(directory.join("real")).unwrap();
        let link = directory.join("ampulex.toml");
        std::os::unix::fs::symlink("real/config", &link).unwrap();
        for content in ["created through the link", "replaced"] {
            write_atomic(&link, content.as_bytes()).unwrap();
            assert!(fs::symlink_metadata(&link).unwrap().is_symlink(), "the link is a file now");
            assert_eq!(fs::read_to_string(directory.join("real/config")).unwrap(), content);
        }
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn an_error_behind_a_link_names_where_it_leads() {
        let directory = scratch("link-error");
        let (link, target) = (directory.join("ampulex.toml"), directory.join("missing/config"));
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let error = write_atomic(&link, b"new").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        let expected = format!("{} links to {}: ", link.display(), target.display());
        assert!(error.to_string().starts_with(&expected), "{error} | expected to start with: {expected}");
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn a_replaced_file_keeps_its_mode() {
        use std::os::unix::fs::PermissionsExt;
        let directory = scratch("mode");
        let path = directory.join("ampulex.toml");
        let mode = || fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        // The last has bits that the usual umask takes from new files.
        for wanted in [0o600, 0o640, 0o664] {
            fs::write(&path, "old").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(wanted)).unwrap();
            write_atomic(&path, b"new").unwrap();
            assert_eq!(mode(), wanted, "mode {:o} | expected: {wanted:o}", mode());
            fs::remove_file(&path).unwrap();
        }
        write_atomic(&path, b"new").unwrap();
        assert_eq!(mode() & !0o644, 0, "mode of a new file: {:o} | expected: at most 644", mode());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn replaces_content_and_leaves_nothing_behind() {
        let directory = std::env::temp_dir().join(format!("ampulex-files-{}", std::process::id()));
        create_private_directory(&directory).unwrap();
        let path = directory.join("secret.json");
        write_private(&path, b"one").unwrap();
        write_private(&path, b"two").unwrap();
        write_atomic(&path, b"three").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"three");
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            write_private(&path, b"four").unwrap();
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    #[cfg(windows)]
    fn other_users_of_windows_cannot_read_private_files() {
        // The language of the system does not change these.
        const EVERYONE: &str = "*S-1-1-0";
        let icacls = |path: &Path, arguments: &[&str]| {
            let output = std::process::Command::new("icacls").arg(path).args(arguments).output().unwrap();
            assert!(output.status.success(), "icacls {path:?} {arguments:?}: {output:?}");
        };
        let directory = std::env::temp_dir().join(format!("ampulex-private-{}", std::process::id()));
        let (old, new) = (directory.join("proxy").join("old-key.pem"), directory.join("new-key.pem"));
        // An installation from before, below a directory that everybody can read.
        fs::create_dir_all(old.parent().unwrap()).unwrap();
        icacls(&directory, &["/grant", &format!("{EVERYONE}:(OI)(CI)(RX)")]);
        fs::write(&old, "secret").unwrap();
        assert!(crate::access::sddl(&old).unwrap().contains(";;;WD)"), "everyone can read it at first");

        create_private_directory(&directory).unwrap();
        write_private(&new, b"secret").unwrap();
        for path in [&directory, &old, &new] {
            let list = crate::access::sddl(path).unwrap();
            let entries: Vec<_> = list.split('(').skip(1).collect();
            assert_eq!(entries.len(), 3, "{path:?}: {list} | expected: system, administrators and owner");
            for other in ["WD", "BU", "AU", "IU"] {
                assert!(!list.contains(&format!(";;;{other})")), "{path:?}: {list} | expected: no {other}");
            }
            assert!(path.is_dir() || fs::read(path).unwrap() == b"secret", "the owner can read {path:?}");
        }
        fs::remove_dir_all(directory).unwrap();
    }

    /// Such as a backup that somebody writes to the root of a drive.
    #[test]
    fn a_private_file_is_one_in_a_directory_of_everybody_too() {
        let directory = scratch("private-file");
        #[cfg(windows)]
        {
            let icacls = std::process::Command::new("icacls")
                .arg(&directory)
                .args(["/grant", "*S-1-1-0:(OI)(CI)(RX)"])
                .output()
                .unwrap();
            assert!(icacls.status.success(), "{icacls:?}");
        }
        let path = directory.join("ampulex.backup");
        create_private_file(&path).unwrap().write_all(b"secret").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"secret", "the owner can read it");
        #[cfg(windows)]
        {
            let list = crate::access::sddl(&path).unwrap();
            assert!(!list.contains(";;;WD)"), "{list} | expected: nothing for everyone");
            assert_eq!(list.matches('(').count(), 3, "{list} | expected: system, administrators and owner");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let again = create_private_file(&path).unwrap_err();
        assert_eq!(again.kind(), io::ErrorKind::AlreadyExists, "a file that is there stays as it is");
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    #[cfg(windows)]
    fn a_directory_behind_a_link_becomes_private() {
        let directory = std::env::temp_dir().join(format!("ampulex-link-{}", std::process::id()));
        let (target, link) = (directory.join("target"), directory.join("link"));
        fs::create_dir_all(&target).unwrap();
        let output =
            std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(&link).arg(&target).output();
        let output = output.unwrap();
        assert!(output.status.success(), "mklink: {output:?}");
        create_private_directory(&link).unwrap();
        let list = crate::access::sddl(&target).unwrap();
        assert_eq!(list.matches('(').count(), 3, "{list} | expected: system, administrators and owner");
        fs::remove_dir_all(directory).unwrap();
    }

    /// An owner may always change the access list. A call that also sets the
    /// owner needs a right that directories at the root of a drive do not give.
    /// Administrators always have it, so only other accounts can see this fail.
    #[test]
    #[cfg(windows)]
    fn an_owner_without_the_right_to_set_the_owner_can_make_a_directory_private() {
        let directory = std::env::temp_dir().join(format!("ampulex-owner-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let icacls = std::process::Command::new("icacls")
            .arg(&directory)
            .args(["/inheritance:r", "/grant:r", "*S-1-1-0:(OI)(CI)(M)", "/deny", "*S-1-1-0:(WO)"])
            .output()
            .unwrap();
        assert!(icacls.status.success(), "icacls: {icacls:?}");
        create_private_directory(&directory).unwrap();
        fs::remove_dir_all(directory).unwrap();
    }
}
