//! File writes that survive crashes and keep secrets private.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::Path,
};

fn replace(path: &Path, bytes: &[u8], private: bool) -> io::Result<()> {
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(".tmp");
    let temporary = path.with_file_name(name);
    // A leftover could carry wider permissions than wanted.
    let _ = fs::remove_file(&temporary);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if private { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = private;
    let result = options.open(&temporary).and_then(|mut file| {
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

/// Replaces a file atomically.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    replace(path, bytes, false).or_else(|error| {
        // A single file mounted into a container cannot be replaced by rename.
        if path.is_file() { File::create(path)?.write_all(bytes) } else { Err(error) }
    })
}

/// Replaces a file atomically; on Unix only the owner may read it. On Windows
/// the data directory's access list protects it.
pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    replace(path, bytes, true)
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

/// Creates a directory that, on Unix, only its owner may enter.
pub fn create_private_directory(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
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
    fn replaces_content_and_leaves_nothing_behind() {
        let directory = std::env::temp_dir().join(format!("tipiti-files-{}", std::process::id()));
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
}
