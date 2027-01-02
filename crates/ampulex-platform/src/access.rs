//! Access lists of Windows. Directories below `C:\ProgramData` let every local
//! user read their files unless they have a list of their own.

use std::{
    ffi::c_void,
    fs::File,
    io,
    os::windows::{ffi::OsStrExt, io::FromRawHandle},
    path::Path,
    ptr::null_mut,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE, LocalFree},
    Security::{
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW,
        },
        DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetTokenInformation,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    Storage::FileSystem::{
        CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_WRITE, GetVolumeInformationW,
        GetVolumePathNameW,
    },
    System::SystemServices::FILE_PERSISTENT_ACLS,
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

/// Memory that the system allocated for its caller.
struct Local(*mut c_void);

impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: the pointer came from a function that asks for `LocalFree`.
        unsafe { LocalFree(self.0) };
    }
}

struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle is open, and nobody else closes it.
        unsafe { CloseHandle(self.0) };
    }
}

/// Turns the result of a function that returns 0 for a failure into an error.
fn check(result: i32) -> io::Result<()> {
    if result == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

fn wide(text: &std::ffi::OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

/// Copies a text that ends with a zero.
///
/// # Safety
/// `text` must point to such a text.
unsafe fn read_wide(text: *const u16) -> String {
    // SAFETY: every unit up to the zero belongs to the text.
    let units = (0..).map(|n| unsafe { *text.add(n) }).take_while(|unit| *unit != 0);
    String::from_utf16_lossy(&units.collect::<Vec<_>>())
}

/// Accounts of every Windows that may do anything anyway.
const SYSTEM: &str = "S-1-5-18";
const ADMINISTRATORS: &str = "S-1-5-32-544";

/// # Safety
/// `sid` must point to the identifier of an account.
unsafe fn sid_text(sid: PSID) -> io::Result<String> {
    let mut text = null_mut();
    // SAFETY: the caller has a valid identifier, and `text` receives the result.
    check(unsafe { ConvertSidToStringSidW(sid, &raw mut text) })?;
    let text = Local(text.cast());
    // SAFETY: the system wrote a text that ends with a zero.
    Ok(unsafe { read_wide(text.0.cast()) })
}

/// The account that runs this process, such as `S-1-5-18` for the system.
fn current_user() -> io::Result<String> {
    let mut token = null_mut();
    // SAFETY: the handle of the process needs no closing, and `token` receives one.
    check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) })?;
    let token = Handle(token);
    // Larger than any user with its identifier, and aligned for its pointer.
    let mut user = [0u64; 32];
    let mut length = 0;
    // SAFETY: the buffer has the given size, and the system reports one that is too small.
    check(unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            user.as_mut_ptr().cast(),
            size_of_val(&user) as u32,
            &raw mut length,
        )
    })?;
    // SAFETY: the call above wrote a `TOKEN_USER`, whose identifier is in the same buffer.
    unsafe { sid_text((*user.as_ptr().cast::<TOKEN_USER>()).User.Sid) }
}

/// The account that owns a file, or the link itself if `path` is one.
fn owner(path: &Path) -> io::Result<String> {
    let (mut owner, mut descriptor): (PSID, PSECURITY_DESCRIPTOR) = (null_mut(), null_mut());
    // SAFETY: the path ends with a zero, and both results are written. The first
    // one points into the second.
    let result = unsafe {
        GetNamedSecurityInfoW(
            wide(path.as_os_str()).as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &raw mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &raw mut descriptor,
        )
    };
    if result != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    let _descriptor = Local(descriptor);
    // SAFETY: the owner is part of the descriptor, which still exists.
    unsafe { sid_text(owner) }
}

/// Whether the file system keeps access lists. FAT and exFAT do not.
fn has_access_lists(path: &Path) -> io::Result<bool> {
    let mut volume = [0; 512];
    let mut flags = 0;
    // SAFETY: the texts end with a zero, and the lengths are those of the buffers.
    unsafe {
        check(GetVolumePathNameW(wide(path.as_os_str()).as_ptr(), volume.as_mut_ptr(), volume.len() as u32))?;
        check(GetVolumeInformationW(
            volume.as_ptr(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            &raw mut flags,
            null_mut(),
            0,
        ))?;
    }
    Ok(flags & FILE_PERSISTENT_ACLS != 0)
}

/// Fails if a file belongs to an account that could do harm with it. Its owner
/// may change the access list at any time, and a handle from before the list was
/// changed keeps that right.
fn check_owner(path: &Path, owner: &str, user: &str) -> io::Result<()> {
    if [user, SYSTEM, ADMINISTRATORS].contains(&owner) {
        return Ok(());
    }
    let what = if path.is_symlink() { "is a link of" } else { "belongs to" };
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "{} {what} another account: {owner} | expected: {user}, the system or administrators",
            path.display()
        ),
    ))
}

/// The description of something that only `user`, the system and administrators
/// may use, and that takes nothing over from its parent.
fn private_descriptor(inheritance: &str, user: &str) -> io::Result<Local> {
    let entry = |account: &str| format!("(A;{inheritance};FA;;;{account})");
    let list = format!("D:P{}{}{}", entry("SY"), entry("BA"), entry(user));
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: the text ends with a zero, and `descriptor` receives the result.
    check(unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(list.as_ref()).as_ptr(),
            SDDL_REVISION_1,
            &raw mut descriptor,
            null_mut(),
        )
    })?;
    Ok(Local(descriptor))
}

/// Creates a file that is closed to others from its first moment. One that is
/// closed later could be open elsewhere already.
pub fn create_private_file(path: &Path) -> io::Result<File> {
    let descriptor = private_descriptor("", &current_user()?)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    // SAFETY: the path ends with a zero, and the descriptor outlives the call.
    let handle = unsafe {
        CreateFileW(
            wide(path.as_os_str()).as_ptr(),
            FILE_GENERIC_WRITE,
            0,
            &raw const attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the handle is open, and nothing else has it.
    Ok(unsafe { File::from_raw_handle(handle) })
}

/// Closes a directory and what is in it to all but the account of this process,
/// the system and administrators. Refuses one of another account. Does nothing
/// on a file system without access lists.
pub fn make_private(directory: &Path) -> io::Result<()> {
    let user = current_user()?;
    // Every user may create directories in `C:\ProgramData`. A link there would
    // choose which directory this account takes over.
    for link in directory.ancestors().filter(|path| path.is_symlink()) {
        check_owner(link, &owner(link)?, &user)?;
    }
    // The list would only apply to a link, not to where it leads.
    let directory = &std::fs::canonicalize(directory)?;
    if !has_access_lists(directory)? {
        return Ok(());
    }
    check_owner(directory, &owner(directory)?, &user)?;
    // OICI: also for files and directories inside.
    let descriptor = private_descriptor("OICI", &user)?;
    let mut entries = null_mut();
    let (mut is_present, mut is_default) = (0, 0);
    // SAFETY: the descriptor is valid, and the result points into it.
    unsafe {
        check(GetSecurityDescriptorDacl(
            descriptor.0,
            &raw mut is_present,
            &raw mut entries,
            &raw mut is_default,
        ))?;
    }
    // SAFETY: the path ends with a zero, and the descriptor outlives the call.
    let result = unsafe {
        SetNamedSecurityInfoW(
            wide(directory.as_os_str()).as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            entries,
            null_mut(),
        )
    };
    if result == ERROR_SUCCESS { Ok(()) } else { Err(io::Error::from_raw_os_error(result as i32)) }
}

/// The access list of a file as text, for tests.
#[cfg(test)]
pub fn sddl(path: &Path) -> io::Result<String> {
    use windows_sys::Win32::Security::Authorization::ConvertSecurityDescriptorToStringSecurityDescriptorW;
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: the path ends with a zero, and `descriptor` receives the result.
    let result = unsafe {
        GetNamedSecurityInfoW(
            wide(path.as_os_str()).as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &raw mut descriptor,
        )
    };
    if result != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    let descriptor = Local(descriptor);
    let mut text = null_mut();
    // SAFETY: the descriptor is valid, and `text` receives the result.
    check(unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor.0,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &raw mut text,
            null_mut(),
        )
    })?;
    let text = Local(text.cast());
    // SAFETY: the system wrote a text that ends with a zero.
    Ok(unsafe { read_wide(text.0.cast()) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_belongs_to_another_account_is_refused() {
        let me = "S-1-5-21-1-2-3-1001";
        for owner in [me, SYSTEM, ADMINISTRATORS] {
            check_owner(Path::new("data"), owner, me).unwrap();
        }
        let error = check_owner(Path::new("data"), "S-1-5-21-1-2-3-1002", me).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            error.to_string().starts_with("data belongs to another account: S-1-5-21-1-2-3-1002"),
            "{error}"
        );
    }
}
