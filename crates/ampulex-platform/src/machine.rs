//! What this machine is called.

/// The name that the system has for itself, if it can be read.
pub fn host_name() -> Option<String> {
    let name = read_name()?;
    (!name.is_empty()).then_some(name)
}

#[cfg(unix)]
fn read_name() -> Option<String> {
    // Longer than any system allows, so that the name always ends in a zero.
    let mut name = [0_u8; 512];
    // SAFETY: the system writes at most the length that it is told.
    let result = unsafe { libc::gethostname(name.as_mut_ptr().cast(), name.len() - 1) };
    let end = name.iter().position(|byte| *byte == 0)?;
    (result == 0).then(|| String::from_utf8_lossy(&name[..end]).into_owned())
}

#[cfg(windows)]
fn read_name() -> Option<String> {
    use windows_sys::Win32::System::SystemInformation::{
        ComputerNamePhysicalDnsHostname, GetComputerNameExW,
    };
    let mut name = [0_u16; 256];
    let mut length = name.len() as u32;
    // SAFETY: the system writes at most `length` characters.
    let result =
        unsafe { GetComputerNameExW(ComputerNamePhysicalDnsHostname, name.as_mut_ptr(), &raw mut length) };
    (result != 0).then(|| String::from_utf16_lossy(&name[..length as usize]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_name_is_the_one_that_the_system_shows() {
        let output = std::process::Command::new("hostname").output();
        let Ok(output) = output else { return assert!(host_name().is_some(), "expected: a name") };
        let expected = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        let name = host_name().unwrap_or_default();
        assert!(name.eq_ignore_ascii_case(&expected), "received: {name:?} | expected: {expected:?}");
    }
}
