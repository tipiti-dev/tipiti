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
        // Not from a program: until it runs, it holds the ports that other
        // tests just gave back.
        let known = if cfg!(windows) {
            std::env::var("COMPUTERNAME").ok()
        } else {
            std::fs::read_to_string("/proc/sys/kernel/hostname").ok()
        };
        let name = host_name().unwrap_or_default();
        let Some(known) = known else { return assert!(!name.is_empty(), "expected: a name") };
        // Windows cuts that one off after 15 characters.
        let (name, known) = (name.to_lowercase(), known.trim().to_lowercase());
        assert!(!known.is_empty() && name.starts_with(&known), "received: {name:?} | expected: {known:?}");
    }
}
