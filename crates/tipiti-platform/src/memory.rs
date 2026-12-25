//! Memory figures for the panel. Zero means the system did not say.

/// Resident memory of a process; `None` is this process.
pub fn resident(pid: Option<u32>) -> u64 {
    imp::resident(pid).unwrap_or(0)
}

/// Memory that can still be used without swapping.
pub fn available() -> u64 {
    imp::available().unwrap_or(0)
}

/// Buffers of at least this size always go back to the system when freed. Lists
/// need several megabytes. At 256 KiB, the tables behind the statistics page
/// would be mapped anew for every request, which doubles its cost.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const MAPPED_FROM: libc::c_int = 1 << 20;

/// Keeps glibc from holding on to freed memory. Call it before starting
/// threads. Other systems need nothing.
pub fn share_heaps() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: mallopt has no preconditions. A value that it refuses changes nothing.
    unsafe {
        // By default each thread gets a heap of its own.
        libc::mallopt(libc::M_ARENA_MAX, 2);
        // By default the first large buffer that is freed raises this limit to
        // its size, and later ones come from the heap and stay there.
        libc::mallopt(libc::M_MMAP_THRESHOLD, MAPPED_FROM);
    }
}

/// Whether freed memory stays with this process until [`trim`] is called.
pub const KEEPS_FREED: bool = cfg!(all(target_os = "linux", target_env = "gnu"));

/// Returns freed memory to the system after a large temporary allocation, or
/// after many small ones. Other threads cannot allocate for a part of the time.
pub fn trim() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: malloc_trim has no preconditions.
    unsafe {
        libc::malloc_trim(0);
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::fs;

    pub fn resident(pid: Option<u32>) -> Option<u64> {
        let process = pid.map_or("self".into(), |pid| pid.to_string());
        let text = fs::read_to_string(format!("/proc/{process}/statm")).ok()?;
        let pages: u64 = text.split(' ').nth(1)?.parse().ok()?;
        // SAFETY: sysconf has no preconditions.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        Some(pages * u64::try_from(page).ok()?)
    }

    pub fn available() -> Option<u64> {
        let text = fs::read_to_string("/proc/meminfo").ok()?;
        let line = text.lines().find_map(|l| l.strip_prefix("MemAvailable:"))?;
        Some(line.split_whitespace().next()?.parse::<u64>().ok()? * 1024)
    }
}

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE},
        System::{
            ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
            SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX},
            Threading::{GetCurrentProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
        },
    };

    fn query(process: HANDLE) -> Option<u64> {
        let mut counters = PROCESS_MEMORY_COUNTERS::default();
        let size = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        // SAFETY: the handle is valid and `counters` has the size passed.
        let ok = unsafe { K32GetProcessMemoryInfo(process, &mut counters, size) };
        (ok != 0).then_some(counters.WorkingSetSize as u64)
    }

    pub fn resident(pid: Option<u32>) -> Option<u64> {
        let Some(pid) = pid else {
            // SAFETY: returns a pseudo handle that needs no closing.
            return query(unsafe { GetCurrentProcess() });
        };
        // SAFETY: a null result is checked, and the handle is closed once.
        unsafe {
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if process.is_null() {
                return None;
            }
            let resident = query(process);
            CloseHandle(process);
            resident
        }
    }

    pub fn available() -> Option<u64> {
        let mut status =
            MEMORYSTATUSEX { dwLength: size_of::<MEMORYSTATUSEX>() as u32, ..Default::default() };
        // SAFETY: `dwLength` holds the size of the structure, as required.
        let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
        (ok != 0).then_some(status.ullAvailPhys)
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod imp {
    pub fn resident(_: Option<u32>) -> Option<u64> {
        None
    }
    pub fn available() -> Option<u64> {
        None
    }
}

#[cfg(all(test, any(target_os = "linux", windows)))]
mod tests {
    #[test]
    fn reports_this_process_and_machine() {
        let resident = super::resident(None);
        assert!(resident > 100 << 10, "{resident}");
        assert_eq!(super::resident(Some(u32::MAX - 1)), 0);
        assert!(super::available() > resident);
    }

    #[test]
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    fn large_buffers_go_back_to_the_system() {
        const SIZE: usize = 24 << 20;
        super::share_heaps();
        // Without the fixed limit, freeing this one keeps the next on the heap.
        drop(std::hint::black_box(vec![1u8; SIZE]));
        let before = super::resident(None);
        let large = std::hint::black_box(vec![1u8; SIZE]);
        // A small allocation behind the buffer keeps the heap from shrinking.
        let small = std::hint::black_box(vec![1u8; 64]);
        drop(large);
        let kept = super::resident(None).saturating_sub(before);
        drop(small);
        assert!(kept < SIZE as u64 / 4, "memory kept after freeing {SIZE} bytes: {kept} | expected: little");
    }
}
