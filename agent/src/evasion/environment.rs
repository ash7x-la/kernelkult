/// Environment and sandbox detection checks.
/// All output suppressed — no println/eprintln allowed with windows_subsystem = "windows".

#[cfg(windows)]
pub fn run_evasion_checks() {
    // Environment Checks — silently exit if sandbox detected
    // Fix #19: Disable in Lab Mode to prevent exit on low-spec VMs
    #[cfg(not(feature = "lab-mode"))]
    if is_sandbox() {
        crate::trace("[EVASION] Sandbox detected. Exiting.");
        std::process::exit(0);
    }
}

#[cfg(windows)]
fn is_sandbox() -> bool {
    use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO, MEMORYSTATUSEX, GlobalMemoryStatusEx, GetTickCount64};
    
    // Check 1: CPU Cores — cloud sandboxes often allocate 1 core
    let mut sys_info: SYSTEM_INFO = unsafe { std::mem::zeroed() };
    unsafe { GetSystemInfo(&mut sys_info) };
    if sys_info.dwNumberOfProcessors < 1 { // Lab safe: allow 1 core
        return true; 
    }
    
    // Check 2: RAM — sandboxes often have <= 2GB
    let mut mem_info: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    mem_info.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
    unsafe { GlobalMemoryStatusEx(&mut mem_info) };
    if mem_info.ullTotalPhys < (1024 * 1024 * 1024) { // Lab safe: allow 1GB
        return true;
    }

    // Check 3: Uptime — less than 60s is highly suspicious
    let uptime_ms = unsafe { GetTickCount64() };
    if uptime_ms < (5 * 1000) { // Lab safe: allow 5s uptime
        return true; 
    }

    // Check 4: Suspicious Usernames
    unsafe {
        let mut n = [0u16; 128];
        let mut s = 128u32;
        if windows_sys::Win32::System::WindowsProgramming::GetUserNameW(n.as_mut_ptr(), &mut s) != 0 {
            let name = String::from_utf16_lossy(&n[..s as usize - 1]).to_lowercase();
            let bad_names = ["sandbox", "viruslab", "maltest", "hybrid", "anyrun"];
            for bad in bad_names {
                if name.contains(bad) { return true; }
            }
        }
    }

    false
}

#[cfg(not(windows))]
pub fn run_evasion_checks() {
    // Not implemented for Linux/macOS yet
}
