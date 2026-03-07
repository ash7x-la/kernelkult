use rand::{distributions::Alphanumeric, Rng};
use std::io::{Cursor, Write};
use goblin::pe::PE;

pub struct PEAnomalyPacker;

impl PEAnomalyPacker {
    /// Injects anomalies into a compiled PE file buffer.
    /// This includes adding randomly named sections to break static structural analysis.
    pub fn add_anomalies(pe_data: &mut Vec<u8>) -> Result<(), String> {
        // Parse the initial PE file to make sure it's valid
        let _pe = PE::parse(pe_data).map_err(|e| format!("Failed to parse PE: {}", e))?;

        // 1. Randomize Section Names
        let e_lfanew = u32::from_le_bytes([pe_data[0x3C], pe_data[0x3D], pe_data[0x3E], pe_data[0x3F]]) as usize;
        let num_sections = u16::from_le_bytes([pe_data[e_lfanew + 6], pe_data[e_lfanew + 7]]) as usize;
        let size_opt_hdr = u16::from_le_bytes([pe_data[e_lfanew + 20], pe_data[e_lfanew + 21]]) as usize;
        let sec_hdr_base = e_lfanew + 24 + size_opt_hdr;

        let mut rng = rand::thread_rng();
        for i in 0..num_sections {
            let hdr_off = sec_hdr_base + i * 40;
            let mut new_name = [0u8; 8];
            let name_len = rng.gen_range(3..8);
            for j in 0..name_len {
                new_name[j] = match rng.gen_range(0..3) {
                    0 => rng.gen_range(b'a'..=b'z'),
                    1 => rng.gen_range(b'A'..=b'Z'),
                    _ => rng.gen_range(b'0'..=b'9'),
                };
            }
            // Overwrite the original 8-byte name
            pe_data[hdr_off..hdr_off+8].copy_from_slice(&new_name);
        }

        // 2. Anomaly A: Overlay manipulation with Entropy Masking
        // Instead of purely random data (high entropy), use "legitimate looking" data fragments.
        let legitimate_fragments = [
            "This program cannot be run in DOS mode.",
            "Microsoft (R) Build Engine",
            ".rdata$zzz",
            "GetSystemTimeAsFileTime",
            "QueryPerformanceCounter",
            "IsDebuggerPresent",
            "UnhandledExceptionFilter",
            "TerminateProcess",
            "RtlCaptureContext",
            "RtlLookupFunctionEntry",
            "RtlVirtualUnwind",
        ];

        let mut rng = rand::thread_rng();
        let overlay_size: usize = rng.gen_range(1024..8192);
        let mut overlay_data = Vec::with_capacity(overlay_size);
        
        while overlay_data.len() < overlay_size {
            let frag = legitimate_fragments[rng.gen_range(0..legitimate_fragments.len())];
            overlay_data.extend_from_slice(frag.as_bytes());
            overlay_data.push(0); // Null byte separator
        }
        
        // Ensure 8-byte alignment for the Attribute Certificate Table
        while pe_data.len() % 8 != 0 {
            pe_data.push(0);
        }

        pe_data.extend_from_slice(&overlay_data[..overlay_size.min(overlay_data.len())]);

        // Anomaly B: (Removed) Fake Digital Signature Shadow
        // Previous implementation modified the Security Directory, which caused 
        // validation hangs on some Windows versions. Keeping entropy overlay only.

        // Anomaly C: (Removed) DOS stub randomization was corrupting the PE header
        // region, causing Windows Defender heuristics to flag the binary.
        // Hash randomization is now handled solely by the overlay data above.

        Ok(())
    }
}
