use rand::Rng;
use std::fs::OpenOptions;
use std::io::Write;

pub fn hide_entropy(file_path: &str) -> Result<(), String> {
    let mut rng = rand::thread_rng();
    
    // Legitimate-looking strings to reduce entropy
    let vocab = [
        "This program cannot be run in DOS mode.",
        "Microsoft Foundation Classes",
        "Control Panel\\Desktop\\WindowMetrics",
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
        "content-type: application/json",
        "api-ms-win-core-libraryloader-l1-2-0.dll",
        "std::panic::panic_info",
        "core::result::Result::unwrap",
        "GetSystemTimeAsFileTime",
        "QueryPerformanceCounter",
        "TerminateProcess",
        "UnhandledExceptionFilter",
    ];

    let mut padding = Vec::new();
    let pad_size = rng.gen_range(5000..15000);
    
    while padding.len() < pad_size {
        let word = vocab[rng.gen_range(0..vocab.len())];
        padding.extend_from_slice(word.as_bytes());
        padding.push(0); // Null terminator
        
        // Add random junk
        for _ in 0..rng.gen_range(5..20) {
            padding.push(rng.gen_range(32..126)); // Printable ASCII
        }
    }

    let mut file = OpenOptions::new()
        .append(true)
        .open(file_path)
        .map_err(|e| e.to_string())?;

    file.write_all(&padding).map_err(|e| e.to_string())?;
    
    Ok(())
}
