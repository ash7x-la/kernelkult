pub mod string;

// Re-export string obfuscator
pub use string::StringObfuscator;

use std::fs;
use std::path::Path;

/// Orchestrates the obfuscation process for an entire directory of Rust source files.
pub fn obfuscate_crate(source_dir: &Path, temp_dir: &Path) -> Result<usize, String> {
    let mut total_obfuscated = 0;
    let xor_key: u8 = 125; // Consistent key for the whole crate

    // 1. Copy the entire crate to the temp directory
    copy_dir_recursively(source_dir, temp_dir)
        .map_err(|e| format!("Failed to copy source dir: {}", e))?;

    // 2. Iterate over all .rs files in the temp directory and obfuscate them
    for entry in walkdir::WalkDir::new(temp_dir).into_iter().filter_map(|e| e.ok()) {
        let path = entry.path();
        if path.is_file() && path.extension().and_then(|s| s.to_str()) == Some("rs") {
            // Read source code
            let source = fs::read_to_string(path)
                .map_err(|e| format!("Failed to read {}: {}", path.display(), e))?;

            // Try to obfuscate string literals
            if let Ok((modified, count)) = StringObfuscator::process_file(&source, xor_key) {
                if count > 0 {
                    fs::write(path, modified)
                        .map_err(|e| format!("Failed to write obfuscated {}: {}", path.display(), e))?;
                    total_obfuscated += count;
                }
            } else {
                println!("[!] Skipping obfuscation for {} due to parser errors.", path.display());
            }
        }
    }

    // 3. Inject the `obfuscation` module and fix attribute placement
    let main_rs = temp_dir.join("src").join("main.rs");
    if main_rs.exists() {
        let content = fs::read_to_string(&main_rs)
            .map_err(|e| format!("Failed to read temp main.rs: {}", e))?;
        
        let mut lines: Vec<String> = content.lines().map(|s| s.to_string()).collect();
        let mut attr_line_idx = None;
        
        // Find and remove the windows_subsystem attribute if it exists
        for (i, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("#![cfg_attr") && trimmed.contains("windows_subsystem") {
                attr_line_idx = Some(i);
                break;
            }
        }

        let attr = if let Some(i) = attr_line_idx {
            lines.remove(i)
        } else {
            r#"#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]"#.to_string()
        };

        // Reconstruct main.rs: Attr first, then mod, then rest
        let mut new_lines = Vec::new();
        new_lines.push(attr);
        new_lines.push("pub mod obfuscation;".to_string());
        for line in lines {
            new_lines.push(line);
        }
        
        fs::write(&main_rs, new_lines.join("\n"))
            .map_err(|e| format!("Failed to write patched main.rs: {}", e))?;

        // Create src/obfuscation.rs
        let helper_path = temp_dir.join("src").join("obfuscation.rs");
        let helper_content = StringObfuscator::generate_helper();
        fs::write(&helper_path, helper_content)
            .map_err(|e| format!("Failed to create obfuscation.rs: {}", e))?;
    }

    Ok(total_obfuscated)
}

/// Helper to deeply copy a directory.
fn copy_dir_recursively(src: &Path, dst: &Path) -> std::io::Result<()> {
    if !dst.exists() {
        fs::create_dir_all(dst)?;
    }
    for entry_result in fs::read_dir(src)? {
        let entry = entry_result?;
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            // Skip the target directory if it exists inside the source to avoid infinite loops
            if entry.file_name() == "target" {
                continue;
            }
            copy_dir_recursively(&entry.path(), &dst.join(entry.file_name()))?;
        } else {
            fs::copy(entry.path(), dst.join(entry.file_name()))?;
        }
    }
    Ok(())
}
