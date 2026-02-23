use std::fs;
use std::path::Path;
use std::process::Command;

/// Map platform name to Rust target triple.
fn target_triple(platform: &str) -> Result<&'static str, String> {
    match platform {
        "windows" => Ok("x86_64-pc-windows-gnu"),
        "linux" => Ok("x86_64-unknown-linux-gnu"),
        "macos" => Ok("x86_64-apple-darwin"),
        _ => Err(format!("Unsupported platform: {}", platform)),
    }
}

/// Binary extension for the target platform.
fn binary_extension(platform: &str) -> &'static str {
    match platform {
        "windows" => ".exe",
        "macos" => "",
        _ => "",
    }
}

/// Compile the agent crate for the given platform.
/// Returns the path to the compiled binary.
pub fn compile_agent(agent_dir: &str, platform: &str, output_name: &str) -> Result<String, String> {
    let triple = target_triple(platform)?;

    // Ensure the target is installed
    println!("[*] Ensuring Rust target: {}", triple);
    let _ = Command::new("rustup")
        .args(["target", "add", triple])
        .status();

    println!("[*] Compiling agent for {} ({})...", platform, triple);

    let status = Command::new("cargo")
        .args(["build", "--release", "--target", triple])
        .current_dir(agent_dir)
        .status()
        .map_err(|e| format!("cargo build failed to start: {}", e))?;

    if !status.success() {
        return Err("cargo build failed".to_string());
    }

    // Locate the compiled binary
    let ext = binary_extension(platform);
    let bin_name = format!("kernelkult-agent{}", ext);
    let src_path = format!("{}/target/{}/release/{}", agent_dir, triple, bin_name);

    if !Path::new(&src_path).exists() {
        return Err(format!("Compiled binary not found at: {}", src_path));
    }

    // Copy to dist/
    let dist_dir = format!("{}/../dist", agent_dir);
    fs::create_dir_all(&dist_dir)
        .map_err(|e| format!("Failed to create dist dir: {}", e))?;

    let final_name = format!("{}{}", output_name, ext);
    let dest_path = format!("{}/{}", dist_dir, final_name);

    fs::copy(&src_path, &dest_path)
        .map_err(|e| format!("Failed to copy binary: {}", e))?;

    println!("[+] Build successful: {}", dest_path);
    Ok(dest_path)
}
