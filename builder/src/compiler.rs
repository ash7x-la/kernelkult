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
        _ => "",
    }
}

/// Library extension for the target platform.
fn library_extension(platform: &str) -> &'static str {
    match platform {
        "windows" => ".dll",
        "linux" => ".so",
        "macos" => ".dylib",
        _ => ".so",
    }
}

/// Compile the agent crate for the given platform.
/// Returns the path to the compiled binary.
pub fn compile_agent(agent_dir: &str, platform: &str, output_name: &str, crate_name: &str, feature: Option<&str>) -> Result<String, String> {
    let triple = target_triple(platform)?;

    // Ensure the target is installed
    println!("[*] Ensuring Rust target: {}", triple);
    let _ = Command::new("rustup")
        .args(["target", "add", triple])
        .status();

    println!("[*] Compiling agent for {} ({})...", platform, triple);

    let mut cargo_args = vec!["build", "--release", "--target", triple];
    if let Some(f) = feature {
        cargo_args.push("--features");
        cargo_args.push(f);
    }

    let status = Command::new("cargo")
        .args(&cargo_args)
        .current_dir(agent_dir)
        .status()
        .map_err(|e| format!("cargo build failed to start: {}", e))?;

    if !status.success() {
        return Err("cargo build failed".to_string());
    }

    // Locate the compiled binary
    let bin_ext = binary_extension(platform);
    let lib_ext = library_extension(platform);
    
    let bin_path = format!("{}/target/{}/release/{}{}", agent_dir, triple, crate_name, bin_ext);
    let lib_path = format!("{}/target/{}/release/{}{}", agent_dir, triple, crate_name.replace("-", "_"), lib_ext);

    let src_path = if Path::new(&lib_path).exists() {
        lib_path
    } else if Path::new(&bin_path).exists() {
        bin_path
    } else {
        return Err(format!("Compiled binary/library not found at: {} or {}", bin_path, lib_path));
    };

    let target_ext = if src_path.ends_with(lib_ext) { lib_ext } else { bin_ext };

    // Copy to dist/
    let dist_dir = format!("{}/../dist", agent_dir);
    fs::create_dir_all(&dist_dir)
        .map_err(|e| format!("Failed to create dist dir: {}", e))?;

    let final_name = format!("{}{}", output_name, target_ext);
    let dest_path = format!("{}/{}", dist_dir, final_name);

    fs::copy(&src_path, &dest_path)
        .map_err(|e| format!("Failed to copy binary: {}", e))?;

    println!("[+] Build successful: {}", dest_path);
    Ok(dest_path)
}
