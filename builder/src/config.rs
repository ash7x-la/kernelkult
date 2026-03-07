use std::fs;
use std::path::Path;

/// Patch the agent's config.rs file, replacing placeholders with actual values.
pub fn patch_config(
    agent_config_path: &str,
    c2_url: &str,
    encryption_mode: &str,
    encryption_key: &str,
    agent_token: &str,
) -> Result<(), String> {
    let path = Path::new(agent_config_path);
    if !path.exists() {
        return Err(format!("Config file not found: {}", agent_config_path));
    }

    let content = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read config: {}", e))?;

    let patched = content
        .replace("{{C2_URL}}", c2_url)
        .replace("{{ENCRYPTION_MODE}}", encryption_mode)
        .replace("{{ENCRYPTION_KEY}}", encryption_key)
        .replace("{{AGENT_TOKEN}}", agent_token);

    fs::write(path, patched)
        .map_err(|e| format!("Failed to write patched config: {}", e))?;

    println!("[+] Config patched: C2_URL={}, encryption={}", c2_url, encryption_mode);
    Ok(())
}

/// Restore placeholders in config.rs after build (cleanup).
pub fn restore_config(agent_config_path: &str) -> Result<(), String> {
    let path = Path::new(agent_config_path);
    let content = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read config for restore: {}", e))?;

    let restored = content
        .lines()
        .map(|line| {
            if line.contains("pub const C2_URL") {
                r#"pub const C2_URL: &str = "{{C2_URL}}";"#.to_string()
            } else if line.contains("pub const AGENT_TOKEN") {
                r#"pub const AGENT_TOKEN: &str = "{{AGENT_TOKEN}}";"#.to_string()
            } else if line.contains("pub const ENCRYPTION_MODE") {
                r#"pub const ENCRYPTION_MODE: &str = "{{ENCRYPTION_MODE}}";"#.to_string()
            } else if line.contains("pub const ENCRYPTION_KEY") {
                r#"pub const ENCRYPTION_KEY: &str = "{{ENCRYPTION_KEY}}";"#.to_string()
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");

    fs::write(path, restored)
        .map_err(|e| format!("Failed to restore config: {}", e))?;

    Ok(())
}
