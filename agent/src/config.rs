/// Compile-time configuration for the agent.
/// The builder replaces these placeholder values before compilation.

/// C2 Server URL. Replaced by builder at compile time.
pub const C2_URL: &str = "{{C2_URL}}";

/// Agent authentication token. Must match KK_AGENT_TOKEN on the C2 server.
/// Fix #1: Compiled into agent by builder; sent as KK-Agent-Token header.
pub const AGENT_TOKEN: &str = "{{AGENT_TOKEN}}";

/// Encryption mode: "aes" or "xor".
#[allow(dead_code)]
pub const ENCRYPTION_MODE: &str = "{{ENCRYPTION_MODE}}";

/// Symmetric encryption key (hex-encoded). Used for AES-GCM or XOR.
pub const ENCRYPTION_KEY: &str = "{{ENCRYPTION_KEY}}";

/// Agent version identifier.
#[allow(dead_code)]
pub const AGENT_VERSION: &str = "0.1.0";

/// Check-in interval bounds (seconds).
pub const CHECKIN_MIN_SECS: u64 = 30;
pub const CHECKIN_MAX_SECS: u64 = 120;