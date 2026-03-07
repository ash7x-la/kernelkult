use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use rand::Rng;
use rsa::{RsaPublicKey, pkcs8::DecodePublicKey, Oaep};
use sha2::Sha256;

/// Encrypt plaintext using AES-256-GCM.
/// Returns nonce (12 bytes) prepended to ciphertext.
pub fn aes_encrypt(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| format!("AES init error: {}", e))?;

    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| format!("AES encrypt error: {}", e))?;

    let mut result = nonce_bytes.to_vec();
    result.extend_from_slice(&ciphertext);
    Ok(result)
}

/// Encrypt a small piece of data (e.g., an AES key) with an RSA Public Key (PEM).
pub fn rsa_encrypt(pem_pub_key: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    let pub_key = RsaPublicKey::from_public_key_pem(pem_pub_key)
        .map_err(|e| format!("RSA public key parse error: {}", e))?;

    let mut rng = rand::thread_rng();
    pub_key.encrypt(&mut rng, Oaep::new::<Sha256>(), data)
        .map_err(|e| format!("RSA encrypt error: {}", e))
}

/// Generate a cryptographically secure random 32-byte AES key.
pub fn generate_aes_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    rand::thread_rng().fill(&mut key);
    key
}

/// Decrypt AES-256-GCM ciphertext (nonce prepended).
#[allow(dead_code)]
pub fn aes_decrypt(key: &[u8; 32], data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < 12 {
        return Err("ciphertext too short".to_string());
    }

    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| format!("AES init error: {}", e))?;

    let nonce = Nonce::from_slice(&data[..12]);
    let ciphertext = &data[12..];

    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|e| format!("AES decrypt error: {}", e))
}

/// XOR encryption/decryption (symmetric).
#[allow(dead_code)]
pub fn xor_crypt(data: &[u8], key: &[u8]) -> Vec<u8> {
    data.iter()
        .enumerate()
        .map(|(i, b)| b ^ key[i % key.len()])
        .collect()
}

/// Derive a 32-byte key from a passphrase using SHA-256.
#[allow(dead_code)]
pub fn derive_key(passphrase: &str) -> [u8; 32] {
    // Using a simple hash for key derivation.
    // In production, use PBKDF2 or Argon2.
    let hasher = sha2_like_hash(passphrase.as_bytes());
    hasher
}

/// Simple SHA-256 key derivation (replaced MD5-based PoC with real SHA-256).
/// Fix #9: md5 crate removed entirely; use sha2::Sha256.
#[allow(dead_code)]
fn sha2_like_hash(input: &[u8]) -> [u8; 32] {
    use sha2::{Sha256, Digest};
    let hash = Sha256::digest(input);
    let mut key = [0u8; 32];
    key.copy_from_slice(&hash);
    key
}

/// Parse a hex-encoded key string into a 32-byte array.
/// Fix #34: Robust parsing that handles potential whitespace/newlines from builder/obfuscator.
pub fn hex_to_key(input: &str) -> Result<[u8; 32], String> {
    let hex_str = input.trim();
    
    if hex_str.len() != 64 {
        return Err(format!("key must be 64 hex characters (32 bytes), but got {} characters. Key starts with: {}", 
            hex_str.len(), 
            if hex_str.len() > 4 { &hex_str[..4] } else { hex_str }));
    }

    let mut key = [0u8; 32];
    for i in 0..32 {
        let hex_chunk = &hex_str[i * 2 .. i * 2 + 2];
        key[i] = u8::from_str_radix(hex_chunk, 16)
            .map_err(|e| format!("hex decode error at index {}: '{}' is not valid hex ({})", i*2, hex_chunk, e))?;
    }
    
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aes_roundtrip() {
        let key = [0x42u8; 32];
        let plaintext = b"KernelKult test payload";
        let encrypted = aes_encrypt(&key, plaintext).unwrap();
        let decrypted = aes_decrypt(&key, &encrypted).unwrap();
        assert_eq!(plaintext.to_vec(), decrypted);
    }

    #[test]
    fn test_xor_roundtrip() {
        let key = b"secretkey";
        let data = b"hello world";
        let encrypted = xor_crypt(data, key);
        let decrypted = xor_crypt(&encrypted, key);
        assert_eq!(data.to_vec(), decrypted);
    }
}
