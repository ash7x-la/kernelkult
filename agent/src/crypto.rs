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

/// Simple SHA-256-like key derivation using repeated hashing.
#[allow(dead_code)]
fn sha2_like_hash(input: &[u8]) -> [u8; 32] {
    // We use a basic approach: XOR-fold MD5 twice to get 32 bytes.
    // This is intentionally simple for the PoC.
    use md5::Md5;
    use md5::Digest as Md5Digest;
    let mut h1 = Md5::new();
    h1.update(input);
    let r1 = h1.finalize();

    let mut h2 = Md5::new();
    h2.update(&r1);
    h2.update(b"kernelkult_salt");
    let r2 = h2.finalize();

    let mut key = [0u8; 32];
    key[..16].copy_from_slice(&r1);
    key[16..].copy_from_slice(&r2);
    key
}

/// Parse a hex-encoded key string into a 32-byte array.
pub fn hex_to_key(hex_str: &str) -> Result<[u8; 32], String> {
    let bytes: Result<Vec<u8>, _> = (0..hex_str.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex_str[i..i + 2], 16))
        .collect();

    let bytes = bytes.map_err(|e| format!("hex decode error: {}", e))?;
    if bytes.len() != 32 {
        return Err(format!("key must be 32 bytes, got {}", bytes.len()));
    }

    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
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
