/// Simple compile-time/runtime XOR obfuscator for sensitive strings.
/// This prevents static analysis from finding cleartext signatures like "AmsiScanBuffer".

pub struct XorString<const N: usize> {
    pub data: [u8; N],
}

impl<const N: usize> XorString<N> {
    pub const fn new(s: &str, key: u8) -> Self {
        let mut data = [0u8; N];
        let bytes = s.as_bytes();
        let mut i = 0;
        while i < bytes.len() && i < N {
            data[i] = bytes[i] ^ key;
            i += 1;
        }
        Self { data }
    }

    pub fn decrypt(&self, key: u8) -> String {
        let mut decrypted = Vec::with_capacity(N);
        for i in 0..N {
            let b = self.data[i] ^ key;
            if b == 0 { break; }
            decrypted.push(b);
        }
        String::from_utf8_lossy(&decrypted).to_string()
    }

    pub fn decrypt_bytes(&self, key: u8) -> Vec<u8> {
        let mut decrypted = Vec::with_capacity(N + 1);
        for i in 0..N {
            let b = self.data[i] ^ key;
            if b == 0 { break; }
            decrypted.push(b);
        }
        decrypted.push(0); // Null terminator for WinAPI
        decrypted
    }
}

#[macro_export]
macro_rules! xor_str {
    ($s:expr, $k:expr) => {
        $crate::evasion::strings::XorString::<{ $s.len() }>::new($s, $k)
    };
}
