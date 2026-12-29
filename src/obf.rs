//! Che chuỗi nhạy cảm trong binary: XOR lúc biên dịch (const eval),
//! giải mã lúc chạy. Chỉ là obfuscation, không phải mã hóa thật.

pub const fn xor_bytes<const N: usize>(plain: &[u8], key: u8) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = plain[i] ^ key ^ (i as u8).wrapping_mul(0x5a);
        i += 1;
    }
    out
}

pub fn deobf(bytes: &[u8], key: u8) -> String {
    bytes
        .iter()
        .enumerate()
        .map(|(i, b)| (b ^ key ^ (i as u8).wrapping_mul(0x5a)) as char)
        .collect()
}

/// `obf!("chuỗi")` -> String đã giải mã; binary chỉ chứa bản XOR.
#[macro_export]
macro_rules! obf {
    ($s:literal) => {{
        const ENC: [u8; $s.len()] = $crate::obf::xor_bytes($s.as_bytes(), 0xa7);
        $crate::obf::deobf(&ENC, 0xa7)
    }};
}

#[cfg(test)]
mod tests {
    #[test]
    fn obf_roundtrip() {
        assert_eq!(crate::obf!("MCGSRecovery/license.json"), "MCGSRecovery/license.json");
        assert_eq!(crate::obf!("https://example.com/x.json"), "https://example.com/x.json");
    }
}
