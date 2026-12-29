//! Mã hóa gói lõi (core pack) đóng trong exe: ChaCha20 + HMAC-SHA256.
//! Dùng chung cho build.rs (mã hóa lúc build) và runtime (giải mã).
//! Không phụ thuộc crate ngoài để build.rs dùng được.
//!
//! LƯU Ý TRUNG THỰC: khóa nằm trong binary (dù đã tách + XOR che),
//! nên đây là mức "obfuscation-grade" chống đọc trộm/dịch ngược nhanh,
//! không phải bảo mật tuyệt đối trước người quyết tâm phân tích binary.

/// Hai mảnh khóa che bằng XOR; khóa thật = SHA256((A xor B) || nhãn).
const KEY_A: [u8; 32] = [
    0x4d, 0x91, 0x2c, 0x77, 0xa8, 0x13, 0xe5, 0x60, 0x1f, 0xb4, 0x89, 0x3a, 0xd2, 0x56, 0x0e, 0xc7,
    0x95, 0x48, 0xf1, 0x6b, 0x24, 0xad, 0x70, 0x39, 0xe8, 0x5c, 0x02, 0xb9, 0x63, 0xd6, 0x41, 0x8e,
];
const KEY_B: [u8; 32] = [
    0x7a, 0x03, 0xbe, 0x15, 0xca, 0x6f, 0x98, 0x21, 0x5d, 0xe6, 0x34, 0x8b, 0xaf, 0x09, 0x73, 0xda,
    0xc2, 0x57, 0x8e, 0x40, 0x19, 0xd3, 0x6c, 0x95, 0xb7, 0x2e, 0x61, 0xf4, 0x0a, 0x88, 0x35, 0xcd,
];

pub fn pack_key() -> [u8; 32] {
    let mut seed = [0u8; 32];
    for i in 0..32 {
        seed[i] = KEY_A[i] ^ KEY_B[i] ^ (i as u8).wrapping_mul(0x3d);
    }
    let mut buf = Vec::with_capacity(32 + 16);
    buf.extend_from_slice(&seed);
    buf.extend_from_slice(b"mcgs-core-pack-1");
    sha256(&buf)
}

fn mac_key(key: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(35);
    buf.extend_from_slice(key);
    buf.extend_from_slice(b"mac");
    sha256(&buf)
}

// ------------------------------------------------------------- SHA-256
const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K256[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e;
            e = d.wrapping_add(t1);
            d = c; c = b; b = a;
            a = t1.wrapping_add(t2);
        }
        for (i, v) in [a, b, c, d, e, f, g, hh].iter().enumerate() {
            h[i] = h[i].wrapping_add(*v);
        }
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&sha256(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend(k.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(data);
    let inner_hash = sha256(&inner);
    let mut outer = Vec::with_capacity(64 + 32);
    outer.extend(k.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&inner_hash);
    sha256(&outer)
}

// ------------------------------------------------------------ ChaCha20
fn quarter_round(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    x[a] = x[a].wrapping_add(x[b]); x[d] ^= x[a]; x[d] = x[d].rotate_left(16);
    x[c] = x[c].wrapping_add(x[d]); x[b] ^= x[c]; x[b] = x[b].rotate_left(12);
    x[a] = x[a].wrapping_add(x[b]); x[d] ^= x[a]; x[d] = x[d].rotate_left(8);
    x[c] = x[c].wrapping_add(x[d]); x[b] ^= x[c]; x[b] = x[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], nonce: &[u8; 12], counter: u32) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x61707865; state[1] = 0x3320646e;
    state[2] = 0x79622d32; state[3] = 0x6b206574;
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes([key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]]);
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes([nonce[i * 4], nonce[i * 4 + 1], nonce[i * 4 + 2], nonce[i * 4 + 3]]);
    }
    let mut x = state;
    for _ in 0..10 {
        quarter_round(&mut x, 0, 4, 8, 12);
        quarter_round(&mut x, 1, 5, 9, 13);
        quarter_round(&mut x, 2, 6, 10, 14);
        quarter_round(&mut x, 3, 7, 11, 15);
        quarter_round(&mut x, 0, 5, 10, 15);
        quarter_round(&mut x, 1, 6, 11, 12);
        quarter_round(&mut x, 2, 7, 8, 13);
        quarter_round(&mut x, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let v = x[i].wrapping_add(state[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    out
}

pub fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], data: &mut [u8]) {
    let mut counter = 1u32;
    for chunk in data.chunks_mut(64) {
        let ks = chacha20_block(key, nonce, counter);
        counter = counter.wrapping_add(1);
        for (b, k) in chunk.iter_mut().zip(ks.iter()) {
            *b ^= k;
        }
    }
}

// ------------------------------------------------------------ core pack
pub const PACK_MAGIC: &[u8; 8] = b"MCGSPK1\0";

/// Mã hóa danh sách (tên tương đối, nội dung) thành gói nhị phân.
/// Nonce suy ra từ tên + nội dung (xác định, mỗi file một nonce).
pub fn pack_files(files: &[(&str, &[u8])]) -> Vec<u8> {
    let key = pack_key();
    let mk = mac_key(&key);
    let mut out = Vec::new();
    out.extend_from_slice(PACK_MAGIC);
    out.extend_from_slice(&(files.len() as u32).to_le_bytes());
    for (name, plain) in files {
        let mut nonce_src = Vec::with_capacity(name.len() + plain.len());
        nonce_src.extend_from_slice(name.as_bytes());
        nonce_src.extend_from_slice(plain);
        let digest = sha256(&nonce_src);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&digest[..12]);
        let mut ct = plain.to_vec();
        chacha20_xor(&key, &nonce, &mut ct);
        let mut mac_src = Vec::with_capacity(name.len() + 12 + ct.len());
        mac_src.extend_from_slice(name.as_bytes());
        mac_src.extend_from_slice(&nonce);
        mac_src.extend_from_slice(&ct);
        let mac = hmac_sha256(&mk, &mac_src);
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&(ct.len() as u32).to_le_bytes());
        out.extend_from_slice(&ct);
        out.extend_from_slice(&mac);
    }
    out
}

/// Giải mã gói, kiểm HMAC từng file. Err nếu gói hỏng/bị sửa.
pub fn unpack_files(pack: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let key = pack_key();
    let mk = mac_key(&key);
    let mut pos = 0usize;
    let take = |pack: &[u8], pos: &mut usize, n: usize| -> Result<Vec<u8>, String> {
        let s = pack.get(*pos..*pos + n).ok_or("gói lõi bị cắt ngắn")?;
        *pos += n;
        Ok(s.to_vec())
    };
    if take(pack, &mut pos, 8)?.as_slice() != PACK_MAGIC {
        return Err("gói lõi sai định dạng".into());
    }
    let count = u32::from_le_bytes(take(pack, &mut pos, 4)?.try_into().unwrap()) as usize;
    let mut files = Vec::with_capacity(count);
    for _ in 0..count {
        let name_len = u16::from_le_bytes(take(pack, &mut pos, 2)?.try_into().unwrap()) as usize;
        let name = String::from_utf8(take(pack, &mut pos, name_len)?)
            .map_err(|_| "tên file lõi hỏng")?;
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&take(pack, &mut pos, 12)?);
        let ct_len = u32::from_le_bytes(take(pack, &mut pos, 4)?.try_into().unwrap()) as usize;
        let ct = take(pack, &mut pos, ct_len)?;
        let mac = take(pack, &mut pos, 32)?;
        let mut mac_src = Vec::with_capacity(name.len() + 12 + ct.len());
        mac_src.extend_from_slice(name.as_bytes());
        mac_src.extend_from_slice(&nonce);
        mac_src.extend_from_slice(&ct);
        if hmac_sha256(&mk, &mac_src).as_slice() != mac.as_slice() {
            return Err(format!("gói lõi bị sửa/hỏng tại {name}"));
        }
        let mut plain = ct;
        chacha20_xor(&key, &nonce, &mut plain);
        files.push((name, plain));
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn sha256_vector() {
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn chacha20_rfc8439_vector() {
        // RFC 8439 A.1 vector #1: key 00..1f, nonce 00:00:00:09:00:00:00:4a:00:00:00:00
        let mut key = [0u8; 32];
        for i in 0..32 { key[i] = i as u8; }
        let nonce: [u8; 12] = [0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0];
        let mut data = vec![0u8; 64];
        chacha20_xor(&key, &nonce, &mut data);
        assert_eq!(
            hex(&data[..16]),
            "10f1e7e4d13b5915500fdd1fa32071c4"
        );
    }

    #[test]
    fn pack_roundtrip_and_tamper() {
        let files: Vec<(&str, &[u8])> = vec![
            ("mcgs_core.py", b"print('hello')\n"),
            ("typeinfo_336.bin", &[7u8; 1000]),
            ("empty.txt", b""),
        ];
        let pack = pack_files(&files);
        // Plaintext không xuất hiện trong gói.
        assert!(!pack.windows(5).any(|w| w == b"hello"));
        let back = unpack_files(&pack).unwrap();
        assert_eq!(back.len(), 3);
        assert_eq!(back[0].1, b"print('hello')\n");
        assert_eq!(back[1].1, vec![7u8; 1000]);
        assert!(back[2].1.is_empty());
        let mut bad = pack.clone();
        let n = bad.len();
        bad[n - 40] ^= 0xff;
        assert!(unpack_files(&bad).is_err());
    }
}
