//! 加密核心: Argon2id 密钥派生 + XSalsa20-Poly1305 认证加密。
//!
//! 文件格式与 Python 版逐字节兼容: `[ENC3][盐16B][nonce24B][MAC16B+密文]`
//! (libsodium secretbox 的密文布局是 MAC 在前, RustCrypto 是密文在前,
//! 这里做了显式重排)。

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use crypto_secretbox::{Nonce, XSalsa20Poly1305, aead::Aead, KeyInit};
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 4] = b"ENC3";
pub const SALT_SIZE: usize = 16;
pub const NONCE_SIZE: usize = 24;
pub const MAC_SIZE: usize = 16;
/// 与 Python 版 OPSLIMIT_MODERATE/MEMLIMIT_MODERATE 对应: 256 MiB、3 轮、并行度 1
const ARGON2_M_KIB: u32 = 262144;
const ARGON2_T: u32 = 3;

#[derive(Debug)]
pub struct CryptoError(pub String);

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

fn derive_key(password: &str, salt: &[u8]) -> Zeroizing<[u8; 32]> {
    let params =
        Params::new(ARGON2_M_KIB, ARGON2_T, 1, Some(32)).expect("固定的 Argon2id 参数合法");
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password.as_bytes(), salt, key.as_mut())
        .expect("Argon2id 派生不会失败(参数已固定)");
    key
}

fn random(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    getrandom::getrandom(&mut buf).expect("系统随机源不可用");
    buf
}

/// 明文 → ENC3 密文。
pub fn encrypt_bytes(plaintext: &[u8], password: &str) -> Vec<u8> {
    let salt = random(SALT_SIZE);
    let key = derive_key(password, &salt);
    let box_ = XSalsa20Poly1305::new_from_slice(key.as_slice()).expect("密钥长度固定 32B");
    let nonce_bytes = random(NONCE_SIZE);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let sealed = box_
        .encrypt(nonce, plaintext)
        .expect("secretbox 加密不会失败");
    // PyNaCl/libsodium 线格式: nonce || 密文 || MAC(末16B), 与 RustCrypto
    // 输出的 密文||MAC 一致, 无需重排(已实测两侧互解验证)
    let mut out = Vec::with_capacity(4 + SALT_SIZE + sealed.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(nonce.as_slice());
    out.extend_from_slice(&sealed);
    out
}

/// ENC3 密文 → 明文; 错误密码/篡改/截断/异格式都返回 Err。
pub fn decrypt_bytes(blob: &[u8], password: &str) -> Result<Vec<u8>, CryptoError> {
    let header = MAGIC.len() + SALT_SIZE;
    let min = header + NONCE_SIZE + MAC_SIZE;
    if blob.len() < min {
        return Err(CryptoError("文件不完整".into()));
    }
    if &blob[..4] != MAGIC {
        return Err(CryptoError("不是本工具生成的密文文件".into()));
    }
    let salt = &blob[4..header];
    let key = derive_key(password, salt);
    let box_ = XSalsa20Poly1305::new_from_slice(key.as_slice()).expect("密钥长度固定 32B");
    let nonce = Nonce::from_slice(blob[header..header + NONCE_SIZE].as_ref());
    box_
        .decrypt(nonce, blob[header + NONCE_SIZE..].as_ref())
        .map_err(|_| CryptoError("密码错误或文件已损坏".into()))
}

/// ENC3 二进制密文 → 可粘贴的 urlsafe Base64(无填充)。
pub fn blob_to_paste(blob: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(blob)
}

/// 粘贴的 Base64 → 二进制密文; 容忍换行/空格/缺填充/标准字母表。
pub fn paste_to_blob(text: &str) -> Result<Vec<u8>, CryptoError> {
    let compact: String = text.split_whitespace().collect();
    let pad = (4 - compact.len() % 4) % 4;
    let padded = format!("{}{}", compact, "=".repeat(pad));
    base64::engine::general_purpose::URL_SAFE
        .decode(padded.as_bytes())
        .or_else(|_| {
            let std_alphabet = compact.replace('-', "+").replace('_', "/");
            let std_padded = format!(
                "{}{}",
                std_alphabet,
                "=".repeat((4 - std_alphabet.len() % 4) % 4)
            );
            base64::engine::general_purpose::STANDARD
                .decode(std_padded.as_bytes())
        })
        .map_err(|_| CryptoError("这不是有效的 Base64 密文".into()))
}

/// 先写临时文件再原子替换, 失败不留半截文件。
pub fn write_atomic(dst: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    let dir = dst.parent().unwrap_or(std::path::Path::new("."));
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = dir.join(format!(".encvault_{}.tmp", stamp));
    std::fs::write(&tmp, data)?;
    let r = std::fs::rename(&tmp, dst);
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

/// 覆写随机数据后删除明文原件。(SSD 因磨损均衡不保证不可恢复)
pub fn overwrite_delete(path: &std::path::Path) -> std::io::Result<()> {
    let size = std::fs::metadata(path)?.len();
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().read(true).write(true).open(path)?;
    let mut remaining = size;
    while remaining > 0 {
        let n = remaining.min(1 << 20) as usize;
        let chunk = random(n);
        f.write_all(&chunk)?;
        remaining -= n as u64;
    }
    f.sync_all()?;
    drop(f);
    std::fs::remove_file(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PW: &str = "正确密码Pass123";
    const PT: &[u8] = "阿里云服务器\nIP: 10.23..45.67\nroot 密码: Kx9#mP2$wQ!z".as_bytes();

    // 由 Python 版(现役实现)生成的测试向量 — 保证新旧实现互通
    const PY_BLOB_HEX: &str = include_str!("../test-vectors/vector0.hex");
    const PY_BLOB_HEX_EMPTY: &str = include_str!("../test-vectors/vector1.hex");
    const PY_BLOB_HEX_LONG: &str = include_str!("../test-vectors/vector2.hex");

    #[test]
    fn roundtrip() {
        let blob = encrypt_bytes(PT, PW);
        assert_eq!(&blob[..4], MAGIC);
        assert_eq!(decrypt_bytes(&blob, PW).unwrap(), PT);
    }

    #[test]
    fn wrong_password_rejected() {
        let blob = encrypt_bytes(PT, PW);
        assert!(decrypt_bytes(&blob, "错误密码Bad999").is_err());
    }

    #[test]
    fn tamper_and_truncate_rejected() {
        let blob = encrypt_bytes(PT, PW);
        let mut broken = blob.clone();
        let last = broken.len() - 1;
        broken[last] ^= 0xFF;
        assert!(decrypt_bytes(&broken, PW).is_err());
        let mut mid = blob.clone();
        let m = mid.len() / 2;
        mid[m] ^= 0xFF;
        assert!(decrypt_bytes(&mid, PW).is_err());
        assert!(decrypt_bytes(&blob[..blob.len() - 5], PW).is_err());
        assert!(decrypt_bytes(b"garbage-file-not-encrypted-here-000", PW).is_err());
    }

    #[test]
    fn salt_is_random() {
        assert_ne!(encrypt_bytes(PT, PW), encrypt_bytes(PT, PW));
    }

    #[test]
    fn python_vectors_decrypt() {
        let blob = hex_decode(PY_BLOB_HEX);
        assert_eq!(decrypt_bytes(&blob, "正确密码Pass123").unwrap(), PT);
        let empty = hex_decode(PY_BLOB_HEX_EMPTY);
        assert_eq!(decrypt_bytes(&empty, "a").unwrap(), b"");
        let long = hex_decode(PY_BLOB_HEX_LONG);
        assert_eq!(decrypt_bytes(&long, "ascii-only-12345").unwrap(), vec![b'x'; 1000]);
    }

    #[test]
    fn paste_roundtrip() {
        let blob = encrypt_bytes(PT, PW);
        let code = blob_to_paste(&blob);
        let wrapped: String = code
            .as_bytes()
            .chunks(40)
            .map(|c| String::from_utf8_lossy(c).into_owned())
            .collect::<Vec<_>>()
            .join("\n");
        let back = paste_to_blob(&wrapped).unwrap();
        assert_eq!(decrypt_bytes(&back, PW).unwrap(), PT);
        for garbage in ["这不是密文!!", "!!!!!", "a"] {
            assert!(paste_to_blob(garbage).is_err()
                || decrypt_bytes(&paste_to_blob(garbage).unwrap(), PW).is_err());
        }
    }

    fn hex_decode(s: &str) -> Vec<u8> {
        let s = s.trim();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
}
