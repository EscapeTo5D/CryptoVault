//! 普通模式新写入使用 ENC5 SecretStream，保留旧 Rust、Python 版本的 ENC3 读取。
use base64::Engine;
use libsodium_rs::{crypto_pwhash::argon2id, crypto_secretbox as secretbox};
use std::{fs::File, path::Path};
use zeroize::Zeroizing;

#[cfg(test)]
mod interop;
mod stream;
pub use stream::{
    check_standard_backend, encrypt_file, encrypt_kind, open_file, open_matching_file,
    restore_file, seal_file_to, verify_matching, OpenedFile, STREAM_MAGIC,
};
pub(crate) use stream::{matches_header, HEADER as STREAM_HEADER};

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Gate = 1,
    File = 2,
    Paste = 3,
    Profiles = 4,
}

pub const MAGIC: &[u8; 4] = b"ENC3";
pub const SALT_SIZE: usize = argon2id::SALTBYTES;
pub const NONCE_SIZE: usize = secretbox::NONCEBYTES;
pub const MAC_SIZE: usize = secretbox::MACBYTES;
const PARAMS: usize = SALT_SIZE + NONCE_SIZE;
const HEADER: usize = MAGIC.len() + PARAMS;
// 两个普通格式的固定参数，libsodium 的内存单位为字节。
const ARGON2_MEMORY: usize = 256 * 1024 * 1024;
const ARGON2_T: u64 = 3;

/// 只用于两次输入或与已解锁会话比对。长度不同会提前返回，等长内容由
/// sodium_memcmp 比较。解锁本身仍须派生密钥并通过密文认证。
pub fn passwords_match(a: &str, b: &str) -> bool {
    libsodium_rs::utils::memcmp(a.as_bytes(), b.as_bytes())
}

#[derive(Debug)]
pub enum CryptoError {
    Invalid(&'static str),
    Corrupt,
    Authentication,
    Backend(&'static str),
    Io(std::io::Error),
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Invalid(msg) | Self::Backend(msg) => msg,
            Self::Corrupt => "密文格式或完整性异常，请检查文件是否损坏",
            Self::Authentication => "密码错误或文件已损坏",
            Self::Io(e) => return e.fmt(f),
        })
    }
}

impl std::error::Error for CryptoError {}

impl From<std::io::Error> for CryptoError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<CryptoError> for String {
    fn from(e: CryptoError) -> Self {
        e.to_string()
    }
}

fn derive_key(password: &str, salt: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    libsodium_rs::ensure_init().map_err(|_| CryptoError::Backend("无法初始化加密库"))?;
    let bytes = Zeroizing::new(
        argon2id::pwhash(
            secretbox::KEYBYTES,
            password.as_bytes(),
            salt,
            ARGON2_T,
            ARGON2_MEMORY,
        )
        .map_err(|_| CryptoError::Backend("密钥派生失败，请检查可用内存后重试"))?,
    );
    Ok(bytes)
}

fn legacy_key(password: &str, salt: &[u8]) -> Result<secretbox::Key, CryptoError> {
    secretbox::Key::from_bytes(&derive_key(password, salt)?)
        .map_err(|_| CryptoError::Backend("密钥长度异常"))
}

#[cfg(test)]
pub fn legacy_test_blob(plaintext: &[u8], password: &str) -> Vec<u8> {
    let mut params = [0; PARAMS];
    getrandom::getrandom(&mut params).unwrap();
    seal_with_params(plaintext, password, &params).unwrap()
}

#[cfg(test)]
fn seal_with_params(
    plaintext: &[u8],
    password: &str,
    params: &[u8; PARAMS],
) -> Result<Vec<u8>, CryptoError> {
    let (salt, nonce) = params.split_at(SALT_SIZE);
    let key = legacy_key(password, salt)?;
    let nonce = secretbox::Nonce::try_from_slice(nonce)
        .map_err(|_| CryptoError::Backend("加密参数长度异常"))?;
    let sealed = secretbox::seal(plaintext, &nonce, &key);
    let mut out = Vec::with_capacity(HEADER + sealed.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(params);
    out.extend_from_slice(&sealed);
    Ok(out)
}

pub fn decrypt_kind(blob: &[u8], password: &str, kind: Kind) -> Result<Vec<u8>, CryptoError> {
    if blob.starts_with(STREAM_MAGIC) {
        return stream::decrypt(blob, password, kind);
    }
    if blob.len() < HEADER + MAC_SIZE {
        return Err(CryptoError::Invalid("文件不完整"));
    }
    if !blob.starts_with(MAGIC) {
        return Err(CryptoError::Invalid("不是本工具生成的密文文件"));
    }
    let (salt, nonce) = blob[MAGIC.len()..HEADER].split_at(SALT_SIZE);
    let key = legacy_key(password, salt)?;
    let nonce = secretbox::Nonce::try_from_slice(nonce)
        .map_err(|_| CryptoError::Invalid("密文参数长度异常"))?;
    secretbox::open(&blob[HEADER..], &nonce, &key).map_err(|_| CryptoError::Authentication)
}

/// 尝试打开混合目录中的普通密文。库错误必须中止操作，不能当成独立密码文件跳过。
pub fn open_matching(
    blob: &[u8],
    password: &str,
    kind: Kind,
) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    match decrypt_kind(blob, password, kind) {
        Ok(data) => Ok(Some(Zeroizing::new(data))),
        Err(CryptoError::Authentication | CryptoError::Invalid(_)) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
pub fn encrypt_bytes(plain: &[u8], password: &str) -> Result<Vec<u8>, CryptoError> {
    encrypt_kind(plain, password, Kind::File)
}

#[cfg(test)]
pub fn decrypt_bytes(blob: &[u8], password: &str) -> Result<Vec<u8>, CryptoError> {
    decrypt_kind(blob, password, Kind::File)
}

/// 二进制密文 → 可粘贴的 urlsafe Base64(无填充)。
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
            base64::engine::general_purpose::STANDARD.decode(std_padded.as_bytes())
        })
        .map_err(|_| CryptoError::Invalid("这不是有效的 Base64 密文"))
}

/// 普通模式和增强模式都在目标旁写临时文件，全部校验通过后才发布。
pub(crate) fn atomic(
    dst: &Path,
    replace: bool,
    write: impl FnOnce(&mut File) -> Result<(), String>,
) -> Result<(), String> {
    let mut tmp = tempfile::NamedTempFile::new_in(dst.parent().ok_or("无效的目标目录")?)
        .map_err(|e| e.to_string())?;
    write(tmp.as_file_mut())?;
    tmp.as_file().sync_all().map_err(|e| e.to_string())?;
    if replace {
        tmp.persist(dst)
    } else {
        tmp.persist_noclobber(dst)
    }
    .map_err(|e| e.error.to_string())?;
    Ok(())
}

/// 先写临时文件再原子替换, 失败不留半截文件。
pub fn write_atomic(dst: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    let dir = dst.parent().unwrap_or(std::path::Path::new("."));
    use std::io::Write;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    tmp.persist(dst).map(|_| ()).map_err(|e| e.error)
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
    fn passwords_match_exact_utf8_bytes() {
        libsodium_rs::ensure_init().unwrap();
        for pw in ["", "a\0b", "前缀🔑", "\u{feff}e\u{301}"] {
            assert!(passwords_match(pw, pw));
        }
        for (a, b) in [
            ("same-tail", "Same-tail"),
            ("same-head0", "same-head1"),
            ("a\0b", "a\0c"),
            ("a", "a\0"),
            ("é", "e\u{301}"),
            ("钥匙", "钥匙 "),
        ] {
            assert!(!passwords_match(a, b));
        }
    }

    #[test]
    fn opens_previous_rust_release_and_reproduces_its_wire_format() {
        println!("libsodium {}", libsodium_rs::version::version_string());
        // 换库前由本项目的 crypto_secretbox 0.1.1 生成的合成样本。
        let blob = hex_decode(include_str!("../test-vectors/legacy-rust-enc3.hex"));
        let pw = "fixture-旧版";
        let data = b"legacy Rust ENC3\0\xff";
        assert_eq!(decrypt_bytes(&blob, pw).unwrap(), data);
        let params = blob[4..44].try_into().unwrap();
        assert_eq!(seal_with_params(data, pw, params).unwrap(), blob);
    }

    #[test]
    fn rejected_kdf_parameters_are_backend_errors() {
        // 用无效长度模拟库调用失败，无需耗尽测试机内存。
        assert!(matches!(
            derive_key("test", &[]),
            Err(CryptoError::Backend(_))
        ));
    }

    #[test]
    fn roundtrip() {
        let blob = encrypt_bytes(PT, PW).unwrap();
        assert_eq!(&blob[..6], b"ENC5\x01\x02");
        assert_eq!(blob.len(), 54 + PT.len() + 17);
        assert_eq!(decrypt_bytes(&blob, PW).unwrap(), PT);
    }

    #[test]
    fn wrong_password_rejected() {
        let blob = encrypt_bytes(PT, PW).unwrap();
        assert!(matches!(
            decrypt_bytes(&blob, "错误密码Bad999"),
            Err(CryptoError::Authentication)
        ));
    }

    #[test]
    fn tamper_and_truncate_rejected() {
        let blob = encrypt_bytes(PT, PW).unwrap();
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
        let first = encrypt_bytes(PT, PW).unwrap();
        let second = encrypt_bytes(PT, PW).unwrap();
        assert_ne!(&first[6..22], &second[6..22]);
        assert_ne!(&first[22..46], &second[22..46]);
    }

    #[test]
    fn python_vectors_decrypt() {
        let blob = hex_decode(PY_BLOB_HEX);
        assert_eq!(decrypt_bytes(&blob, "正确密码Pass123").unwrap(), PT);
        let empty = hex_decode(PY_BLOB_HEX_EMPTY);
        assert_eq!(decrypt_bytes(&empty, "a").unwrap(), b"");
        let long = hex_decode(PY_BLOB_HEX_LONG);
        assert_eq!(
            decrypt_bytes(&long, "ascii-only-12345").unwrap(),
            vec![b'x'; 1000]
        );
    }

    #[test]
    fn paste_roundtrip() {
        let blob = encrypt_bytes(PT, PW).unwrap();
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
            assert!(
                paste_to_blob(garbage).is_err()
                    || decrypt_bytes(&paste_to_blob(garbage).unwrap(), PW).is_err()
            );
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
