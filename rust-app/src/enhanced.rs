//! ENC4 v4 使用 libsodium SecretStream。v1–v3 沿用各自的派生规则和 STREAM BE32。
use crate::crypto::atomic;
use libsodium_rs::crypto_aead::xchacha20poly1305 as aead;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

#[cfg(test)]
mod compatibility;
#[cfg(test)]
mod interop;
mod kdf;
mod records;
pub use kdf::check_composite_backend;
use records::{layout, Object};

type Result<T> = std::result::Result<T, String>;

pub const MAGIC: &[u8; 4] = b"ENC4";
pub const KEY_MAGIC: &[u8; 8] = b"CVKEY4\r\n";
const LEGACY: u8 = 1;
const SODIUM: u8 = 2;
const COMPOSITE: u8 = 3;
const SECRETSTREAM: u8 = 4;
const PREFIX: usize = 39; // magic, revision, memory GiB, hardware, 32-byte salt
const META: usize = 1024;
const CHUNK: usize = 1024 * 1024;
const AUTH: &str = "无法验证密文，请检查密码、密钥文件和文件完整性";
const INVALID: &str = "不支持的 ENC4 版本或已损坏的文件";

pub use crate::crypto::Kind;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Profile([u8; PREFIX]);

pub struct Key {
    pub profile: Profile,
    // 只用于确认外部凭据是否与启用保护时一致，不包含主密码或派生密钥。
    pub(crate) factor_id: [u8; 32],
    cipher: aead::Key,
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0; N];
    getrandom::getrandom(&mut b).map_err(|_| "系统随机源不可用")?;
    Ok(b)
}

pub fn random_filename() -> Result<String> {
    Ok(format!("{:032x}.enc", u128::from_be_bytes(random()?)))
}

pub fn password_policy(pw: &str) -> Result<()> {
    let mut distinct = std::collections::HashSet::new();
    if pw.trim().chars().count() < 16 || pw.chars().filter(|c| distinct.insert(*c)).count() < 6 {
        return Err("请使用至少 16 个字符，包含至少 6 种不同字符".into());
    }
    Ok(())
}

fn io_error(err: io::Error) -> String {
    err.to_string()
}

pub fn generate_keyfile(path: &Path, vault: &Path) -> Result<()> {
    let parent = path.parent().ok_or("请选择密钥保存位置")?;
    if path
        .extension()
        .is_none_or(|ext| !ext.eq_ignore_ascii_case("cvkey"))
    {
        return Err("请使用 .cvkey 扩展名".into());
    }
    ensure_external(parent, vault)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent).map_err(io_error)?;
    let mut secret = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(secret.as_mut()).map_err(|_| "系统随机源不可用")?;
    tmp.write_all(KEY_MAGIC)
        .and_then(|_| tmp.write_all(secret.as_ref()))
        .and_then(|_| tmp.as_file().sync_all())
        .map_err(io_error)?;
    tmp.persist_noclobber(path)
        .map_err(|e| format!("无法创建密钥，已有文件不会被覆盖。{}", e.error))?;
    Ok(())
}

fn ensure_external(path: &Path, vault: &Path) -> Result<()> {
    let dir = vault.canonicalize().map_err(io_error)?;
    let canonical = path.canonicalize().map_err(io_error)?;
    if canonical
        .ancestors()
        .any(|p| p.as_os_str().eq_ignore_ascii_case(dir.as_os_str()))
    {
        return Err("请从保险箱以外的位置选择密钥文件".into());
    }
    Ok(())
}

pub fn check_keyfile(path: &Path, vault: &Path) -> Result<()> {
    ensure_external(path, vault)?;
    read_keyfile(path).map(drop)
}

fn read_keyfile(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let mut f = File::open(path).map_err(|e| format!("无法打开密钥文件：{e}"))?;
    let mut magic = [0; 8];
    let mut secret = Zeroizing::new(Vec::with_capacity(52));
    secret.resize(32, 0);
    if f.read_exact(&mut magic).is_err()
        || &magic != KEY_MAGIC
        || f.read_exact(&mut secret).is_err()
        || f.read(&mut [0]).map_err(io_error)? != 0
    {
        return Err("不是有效的 CryptoVault 密钥文件".into());
    }
    Ok(secret)
}

impl Profile {
    pub fn new(gib: u8, hardware: bool) -> Result<Self> {
        let mut p = [0; PREFIX];
        p[..4].copy_from_slice(MAGIC);
        p[4..7].copy_from_slice(&[SECRETSTREAM, gib, hardware as u8]);
        p[7..].copy_from_slice(&random::<32>()?);
        Self::parse(&p)
    }

    pub fn parse(data: &[u8]) -> Result<Self> {
        let p: [u8; PREFIX] = data
            .get(..PREFIX)
            .ok_or(INVALID)?
            .try_into()
            .map_err(|_| INVALID)?;
        if &p[..4] != MAGIC
            || !matches!(p[4], LEGACY | SODIUM | COMPOSITE | SECRETSTREAM)
            || !matches!(p[5], 1 | 2)
            || p[6] > 1
        {
            return Err(INVALID.into());
        }
        Ok(Self(p))
    }

    pub fn from_file(path: &Path) -> Result<Self> {
        let mut p = [0; PREFIX];
        File::open(path)
            .and_then(|mut f| f.read_exact(&mut p))
            .map_err(io_error)?;
        Self::parse(&p)
    }

    pub fn gib(self) -> u8 {
        self.0[5]
    }
    pub fn needs_upgrade(self) -> bool {
        self.0[4] != SECRETSTREAM
    }
    pub fn kdf_label(self) -> &'static str {
        match self.0[4] {
            LEGACY => "旧版派生 v1",
            SODIUM => "旧版派生 v2",
            COMPOSITE => "复合密钥 v3",
            SECRETSTREAM => "复合密钥 v4 · SecretStream",
            _ => "未知版本",
        }
    }
    pub fn hardware(self) -> bool {
        self.0[6] == 1
    }

    pub fn unlock(self, password: &str, keyfile: &Path) -> Result<Key> {
        libsodium_rs::ensure_init().map_err(|_| "无法初始化加密库")?;
        let mut secret = read_keyfile(keyfile)?;
        let salt: &[u8; 32] = self.0[7..].try_into().map_err(|_| INVALID)?;
        if self.hardware() {
            let token = crate::hardware::response(salt)?;
            secret.extend_from_slice(&*token);
        }
        kdf::derive(self, password, &secret)
    }
}

pub fn is_enhanced(path: &Path) -> bool {
    let mut magic = [0; 4];
    File::open(path)
        .and_then(|mut f| f.read_exact(&mut magic))
        .is_ok()
        && &magic == MAGIC
}

pub fn matches_file(key: &Key, path: &Path) -> Result<bool> {
    Ok(Profile::from_file(path)? == key.profile)
}

pub fn validate_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() >= META
        || name.ends_with([' ', '.'])
        || name
            .chars()
            .any(|c| c.is_control() || "\\/:*?\"<>|".contains(c))
    {
        return Err("文件名无效，请勿使用路径或特殊字符".into());
    }
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "AUX" | "CON" | "NUL" | "PRN" | "CONIN$" | "CONOUT$"
    ) || (stem.starts_with("COM") || stem.starts_with("LPT"))
        && stem[3..].len() == 1
        && stem.as_bytes()[3].is_ascii_digit()
    {
        return Err("请勿使用 Windows 保留设备名".into());
    }
    Ok(())
}

pub fn seal(key: &Key, kind: Kind, name: &str, data: &[u8]) -> Result<Vec<u8>> {
    let mut blob = Vec::new();
    let obj = Object::start(key, kind, name, data.len() as u64, &mut blob)?;
    obj.encrypt(&mut &data[..], &mut blob)?;
    Ok(blob)
}

pub fn open(key: &Key, kind: Kind, mut blob: &[u8]) -> Result<(String, Zeroizing<Vec<u8>>)> {
    let (obj, name) = Object::read(key, kind, &mut blob)?;
    if obj.len > blob.len() as u64 {
        return Err(INVALID.into());
    }
    let mut data = Zeroizing::new(Vec::with_capacity(obj.len as usize));
    obj.decrypt(&mut blob, &mut *data)?;
    Ok((name, data))
}

/// 仅格式、版本和参数均与当前会话相符的验证文件才可用于主密码计次。
pub fn check_gate(key: &Key, blob: &[u8], marker: &[u8]) -> Result<bool> {
    let (header, tag) = layout(key.profile);
    if blob.len() != header + META + 2 * tag + marker.len()
        || Profile::parse(blob)? != key.profile
        || blob[PREFIX] != Kind::Gate as u8
        || blob[header - 8..header] != (marker.len() as u64).to_le_bytes()
    {
        return Err("验证文件格式或密钥派生参数已变化，请重新打开保险箱".into());
    }
    // 元数据认证成功已证明持有正确密钥。之后的损坏不能计为输错密码。
    let mut src = blob;
    let (obj, _) = match Object::read(key, Kind::Gate, &mut src) {
        Err(e) if e == AUTH => return Ok(false),
        other => other?,
    };
    let mut data = Zeroizing::new(Vec::with_capacity(marker.len()));
    obj.decrypt(&mut src, &mut *data)?;
    if data.as_slice() != marker {
        return Err("验证文件内容异常".into());
    }
    Ok(true)
}

pub fn verify_file(key: &Key, src: &Path) -> Result<()> {
    let mut input = File::open(src).map_err(io_error)?;
    let (obj, _) = Object::read(key, Kind::File, &mut input)?;
    obj.decrypt(&mut input, &mut io::sink())
}

pub fn metadata(key: &Key, src: &Path) -> Result<String> {
    let mut f = File::open(src).map_err(io_error)?;
    Object::read(key, Kind::File, &mut f).map(|(_, name)| name)
}

pub fn preview(key: &Key, src: &Path) -> Result<(String, Zeroizing<Vec<u8>>)> {
    let mut f = File::open(src).map_err(io_error)?;
    let (obj, name) = Object::read(key, Kind::File, &mut f)?;
    if obj.len > 8 * 1024 * 1024 {
        return Err("超过 8 MiB，请使用「还原文件」流式导出".into());
    }
    let mut data = Zeroizing::new(Vec::with_capacity(obj.len as usize));
    obj.decrypt(&mut f, &mut *data)?;
    Ok((name, data))
}

pub fn encrypt_file(key: &Key, src: &Path, name: &str, dst: &Path) -> Result<()> {
    let mut input = File::open(src).map_err(io_error)?;
    let len = input.metadata().map_err(io_error)?.len();
    atomic(dst, false, |out| {
        let obj = Object::start(key, Kind::File, name, len, out)?;
        obj.encrypt(&mut input, out)
    })
}

/// 迁移普通模式的 SecretStream 文件。明文只经过内存中的分块缓冲。
pub(crate) fn stage_stream(
    dst: &Path,
    key: &Key,
    name: &str,
    len: u64,
    src: &mut impl Read,
) -> Result<()> {
    use std::io::Seek;
    atomic(dst, false, |out| {
        Object::start(key, Kind::File, name, len, out)?.encrypt(src, out)?;
        out.rewind().map_err(io_error)?;
        let (check, got_name) = Object::read(key, Kind::File, out)?;
        if got_name != name || check.len != len {
            return Err("新密文校验失败".into());
        }
        check.decrypt(out, &mut io::sink())
    })
}

/// 迁移 ENC3 时已经持有完整明文。按块写入、读回比对，不再分配整份新密文和验证副本。
pub(crate) fn stage_verified(
    dst: &Path,
    key: &Key,
    kind: Kind,
    name: &str,
    plain: &[u8],
) -> Result<()> {
    use std::io::Seek;
    const MISMATCH: &str = "新密文校验失败";
    atomic(dst, false, |out| {
        let len = plain.len() as u64;
        Object::start(key, kind, name, len, out)?.encrypt(&mut &plain[..], out)?;
        out.rewind().map_err(io_error)?;
        let (check, got_name) = Object::read(key, kind, out)?;
        if got_name != name || check.len != len {
            return Err(MISMATCH.into());
        }
        let mut expected = plain;
        check.read_chunks(out, |_, _, chunk| {
            expected = expected.strip_prefix(chunk).ok_or(MISMATCH)?;
            Ok(())
        })?;
        if !expected.is_empty() {
            return Err(MISMATCH.into());
        }
        Ok(())
    })
}

pub fn is_keyfile(path: &Path) -> bool {
    let mut magic = [0; 8];
    File::open(path)
        .and_then(|mut f| f.read_exact(&mut magic))
        .is_ok()
        && &magic == KEY_MAGIC
}

pub fn validate_restore_path(src: &Path, dst: &Path) -> Result<()> {
    if dst == src
        || dst
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("cvkey") || e.eq_ignore_ascii_case("enc"))
        || dst.file_name().is_some_and(|n| {
            n.eq_ignore_ascii_case(".gatekey") || n.eq_ignore_ascii_case(".rdp_profiles")
        })
        || is_keyfile(dst)
    {
        return Err("请另选还原位置，不能覆盖密文或密钥".into());
    }
    Ok(())
}

pub fn restore_file(key: &Key, src: &Path, dst: &Path) -> Result<()> {
    validate_restore_path(src, dst)?;
    let mut input = File::open(src).map_err(io_error)?;
    let (obj, _) = Object::read(key, Kind::File, &mut input)?;
    atomic(dst, true, |out| obj.decrypt(&mut input, out))
}

fn rewrite(old: &Key, new: &Key, src: &Path, dst: &Path, rename: Option<&str>) -> Result<()> {
    atomic(dst, rename.is_some(), |out| {
        let mut input = File::open(src).map_err(io_error)?;
        let (from, name) = Object::read(old, Kind::File, &mut input)?;
        let mut to = Object::start(new, Kind::File, rename.unwrap_or(&name), from.len, out)?;
        from.read_chunks(&mut input, |i, last, buf| to.write(i, last, buf, out))?;
        use std::io::Seek;
        out.rewind().map_err(io_error)?;
        let (check, _) = Object::read(new, Kind::File, out)?;
        check.decrypt(out, &mut io::sink())
    })
}

pub fn rename_file(key: &Key, src: &Path, name: &str) -> Result<()> {
    rewrite(key, key, src, src, Some(name))
}

pub fn reencrypt(old: &Key, new: &Key, src: &Path, dst: &Path) -> Result<()> {
    rewrite(old, new, src, dst, None)
}

/// 发布包自检仅处理内存中的合成数据，不派生或读取用户凭据。
pub fn check_stream_backend() -> Result<()> {
    let key = Key {
        profile: Profile::new(1, false)?,
        factor_id: [0; 32],
        cipher: aead::Key::generate(),
    };
    let sample = b"SecretStream";
    let mut blob = seal(&key, Kind::Paste, "", sample)?;
    if blob[4] != SECRETSTREAM || open(&key, Kind::Paste, &blob)?.1.as_slice() != sample {
        return Err(INVALID.into());
    }
    blob.pop();
    if open(&key, Kind::Paste, &blob).is_ok() {
        return Err(INVALID.into());
    }
    Ok(())
}

#[cfg(test)]
pub fn test_key(byte: u8) -> Key {
    libsodium_rs::ensure_init().unwrap();
    let mut profile = Profile::new(1, false).unwrap();
    profile.0[7..].fill(byte);
    Key {
        profile,
        factor_id: [byte; 32],
        cipher: aead::Key::from([byte; 32]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::with_test_dir;
    use std::fs;

    #[test]
    fn encrypts_names_and_binds_kind_and_key() {
        let key = test_key(7);
        let label = "private-name.txt";
        for len in [0, 1, CHUNK, CHUNK + 1] {
            let data = vec![42; len];
            let blob = seal(&key, Kind::File, label, &data).unwrap();
            assert_eq!(&blob[..4], MAGIC);
            assert!(!blob.windows(label.len()).any(|b| b == label.as_bytes()));
            let (name, plain) = open(&key, Kind::File, &blob).unwrap();
            assert_eq!(name, label);
            assert_eq!(*plain, data);
            assert!(open(&key, Kind::Paste, &blob).is_err());
            let mut other = test_key(8);
            other.profile = key.profile;
            assert!(open(&other, Kind::File, &blob).is_err());
        }
    }

    #[test]
    fn rejects_modified_header_reordered_truncated_and_extra_records() {
        let key = test_key(1);
        let mut data = vec![1; 2 * CHUNK + 3];
        data[0] = 5;
        let blob = seal(&key, Kind::File, "备忘录", &data).unwrap();
        let (header, tag) = layout(key.profile);
        let start = header + META + tag;
        for i in [
            4,
            5,
            6,
            7,
            PREFIX,
            PREFIX + 1,
            header - 1,
            header,
            start,
            start + CHUNK,
            blob.len() - 1,
        ] {
            let mut changed = blob.clone();
            changed[i] ^= 4;
            assert!(open(&key, Kind::File, &changed).is_err());
        }
        let mut changed = blob.clone();
        let (one, rest) = changed[start..].split_at_mut(CHUNK + tag);
        one.swap_with_slice(&mut rest[..CHUNK + tag]);
        assert!(open(&key, Kind::File, &changed).is_err());
        assert!(open(&key, Kind::File, &blob[..blob.len() - 1]).is_err());
        let mut extra = blob;
        extra.push(0);
        assert!(open(&key, Kind::File, &extra).is_err());
    }

    #[test]
    fn streams_rename_restore_preserves_destination_on_failure() {
        with_test_dir(|dir| {
            let key = test_key(1);
            let src = dir.join("source");
            let dst = dir.join("object.enc");
            let plain = dir.join("out");
            fs::write(&src, vec![8; CHUNK * 2 + 182]).unwrap();
            encrypt_file(&key, &src, "原名", &dst).unwrap();
            rename_file(&key, &dst, "新名.txt").unwrap();
            assert_eq!(metadata(&key, &dst).unwrap(), "新名.txt");
            restore_file(&key, &dst, &plain).unwrap();
            assert_eq!(fs::read(&plain).unwrap(), fs::read(&src).unwrap());
            fs::write(&plain, b"original").unwrap();
            let mut blob = fs::read(&dst).unwrap();
            blob.pop();
            fs::write(&dst, blob).unwrap();
            assert!(restore_file(&key, &dst, &plain).is_err());
            assert_eq!(fs::read(&plain).unwrap(), b"original");
        });
    }

    #[test]
    fn keyfile_validation_does_not_overwrite() {
        with_test_dir(|dir| {
            let vault = dir.join("vault");
            fs::create_dir(&vault).unwrap();
            let file = dir.join("key.cvkey");
            assert!(generate_keyfile(&vault.join("key.cvkey"), &vault).is_err());
            generate_keyfile(&file, &vault).unwrap();
            let old = read_keyfile(&file).unwrap();
            let renamed = dir.join("renamed.txt");
            fs::copy(&file, &renamed).unwrap();
            assert!(validate_restore_path(&vault.join("old.enc"), &renamed).is_err());
            for name in [".GATEKEY", ".RDP_profiles", "a.CVKEY", "b.ENC"] {
                assert!(validate_restore_path(&vault.join("old.enc"), &vault.join(name)).is_err());
            }
            assert!(generate_keyfile(&file, &vault).is_err());
            assert_eq!(old, read_keyfile(&file).unwrap());
            fs::write(&file, [0; 40]).unwrap();
            assert!(read_keyfile(&file).is_err());
        });
        assert!(password_policy("short").is_err());
        assert!(password_policy("1111111111111111").is_err());
        assert!(Profile::new(3, false).is_err());
        assert!(validate_name("../test").is_err());
    }

    #[test]
    fn real_kdf_keyfile_and_password_required() {
        with_test_dir(|dir| {
            let vault = dir.join("vault");
            fs::create_dir(&vault).unwrap();
            let a = dir.join("a.cvkey");
            let b = dir.join("b.cvkey");
            generate_keyfile(&a, &vault).unwrap();
            generate_keyfile(&b, &vault).unwrap();
            let profile = Profile::new(1, false).unwrap();
            let pw = "enhanced test only 448!";
            let key = profile.unlock(pw, &a).unwrap();
            let sealed = seal(&key, Kind::Paste, "", b"hello").unwrap();
            for (phrase, file, ok) in [(pw, &a, true), (pw, &b, false), ("wrong", &a, false)] {
                let derived = Profile::parse(&sealed)
                    .unwrap()
                    .unlock(phrase, file)
                    .unwrap();
                assert_eq!(derived.factor_id == key.factor_id, file == &a);
                assert_eq!(open(&derived, Kind::Paste, &sealed).is_ok(), ok);
            }
        });
    }
}
