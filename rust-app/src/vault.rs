//! 保险箱目录、密文清单、开锁验证文件(.gatekey)与远程桌面连接记录。

use crate::{
    crypto,
    enhanced::{self, Key, Kind},
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

pub mod attempts;
pub mod change;
pub mod upgrade;

pub const VAULT_SUBDIR: &str = "加密文件";
pub const GATE_MARKER: &[u8] = b"CryptoVault-Gate-v1";
pub const PROFILES_FILE: &str = ".rdp_profiles";

/// 程序所在目录: 发布态取 exe 路径, 开发态取源码目录(与 Python 版行为一致)。
pub fn program_dir() -> PathBuf {
    if cfg!(debug_assertions) {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    } else {
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|p| p.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."))
    }
}

/// 密文默认存放目录: 程序目录下的「加密文件」子目录, 不存在则创建。
pub fn vault_dir() -> PathBuf {
    let d = program_dir().join(VAULT_SUBDIR);
    let _ = std::fs::create_dir_all(&d);
    d
}

fn enc_stem(name: &str) -> Option<&str> {
    let (stem, ext) = name.rsplit_once('.')?;
    ext.eq_ignore_ascii_case("enc").then_some(stem)
}

pub fn has_enc_extension(name: &str) -> bool {
    enc_stem(name).is_some()
}

/// 仅移除最后一层 .enc 后缀，保留原文件名的大小写和其他扩展名。
pub fn strip_enc(name: &str) -> &str {
    enc_stem(name).unwrap_or(name)
}

fn vault_names(dir: &Path) -> impl Iterator<Item = String> {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let entry = entry.ok()?;
            // 文件操作会复用列表名称，跳过无法无损转换的名称，避免误操作其他文件。
            let name = entry.file_name().into_string().ok()?;
            if name.starts_with('.') || !has_enc_extension(&name) {
                return None;
            }
            // Windows 的目录项已携带类型，只有符号链接需要查询目标。
            let kind = entry.file_type().ok()?;
            (kind.is_file() || (kind.is_symlink() && entry.path().is_file())).then_some(name)
        })
}

/// 首次设置时只需判断有无密文，找到第一项即可停止遍历。
pub fn has_vault_files(dir: &Path) -> bool {
    vault_names(dir).next().is_some()
}

/// 「加密文件」目录下的 .enc 文件名清单(按名排序), 供 GUI 列表。
pub fn list_vault_files() -> Vec<String> {
    list_vault_files_in(&vault_dir())
}

pub(crate) fn list_vault_files_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = vault_names(dir).collect();
    names.sort_unstable();
    names
}

/// 列表条目(完整文件名, 已含 .enc)→ 完整路径。
/// 注意: list_vault_files 返回的名字本身带 .enc, 这里不能再追加。
pub fn enc_path(name: &str) -> PathBuf {
    vault_dir().join(name)
}

/// 开锁验证文件(.gatekey)内容: 用主密码加密固定标记。
///
/// 安全性与 .enc 同级——攻击者拿它试密码的成本和拿任一密文试一样,
/// 不新增离线破解面。
pub fn make_gate_blob(password: &str) -> Result<Vec<u8>, String> {
    crypto::encrypt_kind(GATE_MARKER, password, Kind::Gate).map_err(String::from)
}

/// 只有格式正确且认证未通过时才返回 false，系统故障不能算作输错密码。
pub fn check_gate_blob(blob: &[u8], password: &str) -> Result<bool, String> {
    match crypto::decrypt_kind(blob, password, Kind::Gate) {
        Ok(marker) if marker == GATE_MARKER => Ok(true),
        Ok(_) => Err("验证文件内容异常".into()),
        Err(crypto::CryptoError::Authentication) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct RdpProfile {
    pub ip: String,
    pub username: String,
    pub password: String,
}

impl Drop for RdpProfile {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

/// 已保存的远程桌面连接(加密存于 vault_dir/.rdp_profiles)。
///
/// 返回 (profiles, ok): ok=false 表示记录文件存在但该密码打不开(或损坏),
/// 此时 profiles 为空——调用方不得直接覆盖写回, 否则会静默清空旧记录。
pub fn load_profiles(password: &str, key: Option<&Key>) -> Result<(Vec<RdpProfile>, bool), String> {
    load_profiles_in(&vault_dir(), password, key)
}

fn load_profiles_in(
    dir: &Path,
    password: &str,
    key: Option<&Key>,
) -> Result<(Vec<RdpProfile>, bool), String> {
    let blob = match std::fs::read(dir.join(PROFILES_FILE)) {
        Ok(data) => data,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((vec![], true)),
        Err(e) => return Err(format!("读取连接记录失败：{e}")),
    };
    let plain = match key {
        Some(k) => enhanced::open(k, Kind::Profiles, &blob)
            .ok()
            .map(|(_, p)| p),
        None => crypto::open_matching(&blob, password, Kind::Profiles)?,
    };
    match plain.and_then(|v| serde_json::from_slice(&v).ok()) {
        Some(list) => Ok((list, true)),
        None => Ok((vec![], false)),
    }
}

pub fn save_profiles(
    profiles: &[RdpProfile],
    password: &str,
    key: Option<&Key>,
) -> std::io::Result<()> {
    let data = Zeroizing::new(serde_json::to_vec(profiles)?);
    let blob = match key {
        Some(k) => enhanced::seal(k, Kind::Profiles, "", &data).map_err(std::io::Error::other)?,
        None => {
            crypto::encrypt_kind(&data, password, Kind::Profiles).map_err(std::io::Error::other)?
        }
    };
    crypto::write_atomic(&vault_dir().join(PROFILES_FILE), &blob)
}

/// 环境变量整数解析: 缺失/为空/非数字都回落默认值, 不让启动直接崩。
pub fn env_int(name: &str, default: i64) -> i64 {
    match std::env::var(name) {
        Ok(v) => v.trim().parse().unwrap_or(default),
        Err(_) => default,
    }
}

#[cfg(test)]
pub(crate) fn with_test_dir(test: impl FnOnce(&Path)) {
    let mut id = [0u8; 8];
    getrandom::getrandom(&mut id).unwrap();
    let dir = std::env::temp_dir().join(format!("cryptovault-test-{:x}", u64::from_le_bytes(id)));
    std::fs::create_dir(&dir).unwrap();
    test(&dir);
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enc_suffix_is_case_insensitive_and_removed_once() {
        for (name, stem) in [
            ("笔记.txt.EnC", "笔记.txt"),
            ("保存.enc.enc", "保存.enc"),
            ("A.ENC", "A"),
        ] {
            assert!(has_enc_extension(name));
            assert_eq!(strip_enc(name), stem);
        }
        for name in ["", "enc", "中文", "文件.enc.tmp", "a.enc2"] {
            assert!(!has_enc_extension(name));
            assert_eq!(strip_enc(name), name);
        }
    }

    #[test]
    fn vault_listing_filters_and_sorts_original_names() {
        with_test_dir(|dir| {
            std::fs::create_dir(dir.join("子目录.enc")).unwrap();
            for name in [".hidden.enc", "file.enc.tmp", "plain.txt"] {
                std::fs::write(dir.join(name), []).unwrap();
            }
            assert!(vault_names(dir).next().is_none());
            for name in ["中文.txt.Enc", "z.enc", "a.ENC"] {
                std::fs::write(dir.join(name), []).unwrap();
            }
            assert_eq!(list_vault_files_in(dir), ["a.ENC", "z.enc", "中文.txt.Enc"]);
        });
    }

    #[test]
    fn gate_roundtrip() {
        let blob = make_gate_blob("开锁密码Key1").unwrap();
        assert!(check_gate_blob(&blob, "开锁密码Key1").unwrap());
        assert!(!check_gate_blob(&blob, "错误密码999").unwrap());
        assert!(check_gate_blob(&blob[..15], "开锁密码Key1").is_err());
        let mut bad = blob.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xFF;
        assert!(!check_gate_blob(&bad, "开锁密码Key1").unwrap());
    }

    #[test]
    fn profiles_roundtrip() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        let path = dir.join(PROFILES_FILE);
        let (empty, writable) = load_profiles_in(dir, "test", None).unwrap();
        assert!(empty.is_empty() && writable);
        let list = vec![RdpProfile {
            ip: "1.2.3.4".into(),
            username: "u".into(),
            password: "p".into(),
        }];
        let blob = crypto::encrypt_kind(
            &serde_json::to_vec(&list).unwrap(),
            "档案密码Pw1",
            Kind::Profiles,
        )
        .unwrap();
        std::fs::write(&path, &blob).unwrap();
        let (got, ok) = load_profiles_in(dir, "档案密码Pw1", None).unwrap();
        assert!(ok);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].ip, "1.2.3.4");
        assert_eq!(got[0].username, "u");
        assert_eq!(got[0].password, "p");
        let (empty, writable) = load_profiles_in(dir, "wrong", None).unwrap();
        assert!(empty.is_empty() && !writable);
        assert_eq!(std::fs::read(&path).unwrap(), blob);
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(load_profiles_in(dir, "test", None).is_err());
    }

    #[test]
    fn env_int_tolerant() {
        std::env::set_var("CVT_TEST_ENV_X", "abc");
        assert_eq!(env_int("CVT_TEST_ENV_X", 600), 600);
        std::env::set_var("CVT_TEST_ENV_X", "42");
        assert_eq!(env_int("CVT_TEST_ENV_X", 600), 42);
        std::env::remove_var("CVT_TEST_ENV_X");
        assert_eq!(env_int("CVT_TEST_ENV_X", 600), 600);
    }
}
