//! 保险箱目录、密文清单、开锁验证文件(.gatekey)与远程桌面连接记录。

use crate::crypto;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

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

/// 「加密文件」目录下的 .enc 文件名清单(按名排序), 供 GUI 列表。
pub fn list_vault_files() -> Vec<String> {
    let d = vault_dir();
    let Ok(rd) = std::fs::read_dir(&d) else {
        return vec![];
    };
    let mut names: Vec<String> = rd
        .flatten()
        .filter(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let p = e.path();
            name.to_lowercase().ends_with(".enc")
                && !name.starts_with('.')
                && p.is_file()
        })
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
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
pub fn make_gate_blob(password: &str) -> Vec<u8> {
    crypto::encrypt_bytes(GATE_MARKER, password)
}

pub fn check_gate_blob(blob: &[u8], password: &str) -> bool {
    matches!(crypto::decrypt_bytes(blob, password), Ok(p) if p == GATE_MARKER)
}

#[derive(Serialize, Deserialize, Clone)]
pub struct RdpProfile {
    pub ip: String,
    pub username: String,
    pub password: String,
}

/// 已保存的远程桌面连接(加密存于 vault_dir/.rdp_profiles)。
///
/// 返回 (profiles, ok): ok=false 表示记录文件存在但该密码打不开(或损坏),
/// 此时 profiles 为空——调用方不得直接覆盖写回, 否则会静默清空旧记录。
pub fn load_profiles(password: &str) -> (Vec<RdpProfile>, bool) {
    let Ok(blob) = std::fs::read(vault_dir().join(PROFILES_FILE)) else {
        return (vec![], true); // 没有记录文件 = 空清单, 正常
    };
    match crypto::decrypt_bytes(&blob, password) {
        Err(_) => (vec![], false),
        Ok(data) => match serde_json::from_slice(&data) {
            Ok(list) => (list, true),
            Err(_) => (vec![], true), // 密码正确但内容损坏: 视作空
        },
    }
}

pub fn save_profiles(profiles: &[RdpProfile], password: &str) -> std::io::Result<()> {
    let data = serde_json::to_vec(profiles).expect("连接记录序列化不会失败");
    let blob = crypto::encrypt_bytes(&data, password);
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
mod tests {
    use super::*;

    #[test]
    fn gate_roundtrip() {
        let blob = make_gate_blob("开锁密码Key1");
        assert!(check_gate_blob(&blob, "开锁密码Key1"));
        assert!(!check_gate_blob(&blob, "错误密码999"));
        let mut bad = blob.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xFF;
        assert!(!check_gate_blob(&bad, "开锁密码Key1"));
    }

    #[test]
    fn profiles_roundtrip() {
        let list = vec![RdpProfile {
            ip: "1.2.3.4".into(),
            username: "u".into(),
            password: "p".into(),
        }];
        let blob = crypto::encrypt_bytes(&serde_json::to_vec(&list).unwrap(), "档案密码Pw1");
        let (got, ok) = match crypto::decrypt_bytes(&blob, "档案密码Pw1") {
            Ok(data) => {
                let l: Vec<RdpProfile> = serde_json::from_slice(&data).unwrap();
                // 模拟 load_profiles 的解密分支
                (l, true)
            }
            Err(_) => (vec![], false),
        };
        assert!(ok);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].ip, "1.2.3.4");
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
