//! 只在已解锁会话主动开启。撤销、变更凭据、移动目录或状态异常均不能触发清理。
mod protection;
mod scope;

use super::{crypto, enhanced, Key, GATE_MARKER};
use blake2::{Blake2s256, Digest};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::Read,
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
};

const CONFIG: &str = ".unlock_guard";
const PAUSE_AT: u8 = 3;
const LIMIT: u8 = 5;
const PAUSE_MS: u64 = 30_000;
const INVALID: &str = "保护设置已失效，请解锁后重新设置";
const BUSY: &str = "另一个窗口正在操作，请稍后重试";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum View {
    #[default]
    Off,
    Suspended,
    Armed {
        failures: u8,
        until: u64,
        revision: [u8; 32],
    },
}

impl View {
    pub fn remaining(self) -> Option<u8> {
        match self {
            Self::Armed { failures, .. } => Some(LIMIT - failures),
            _ => None,
        }
    }
    fn seconds_at(self, now: u64) -> u64 {
        match self {
            Self::Armed { until, .. } => until.saturating_sub(now).div_ceil(1000),
            _ => 0,
        }
    }
    pub fn seconds(self) -> u64 {
        self.seconds_at(now_ms())
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u8,
    binding: [u8; 32],
    factors: Option<[u8; 32]>,
    armed: bool,
    failures: u8,
    until: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    report: Option<Report>,
}

#[derive(Serialize, Deserialize)]
enum Report {
    Unconfirmed,
    Completed { removed: usize, skipped: usize },
}

impl Record {
    fn save(&self, dir: &Path) -> Result<(), String> {
        let plain = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        let sealed = protection::protect(&plain)?;
        if protection::unprotect(&sealed)? != plain {
            return Err("无法验证本机保护设置".into());
        }
        crypto::write_atomic(&dir.join(CONFIG), &sealed)
            .map_err(|e| format!("保护设置保存失败：{e}"))
    }

    fn reset(&mut self) {
        self.failures = 0;
        self.until = 0;
    }
}

fn regular(file: &File) -> bool {
    file.metadata()
        .is_ok_and(|m| m.is_file() && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
}

fn binding(dir: &Path, blob: &[u8]) -> Result<[u8; 32], String> {
    let dir = dir.canonicalize().map_err(|e| e.to_string())?;
    Ok(Blake2s256::new()
        .chain_update(b"CryptoVault unlock policy v1\0")
        .chain_update(dir.as_os_str().as_encoded_bytes())
        .chain_update([0])
        .chain_update(blob)
        .finalize()
        .into())
}

fn read_small(file: &File, limit: u64) -> Result<Vec<u8>, String> {
    if !regular(file) {
        return Err(INVALID.into());
    }
    let mut data = vec![];
    file.take(limit + 1)
        .read_to_end(&mut data)
        .map_err(|e| e.to_string())?;
    if data.is_empty() || data.len() as u64 > limit {
        return Err(INVALID.into());
    }
    Ok(data)
}

// 同一验证文件的所有窗口串行处理。保留句柄期间也禁止替换验证文件。
fn locked_gate(dir: &Path) -> Result<(File, Vec<u8>), String> {
    let f = File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dir.join(".gatekey"))
        .map_err(|_| "无法读取验证文件，请检查权限")?;
    f.try_lock().map_err(|_| BUSY)?;
    let bytes = read_small(&f, 4096)?;
    Ok((f, bytes))
}

fn read_record(dir: &Path) -> Result<Option<(Record, [u8; 32])>, String> {
    let f = match File::options()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dir.join(CONFIG))
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(INVALID.into()),
    };
    let sealed = read_small(&f, 16384)?;
    let record: Record =
        serde_json::from_slice(&protection::unprotect(&sealed)?).map_err(|_| INVALID)?;
    if record.version != 1 {
        return Err(INVALID.into());
    }
    Ok(Some((record, Blake2s256::digest(&sealed).into())))
}

fn load(dir: &Path, gate: &[u8]) -> Result<(View, Option<Record>), String> {
    let Some((record, revision)) = read_record(dir)? else {
        return Ok((View::Off, None));
    };
    if !record.armed {
        return Ok((View::Off, None));
    }
    if record.report.is_some()
        || record.binding != binding(dir, gate)?
        || record.failures >= LIMIT
        || (record.failures == PAUSE_AT) != (record.until > 0)
        || gate.starts_with(enhanced::MAGIC) != record.factors.is_some()
    {
        return Err(INVALID.into());
    }
    Ok((
        View::Armed {
            failures: record.failures,
            until: record.until,
            revision,
        },
        Some(record),
    ))
}

// 仅在解锁成功后读取，锁定窗口只接收普通验证错误。
pub fn take_report_after_unlock(dir: &Path) -> Option<String> {
    if !dir.join(CONFIG).exists() {
        return None;
    }
    let (_lock, gate) = locked_gate(dir).ok()?;
    let (mut record, _) = read_record(dir).ok()??;
    if record.armed || record.binding != binding(dir, &gate).ok()? {
        return None;
    }
    let report = record.report.take()?;
    let message = match report {
        Report::Completed { removed, skipped } => {
            format!("上次解锁保护已触发，已删除 {removed} 项，跳过或失败 {skipped} 项。保护已停用")
        }
        Report::Unconfirmed => {
            "上次解锁保护已触发，结果未确认。请检查文件和备份，保护已停用".into()
        }
    };
    // 写回失败时保留记录，下次解锁仍能查看。
    let _ = record.save(dir);
    Some(message)
}

pub fn inspect(dir: &Path) -> View {
    if !dir.join(CONFIG).try_exists().unwrap_or(true) {
        return View::Off;
    }
    let loaded = (|| {
        let f = File::options()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dir.join(".gatekey"))
            .map_err(|_| INVALID)?;
        load(dir, &read_small(&f, 4096)?)
    })();
    loaded.map(|p| p.0).unwrap_or(View::Suspended)
}

fn valid(gate: &[u8], pw: &str, key: Option<&Key>) -> Result<bool, String> {
    match key {
        Some(k) => enhanced::check_gate(k, gate, GATE_MARKER),
        None => super::check_gate_blob(gate, pw),
    }
}

pub fn configure(dir: &Path, pw: &str, key: Option<&Key>, enable: bool) -> Result<(), String> {
    let (_lock, blob) = locked_gate(dir)?;
    if !valid(&blob, pw, key)? {
        return Err("当前凭据已失效，请重新解锁".into());
    }
    if enable {
        scope::validate_dir(dir)?;
    }
    Record {
        version: 1,
        binding: binding(dir, &blob)?,
        factors: key.map(|k| k.factor_id),
        armed: enable,
        failures: 0,
        until: 0,
        report: None,
    }
    .save(dir)
}

// 只从主解锁入口调用，文件密码、首次设置、缺失验证文件的恢复均不进入这里。
pub fn check(dir: &Path, pw: &str, key: Option<&Key>, shown: View) -> Result<(), String> {
    check_at(dir, pw, key, shown, now_ms)
}

fn check_at(
    dir: &Path,
    pw: &str,
    key: Option<&Key>,
    shown: View,
    clock: impl Fn() -> u64,
) -> Result<(), String> {
    let (_lock, blob) = locked_gate(dir)?;
    let (current, record) = load(dir, &blob).unwrap_or((View::Suspended, None));
    if current != shown {
        return Err("解锁状态已变化，请核对提示后重新输入".into());
    }
    let seconds = current.seconds_at(clock());
    if seconds > 0 {
        return Err(format!("已暂停解锁，请等待 {seconds} 秒"));
    }
    let Some(mut record) = record else {
        return if valid(&blob, pw, key)? {
            Ok(())
        } else if key.is_some() {
            Err("无法解锁，请检查主密码和密钥文件".into())
        } else {
            Err("主密码错误，请重试".into())
        };
    };
    let factors_match = match (record.factors.as_ref(), key) {
        (Some(expected), Some(k)) => libsodium_rs::utils::memcmp(expected, &k.factor_id),
        (None, None) => true,
        _ => false,
    };
    if !factors_match {
        return Err("密钥文件或硬件密钥不匹配，未计次".into());
    }
    if valid(&blob, pw, key)? {
        if record.failures > 0 {
            record.reset();
            record.save(dir)?;
        }
        return Ok(());
    }

    // 只计入已核对过验证文件及外部凭据的主密码错误。
    record.failures += 1;
    if record.failures == LIMIT {
        // 先持久化停用，绝不在重启或重绘时补做上一次删除。
        let _dir_guard = scope::validate_dir(dir)?;
        if load(dir, &blob)?.0 != current {
            return Err(INVALID.into());
        }
        record.armed = false;
        record.reset();
        record.report = Some(Report::Unconfirmed);
        record.save(dir)?;
        if let Ok((removed, skipped)) = scope::clear_vault_records(dir) {
            record.report = Some(Report::Completed { removed, skipped });
            let _ = record.save(dir);
        }
        return Err("主密码错误，已达到连续错误次数上限".into());
    }
    record.until = if record.failures == PAUSE_AT {
        clock().saturating_add(PAUSE_MS)
    } else {
        0
    };
    record.save(dir)?;
    Err(match record.failures {
        PAUSE_AT => "连续输错 3 次，暂停 30 秒".into(),
        _ => "主密码错误，请重试".into(),
    })
}

#[cfg(test)]
mod tests;
