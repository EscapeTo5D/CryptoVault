//! 首次升级与增强版密钥轮换。外部目录保留原密文，保险箱内只暂存密文。

use super::{has_enc_extension, strip_enc, GATE_MARKER, PROFILES_FILE};
use crate::crypto;
use crate::enhanced::{self, Key, Kind};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::windows::{ffi::OsStrExt, fs::OpenOptionsExt};
use std::path::{Path, PathBuf};
use windows_sys::Win32::Storage::FileSystem::{MoveFileW, FILE_SHARE_READ};

const GATE: &str = ".gatekey";
const STAGE: &str = ".pwchange_backup";

#[derive(Debug)]
pub struct Report {
    pub changed: usize,
    pub skipped: Vec<String>,
    pub backup: PathBuf,
    pub warning: Option<String>,
}

type Stamp = (u64, std::time::SystemTime);

fn stamp(path: &Path) -> io::Result<Stamp> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(io::Error::other(format!(
            "不是普通文件：{}",
            path.display()
        )));
    }
    Ok((meta.len(), meta.modified()?))
}

#[derive(Default)]
struct Staging {
    owned: Vec<(PathBuf, Stamp)>,
    keep: bool,
}

impl Staging {
    fn track(&mut self, path: PathBuf) -> Result<(), String> {
        let before = stamp(&path).map_err(|e| e.to_string())?;
        self.owned.push((path, before));
        Ok(())
    }

    fn check(&self) -> io::Result<()> {
        for (path, before) in &self.owned {
            if stamp(path)? != *before {
                return Err(io::Error::other(format!(
                    "暂存文件已更改：{}",
                    path.display()
                )));
            }
        }
        Ok(())
    }

    // 只清理本次生成或成功移入的文件。额外出现的内容留给用户核对。
    fn cleanup(&self, stage: &Path) -> io::Result<()> {
        self.check()?;
        for (path, _) in &self.owned {
            fs::remove_file(path)?;
        }
        let retired = stage.join("originals");
        if retired.try_exists()? {
            fs::remove_dir(retired)?;
        }
        fs::remove_dir(stage)
    }
}

// 升级不能像浏览列表那样忽略目录读取错误或隐藏的 .enc。
fn inventory(dir: &Path) -> io::Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| io::Error::other("目录中有无法识别的文件名"))?;
        let name = if name.eq_ignore_ascii_case(GATE) {
            GATE.into()
        } else if name.eq_ignore_ascii_case(PROFILES_FILE) {
            PROFILES_FILE.into()
        } else if has_enc_extension(&name) {
            name
        } else {
            continue;
        };
        stamp(&entry.path())?;
        names.push(name);
    }
    names.sort_unstable();
    Ok(names)
}

pub(super) fn verify_copy(path: &Path, copy: &Path) -> io::Result<()> {
    let changed = || io::Error::other(format!("文件已更改或备份不完整：{}", path.display()));
    if stamp(path)?.0 != stamp(copy)?.0 {
        return Err(changed());
    }
    let (mut a, mut b) = (File::open(path)?, File::open(copy)?);
    let (mut left, mut right) = (vec![0; 128 << 10], vec![0; 128 << 10]);
    loop {
        let n = a.read(&mut left)?;
        if n == 0 {
            return if b.read(&mut right)? == 0 {
                Ok(())
            } else {
                Err(changed())
            };
        }
        b.read_exact(&mut right[..n])?;
        if left[..n] != right[..n] {
            return Err(changed());
        }
    }
}

fn prepare_file(
    src: &Path,
    dst: &Path,
    name: &str,
    password: &str,
    old: Option<&Key>,
    new: &Key,
) -> Result<bool, String> {
    let mut magic = [0u8; 4];
    File::open(src)
        .and_then(|mut file| file.read_exact(&mut magic))
        .map_err(|e| e.to_string())?;
    if &magic == crypto::MAGIC {
        let data = fs::read(src).map_err(|e| e.to_string())?;
        let Some(plain) = crypto::open_matching(&data, password, Kind::File)? else {
            return Ok(false);
        };
        drop(data);
        enhanced::stage_verified(dst, new, Kind::File, strip_enc(name), &plain)?;
        return Ok(true);
    }
    if &magic == crypto::STREAM_MAGIC {
        let Some(mut plain) = crypto::open_matching_file(src, password)? else {
            return Ok(false);
        };
        enhanced::stage_stream(dst, new, strip_enc(name), plain.len(), &mut plain)?;
        return Ok(true);
    }
    if &magic == enhanced::MAGIC {
        if let Some(old) = old {
            if enhanced::matches_file(old, src)? {
                enhanced::reencrypt(old, new, src, dst)?;
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// MoveFileW 遇到同名文件会失败。提交和回退都不能覆盖其他进程新建的内容。
fn move_new(src: &Path, dst: &Path) -> io::Result<()> {
    let wide = |p: &Path| p.as_os_str().encode_wide().chain([0]).collect::<Vec<_>>();
    let (from, to) = (wide(src), wide(dst));
    // SAFETY: 两个以 NUL 结尾的绝对路径缓冲在整个调用中均有效。
    if unsafe { MoveFileW(from.as_ptr(), to.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn commit(
    dir: &Path,
    stage: &Path,
    backup: &Path,
    plan: &[(String, String)],
    staging: &mut Staging,
) -> io::Result<()> {
    staging.check()?;
    let mut expected: BTreeSet<_> = inventory(backup)?.into_iter().collect();
    let retired = stage.join("originals");
    fs::create_dir(&retired)?;
    let mut moves = Vec::new();
    let result = (|| {
        let mut relocate = |from: PathBuf, to: PathBuf| -> io::Result<()> {
            let before = stamp(&from)?;
            move_new(&from, &to)?;
            moves.push((from, to, before));
            Ok(())
        };
        for (old, new) in plan {
            verify_copy(&dir.join(old), &backup.join(old))?;
            relocate(dir.join(old), retired.join(old))?;
            relocate(stage.join(new), dir.join(new))?;
            expected.remove(old);
            expected.insert(new.clone());
        }
        if !inventory(dir)?.into_iter().eq(expected) {
            return Err(io::Error::other("提交期间保险箱清单已更改"));
        }
        for (_, to, before) in &moves {
            if stamp(to)? != *before {
                return Err(io::Error::other(format!(
                    "提交期间文件已更改：{}",
                    to.display()
                )));
            }
        }
        // 唯一覆盖操作。验证文件始终存在，完成这一步后不再执行可回滚写入。
        verify_copy(&dir.join(GATE), &backup.join(GATE))?;
        fs::rename(stage.join(GATE), dir.join(GATE))
    })();
    if let Err(e) = result {
        for (from, to, before) in moves.into_iter().rev() {
            if stamp(&to).ok() != Some(before) || move_new(&to, &from).is_err() {
                staging.keep = true;
            }
        }
        if staging.keep {
            return Err(io::Error::other(format!(
                "{e}。部分文件无法自动还原，请保留 {} 并从备份恢复",
                stage.display()
            )));
        }
        return Err(e);
    }
    staging.owned = moves
        .into_iter()
        .filter(|(_, to, _)| to.starts_with(&retired))
        .map(|(_, to, before)| (to, before))
        .collect();
    Ok(())
}

pub fn run(
    dir: &Path,
    backup_parent: &Path,
    old_pw: &str,
    old_key: Option<&Key>,
    new_key: &Key,
    mut progress: impl FnMut(usize, usize),
) -> Result<Report, String> {
    let io_err = |e: io::Error| e.to_string();
    let dir = dir.canonicalize().map_err(io_err)?;
    let parent = backup_parent.canonicalize().map_err(io_err)?;
    if parent
        .ancestors()
        .any(|p| p.as_os_str().eq_ignore_ascii_case(dir.as_os_str()))
    {
        return Err("请在保险箱目录之外选择备份位置".into());
    }
    let names = inventory(&dir).map_err(io_err)?;
    if !names.iter().any(|name| name == GATE) {
        return Err("缺少主密码验证文件，无法升级".into());
    }
    let gate = fs::read(dir.join(GATE)).map_err(io_err)?;
    let valid = match old_key {
        Some(key) => enhanced::open(key, Kind::Gate, &gate)?.1.as_slice() == GATE_MARKER,
        None => super::check_gate_blob(&gate, old_pw)?,
    };
    if !valid {
        return Err("当前主密码与保险箱不匹配".into());
    }
    let backup_name = format!("CryptoVault-{}", strip_enc(&enhanced::random_filename()?));
    let backup = parent.join(&backup_name);
    let stage = dir.join(STAGE);
    fs::create_dir(&stage).map_err(|e| format!("无法创建暂存目录，请先检查上次备份：{e}"))?;
    let mut staging = Staging::default();
    let result: Result<Report, String> = (|| {
        fs::create_dir(&backup).map_err(io_err)?;
        // 整个迁移期间保留备份句柄，只允许其他进程读取，不允许替换备份。
        let mut snapshots = Vec::with_capacity(names.len());
        for name in &names {
            let src = dir.join(name);
            stamp(&src).map_err(io_err)?;
            let mut source = File::open(&src).map_err(io_err)?;
            let mut copy = File::options()
                .write(true)
                .create_new(true)
                .share_mode(FILE_SHARE_READ)
                .open(backup.join(name))
                .map_err(io_err)?;
            io::copy(&mut source, &mut copy)
                .and_then(|_| copy.sync_all())
                .map_err(|e| format!("备份「{name}」失败：{e}"))?;
            verify_copy(&src, &backup.join(name)).map_err(io_err)?;
            snapshots.push(copy);
        }
        if fs::read(backup.join(GATE)).map_err(io_err)? != gate {
            return Err("备份期间主密码验证文件已更改".into());
        }
        let mut skipped = Vec::new();
        let mut plan = Vec::new();
        let files: Vec<_> = names
            .iter()
            .filter(|name| has_enc_extension(name))
            .collect();
        for (index, name) in files.iter().copied().enumerate() {
            progress(index + 1, files.len());
            let fresh = enhanced::random_filename()?;
            if prepare_file(
                &backup.join(name),
                &stage.join(&fresh),
                name,
                old_pw,
                old_key,
                new_key,
            )
            .map_err(|e| format!("无法转换「{name}」：{e}"))?
            {
                staging.track(stage.join(&fresh))?;
                plan.push((name.clone(), fresh));
            } else {
                skipped.push(name.clone());
            }
        }
        let changed = plan.len();
        if names.iter().any(|name| name == PROFILES_FILE) {
            let blob = fs::read(backup.join(PROFILES_FILE)).map_err(io_err)?;
            let plain = match old_key {
                Some(key) => enhanced::open(key, Kind::Profiles, &blob)?.1,
                None => crypto::open_matching(&blob, old_pw, Kind::Profiles)?
                    .ok_or("无法打开连接记录")?,
            };
            enhanced::stage_verified(
                &stage.join(PROFILES_FILE),
                new_key,
                Kind::Profiles,
                "",
                &plain,
            )?;
            staging.track(stage.join(PROFILES_FILE))?;
            plan.push((PROFILES_FILE.into(), PROFILES_FILE.into()));
        }
        enhanced::stage_verified(&stage.join(GATE), new_key, Kind::Gate, "", GATE_MARKER)?;
        staging.track(stage.join(GATE))?;
        if inventory(&dir).map_err(io_err)? != names {
            return Err("保险箱清单已变更，请刷新后重试".into());
        }
        // 即使跳过的文件也必须与原备份一致，其余文件由 commit 在移动前核对。
        for name in &skipped {
            verify_copy(&dir.join(name), &backup.join(name)).map_err(io_err)?;
        }
        commit(&dir, &stage, &backup, &plan, &mut staging).map_err(io_err)?;
        Ok(Report {
            changed,
            skipped,
            backup: backup_parent.join(&backup_name),
            warning: None,
        })
    })();
    let warning = if staging.keep {
        None
    } else {
        staging
            .cleanup(&stage)
            .err()
            .map(|e| format!("未能清理暂存目录 {}：{e}", stage.display()))
    };
    match result {
        Ok(report) => Ok(Report { warning, ..report }),
        Err(e) => Err(format!(
            "{e}。主密码未更新。请核对外部备份目录 {}（备份可能未完成）。{}",
            backup.display(),
            warning.unwrap_or_default()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enhanced::test_key;
    use crate::vault::{make_gate_blob, with_test_dir};

    fn fixture(test: impl FnOnce(&Path, &Path)) {
        with_test_dir(|root| {
            let dir = root.join("加密文件");
            let backups = root.join("备份");
            fs::create_dir(&dir).unwrap();
            fs::create_dir(&backups).unwrap();
            test(&dir, &backups);
        });
    }

    fn check_new(dir: &Path, key: &Key) {
        let read = |name: &str, kind| {
            enhanced::open(key, kind, &fs::read(dir.join(name)).unwrap()).unwrap()
        };
        assert_eq!(read(GATE, Kind::Gate).1.as_slice(), GATE_MARKER);
        assert_eq!(read(PROFILES_FILE, Kind::Profiles).1.as_slice(), b"[]");
        let names = inventory(dir).unwrap();
        let physical = names
            .iter()
            .find(|name| {
                has_enc_extension(name)
                    && name.as_str() != "独立.enc"
                    && name.as_str() != "外部.enc"
            })
            .unwrap();
        assert!(!physical.contains("笔记"));
        let (name, data) = read(physical, Kind::File);
        assert_eq!(name, "笔记.txt");
        assert_eq!(data.as_slice(), b"notes");
    }

    #[test]
    fn legacy_upgrade_and_key_rotation_keep_two_complete_backups() {
        fixture(|dir, backups| {
            let (first, next) = (test_key(1), test_key(2));
            let data = [
                (GATE, make_gate_blob("old").unwrap()),
                (
                    PROFILES_FILE,
                    crypto::encrypt_kind(b"[]", "old", Kind::Profiles).unwrap(),
                ),
                (
                    "笔记.txt.ENC",
                    crypto::encrypt_bytes(b"notes", "old").unwrap(),
                ),
                (
                    "独立.enc",
                    crypto::encrypt_bytes(b"private", "other").unwrap(),
                ),
                (
                    "外部.enc",
                    enhanced::seal(&test_key(3), Kind::File, "foreign", b"other").unwrap(),
                ),
            ];
            for (name, blob) in &data {
                fs::write(dir.join(name), blob).unwrap();
            }
            let mut progress = Vec::new();
            let first_report = run(dir, backups, "old", None, &first, |i, n| {
                progress.push((i, n))
            })
            .unwrap();
            assert_eq!(progress, [(1, 3), (2, 3), (3, 3)]);
            assert_eq!(first_report.changed, 1);
            assert_eq!(first_report.skipped, ["外部.enc", "独立.enc"]);
            assert!(!dir.join("笔记.txt.ENC").exists());
            assert!(!dir.join(STAGE).exists());
            check_new(dir, &first);
            let old = inventory(dir).unwrap();
            let rotated = run(dir, backups, "old", Some(&first), &next, |_, _| {}).unwrap();
            assert_eq!(rotated.changed, 1);
            assert_eq!(rotated.skipped, first_report.skipped);
            assert_ne!(rotated.backup, first_report.backup);
            assert_eq!(inventory(&rotated.backup).unwrap(), old);
            for (name, blob) in data {
                assert_eq!(fs::read(first_report.backup.join(name)).unwrap(), blob);
                if rotated.skipped.iter().any(|skip| skip == name) {
                    assert_eq!(fs::read(dir.join(name)).unwrap(), blob);
                }
            }
            check_new(dir, &next);
        });
    }

    #[test]
    fn refuses_nested_backups_non_files_and_existing_staging_area() {
        fixture(|dir, backups| {
            let (key, next) = (test_key(4), test_key(5));
            enhanced::stage_verified(&dir.join(GATE), &key, Kind::Gate, "", GATE_MARKER).unwrap();
            let attempt = |parent: &Path| run(dir, parent, "", Some(&key), &next, |_, _| {});
            let nested = dir.join("nested");
            fs::create_dir(&nested).unwrap();
            assert!(attempt(dir).is_err());
            assert!(attempt(&nested).is_err());
            let folder = dir.join("folder.enc");
            fs::create_dir(&folder).unwrap();
            assert!(attempt(backups).is_err());
            fs::remove_dir(folder).unwrap();
            fs::create_dir(dir.join(STAGE)).unwrap();
            let marker = dir.join(STAGE).join("keep");
            fs::write(&marker, b"previous").unwrap();
            assert!(attempt(backups).is_err());
            assert_eq!(fs::read(marker).unwrap(), b"previous");
            assert_eq!(fs::read_dir(backups).unwrap().count(), 0);
        });
    }

    #[test]
    fn detects_content_and_inventory_changes_before_publishing() {
        fixture(|dir, backups| {
            let (key, next) = (test_key(6), test_key(7));
            let gate = enhanced::seal(&key, Kind::Gate, "", GATE_MARKER).unwrap();
            fs::write(dir.join(GATE), &gate).unwrap();
            let file = dir.join("first.enc");
            for target in [&file, &dir.join("added.enc")] {
                enhanced::stage_verified(&file, &key, Kind::File, "first", b"original").unwrap();
                let edit = enhanced::seal(&key, Kind::File, "first", b"external").unwrap();
                let result = run(dir, backups, "", Some(&key), &next, |_, _| {
                    fs::write(target, &edit).unwrap()
                });
                assert!(result.is_err());
                assert_eq!(fs::read(target).unwrap(), edit);
                assert_eq!(fs::read(dir.join(GATE)).unwrap(), gate);
                assert!(!dir.join(STAGE).exists());
                fs::remove_file(&file).unwrap();
            }
        });
    }

    #[test]
    fn cleanup_keeps_unrelated_content_and_reports_it() {
        fixture(|dir, backups| {
            let (key, next) = (test_key(8), test_key(9));
            enhanced::stage_verified(&dir.join(GATE), &key, Kind::Gate, "", GATE_MARKER).unwrap();
            enhanced::stage_verified(&dir.join("first.enc"), &key, Kind::File, "first", b"notes")
                .unwrap();
            let extra = dir.join(STAGE).join("extra.txt");
            let report = run(dir, backups, "", Some(&key), &next, |_, _| {
                fs::write(&extra, b"keep me").unwrap();
            })
            .unwrap();
            assert!(report.warning.is_some());
            assert_eq!(fs::read(extra).unwrap(), b"keep me");
            assert_eq!(report.changed, 1);
        });
    }

    #[test]
    fn collision_during_commit_restores_originals_without_clobbering() {
        fixture(|dir, backup| {
            let stage = dir.join(STAGE);
            fs::create_dir(&stage).unwrap();
            let plan = [
                ("a.enc".into(), "new.enc".into()),
                ("b.enc".into(), "taken.enc".into()),
            ];
            for (old, new) in &plan {
                fs::write(dir.join(old), old).unwrap();
                fs::write(backup.join(old), old).unwrap();
                fs::write(stage.join(new), new).unwrap();
            }
            fs::write(dir.join("taken.enc"), b"untouched").unwrap();
            let mut staging = Staging::default();
            assert!(commit(dir, &stage, backup, &plan, &mut staging).is_err());
            assert!(!staging.keep);
            assert_eq!(fs::read(dir.join("taken.enc")).unwrap(), b"untouched");
            assert!(!dir.join("new.enc").exists());
            for (old, _) in &plan {
                assert_eq!(fs::read(dir.join(old)).unwrap(), old.as_bytes());
            }
        });
    }
}
