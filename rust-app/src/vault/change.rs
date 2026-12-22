//! 主密码更新。备份目录同时是互斥标记，验证文件最后写入。

use super::{
    check_gate_blob, has_enc_extension, make_gate_blob, upgrade::verify_copy, PROFILES_FILE,
};
use crate::crypto;
use std::fs::{self, File};
use std::io::{self, Read, Seek};
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use tempfile::NamedTempFile;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;

const BACKUP: &str = ".pwchange_backup";
const GATE: &str = ".gatekey";

#[derive(Debug, Default)]
pub struct Report {
    pub changed: usize,
    pub skipped: Vec<String>,
    pub warning: Option<String>,
}

/// 仅备份原密文。可选的内部文件缺失时返回 None，其他读取失败均中止。
fn snapshot(dir: &Path, backup: &Path, name: &str) -> Result<Option<File>, String> {
    let path = dir.join(name);
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("无法检查「{name}」：{e}")),
        Ok(meta) if !meta.is_file() => return Err(format!("「{name}」不是普通文件")),
        Ok(_) => {}
    }
    let mut source = File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
        .map_err(|e| format!("无法读取「{name}」：{e}"))?;
    // 备份句柄保留到提交或回退结束，避免其他进程替换用于核对的密文。
    let mut file = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .share_mode(FILE_SHARE_READ)
        .open(backup.join(name))
        .map_err(|e| format!("无法创建备份「{name}」：{e}"))?;
    io::copy(&mut source, &mut file)
        .and_then(|_| file.sync_all())
        .and_then(|_| file.rewind())
        .map_err(|e| format!("无法备份「{name}」：{e}"))?;
    Ok(Some(file))
}

fn read_record(mut file: &File) -> Result<Vec<u8>, String> {
    let mut blob = Vec::new();
    file.read_to_end(&mut blob).map_err(|e| e.to_string())?;
    Ok(blob)
}

/// 只有验证文件和连接记录需要整份读写。缺失的验证文件也不能覆盖并发创建的文件。
fn replace_record(
    dir: &Path,
    backup: &Path,
    name: &str,
    data: &[u8],
    exists: bool,
) -> io::Result<()> {
    use std::io::Write;
    let path = dir.join(name);
    let mut tmp = NamedTempFile::new_in(dir)?;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    if exists {
        verify_copy(&path, &backup.join(name))?;
        tmp.persist(path).map_err(|e| e.error)?;
    } else {
        tmp.persist_noclobber(path).map_err(|e| e.error)?;
    }
    Ok(())
}

fn file_stamp(path: &Path) -> io::Result<(u64, std::time::SystemTime)> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(io::Error::other("不是普通文件"));
    }
    Ok((meta.len(), meta.modified()?))
}

fn reencrypt_file(
    dir: &Path,
    backup: &Path,
    name: &str,
    old: &str,
    new: &str,
) -> Result<bool, String> {
    let original = backup.join(name);
    let Some(mut plain) = crypto::open_matching_file(&original, old)? else {
        return Ok(false);
    };
    let mut tmp = NamedTempFile::new_in(dir).map_err(|e| e.to_string())?;
    let len = plain.len();
    crypto::seal_file_to(&mut plain, len, new, tmp.as_file_mut())?;
    drop(plain);
    tmp.as_file().sync_all().map_err(|e| e.to_string())?;
    // 新密文已经完整写入并通过回读校验，替换前再逐块核对源文件。
    let path = dir.join(name);
    verify_copy(&path, &original).map_err(|e| e.to_string())?;
    tmp.persist(path).map_err(|e| e.error.to_string())?;
    Ok(true)
}

fn restore(
    dir: &Path,
    name: &str,
    mut original: File,
    stamp: Option<(u64, std::time::SystemTime)>,
) -> io::Result<()> {
    let path = dir.join(name);
    let mut tmp = NamedTempFile::new_in(dir)?;
    original.rewind()?;
    io::copy(&mut original, tmp.as_file_mut())?;
    tmp.as_file().sync_all()?;
    if stamp != Some(file_stamp(&path)?) {
        return Err(io::Error::other("已更改或无法核对"));
    }
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

pub fn run(
    dir: &Path,
    files: &[String],
    old: &str,
    new: &str,
    mut progress: impl FnMut(usize, usize),
) -> Result<Report, String> {
    let backup = dir.join(BACKUP);
    fs::create_dir(&backup).map_err(|e| {
        format!(
            "无法创建备份目录 {}：{e}。如有上次备份，请先检查并移到其他位置。",
            backup.display()
        )
    })?;
    // 仅清理本次成功创建且未被改动的快照，不递归删除目录中的其他内容。
    let mut owned = Vec::new();
    let mut capture = |name: &str| -> Result<Option<File>, String> {
        let file = snapshot(dir, &backup, name)?;
        if file.is_some() {
            let path = backup.join(name);
            let stamp = file_stamp(&path).map_err(|e| e.to_string())?;
            owned.push((path, stamp));
        }
        Ok(file)
    };
    let mut written = Vec::new();
    let result = (|| {
        let gate = capture(GATE)?;
        if let Some(file) = &gate {
            if !check_gate_blob(&read_record(file)?, old)? {
                return Err("当前主密码不匹配或验证文件已损坏".to_owned());
            }
        }
        let profiles = match capture(PROFILES_FILE)? {
            Some(file) => {
                let plain =
                    crypto::open_matching(&read_record(&file)?, old, crypto::Kind::Profiles)
                        .map_err(|e| format!("无法读取连接记录：{e}"))?
                        .ok_or("当前主密码无法打开连接记录")?;
                let data = crypto::encrypt_kind(&plain, new, crypto::Kind::Profiles)?;
                Some((file, data))
            }
            None => None,
        };
        let mut report = Report::default();
        for (i, name) in files.iter().enumerate() {
            if Path::new(name).file_name() != Some(name.as_ref()) || !has_enc_extension(name) {
                return Err(format!("密文文件名无效：{name}"));
            }
            progress(i + 1, files.len());
            let file = capture(name)?.ok_or_else(|| format!("找不到「{name}」"))?;
            if !reencrypt_file(dir, &backup, name, old, new)
                .map_err(|e| format!("无法更新「{name}」：{e}"))?
            {
                report.skipped.push(name.clone());
                continue;
            }
            written.push((name.as_str(), file, file_stamp(&dir.join(name)).ok()));
        }
        report.changed = written.len();
        if report.changed == 0 && !files.is_empty() {
            return Err("没有文件能用当前主密码打开".to_owned());
        }
        if let Some((file, data)) = profiles {
            replace_record(dir, &backup, PROFILES_FILE, &data, true)
                .map_err(|e| format!("无法更新连接记录：{e}"))?;
            written.push((
                PROFILES_FILE,
                file,
                file_stamp(&dir.join(PROFILES_FILE)).ok(),
            ));
        }
        replace_record(dir, &backup, GATE, &make_gate_blob(new)?, gate.is_some())
            .map_err(|e| format!("无法更新验证文件：{e}"))?;
        Ok(report)
    })();

    if let Err(error) = &result {
        let mut failed = Vec::new();
        for (name, file, stamp) in written.drain(..).rev() {
            if let Err(e) = restore(dir, name, file, stamp) {
                failed.push(format!("「{name}」：{e}"));
            }
        }
        if !failed.is_empty() {
            return Err(format!(
                "{error}。无法自动还原：{}。请保留旧密码和备份，手动还原：{}",
                failed.join("；"),
                backup.display()
            ));
        }
    }
    drop(written);
    let cleanup = || -> io::Result<()> {
        for (path, stamp) in &owned {
            if file_stamp(path)? != *stamp {
                return Err(io::Error::other("备份内容已更改"));
            }
        }
        for (path, _) in &owned {
            fs::remove_file(path)?;
        }
        fs::remove_dir(&backup)
    };
    let warning = cleanup()
        .err()
        .map(|e| format!("未能清理备份目录 {}：{e}", backup.display()));
    match result {
        Ok(report) => Ok(Report { warning, ..report }),
        Err(e) => Err(format!(
            "{e}。主密码未更改。{}",
            warning.unwrap_or_default()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::with_test_dir;

    #[test]
    fn changes_shared_files_and_leaves_independent_file_alone() {
        with_test_dir(|dir| {
            let files = ["笔记.enc".into(), "other.ENC".into()];
            let other = crypto::encrypt_bytes(b"other", "independent").unwrap();
            fs::write(dir.join(GATE), make_gate_blob("old").unwrap()).unwrap();
            fs::write(
                dir.join(&files[0]),
                crypto::encrypt_bytes(b"notes", "old").unwrap(),
            )
            .unwrap();
            fs::write(dir.join(&files[1]), &other).unwrap();
            fs::write(
                dir.join(PROFILES_FILE),
                crypto::encrypt_kind(b"[]", "old", crypto::Kind::Profiles).unwrap(),
            )
            .unwrap();
            let mut progress = vec![];
            let report = run(dir, &files, "old", "new", |i, n| progress.push((i, n))).unwrap();
            assert_eq!(progress, [(1, 2), (2, 2)]);
            assert_eq!(report.changed, 1);
            assert_eq!(report.skipped, ["other.ENC"]);
            assert!(report.warning.is_none());
            let read = |name: &str| fs::read(dir.join(name)).unwrap();
            assert_eq!(
                crypto::decrypt_bytes(&read(&files[0]), "new").unwrap(),
                b"notes"
            );
            assert_eq!(read(&files[1]), other);
            assert_eq!(
                crypto::decrypt_kind(&read(PROFILES_FILE), "new", crypto::Kind::Profiles).unwrap(),
                b"[]"
            );
            assert!(check_gate_blob(&read(GATE), "new").unwrap());
            assert!(!dir.join(BACKUP).exists());
        });
    }

    #[test]
    fn rotates_mixed_enc3_and_enc5_and_upgrades_gate_and_profiles() {
        with_test_dir(|dir| {
            let files = [
                "older.enc".into(),
                "stream.enc".into(),
                "separate.enc".into(),
            ];
            let data = vec![0x73; (1 << 20) + 13];
            let separate = crypto::legacy_test_blob(b"other", "independent");
            for (name, blob) in [
                (
                    GATE,
                    crypto::legacy_test_blob(crate::vault::GATE_MARKER, "old"),
                ),
                (PROFILES_FILE, crypto::legacy_test_blob(b"[]", "old")),
                ("older.enc", crypto::legacy_test_blob(b"notes", "old")),
                ("stream.enc", crypto::encrypt_bytes(&data, "old").unwrap()),
                ("separate.enc", separate.clone()),
            ] {
                fs::write(dir.join(name), blob).unwrap();
            }
            let report = run(dir, &files, "old", "new", |_, _| {}).unwrap();
            assert_eq!(report.changed, 2);
            assert_eq!(report.skipped, ["separate.enc"]);
            let read = |name: &str| fs::read(dir.join(name)).unwrap();
            for name in [GATE, PROFILES_FILE, "older.enc", "stream.enc"] {
                assert!(read(name).starts_with(b"ENC5"));
            }
            assert!(check_gate_blob(&read(GATE), "new").unwrap());
            assert_eq!(
                crypto::decrypt_kind(&read(PROFILES_FILE), "new", crypto::Kind::Profiles).unwrap(),
                b"[]"
            );
            assert_eq!(
                crypto::decrypt_bytes(&read("older.enc"), "new").unwrap(),
                b"notes"
            );
            assert!(crypto::decrypt_bytes(&read("stream.enc"), "new").unwrap() == data);
            assert_eq!(read("separate.enc"), separate);
            assert!(!dir.join(BACKUP).exists());
        });
    }

    #[test]
    fn damaged_later_stream_record_aborts_and_restores_earlier_files() {
        with_test_dir(|dir| {
            let files = ["first.enc".into(), "broken.enc".into()];
            let original = crypto::legacy_test_blob(b"first", "old");
            let mut broken = crypto::encrypt_bytes(&vec![7; (1 << 20) + 19], "old").unwrap();
            *broken.last_mut().unwrap() ^= 1;
            fs::write(dir.join(&files[0]), &original).unwrap();
            fs::write(dir.join(&files[1]), &broken).unwrap();
            assert!(run(dir, &files, "old", "new", |_, _| {}).is_err());
            assert_eq!(fs::read(dir.join(&files[0])).unwrap(), original);
            assert!(fs::read(dir.join(&files[1])).unwrap() == broken);
            assert!(!dir.join(GATE).exists());
            assert!(!dir.join(BACKUP).exists());
        });
    }

    #[test]
    fn verifies_gate_and_allows_empty_vault_but_not_all_skipped() {
        with_test_dir(|dir| {
            let gate = make_gate_blob("old").unwrap();
            fs::write(dir.join(GATE), &gate).unwrap();
            assert!(run(dir, &[], "wrong", "new", |_, _| {}).is_err());
            assert_eq!(fs::read(dir.join(GATE)).unwrap(), gate);
            fs::write(dir.join("bad.enc"), b"damaged").unwrap();
            assert!(run(dir, &["bad.enc".into()], "old", "new", |_, _| {}).is_err());
            assert_eq!(fs::read(dir.join(GATE)).unwrap(), gate);
            fs::remove_file(dir.join("bad.enc")).unwrap();
            let report = run(dir, &[], "old", "new", |_, _| {}).unwrap();
            assert_eq!(report.changed, 0);
            assert!(check_gate_blob(&fs::read(dir.join(GATE)).unwrap(), "new").unwrap());
        });
    }

    #[test]
    fn unrelated_backup_folder_contents_survive_cleanup() {
        with_test_dir(|dir| {
            let path = dir.join("data.enc");
            let extra = dir.join(BACKUP).join("unrelated.dat");
            fs::write(&path, crypto::encrypt_bytes(b"notes", "old").unwrap()).unwrap();
            let report = run(dir, &["data.enc".into()], "old", "new", |_, _| {
                fs::write(&extra, b"keep me").unwrap();
            })
            .unwrap();
            assert!(report.warning.is_some());
            assert_eq!(fs::read(extra).unwrap(), b"keep me");
            assert!(!dir.join(BACKUP).join("data.enc").exists());
            assert_eq!(
                crypto::decrypt_bytes(&fs::read(path).unwrap(), "new").unwrap(),
                b"notes"
            );
        });
    }

    #[test]
    fn refuses_existing_backup_and_paths_outside_vault() {
        with_test_dir(|dir| {
            assert!(run(dir, &["../unsafe.enc".into()], "old", "new", |_, _| {}).is_err());
            let backup = dir.join(BACKUP);
            fs::create_dir(&backup).unwrap();
            fs::write(backup.join("existing.enc"), b"original").unwrap();
            assert!(run(dir, &[], "old", "new", |_, _| {}).is_err());
            assert_eq!(fs::read(backup.join("existing.enc")).unwrap(), b"original");
            assert!(!dir.join(GATE).exists());
        });
    }

    #[test]
    fn unreadable_profiles_abort_before_processing_files() {
        with_test_dir(|dir| {
            fs::write(dir.join(PROFILES_FILE), b"damaged").unwrap();
            let err = run(
                dir,
                &["file.enc".into()],
                "old",
                "new",
                |_, _| unreachable!(),
            )
            .unwrap_err();
            assert!(err.contains("连接记录"));
            assert_eq!(fs::read(dir.join(PROFILES_FILE)).unwrap(), b"damaged");
            assert!(!dir.join(GATE).exists());
            assert!(!dir.join(BACKUP).exists());
        });
    }

    #[test]
    fn io_failure_rolls_back_previous_writes() {
        with_test_dir(|dir| {
            let original = crypto::encrypt_bytes(b"first", "old").unwrap();
            let files = ["first.enc".into(), "missing.enc".into()];
            fs::write(dir.join(&files[0]), &original).unwrap();
            let err = run(dir, &files, "old", "new", |_, _| {}).unwrap_err();
            assert!(err.contains("missing.enc"));
            assert_eq!(fs::read(dir.join(&files[0])).unwrap(), original);
            assert!(!dir.join(GATE).exists());
            assert!(!dir.join(BACKUP).exists());
        });
    }

    #[test]
    fn external_change_during_rollback_preserves_backup() {
        with_test_dir(|dir| {
            let original = crypto::encrypt_bytes(b"first", "old").unwrap();
            let files = ["first.enc".into(), "missing.enc".into()];
            let path = dir.join(&files[0]);
            fs::write(&path, &original).unwrap();
            let err = run(dir, &files, "old", "new", |i, _| {
                if i == 2 {
                    fs::write(&path, b"external edit").unwrap();
                }
            })
            .unwrap_err();
            assert!(err.contains(BACKUP));
            assert_eq!(fs::read(&path).unwrap(), b"external edit");
            assert_eq!(
                fs::read(dir.join(BACKUP).join(&files[0])).unwrap(),
                original
            );
        });
    }
}
