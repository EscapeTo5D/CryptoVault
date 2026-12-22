//! 仅处理当前已绑定保险箱顶层、格式可识别的 CryptoVault 文件。
use crate::{crypto, enhanced, vault};
use std::{
    fs::{self, File},
    io::{self, Read},
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::Path,
};
use windows_sys::Win32::Foundation::GENERIC_READ;
use windows_sys::Win32::Storage::FileSystem::{
    FileDispositionInfo, FileStandardInfo, GetFileInformationByHandleEx,
    SetFileInformationByHandle, DELETE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_STANDARD_INFO,
};

pub(super) fn validate_dir(dir: &Path) -> Result<File, String> {
    let invalid = "保险箱目录异常或有未完成的迁移，已取消操作";
    if !dir.is_absolute()
        || dir.file_name() != Some(vault::VAULT_SUBDIR.as_ref())
        || dir.join(".pwchange_backup").try_exists().unwrap_or(true)
        || dir.ancestors().any(|p| {
            p.symlink_metadata().map_or(true, |m| {
                !m.is_dir() || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            })
        })
    {
        return Err(invalid.into());
    }
    File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dir)
        .map_err(|_| invalid.into())
}

pub(super) fn clear_vault_records(dir: &Path) -> Result<(usize, usize), String> {
    let mut removed = 0;
    let mut skipped = 0;
    let entries = fs::read_dir(dir).map_err(|e| format!("无法读取保险箱，保护已停用：{e}"))?;
    for entry in entries {
        let Ok(entry) = entry else {
            skipped += 1;
            continue;
        };
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            skipped += 1;
            continue;
        };
        let profiles = name.eq_ignore_ascii_case(vault::PROFILES_FILE);
        if !profiles && !vault::has_enc_extension(name) {
            continue;
        }
        if !entry.file_type().is_ok_and(|t| t.is_file())
            || !remove_record(&entry.path(), profiles).unwrap_or(false)
        {
            skipped += 1;
        } else {
            removed += 1;
        }
    }
    Ok((removed, skipped))
}

fn remove_record(path: &Path, profiles: bool) -> io::Result<bool> {
    let mut file = File::options()
        .access_mode(GENERIC_READ | DELETE)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    if !super::regular(&file) {
        return Ok(false);
    }
    let mut info = FILE_STANDARD_INFO::default();
    // SAFETY: 分类、检查硬链接和删除均使用同一独占句柄。
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileStandardInfo,
            std::ptr::from_mut(&mut info).cast(),
            std::mem::size_of_val(&info) as u32,
        )
    };
    if ok == 0 || info.Directory || info.DeletePending || info.NumberOfLinks != 1 {
        return Ok(false);
    }
    let mut prefix = [0; crypto::STREAM_HEADER];
    file.read_exact(&mut prefix)?;
    let expected = if profiles {
        crypto::Kind::Profiles
    } else {
        crypto::Kind::File
    };
    if &prefix[..4] == enhanced::MAGIC {
        if enhanced::Profile::parse(&prefix).is_err() || prefix[39] != expected as u8 {
            return Ok(false);
        }
    } else if &prefix[..4] == crypto::STREAM_MAGIC {
        if !crypto::matches_header(&prefix, info.EndOfFile as u64, expected) {
            return Ok(false);
        }
    } else if &prefix[..4] != crypto::MAGIC
        || info.EndOfFile < (4 + crypto::SALT_SIZE + crypto::NONCE_SIZE + crypto::MAC_SIZE) as i64
    {
        return Ok(false);
    }
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: 使用上方已验证的句柄，结构类型和大小与 FileDispositionInfo 一致。
    let result = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            std::ptr::from_ref(&disposition).cast(),
            std::mem::size_of_val(&disposition) as u32,
        )
    };
    Ok(result != 0)
}
