//! Only overwrite the ordinary file that was selected before encryption.
use std::{
    fs::File,
    io::{self, Write},
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::{Path, PathBuf},
};
use windows_sys::Win32::{
    Foundation::{GENERIC_READ, GENERIC_WRITE},
    Storage::FileSystem::{
        FileBasicInfo, FileDispositionInfo, FileIdInfo, FileStandardInfo,
        GetFileInformationByHandleEx, GetFileType, SetFileInformationByHandle, DELETE,
        FILE_ATTRIBUTE_DEVICE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_READONLY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO, FILE_DISPOSITION_INFO,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_SHARE_READ, FILE_STANDARD_INFO,
        FILE_TYPE_DISK,
    },
};

pub(super) struct Original {
    path: PathBuf,
    stamp: Stamp,
}

#[derive(PartialEq, Eq)]
struct Stamp {
    volume: u64,
    id: [u8; 16],
    created: i64,
    modified: i64,
    changed: i64,
    len: u64,
}

fn keep_original() -> io::Error {
    io::Error::other("无法确认原件身份或文件已变更，已保留原件")
}

impl Stamp {
    fn read(file: &File) -> io::Result<Self> {
        let handle = file.as_raw_handle();
        // SAFETY: file owns the live handle throughout these queries.
        if unsafe { GetFileType(handle) } != FILE_TYPE_DISK {
            return Err(keep_original());
        }
        macro_rules! query {
            ($class:ident, $ty:ty) => {{
                let mut info = <$ty>::default();
                // SAFETY: each class below is paired with its Win32 output structure.
                let ok = unsafe {
                    GetFileInformationByHandleEx(
                        handle,
                        $class,
                        std::ptr::from_mut(&mut info).cast(),
                        std::mem::size_of::<$ty>() as u32,
                    )
                };
                if ok == 0 {
                    return Err(io::Error::last_os_error());
                }
                info
            }};
        }
        let basic = query!(FileBasicInfo, FILE_BASIC_INFO);
        let standard = query!(FileStandardInfo, FILE_STANDARD_INFO);
        let id = query!(FileIdInfo, FILE_ID_INFO);
        let forbidden = FILE_ATTRIBUTE_REPARSE_POINT
            | FILE_ATTRIBUTE_DEVICE
            | FILE_ATTRIBUTE_DIRECTORY
            | FILE_ATTRIBUTE_READONLY;
        if basic.FileAttributes & forbidden != 0
            || standard.Directory
            || standard.DeletePending
            || standard.NumberOfLinks != 1
            || standard.EndOfFile < 0
            || id.FileId.Identifier == [0; 16]
        {
            return Err(keep_original());
        }
        Ok(Self {
            volume: id.VolumeSerialNumber,
            id: id.FileId.Identifier,
            created: basic.CreationTime,
            modified: basic.LastWriteTime,
            changed: basic.ChangeTime,
            len: standard.EndOfFile as u64,
        })
    }
}

fn open_original(path: &Path, access: u32, share: u32) -> io::Result<File> {
    // Reject alternate data streams and junctions in parent directories.
    if !path.is_absolute()
        || path
            .file_name()
            .is_none_or(|name| name.encode_wide().any(|c| c == b':' as u16))
    {
        return Err(keep_original());
    }
    for parent in path.ancestors().skip(1) {
        if parent.symlink_metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(keep_original());
        }
    }
    File::options()
        .access_mode(access)
        .share_mode(share)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

impl Original {
    pub(super) fn capture(path: PathBuf) -> io::Result<Self> {
        let file = open_original(&path, GENERIC_READ, FILE_SHARE_READ)?;
        let stamp = Stamp::read(&file)?;
        Ok(Self { path, stamp })
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn overwrite_delete(&self) -> io::Result<()> {
        // No truncation, no sharing and no subsequent path-based deletion.
        let mut file = open_original(&self.path, GENERIC_READ | GENERIC_WRITE | DELETE, 0)?;
        if Stamp::read(&file)? != self.stamp {
            return Err(keep_original());
        }
        let mut remaining = self.stamp.len;
        let mut buffer = vec![0; remaining.min(1024 * 1024) as usize];
        if remaining != 0 {
            getrandom::getrandom(&mut buffer).map_err(|_| io::Error::other("无法生成覆写数据"))?;
        }
        while remaining != 0 {
            let n = remaining.min(buffer.len() as u64) as usize;
            file.write_all(&buffer[..n])?;
            remaining -= n as u64;
        }
        file.sync_all()?;

        // SAFETY: the same exclusive handle remains open and info is valid for this call.
        let info = FILE_DISPOSITION_INFO { DeleteFile: true };
        let ok = unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileDispositionInfo,
                std::ptr::from_ref(&info).cast(),
                std::mem::size_of_val(&info) as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn removes_unchanged_files_including_empty_and_multiple_blocks() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("source");
        for len in [0, 1, 1024 * 1024 + 3] {
            fs::write(&path, vec![42; len])?;
            let original = Original::capture(path.clone())?;
            assert_eq!(original.path(), path);
            original.overwrite_delete()?;
            assert!(!path.try_exists()?);
        }
        Ok(())
    }

    #[test]
    fn replacement_with_same_size_and_mtime_is_preserved() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("source");
        let moved = dir.path().join("moved");
        fs::write(&path, b"old")?;
        let modified = path.metadata()?.modified()?;
        let original = Original::capture(path.clone())?;
        fs::rename(&path, &moved)?;
        fs::write(&path, b"new")?;
        File::options()
            .write(true)
            .open(&path)?
            .set_modified(modified)?;
        assert!(original.overwrite_delete().is_err());
        assert_eq!(fs::read(path)?, b"new");
        assert_eq!(fs::read(moved)?, b"old");
        Ok(())
    }

    #[test]
    fn busy_or_edited_original_is_preserved() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("source");
        fs::write(&path, b"old")?;
        let original = Original::capture(path.clone())?;
        let reader = File::open(&path)?;
        assert!(original.overwrite_delete().is_err());
        drop(reader);
        assert_eq!(fs::read(&path)?, b"old");
        fs::write(&path, b"new")?;
        File::options()
            .write(true)
            .open(&path)?
            .set_modified(std::time::UNIX_EPOCH)?;
        assert!(original.overwrite_delete().is_err());
        assert_eq!(fs::read(&path)?, b"new");
        let edited = Original::capture(path.clone())?;
        fs::write(&path, b"longer")?;
        assert!(edited.overwrite_delete().is_err());
        assert_eq!(fs::read(path)?, b"longer");
        Ok(())
    }

    #[test]
    fn hard_links_are_rejected_at_both_stages() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("source");
        let alias = dir.path().join("alias");
        fs::write(&path, b"keep")?;
        let original = Original::capture(path.clone())?;
        fs::hard_link(&path, &alias)?;
        assert!(Original::capture(path.clone()).is_err());
        assert!(original.overwrite_delete().is_err());
        assert_eq!(fs::read(path)?, b"keep");
        assert_eq!(fs::read(alias)?, b"keep");
        Ok(())
    }

    #[test]
    fn symlink_is_never_followed() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("source");
        let moved = dir.path().join("moved");
        fs::write(&path, b"keep")?;
        let original = Original::capture(path.clone())?;
        fs::rename(&path, &moved)?;
        if let Err(err) = std::os::windows::fs::symlink_file(&moved, &path) {
            if err.raw_os_error() == Some(1314) {
                return Ok(()); // Symlink creation privilege unavailable.
            }
            return Err(err);
        }
        assert!(Original::capture(path).is_err());
        assert!(original.overwrite_delete().is_err());
        assert_eq!(fs::read(moved)?, b"keep");
        Ok(())
    }
}
