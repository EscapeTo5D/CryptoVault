//! 只调用 Yubico 官方 CLI 的 otp calculate。设备的 OTP 槽 2 须由用户预先配置。
//! https://docs.yubico.com/software/yubikey/tools/ykman/OTP_Commands.html

use std::ffi::OsString;
use std::fmt::Write;
use std::os::windows::{ffi::OsStringExt, fs::MetadataExt, io::AsRawHandle, process::CommandExt};
use std::path::{Component, Path, PathBuf, Prefix};
use std::process::{Command, Stdio};
use std::ptr::null_mut;
use windows_sys::{
    core::GUID,
    Win32::{
        Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT},
        System::{
            Com::CoTaskMemFree,
            Pipes::PeekNamedPipe,
            Threading::{WaitForSingleObject, CREATE_NO_WINDOW},
        },
        UI::Shell::{FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, SHGetKnownFolderPath},
    },
};
use zeroize::Zeroizing;

fn known_folder(id: &GUID) -> Option<PathBuf> {
    let mut ptr = null_mut();
    // 成功时返回以 NUL 结尾的 UTF-16 字符串。失败时也要归还系统分配的缓冲。
    unsafe {
        let status = SHGetKnownFolderPath(id, 0, null_mut(), &mut ptr);
        let path = (status == 0 && !ptr.is_null()).then(|| {
            let mut len = 0;
            while *ptr.add(len) != 0 {
                len += 1;
            }
            PathBuf::from(OsString::from_wide(std::slice::from_raw_parts(ptr, len)))
        });
        CoTaskMemFree(ptr.cast());
        path
    }
}

fn cli_path(root: &Path) -> Option<PathBuf> {
    let mut parts = root.components();
    if !matches!(parts.next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)))
        || parts.next() != Some(Component::RootDir)
        || root.file_name().is_none()
        || !parts.all(|part| matches!(part, Component::Normal(_)))
    {
        return None;
    }
    Some(root.join(r"Yubico\YubiKey Manager CLI\ykman.exe"))
}

fn installed_cli() -> Option<PathBuf> {
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    [FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86]
        .iter()
        .filter_map(known_folder)
        .filter_map(|root| cli_path(&root))
        .find(|exe| {
            // 拒绝把安装目录或程序重定向到其他位置的符号链接、目录联接等。
            exe.ancestors().all(|p| {
                p.symlink_metadata().is_ok_and(|m| {
                    m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
                        && (p != *exe || m.is_file())
                })
            })
        })
}

/// 仅检查安装位置，不探测设备，也不启动子进程。
pub fn available() -> bool {
    installed_cli().is_some()
}

fn challenge_hex(challenge: &[u8; 32]) -> String {
    let mut hex = String::with_capacity(64);
    for byte in challenge {
        write!(hex, "{byte:02x}").expect("写入 String");
    }
    hex
}

fn parse_response(raw: &[u8]) -> Option<Zeroizing<[u8; 20]>> {
    let hex = raw
        .strip_suffix(b"\r\n")
        .or_else(|| raw.strip_suffix(b"\n"))
        .unwrap_or(raw);
    if hex.len() != 40 || !hex.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut response = Zeroizing::new([0; 20]);
    for (out, pair) in response.iter_mut().zip(hex.as_chunks::<2>().0) {
        *out = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(response)
}

fn read_response(stdout: impl AsRawHandle) -> Option<Zeroizing<[u8; 20]>> {
    // 子进程已退出。只取管道现有字节，不等待其他继承了写端的进程释放句柄。
    let mut raw = Zeroizing::new([0u8; 42]);
    let (mut read, mut available) = (0, 0);
    let ok = unsafe {
        PeekNamedPipe(
            stdout.as_raw_handle(),
            raw.as_mut_ptr().cast(),
            raw.len() as u32,
            &mut read,
            &mut available,
            null_mut(),
        )
    };
    if ok == 0 || read != available {
        return None;
    }
    parse_response(raw.get(..read as usize)?)
}

/// 在后台线程调用，给用户 30 秒完成触摸。命令行只包含公开挑战。
pub fn response(challenge: &[u8; 32]) -> Result<Zeroizing<[u8; 20]>, String> {
    let exe = installed_cli().ok_or("请将 YubiKey Manager CLI 安装到默认目录")?;
    let dir = exe.parent().ok_or("YubiKey Manager CLI 安装路径无效")?;
    let mut child = Command::new(&exe)
        .current_dir(dir)
        .env("PATH", dir)
        .env_remove("PYTHONHOME")
        .env_remove("PYTHONPATH")
        .args(["otp", "calculate", "2"])
        .arg(challenge_hex(challenge))
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "无法启动 YubiKey Manager CLI，请检查安装")?;

    // 正常输出仅 40 个十六进制字符及换行，可完整放进管道。异常输出填满管道也会超时。
    let wait = unsafe { WaitForSingleObject(child.as_raw_handle(), 30_000) };
    if wait != WAIT_OBJECT_0 {
        let _ = child.kill();
        return Err(if wait == WAIT_TIMEOUT {
            "YubiKey 等待超时，请重试并在闪烁时触摸密钥"
        } else {
            "无法等待 YubiKey 响应，请重试"
        }
        .into());
    }
    if !child.try_wait().ok().flatten().is_some_and(|s| s.success()) {
        return Err("请只插入一枚 YubiKey，确认槽 2 已配置 HMAC-SHA1，并在闪烁时触摸".into());
    }
    child
        .stdout
        .and_then(read_response)
        .ok_or_else(|| "YubiKey 响应格式不正确，请检查 CLI 版本".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_absolute_disk_paths() {
        assert_eq!(
            cli_path(Path::new(r"D:\Program Files (x86)")).unwrap(),
            Path::new(r"D:\Program Files (x86)\Yubico\YubiKey Manager CLI\ykman.exe")
        );
        for root in [
            "",
            ".",
            r"C:\",
            r"C:local",
            r"\Program Files",
            r"\\host\share",
            r"C:\a\..\b",
        ] {
            assert!(cli_path(Path::new(root)).is_none());
        }
    }

    #[test]
    fn full_length_challenge_and_response() {
        let challenge = std::array::from_fn(|i| i as u8);
        assert_eq!(
            challenge_hex(&challenge),
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        );
        for ending in ["", "\n", "\r\n"] {
            let out = "aF".repeat(20) + ending;
            assert_eq!(*parse_response(out.as_bytes()).unwrap(), [0xaf; 20]);
        }
    }

    #[test]
    fn rejects_extra_output_and_non_hex() {
        let valid = "01".repeat(20);
        for invalid in [
            "".into(),
            "0".repeat(39),
            "0".repeat(41),
            format!("+{}", &valid[1..]),
            format!(" {valid}"),
            format!("{valid} "),
            format!("{valid}\r"),
            format!("{valid}\n\n"),
            format!("YubiKey\n{valid}"),
            format!("{valid}\r\n{valid}"),
            "G0".repeat(20),
        ] {
            assert!(parse_response(invalid.as_bytes()).is_none());
        }
        assert!(parse_response(&[0xff; 40]).is_none());
    }

    #[test]
    fn rejects_data_after_valid_pipe_reply() {
        use std::io::Write;
        for suffix in ["", "unexpected"] {
            let (reader, mut writer) = std::io::pipe().unwrap();
            writeln!(writer, "{}\r", "ab".repeat(20)).unwrap();
            writer.write_all(suffix.as_bytes()).unwrap();
            drop(writer);
            assert_eq!(read_response(reader).is_some(), suffix.is_empty());
        }
    }
}
