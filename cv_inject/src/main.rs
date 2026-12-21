// CryptoVault 提权凭据注入助手 (cv_inject)
//
// 用法: cv_inject.exe <port> <token>
// 经回环 socket 从主程序接收一次性令牌与密码(不落盘、不进环境/文件),
// 等待系统凭据框成为前台并校验其宿主为 System32\CredentialUIBroker.exe,
// 再以 UNICODE 按键事件注入; 密码缓冲用毕显式零化后进程退出。
// 无第三方依赖: 仅 std + Win32 FFI。

use std::env;
use std::ffi::c_void;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::ptr;
use std::time::{Duration, Instant};

type HWND = isize;
type HANDLE = *mut c_void;

const KEYEVENTF_UNICODE: u32 = 0x0004;
const KEYEVENTF_KEYUP: u32 = 0x0002;
const VK_RETURN: u16 = 0x0D;
const MARKER: &[u8] = b"CV-ELEV-INJECT-v1";
const CRED_CLASS: &str = "Credential Dialog Xaml Host";

#[repr(C)]
struct KeybdInput {
    w_vk: u16,
    w_scan: u16,
    dw_flags: u32,
    time: u32,
    _pad: u32,
    dw_extra: usize,
}

/// 与 Win32 INPUT 布局一致(x64 共 40 字节: type+pad+KEYBDINPUT+尾部补齐)。
#[repr(C)]
struct Input {
    kind: u32,
    _pad: u32,
    ki: KeybdInput,
    _tail: [u8; 8],
}

#[link(name = "user32")]
extern "system" {
    fn GetForegroundWindow() -> HWND;
    fn GetClassNameW(hwnd: HWND, lp_class: *mut u16, max_count: i32) -> i32;
    fn GetWindowThreadProcessId(hwnd: HWND, pid: *mut u32) -> u32;
    fn SendInput(count: u32, inputs: *const Input, size: i32) -> u32;
}

#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> HANDLE;
    fn QueryFullProcessImageNameW(
        process: HANDLE,
        flags: u32,
        name: *mut u16,
        size: *mut u32,
    ) -> i32;
    fn CloseHandle(handle: HANDLE) -> i32;
}

/// 用后即零化的敏感字节缓冲(显式 drop; process::exit 不会跑析构)。
struct Secret(Box<[u8]>);

impl Drop for Secret {
    fn drop(&mut self) {
        unsafe {
            for b in self.0.iter_mut() {
                ptr::write_volatile(b, 0);
            }
        }
    }
}

/// 用后即零化的 UTF-16 密码缓冲。
struct Secret16(Box<[u16]>);

impl Drop for Secret16 {
    fn drop(&mut self) {
        unsafe {
            for u in self.0.iter_mut() {
                ptr::write_volatile(u, 0);
            }
        }
    }
}

fn class_of(hwnd: HWND) -> String {
    let mut buf = [0u16; 64];
    let n = unsafe { GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    if n <= 0 {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..n as usize])
}

fn same_path(a: &str, b: &str) -> bool {
    let norm = |s: &str| s.to_lowercase().replace('/', "\\");
    norm(a) == norm(b)
}

/// 校验句柄确由系统自带的 CredentialUIBroker 宿主——同用户进程可自注册
/// 同名窗口类伪造凭据框钓走盲打的密码。
fn is_credential_broker(hwnd: HWND) -> bool {
    let mut pid: u32 = 0;
    unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
    if pid == 0 {
        return false;
    }
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return false;
    }
    let mut buf = [0u16; 512];
    let mut size = buf.len() as u32;
    let ok = unsafe {
        QueryFullProcessImageNameW(process, 0, buf.as_mut_ptr(), &mut size)
    } != 0;
    unsafe { CloseHandle(process) };
    if !ok {
        return false;
    }
    let image = String::from_utf16_lossy(&buf[..size as usize]);
    let root = env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let expected = format!(r"{}\System32\CredentialUIBroker.exe", root);
    same_path(&image, &expected)
}

fn send_key(scan: u16, vk: u16, flags: u32, fg: HWND) -> bool {
    // 注入期间前台一旦变化立即中止, 不把密码打进切换进来的其他窗口
    if unsafe { GetForegroundWindow() } != fg {
        return false;
    }
    let inp = Input {
        kind: 1, // INPUT_KEYBOARD
        _pad: 0,
        ki: KeybdInput {
            w_vk: vk,
            w_scan: scan,
            dw_flags: flags,
            time: 0,
            _pad: 0,
            dw_extra: 0,
        },
        _tail: [0; 8],
    };
    unsafe { SendInput(1, &inp, std::mem::size_of::<Input>() as i32) == 1 }
}

fn type_password(units: &[u16], fg: HWND) -> bool {
    for &u in units {
        for flags in [KEYEVENTF_UNICODE, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP] {
            if !send_key(u, 0, flags, fg) {
                return false;
            }
            std::thread::sleep(Duration::from_millis(3));
        }
    }
    true
}

fn press_enter(fg: HWND) -> bool {
    for flags in [0u32, KEYEVENTF_KEYUP] {
        if !send_key(0, VK_RETURN, flags, fg) {
            return false;
        }
    }
    true
}

fn wait_and_inject(units: &[u16]) -> bool {
    let deadline = Instant::now() + Duration::from_secs(90);
    while Instant::now() < deadline {
        let fg = unsafe { GetForegroundWindow() };
        if fg != 0 && class_of(fg) == CRED_CLASS {
            if !is_credential_broker(fg) {
                return false; // 同名窗口类但宿主不是系统凭据代理: 拒绝注入
            }
            return type_password(units, fg) && press_enter(fg);
        }
        std::thread::sleep(Duration::from_millis(400));
    }
    false
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 {
        std::process::exit(2);
    }
    let port: u16 = match args[1].parse() {
        Ok(p) => p,
        Err(_) => std::process::exit(2),
    };
    let token = args[2].as_bytes().to_vec();

    let mut stream = match TcpStream::connect(("127.0.0.1", port)) {
        Ok(s) => s,
        Err(_) => std::process::exit(3),
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    if stream.write_all(&token).is_err() || stream.write_all(b"\n").is_err() {
        std::process::exit(3);
    }
    let _ = stream.flush();
    let mut len_b = [0u8; 4];
    if stream.read_exact(&mut len_b).is_err() {
        std::process::exit(3);
    }
    let len = u32::from_le_bytes(len_b) as usize;
    if len == 0 || len > (1 << 20) {
        std::process::exit(3);
    }
    let mut buf = vec![0u8; len];
    if stream.read_exact(&mut buf).is_err() {
        std::process::exit(3);
    }
    let pos = match buf.iter().position(|&b| b == b'\n') {
        Some(p) => p,
        None => std::process::exit(3),
    };
    if &buf[..pos] != MARKER {
        std::process::exit(3);
    }

    // 密码只以零化缓冲持有: 字节副本转 UTF-16(同样零化)后立即销毁
    let bytes = Secret(buf[pos + 1..].into());
    let utf16: Vec<u16> = String::from_utf8_lossy(&bytes.0).encode_utf16().collect();
    drop(bytes);
    let units = Secret16(utf16.into_boxed_slice());
    let ok = wait_and_inject(&units.0);
    let _ = stream.write_all(if ok { b"1" } else { b"0" });
    drop(units); // 显式零化: process::exit 不跑析构
    std::process::exit(if ok { 0 } else { 1 });
}
