//! Win32 FFI 层: 剪贴板(含排除历史/云同步标记)、UNICODE 按键注入、
//! 窗口枚举/识别、CredentialUIBroker 宿主校验、UAC 拉起、
//! 进程枚举/结束(一键关闭远程)。

#![allow(non_snake_case)]

use std::ffi::c_void;
use std::time::Duration;

pub type HWND = isize;
type HANDLE = *mut c_void;
const KEYEVENTF_UNICODE: u32 = 0x0004;
const KEYEVENTF_KEYUP: u32 = 0x0002;
const VK_RETURN: u16 = 0x0D;
const INPUT_KEYBOARD: u32 = 1;
const BM_CLICK: u32 = 0x00F5;
const GWL_STYLE: i32 = -16;
const ES_PASSWORD: usize = 0x0020;
const MOUSEEVENTF_LEFTDOWN: u32 = 0x0002;
const MOUSEEVENTF_LEFTUP: u32 = 0x0004;

#[repr(C)]
#[derive(Clone, Copy)]
struct KeybdInput {
    wVk: u16,
    wScan: u16,
    dwFlags: u32,
    time: u32,
    _pad: u32,
    dwExtraInfo: usize,
}

/// 与 Win32 INPUT 布局一致(x64 共 40 字节)。
#[repr(C)]
struct Input {
    r#type: u32,
    _pad: u32,
    ki: KeybdInput,
    _tail: [u8; 8],
}

#[link(name = "user32")]
extern "system" {
    fn GetForegroundWindow() -> HWND;
    fn SetForegroundWindow(hwnd: HWND) -> i32;
    fn GetClassNameW(hwnd: HWND, lpClassName: *mut u16, cch: i32) -> i32;
    fn GetWindowTextW(hwnd: HWND, lpString: *mut u16, nMaxCount: i32) -> i32;
    fn GetWindowTextLengthW(hwnd: HWND) -> i32;
    fn GetWindowLongW(hwnd: HWND, index: i32) -> isize;
    fn IsWindowVisible(hwnd: HWND) -> i32;
    fn EnumWindows(cb: extern "system" fn(HWND, isize) -> i32, lparam: isize) -> i32;
    fn EnumChildWindows(parent: HWND, cb: extern "system" fn(HWND, isize) -> i32, lparam: isize)
        -> i32;
    fn GetWindowThreadProcessId(hwnd: HWND, pid: *mut u32) -> u32;
    fn SendMessageW(hwnd: HWND, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn SendInput(count: u32, inputs: *const Input, size: i32) -> u32;
    fn SetCursorPos(x: i32, y: i32) -> i32;
    fn mouse_event(flags: u32, dx: u32, dy: u32, data: u32, extra: usize);
    fn OpenClipboard(hwnd: HWND) -> i32;
    fn CloseClipboard() -> i32;
    fn EmptyClipboard() -> i32;
    fn SetClipboardData(format: u32, mem: HANDLE) -> HANDLE;
    fn GetClipboardData(format: u32) -> HANDLE;
    fn RegisterClipboardFormatW(name: *const u16) -> u32;
}

#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> HANDLE;
    fn GetWindowsDirectoryW(buf: *mut u16, size: u32) -> u32;
    fn QueryFullProcessImageNameW(
        process: HANDLE, flags: u32, name: *mut u16, size: *mut u32,
    ) -> i32;
    fn CloseHandle(handle: HANDLE) -> i32;
    fn GlobalAlloc(flags: u32, bytes: usize) -> HANDLE;
    fn GlobalLock(mem: HANDLE) -> *mut c_void;
    fn GlobalUnlock(mem: HANDLE) -> i32;
    fn GlobalFree(mem: HANDLE) -> HANDLE;
    fn lstrlenW(s: *const u16) -> isize;
}

#[link(name = "shell32")]
extern "system" {
    fn ShellExecuteW(
        hwnd: HWND, verb: *const u16, file: *const u16, params: *const u16,
        dir: *const u16, show: i32,
    ) -> isize;
}

/// E2E 探针: 跨进程投递的鼠标按键消息进不了 winit 事件管道, 且 winit 事件循环
/// 会先取走线程队列里的消息(无法用 PeekMessage 拦截), 故用文件传递指令:
/// 测试向 CRYPTOVAULT_E2E_CLICK 指定的文件写 "x,y"(图层探针)/"exists:文件名"
/// (密文路径检查)/"rect:控件名"(查询控件矩形, egui 逻辑坐标——真实点击
/// 用它取按钮中心, 硬编码坐标会随 DPI/侧栏宽度漂移)/"modal:名"(查询弹窗
/// 开关状态, surface 内弹窗不是 OS 窗口, EnumWindows 找不到),
/// 程序(调试模式)轮询读到后处理并清空文件。
pub enum E2eProbe {
    Layer(f32, f32),
    Exists(String),
    Rect(String),
    Modal(String),
}

/// 探针指令解析(纯逻辑, 单测覆盖)。
fn parse_probe(s: &str) -> Option<E2eProbe> {
    if let Some(name) = s.strip_prefix("exists:") {
        return Some(E2eProbe::Exists(name.trim().to_string()));
    }
    if let Some(name) = s.strip_prefix("rect:") {
        return Some(E2eProbe::Rect(name.trim().to_string()));
    }
    if let Some(name) = s.strip_prefix("modal:") {
        return Some(E2eProbe::Modal(name.trim().to_string()));
    }
    let (x, y) = s.split_once(',')?;
    Some(E2eProbe::Layer(x.trim().parse().ok()?, y.trim().parse().ok()?))
}

pub fn peek_e2e_probe() -> Option<E2eProbe> {
    let path = std::env::var("CRYPTOVAULT_E2E_CLICK").ok()?;
    let s = std::fs::read_to_string(&path).ok()?;
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let _ = std::fs::write(&path, ""); // 消费掉, 避免重复触发
    parse_probe(s)
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// 调试日志/E2E 探针总开关(CRYPTOVAULT_DEBUG_LOG=1)。默认关闭: 相关
/// 日志会留存在 %TEMP%, 含窗口标题/地址等信息。
pub fn dbg_enabled() -> bool {
    std::env::var("CRYPTOVAULT_DEBUG_LOG").as_deref() == Ok("1")
}

/// 真实 Windows 目录, 用 GetWindowsDirectoryW 查询而不是读 SystemRoot
/// 环境变量——恶意父进程可用自定义环境变量把下述"绝对路径"校验指向
/// 伪造的 System32(mstsc/CredentialUIBroker), 钓走注入的密码。
pub fn windows_dir() -> String {
    let mut buf = [0u16; 260];
    let n = unsafe { GetWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if n == 0 || n as usize >= buf.len() {
        return r"C:\Windows".into(); // API 失败(实际不会发生): 退回硬编码
    }
    String::from_utf16_lossy(&buf[..n as usize])
}

/// 绝对路径启动 mstsc: CreateProcess 会先搜索程序所在目录/当前目录,
/// 相对名可被同目录放置的伪造 mstsc.exe 配合自动填入钓走密码。
pub fn mstsc_exe() -> String {
    format!(r"{}\System32\mstsc.exe", windows_dir())
}

// ---------------------------------------------------------------- 剪贴板

const CLIP_EXCLUDE_FORMAT: &str = "ExcludeClipboardContentFromMonitorProcessing";

/// 明文写入剪贴板, 并标记排除出 Win+V 历史与云同步(Win10 1809+)。
///
/// 排除格式必须与文本在同一次剪贴板设置中附加; 系统不认该格式时文本
/// 仍正常写入(只是少了排除标记)。
pub fn clipboard_set_secret(text: &str) -> bool {
    const CF_UNICODETEXT: u32 = 13;
    const GMEM_MOVEABLE: u32 = 0x0002;
    unsafe {
        let alloc = |data: &[u8]| -> HANDLE {
            let h = GlobalAlloc(GMEM_MOVEABLE, data.len());
            if h.is_null() {
                return std::ptr::null_mut();
            }
            let mem = GlobalLock(h);
            if mem.is_null() {
                return std::ptr::null_mut();
            }
            std::ptr::copy_nonoverlapping(data.as_ptr(), mem as *mut u8, data.len());
            GlobalUnlock(h);
            h
        };
        let mut utf16: Vec<u8> = text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        utf16.extend_from_slice(&[0, 0]);
        let h_text = alloc(&utf16);
        let h_excl = alloc(&[0, 0, 0, 0]);
        if h_text.is_null() {
            if !h_excl.is_null() {
                GlobalFree(h_excl);
            }
            return false;
        }
        let mut ok = false;
        if OpenClipboard(0) != 0 {
            EmptyClipboard();
            if !SetClipboardData(CF_UNICODETEXT, h_text).is_null() {
                ok = true;
                let fmt = RegisterClipboardFormatW(to_wide(CLIP_EXCLUDE_FORMAT).as_ptr());
                if fmt != 0 && !SetClipboardData(fmt, h_excl).is_null() {
                    // 排除标记已交给系统
                } else if !h_excl.is_null() {
                    GlobalFree(h_excl);
                }
            } else {
                GlobalFree(h_text);
            }
            CloseClipboard();
        } else if !h_text.is_null() {
            GlobalFree(h_text);
            if !h_excl.is_null() {
                GlobalFree(h_excl);
            }
        }
        ok
    }
}

/// 读剪贴板当前文本(用于"内容没被替换过才清除"的判断)。
pub fn clipboard_get_text() -> Option<String> {
    const CF_UNICODETEXT: u32 = 13;
    unsafe {
        if OpenClipboard(0) == 0 {
            return None;
        }
        let r = (|| {
            let h = GetClipboardData(CF_UNICODETEXT);
            if h.is_null() {
                return None;
            }
            let mem = GlobalLock(h);
            if mem.is_null() {
                return None;
            }
            let n = lstrlenW(mem as *const u16);
            let slice =
                std::slice::from_raw_parts(mem as *const u16, n.max(0) as usize);
            let s = String::from_utf16_lossy(slice);
            GlobalUnlock(h);
            Some(s)
        })();
        CloseClipboard();
        r
    }
}

/// 清空剪贴板(写入空文本而非仅释放, 避免残留格式)。
pub fn clipboard_clear() {
    unsafe {
        if OpenClipboard(0) != 0 {
            EmptyClipboard();
            let h = GlobalAlloc(0x0002, 4);
            if !h.is_null() {
                SetClipboardData(13, h);
            }
            CloseClipboard();
        }
    }
}

// ---------------------------------------------------------------- 按键注入

fn send_key(scan: u16, vk: u16, flags: u32, expected: Option<HWND>) -> bool {
    unsafe {
        if let Some(fg) = expected {
            if GetForegroundWindow() != fg {
                return false;
            }
        }
        let inp = Input {
            r#type: INPUT_KEYBOARD,
            _pad: 0,
            ki: KeybdInput {
                wVk: vk,
                wScan: scan,
                dwFlags: flags,
                time: 0,
                _pad: 0,
                dwExtraInfo: 0,
            },
            _tail: [0; 8],
        };
        SendInput(1, &inp, std::mem::size_of::<Input>() as i32) == 1
    }
}

/// 逐字符 UNICODE 事件注入, 不受中文输入法/键盘布局影响;
/// expected 指定时前台一旦变化立即中止。
pub fn type_text(text: &str, expected: Option<HWND>) -> bool {
    for ch in text.encode_utf16() {
        for flags in [KEYEVENTF_UNICODE, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP] {
            if !send_key(ch, 0, flags, expected) {
                return false;
            }
            std::thread::sleep(Duration::from_millis(3));
        }
    }
    true
}

pub fn press_enter(expected: Option<HWND>) -> bool {
    for flags in [0u32, KEYEVENTF_KEYUP] {
        if !send_key(0, VK_RETURN, flags, expected) {
            return false;
        }
    }
    true
}

// ---------------------------------------------------------------- 窗口

pub fn foreground() -> HWND {
    unsafe { GetForegroundWindow() }
}

pub fn class_of(hwnd: HWND) -> String {
    let mut buf = [0u16; 64];
    unsafe {
        let n = GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        if n <= 0 {
            return String::new();
        }
        String::from_utf16_lossy(&buf[..n as usize])
    }
}

pub fn title_of(hwnd: HWND) -> String {
    unsafe {
        let n = GetWindowTextLengthW(hwnd);
        let mut buf = vec![0u16; (n + 1) as usize];
        GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        from_wide(&buf)
    }
}

struct EnumCtx {
    pid: Option<u32>,
    only_visible: bool,
    out: Vec<HWND>,
}

extern "system" fn enum_cb(hwnd: HWND, lparam: isize) -> i32 {
    let ctx = unsafe { &mut *(lparam as *mut EnumCtx) };
    if ctx.only_visible && unsafe { IsWindowVisible(hwnd) } == 0 {
        return 1;
    }
    if let Some(pid) = ctx.pid {
        let mut p = 0u32;
        unsafe { GetWindowThreadProcessId(hwnd, &mut p) };
        if p != pid {
            return 1;
        }
    }
    ctx.out.push(hwnd);
    1
}

pub fn windows_of_pid(pid: u32) -> Vec<HWND> {
    top_windows(Some(pid), true).unwrap_or_default()
}

pub fn top_windows(pid: Option<u32>, only_visible: bool) -> Option<Vec<HWND>> {
    let mut ctx = EnumCtx { pid, only_visible, out: vec![] };
    if unsafe { EnumWindows(enum_cb, &mut ctx as *mut _ as isize) } == 0 {
        return None;
    }
    Some(ctx.out)
}

pub fn windows_of_class(class: &str, only_visible: bool) -> Option<Vec<HWND>> {
    let mut windows = top_windows(None, only_visible)?;
    // 类名读不到的窗口保守地按可能的同类窗口处理。
    windows.retain(|&hwnd| {
        let name = class_of(hwnd);
        name.is_empty() || name == class
    });
    Some(windows)
}

pub fn children_of(hwnd: HWND) -> Vec<HWND> {
    let mut ctx = EnumCtx { pid: None, only_visible: false, out: vec![] };
    unsafe {
        EnumChildWindows(hwnd, enum_cb, &mut ctx as *mut _ as isize);
    }
    ctx.out
}

pub fn bring_foreground(hwnd: HWND) -> bool {
    unsafe {
        SetForegroundWindow(hwnd);
        for _ in 0..10 {
            if GetForegroundWindow() == hwnd {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    false
}

pub fn click_center(hwnd: HWND) {
    #[repr(C)]
    #[derive(Default)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }
    #[link(name = "user32")]
    extern "system" {
        fn GetWindowRect(hwnd: HWND, rect: *mut Rect) -> i32;
    }
    unsafe {
        let mut r = Rect::default();
        GetWindowRect(hwnd, &mut r);
        SetCursorPos((r.left + r.right) / 2, (r.top + r.bottom) / 2);
        std::thread::sleep(Duration::from_millis(50));
        mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0);
        mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);
    }
}

fn is_password_edit(hwnd: HWND) -> bool {
    unsafe { (GetWindowLongW(hwnd, GWL_STYLE) as usize) & ES_PASSWORD != 0 }
}

/// 凭据窗口里的密码栏: 第一个 ES_PASSWORD 的 Edit; 没有则 None。
pub fn password_edit(dlg: HWND) -> Option<HWND> {
    children_of(dlg)
        .into_iter()
        .find(|&c| class_of(c) == "Edit" && is_password_edit(c))
}

/// 凭据窗口里的账号栏: 第一个非密码 Edit。
pub fn username_edit(dlg: HWND) -> Option<HWND> {
    children_of(dlg)
        .into_iter()
        .find(|&c| class_of(c) == "Edit" && !is_password_edit(c))
}

pub fn has_progress(dlg: HWND) -> bool {
    children_of(dlg)
        .iter()
        .any(|&c| class_of(c) == "msctls_progress32")
}

/// 点击对话框里标题含关键词的按钮(BM_CLICK)。
pub fn click_button(dlg: HWND, keywords: &[&str]) -> bool {
    for c in children_of(dlg) {
        if class_of(c) == "Button" {
            let t = title_of(c).replace('&', "").to_lowercase();
            if keywords.iter().any(|k| t.contains(k)) {
                unsafe {
                    SendMessageW(c, BM_CLICK, 0, 0);
                }
                return true;
            }
        }
    }
    false
}

/// 向已识别的凭据窗口注入: 有账号栏则先填账号, 再点击密码栏填密码, 回车。
pub fn autofill(dlg: HWND, password: &str, username: Option<&str>) -> bool {
    if !bring_foreground(dlg) {
        return false;
    }
    if let Some(user) = username {
        if let Some(user_edit) = username_edit(dlg) {
            click_center(user_edit);
            std::thread::sleep(Duration::from_millis(120));
            if !type_text(user, Some(dlg)) {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    match password_edit(dlg) {
        Some(edit) => {
            click_center(edit);
            std::thread::sleep(Duration::from_millis(150));
            if foreground() != dlg {
                return false;
            }
            if !type_text(password, Some(dlg)) {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
            press_enter(Some(dlg))
        }
        None => false,
    }
}

fn same_path(a: &str, b: &str) -> bool {
    let norm = |s: &str| s.to_lowercase().replace('/', "\\");
    norm(a) == norm(b)
}

fn window_pid(hwnd: HWND) -> Option<u32> {
    let mut pid = 0u32;
    unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
    (pid != 0).then_some(pid)
}

/// 无所有者或查询失败时，不能证明该凭据窗口属于本次远程连接。
pub fn root_owner_pid(hwnd: HWND) -> Option<u32> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetAncestor, GA_ROOTOWNER};
    let root = unsafe { GetAncestor(hwnd as _, GA_ROOTOWNER) } as HWND;
    if root == hwnd || root == 0 {
        None
    } else {
        window_pid(root)
    }
}

/// 确认句柄确由系统自带的 CredentialUIBroker 宿主——窗口类名是进程内
/// 命名空间, 同用户进程可自注册同名类伪造凭据框钓走盲打的密码。
pub fn credential_broker_pid(hwnd: HWND) -> Option<u32> {
    let pid = window_pid(hwnd)?;
    let image = image_path_of_pid(pid)?;
    let expected = format!(r"{}\System32\CredentialUIBroker.exe", windows_dir());
    same_path(&image, &expected).then_some(pid)
}

/// 进程完整映像路径(最小权限查询); 打不开(系统进程/权限不足)返回 None。
fn image_path_of_pid(pid: u32) -> Option<String> {
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return None;
    }
    let mut buf = [0u16; 512];
    let mut size = buf.len() as u32;
    let ok =
        unsafe { QueryFullProcessImageNameW(process, 0, buf.as_mut_ptr(), &mut size) } != 0;
    unsafe { CloseHandle(process) };
    if ok {
        Some(String::from_utf16_lossy(&buf[..size as usize]))
    } else {
        None
    }
}

// ---------------------------------------------------------------- 一键关闭远程
#[repr(C)]
struct ProcessEntry32W {
    dw_size: u32,
    cnt_usage: u32,
    th32_process_id: u32,
    th32_default_heap_id: usize,
    th32_module_id: u32,
    th32_cnt_threads: u32,
    th32_parent_process_id: u32,
    th_pc_pri_class_base: i32,
    dw_flags: u32,
    sz_exe_file: [u16; 260],
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> HANDLE;
    fn Process32FirstW(snapshot: HANDLE, entry: *mut ProcessEntry32W) -> i32;
    fn Process32NextW(snapshot: HANDLE, entry: *mut ProcessEntry32W) -> i32;
    fn TerminateProcess(process: HANDLE, exit_code: u32) -> i32;
}

/// Toolhelp32 快照枚举当前全部进程 PID; 快照失败返回空。
fn snapshot_pids() -> Vec<u32> {
    const TH32CS_SNAPPROCESS: u32 = 0x2;
    let mut out = vec![];
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap.is_null() {
            return out;
        }
        let mut e = ProcessEntry32W {
            dw_size: std::mem::size_of::<ProcessEntry32W>() as u32,
            cnt_usage: 0,
            th32_process_id: 0,
            th32_default_heap_id: 0,
            th32_module_id: 0,
            th32_cnt_threads: 0,
            th32_parent_process_id: 0,
            th_pc_pri_class_base: 0,
            dw_flags: 0,
            sz_exe_file: [0; 260],
        };
        if Process32FirstW(snap, &mut e) != 0 {
            loop {
                out.push(e.th32_process_id);
                if Process32NextW(snap, &mut e) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    out
}

/// 纯逻辑: 从 (pid, 映像路径) 筛出映像与 expected_exe 一致(大小写/正斜杠
/// 无关)的 PID。路径查不到(None)一律不选——证明不了是真实 mstsc 就不动手。
fn filter_mstsc_pids(entries: &[(u32, Option<String>)], expected_exe: &str) -> Vec<u32> {
    entries
        .iter()
        .filter_map(|(pid, path)| path.as_ref().map(|p| (*pid, same_path(p, expected_exe))))
        .filter(|&(_, hit)| hit)
        .map(|(pid, _)| pid)
        .collect()
}

/// 当前桌面已校验的远程会话窗口，不读取窗口标题、地址或账号。
pub fn mstsc_windows() -> Vec<HWND> {
    session_windows(&mstsc_exe())
}

fn session_windows(expected_exe: &str) -> Vec<HWND> {
    use windows_sys::{core::w, Win32::UI::WindowsAndMessaging::FindWindowExW};
    let mut sessions = Vec::new();
    let mut hwnd = std::ptr::null_mut();
    loop {
        hwnd = unsafe {
            FindWindowExW(
                std::ptr::null_mut(),
                hwnd,
                w!("TscShellContainerClass"),
                std::ptr::null(),
            )
        };
        if hwnd.is_null() {
            return sessions;
        }
        // mstsc 启动时可以预先创建隐藏的容器。最小化的会话仍带 WS_VISIBLE。
        if unsafe { IsWindowVisible(hwnd as HWND) } == 0 {
            continue;
        }
        if window_pid(hwnd as HWND)
            .and_then(image_path_of_pid)
            .is_some_and(|path| same_path(&path, expected_exe))
        {
            sessions.push(hwnd as HWND);
        }
    }
}

/// 一键关闭远程: 强制结束全部**真实** mstsc.exe——映像路径与
/// GetWindowsDirectoryW 解析出的 System32\mstsc.exe 完全一致才动手
/// (同名假程序、路径查不到的不碰), 返回结束的进程数。
/// 杀同用户进程无需提权; TerminateProcess 直接断开(服务端会话保留可重连)。
pub fn kill_all_mstsc() -> u32 {
    const PROCESS_TERMINATE: u32 = 0x0001;
    let expected = mstsc_exe();
    let entries: Vec<(u32, Option<String>)> = snapshot_pids()
        .into_iter()
        .map(|pid| (pid, image_path_of_pid(pid)))
        .collect();
    let mut killed = 0;
    for pid in filter_mstsc_pids(&entries, &expected) {
        unsafe {
            let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if h.is_null() {
                continue;
            }
            if TerminateProcess(h, 1) != 0 {
                killed += 1;
            }
            CloseHandle(h);
        }
    }
    killed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn e2e_probe_parses_all_four_directives() {
        // 新增的 rect:/modal: 查询——布局驱动点击与 surface 内弹窗状态断言
        assert!(matches!(
            parse_probe("rect:btn_change_pw"),
            Some(E2eProbe::Rect(n)) if n == "btn_change_pw"
        ));
        assert!(matches!(
            parse_probe("modal:cpw"),
            Some(E2eProbe::Modal(n)) if n == "cpw"
        ));
        // 既有指令不回归
        assert!(matches!(
            parse_probe("exists:互通测试文件.enc"),
            Some(E2eProbe::Exists(n)) if n == "互通测试文件.enc"
        ));
        assert!(matches!(
            parse_probe("644, 21"),
            Some(E2eProbe::Layer(x, y)) if x == 644.0 && y == 21.0
        ));
        // 空串/垃圾/缺坐标 → None(不触发任何探针)
        assert!(parse_probe("").is_none());
        assert!(parse_probe("hello").is_none());
        assert!(parse_probe("644,").is_none());
    }

    #[test]
    fn mstsc_session_requires_a_visible_desktop_from_the_expected_exe() {
        use std::ptr::{null, null_mut};
        use windows_sys::{
            core::w,
            Win32::{System::LibraryLoader::GetModuleHandleW, UI::WindowsAndMessaging::*},
        };

        // 在测试进程内创建屏幕外的空窗口，不启动 mstsc，也不依赖本机是否有连接。
        let image = image_path_of_pid(std::process::id()).unwrap();
        unsafe {
            let instance = GetModuleHandleW(null());
            let name = w!("TscShellContainerClass");
            assert_ne!(
                RegisterClassW(&WNDCLASSW {
                    hInstance: instance,
                    lpszClassName: name,
                    lpfnWndProc: Some(DefWindowProcW),
                    ..Default::default()
                }),
                0
            );
            let create = |class| {
                let h = CreateWindowExW(
                    WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW,
                    class,
                    null(),
                    WS_POPUP,
                    -32000,
                    -32000,
                    1,
                    1,
                    null_mut(),
                    null_mut(),
                    instance,
                    null(),
                );
                assert!(!h.is_null());
                h
            };
            let dialog = create(w!("#32770"));
            let first = create(name);
            let second = create(name);
            ShowWindow(dialog, SW_SHOWNOACTIVATE);
            assert!(
                session_windows(&image).is_empty(),
                "连接设置和隐藏窗口不算会话"
            );
            ShowWindow(first, SW_SHOWNOACTIVATE);
            assert_eq!(session_windows(&image), [first as HWND]);
            assert!(session_windows(r"C:\Other\mstsc.exe").is_empty());
            ShowWindow(second, SW_SHOWMINNOACTIVE);
            let both = session_windows(&image);
            assert!(both.contains(&(first as HWND)) && both.contains(&(second as HWND)));
            DestroyWindow(first);
            assert_eq!(
                session_windows(&image),
                [second as HWND],
                "最小化时仍算连接"
            );
            DestroyWindow(second);
            assert!(session_windows(&image).is_empty());
            DestroyWindow(dialog);
            UnregisterClassW(name, instance);
        }
    }

    #[test]
    fn mstsc_filter_only_matches_real_system32_path() {
        let e = mstsc_exe();
        let entries = vec![
            (11u32, Some(e.clone())),                            // 真 mstsc → 杀
            (22u32, Some(e.to_uppercase())),                    // 大小写不同 → 杀
            (33u32, Some(e.replace('\\', "/"))),                // 正斜杠写法 → 杀
            (44u32, Some(r"C:\Temp\fake\mstsc.exe".into())),    // 同名假程序 → 不杀
            (55u32, None),                                      // 路径查不到 → 不杀
            (66u32, Some(r"C:\Windows\System32\notepad.exe".into())), // 无关进程 → 不杀
        ];
        let mut got = filter_mstsc_pids(&entries, &e);
        let mut want = vec![11u32, 22, 33];
        got.sort_unstable();
        want.sort_unstable();
        assert_eq!(got, want, "只结束路径与真实 System32\\mstsc.exe 一致的进程");
    }

    /// 启动真实 mstsc(仅打开连接对话框) → 一键关闭应结束它。
    /// 注意: 会结束本机**全部** mstsc 进程, 有正在使用的远程桌面时勿跑。
    #[test]
    #[ignore = "启动真实 mstsc 并结束全部 mstsc, 需要桌面会话"]
    fn kill_all_mstsc_ends_real_mstsc() {
        let mut child =
            std::process::Command::new(mstsc_exe()).spawn().expect("mstsc 启动失败");
        std::thread::sleep(Duration::from_secs(2));
        let was_running = child.try_wait().unwrap().is_none();
        let killed = kill_all_mstsc();
        for _ in 0..20 {
            if child.try_wait().unwrap().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let exited = child.try_wait().unwrap().is_some();
        if !exited {
            // 兜底回收: 断言失败(如实现未杀)也不在桌面残留 mstsc 窗口
            let _ = child.kill();
            let _ = child.wait();
        }
        assert!(was_running, "mstsc 启动后应仍在运行");
        assert!(killed >= 1, "应至少结束 1 个 mstsc, 实际 {}", killed);
        assert!(exited, "被启动的 mstsc 应已退出");
    }
}

/// UAC 拉起提权进程(如自身的 --cred-inject 子命令实例)。
pub fn shell_runas(exe: &str, params: &str) -> bool {
    unsafe {
        ShellExecuteW(
            0,
            to_wide("runas").as_ptr(),
            to_wide(exe).as_ptr(),
            to_wide(params).as_ptr(),
            std::ptr::null(),
            0, // SW_HIDE
        ) > 32
    }
}

pub fn is_elevated() -> bool {
    #[link(name = "shell32")]
    extern "system" {
        fn IsUserAnAdmin() -> i32;
    }
    unsafe { IsUserAnAdmin() != 0 }
}

// ---------------------------------------------------------------- 显示器

#[repr(C)]
#[derive(Default)]
struct RectPx {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct MonitorInfo {
    cb_size: u32,
    rc_monitor: RectPx,
    rc_work: RectPx,
    flags: u32,
}

#[link(name = "user32")]
extern "system" {
    fn MonitorFromWindow(hwnd: HWND, flags: u32) -> HANDLE;
    fn GetMonitorInfoW(hmon: HANDLE, info: *mut MonitorInfo) -> i32;
}

/// 指定窗口所在显示器的完整区域(物理像素, 左/上/右/下); 失败返回 None。
///
/// egui 0.31 的 ctx.screen_rect() 实测返回的是窗口自身内尺寸(egui-winit
/// 用 window.inner_size() 填充), 拿不到显示器矩形, 居中只能自己查。
pub fn monitor_of_window(hwnd: HWND) -> Option<(i32, i32, i32, i32)> {
    const MONITOR_DEFAULTTONEAREST: u32 = 2;
    let hmon = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
    if hmon.is_null() {
        return None;
    }
    let mut mi = MonitorInfo {
        cb_size: std::mem::size_of::<MonitorInfo>() as u32,
        rc_monitor: RectPx::default(),
        rc_work: RectPx::default(),
        flags: 0,
    };
    if unsafe { GetMonitorInfoW(hmon, &mut mi) } == 0 {
        return None;
    }
    Some((
        mi.rc_monitor.left,
        mi.rc_monitor.top,
        mi.rc_monitor.right,
        mi.rc_monitor.bottom,
    ))
}
