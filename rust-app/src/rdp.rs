//! 远程桌面 (mstsc) 自动填入: 两路注入 + 提权助手交接。
//!
//! 密码只通过按键注入(UNICODE 事件, 绕开输入法), 临时 .rdp 中不含密码。
//! 提权交接走本机回环 socket + 一次性随机令牌: 密码不落盘、不进命令行,
//! 提权实例(自身的 --cred-inject 子命令)用毕零化内存后退出。

use crate::win::{self, HWND};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

const ELEV_INJECT_MARKER: &[u8] = b"CV-ELEV-INJECT-v1";
const CRED_CLASS: &str = "Credential Dialog Xaml Host";
const CRED_UI_QUIET: f64 = 6.0; // 距上次 mstsc 事件超过该秒数才盲打

fn temp_dir() -> PathBuf {
    std::env::temp_dir()
}

fn try_remove(path: &PathBuf) {
    let _ = std::fs::remove_file(path);
}

/// 地址/用户名要原样写进临时 .rdp: 含控制字符(尤其 \r\n)时可注入任意
/// .rdp 指令(如开启本地磁盘重定向), 粘贴来的内容也必须过这道闸。
pub fn has_control_chars(s: &str) -> bool {
    s.chars().any(|c| c < ' ' || c == '\u{7f}')
}

/// 窗口事件时间线写入 %TEMP%\cvault_rdp_debug.log (不含密码), 供失败排查。
/// 默认关闭(标题含 RDP 地址等), 设置 CRYPTOVAULT_DEBUG_LOG=1 后才写。
fn log_rdp(lines: &[String]) {
    if !win::dbg_enabled() {
        return;
    }
    let path = temp_dir().join("cvault_rdp_debug.log");
    if let Ok(md) = std::fs::metadata(&path) {
        if md.len() > 64 * 1024 {
            let _ = std::fs::remove_file(&path); // 超过 64KiB 重新起一份
        }
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "{}", lines.join("\n"));
    }
}

/// 临时 .rdp(不含密码) → mstsc → 自动点警告 → 自动填密码。
///
/// 两路注入: mstsc 进程内 #32770 且有原生密码框 → 点击定位注入;
/// 系统托管的 Windows 安全中心凭据框(账号已预填时) → 提权盲打。
/// 其余形态提示手动输入, 避免把密码发送到未确认的控件。
pub fn rdp_connect(ip: &str, username: &str, password: &str, status: Sender<String>) {
    let report = |msg: &str| {
        let _ = status.send(msg.to_string());
    };
    let mut log = vec![format!(
        "---- {} ----",
        chrono_like_now()
    )];
    let note = |log: &mut Vec<String>, msg: String| {
        log.push(format!("{} {}", hhmmss(), msg));
    };

    if has_control_chars(ip) || has_control_chars(username) {
        report("地址/用户名包含控制字符（可能粘贴了多行内容），已取消连接");
        return;
    }

    // 写临时 .rdp(只含 IP+用户名)
    let tmp = temp_dir().join(format!("cvault_rdp_{}.rdp", stamp_nanos()));
    let mut rdp = format!("full address:s:{}\r\n", ip);
    if !username.is_empty() {
        rdp.push_str(&format!("username:s:{}\r\n", username));
    }
    rdp.push_str("prompt for credentials:i:1\r\n");
    if let Err(e) = std::fs::write(&tmp, rdp) {
        report(&format!("写入临时 .rdp 失败: {}", e));
        return;
    }

    let mut proc = match std::process::Command::new(win::mstsc_exe()).arg(&tmp).spawn() {
        Ok(p) => p,
        Err(e) => {
            report(&format!("启动 mstsc 失败: {}", e));
            try_remove(&tmp);
            return;
        }
    };
    report("已启动远程桌面，期间请不要移动鼠标/键盘…");
    note(&mut log, format!("pid={}", proc.id()));

    let start = Instant::now();
    let timeout = Duration::from_secs(60);
    let mut clicked_ok = false;
    let mut clicked_connect = false;
    let mut filled = false;
    let mut injection_attempted = false;
    let mut seen: Vec<String> = vec![];
    let mut last_event_at = start;
    let mut last_ok_text: Option<String> = None;

    while start.elapsed() < timeout && proc.try_wait().map(|t| t.is_none()).unwrap_or(false) {
        let mut dialogs: Vec<HWND> = vec![];
        for hwnd in win::windows_of_pid(proc.id()) {
            let cls = win::class_of(hwnd);
            let title = win::title_of(hwnd);
            let key = format!("{}|{}", cls, title);
            if !seen.contains(&key) {
                seen.push(key.clone());
                note(&mut log, format!("window {}", key));
            }
            if cls == "#32770" {
                dialogs.push(hwnd);
                last_event_at = Instant::now();
            }
        }
        for hwnd in dialogs {
            if win::has_progress(hwnd) {
                continue;
            }
            if let Some(_edit) = win::password_edit(hwnd) {
                note(&mut log, "cred dialog with native password edit".into());
                injection_attempted = true;
                filled = win::autofill(hwnd, password, if username.is_empty() { None } else { Some(username) });
                if !filled {
                    note(&mut log, "password input injection failed".into());
                }
                break;
            }
            let mut ok_clicked_now = false;
            if !clicked_ok {
                // 先取文字再点: BM_CLICK 后窗口可能立即销毁。连接失败的
                // 原因(网络不通/远程机未开机/NLA 不匹配)就在这些 Static 里,
                // 事后带回状态栏, 才能和"自动登录/黑屏"区分开。
                let text = dialog_text(hwnd);
                if win::click_button(hwnd, &["ok", "确定"]) {
                    clicked_ok = true;
                    ok_clicked_now = true;
                    last_ok_text = Some(text.clone());
                    note(&mut log, format!("clicked OK: {}", text));
                }
            }
            // 同一轮先试 OK 再试连接(原版语义): 安全警告只有"连接"按钮
            if !ok_clicked_now && !clicked_connect && win::click_button(hwnd, &["connect", "连接"]) {
                clicked_connect = true;
                note(&mut log, "clicked Connect (security warning)".into());
            }
        }
        if filled || injection_attempted {
            break;
        }
        // Win11 凭据框在安全桌面 + CredentialUIBroker 宿主(UIPI 拦截普通
        // 进程输入)。策略: mstsc 侧安静数秒后, UAC 拉起提权助手执行注入;
        // 已提权直接盲打前台。
        let quiet = last_event_at.elapsed().as_secs_f64() > CRED_UI_QUIET;
        let waited = clicked_connect || clicked_ok || start.elapsed().as_secs() > 8;
        if !username.is_empty() && waited && quiet {
            let fg = win::foreground();
            let fg_cls = if fg != 0 { win::class_of(fg) } else { "?".into() };
            note(&mut log, format!("foreground class={} elevated={}", fg_cls, win::is_elevated()));
            if fg_cls == CRED_CLASS || win::is_elevated() {
                injection_attempted = true;
                if win::is_elevated() {
                    filled = autofill_blind_fg(password, 30.0, true);
                } else {
                    elevated_inject(password, &report);
                    filled = true; // 助手接管, 不再重试
                }
                if !filled {
                    note(&mut log, "blind injection failed".into());
                }
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(300));
    }

    // mstsc 自己退出 = 连接没建立(错误框被点掉后 mstsc 即退), 与
    // "还在运行但没等到凭据框"是完全不同的两种结局, 不能都报自动登录。
    let exited = proc.try_wait().map(|t| t.is_some()).unwrap_or(true);
    if filled {
        report("已向识别到的密码框发送输入（连接若失败请检查地址/账号）");
    } else if injection_attempted {
        report("自动输入未成功，请在远程桌面窗口手动输入");
    } else if exited {
        let hint = match &last_ok_text {
            Some(t) if !t.is_empty() => format!("（mstsc 提示：{}）", t),
            _ => String::new(),
        };
        report(&format!(
            "远程桌面进程已退出，连接未建立{}——请检查地址/网络/远程机是否开机",
            hint
        ));
    } else {
        report("未出现密码框——可能已用系统保存的凭据自动登录；若画面黑屏，请点击窗口内并稍候远程端响应");
    }
    note(&mut log, format!(
        "filled={} exited={} elapsed={:.1}s",
        filled,
        exited,
        start.elapsed().as_secs_f64()
    ));
    log_rdp(&log);
    std::thread::sleep(Duration::from_secs(3));
    try_remove(&tmp);
    let _ = proc.try_wait();
}

/// 取对话框内 Static 控件的文字(压缩空白, 截断到 120 字), 供状态栏转述
/// mstsc 自己给出的失败原因。
fn dialog_text(hwnd: HWND) -> String {
    let mut parts: Vec<String> = vec![];
    for c in win::children_of(hwnd) {
        if win::class_of(c) == "Static" {
            let t = win::title_of(c).trim().to_string();
            if !t.is_empty() {
                parts.push(t);
            }
        }
    }
    let mut s = parts.join(" ");
    s = s.replace(['\r', '\n', '\t'], " ");
    while s.contains("  ") {
        s = s.replace("  ", " ");
    }
    if s.chars().count() > 120 {
        s.chars().take(120).collect()
    } else {
        s
    }
}

/// 已提权进程向系统凭据框盲打: 等前台成为凭据窗并校验宿主后注入。
///
/// expected_hwnd 保证注入期间前台一旦变化立即中止, 不把密码打进
/// 切换进来的其他窗口; 伪造同名窗口类过不了宿主校验。
pub fn autofill_blind_fg(password: &str, timeout_sec: f64, require_broker: bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs_f64(timeout_sec);
    while Instant::now() < deadline {
        let fg = win::foreground();
        if fg != 0 && win::class_of(fg) == CRED_CLASS {
            if require_broker && !win::is_credential_broker_window(fg) {
                return false;
            }
            if !win::type_text(password, Some(fg)) {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
            return win::press_enter(Some(fg));
        }
        std::thread::sleep(Duration::from_millis(400));
    }
    false
}

/// 提权注入路径: 回环 socket 一次性令牌交接, UAC 拉起自身的
/// '--cred-inject' 实例(管理员)执行等待+注入后退出。
///
/// 密码不出现在磁盘和命令行; 令牌只在助手进程存活期间有效。
fn elevated_inject(password: &str, report: &dyn Fn(&str)) {
    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(e) => {
            report(&format!("准备注入通道失败: {}", e));
            return;
        }
    };
    let port = match listener.local_addr() {
        Ok(a) => a.port(),
        Err(_) => return,
    };
    let mut token_bytes = [0u8; 24];
    getrandom::getrandom(&mut token_bytes).expect("系统随机源不可用");
    let token = b64(&token_bytes);

    report("需要管理员权限来自动填入凭据，请在 UAC 弹窗中点「是」…");
    let exe = std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let params = format!("--cred-inject {} {}", port, token);
    if !win::shell_runas(&exe, &params) {
        report("未获得管理员权限（UAC 取消），请在凭据框手动输入密码");
        return;
    }
    let result = serve_inject_handshake(&listener, &token, password, Duration::from_secs(110));
    if result == b"1" {
        report("已向系统凭据框发送输入（连接若失败请检查地址/账号）");
    } else if result == b"0" {
        report("自动输入未成功，请在远程桌面窗口手动输入");
    } else {
        report("提权助手未回报结果（超时或异常退出），未填入请手动输入");
    }
}

/// 在已监听的回环 socket 上与提权助手完成一次性交接, 返回助手结果字节。
///
/// 协议: 助手 connect → 发 token+\\n → 服务端校验后回
/// [4B 小端长度][marker\\n密码] → 助手注入后回 1 字节结果。
/// 令牌不符立即断开、不发密码。
pub fn serve_inject_handshake(
    listener: &TcpListener,
    token: &str,
    password: &str,
    timeout: Duration,
) -> Vec<u8> {
    // 非阻塞 accept + 轮询实现超时(UAC 被晾着也不会卡死调用线程)
    listener.set_nonblocking(true).ok();
    let deadline = Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((stream, _)) => return handshake_session(stream, token, password),
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return vec![];
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(_) => return vec![],
        }
    }
}

fn handshake_session(mut stream: TcpStream, token: &str, password: &str) -> Vec<u8> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 64];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => return vec![],
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > 256 {
                    return vec![];
                }
                if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                    if &buf[..pos] != token.as_bytes() {
                        return vec![]; // 令牌不符: 直接断开, 一个字都不发
                    }
                    break;
                }
            }
            Err(_) => return vec![],
        }
    }
    let payload = [ELEV_INJECT_MARKER, b"\n", password.as_bytes()].concat();
    let mut msg = (payload.len() as u32).to_le_bytes().to_vec();
    msg.extend_from_slice(&payload);
    if stream.write_all(&msg).is_err() {
        return vec![];
    }
    let _ = stream.flush();
    let mut result = [0u8; 1];
    match stream.read(&mut result) {
        Ok(1) => result.to_vec(),
        _ => vec![],
    }
}

/// --cred-inject 入口(提权运行): 读令牌→连接→收密码→等凭据框→盲打→退出。
///
/// 密码以零化缓冲持有, 用毕显式清零(process::exit 不跑析构)。
pub fn run_cred_inject(port: u16, token: &str) -> i32 {
    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) else {
        return 3;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    if stream.write_all(token.as_bytes()).is_err() || stream.write_all(b"\n").is_err() {
        return 3;
    }
    let _ = stream.flush();
    let mut len_b = [0u8; 4];
    if stream.read_exact(&mut len_b).is_err() {
        return 3;
    }
    let len = u32::from_le_bytes(len_b) as usize;
    if len == 0 || len > (1 << 20) {
        return 3;
    }
    let mut buf = vec![0u8; len];
    if stream.read_exact(&mut buf).is_err() {
        return 3;
    }
    let Some(pos) = buf.iter().position(|&b| b == b'\n') else {
        return 3;
    };
    if &buf[..pos] != ELEV_INJECT_MARKER {
        return 3;
    }

    let mut bytes: Vec<u8> = buf[pos + 1..].to_vec();
    let mut utf16: Vec<u16> = String::from_utf8_lossy(&bytes).encode_utf16().collect();
    bytes.zeroize();
    let s = Zeroizing::new(String::from_utf16_lossy(&utf16));
    utf16.zeroize();
    let ok = autofill_blind_fg(&s, 90.0, true);
    let _ = stream.write_all(if ok { b"1" } else { b"0" });
    if ok {
        0
    } else {
        1
    }
}

fn b64(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

fn stamp_nanos() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

fn hhmmss() -> String {
    chrono_like_now()[11..19].to_string()
}

fn chrono_like_now() -> String {
    // 无 chrono 依赖的本地时间(仅日志用)
    #[repr(C)]
    struct SystemTimeW {
        year: u16, month: u16, day_of_week: u16, day: u16,
        hour: u16, minute: u16, second: u16, milliseconds: u16,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetLocalTime(t: *mut SystemTimeW);
    }
    let mut t = SystemTimeW {
        year: 0, month: 0, day_of_week: 0, day: 0,
        hour: 0, minute: 0, second: 0, milliseconds: 0,
    };
    unsafe { GetLocalTime(&mut t) };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        t.year, t.month, t.day, t.hour, t.minute, t.second
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rdp_field_rejects_control_chars() {
        // CRLF 注入 .rdp 指令的典型载荷
        assert!(has_control_chars("1.2.3.4\r\ndrivestoredirect:s:C:\\"));
        assert!(has_control_chars("a\nb"));
        assert!(has_control_chars("a\u{0}b"));
        assert!(has_control_chars("a\tb"));
        assert!(has_control_chars("a\u{7f}"));
        // 正常输入不受影响
        assert!(!has_control_chars("192.168.1.10:3389"));
        assert!(!has_control_chars(r"DOMAIN\user"));
        assert!(!has_control_chars("服务器-01"));
        assert!(!has_control_chars("user@example.com"));
    }

    /// 真实 mstsc 连不可达地址: 连接失败 → 错误框(带"确定")被点掉 →
    /// mstsc 退出 → 状态消息必须是"进程已退出"而不是"自动登录"。
    /// 需要交互桌面, 平时跳过: cargo test -- --ignored
    #[test]
    #[ignore = "启动真实 mstsc, 需要桌面会话"]
    fn mstsc_exit_reported_honestly() {
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        // 用户名留空: 不触发提权注入分支, 绝不弹 UAC
        rdp_connect("192.0.2.1", "", "not-a-real-pw", tx);
        let joined: Vec<String> = rx.try_iter().collect();
        let all = joined.join(" | ");
        eprintln!("status: {}", all);
        assert!(
            all.contains("远程桌面进程已退出"),
            "应如实报告 mstsc 已退出, 实际: {}",
            all
        );
        assert!(!all.contains("自动登录"), "不应再误导为自动登录: {}", all);
    }
}
