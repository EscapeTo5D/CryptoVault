//! 在独立的消息线程上监听当前 Windows 会话。锁屏期间主窗口可能不会绘制，
//! 因此保留上锁请求，直到 UI 主动取走。系统解锁不会替用户解锁保险箱。

use std::cell::Cell;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use windows_sys::Win32::{
    Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WAIT_OBJECT_0, WAIT_TIMEOUT, WPARAM},
    System::{
        LibraryLoader::GetModuleHandleW,
        RemoteDesktop::{
            WTSRegisterSessionNotification, WTSUnRegisterSessionNotification,
            NOTIFY_FOR_THIS_SESSION,
        },
        Threading::{CreateEventW, GetCurrentThreadId, SetEvent, INFINITE},
    },
    UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
        MsgWaitForMultipleObjectsEx, PeekMessageW, RegisterClassW, UnregisterClassW, HWND_MESSAGE,
        MSG, MWMO_INPUTAVAILABLE, PM_REMOVE, QS_ALLINPUT, WM_CLOSE, WM_QUIT, WM_WTSSESSION_CHANGE,
        WNDCLASSW, WTS_SESSION_LOCK,
    },
};

#[derive(Default)]
struct State {
    pending: AtomicBool,
    registered: AtomicBool,
}

pub struct SessionLock {
    state: Arc<State>,
    worker: Option<(Arc<OwnedHandle>, JoinHandle<()>)>,
}

impl SessionLock {
    pub fn new(ctx: egui::Context) -> Self {
        let state = Arc::new(State::default());
        let worker = spawn_listener(state.clone(), ctx);
        Self { state, worker }
    }

    pub fn take_locked(&self) -> bool {
        self.state.pending.swap(false, Ordering::AcqRel)
    }

    /// 线程刚启动或 Windows 会话服务尚未就绪时返回 false。
    pub fn available(&self) -> bool {
        self.state.registered.load(Ordering::Acquire)
    }
}

impl Drop for SessionLock {
    fn drop(&mut self) {
        if let Some((stop, worker)) = self.worker.take() {
            // 两端都持有事件，保证等待过程中句柄不会失效。
            unsafe { SetEvent(stop.as_raw_handle()) };
            let _ = worker.join();
        }
    }
}

fn spawn_listener(
    state: Arc<State>,
    ctx: egui::Context,
) -> Option<(Arc<OwnedHandle>, JoinHandle<()>)> {
    // 匿名手动复位事件只用于退出，不向其他窗口或线程投递控制消息。
    let event = unsafe { CreateEventW(null(), 1, 0, null()) };
    if event.is_null() {
        return None;
    }
    // SAFETY: CreateEventW 成功，句柄的所有权仅在这里接管一次。
    let stop = Arc::new(unsafe { OwnedHandle::from_raw_handle(event) });
    let signal = stop.clone();
    let worker = thread::Builder::new()
        .name("vault-session".into())
        .spawn(move || {
            if let Some(mut window) = MessageWindow::new() {
                window.listen(&state, &ctx, &signal);
                state.registered.store(false, Ordering::Release);
            }
        })
        .ok()?;
    Some((stop, worker))
}

// 每个监听线程只创建一个窗口。回调中只记录事件，不跨 FFI 调用 egui，
// 也无需把 Rust 指针保存在窗口数据中。
thread_local! {
    static LOCK_EVENT: Cell<bool> = const { Cell::new(false) };
}

unsafe extern "system" fn window_proc(hwnd: HWND, msg: u32, reason: WPARAM, id: LPARAM) -> LRESULT {
    match msg {
        WM_WTSSESSION_CHANGE => {
            if reason == WTS_SESSION_LOCK as usize {
                LOCK_EVENT.set(true);
            }
            0
        }
        WM_CLOSE => 0, // 由监听线程先退订，再销毁窗口。
        _ => unsafe { DefWindowProcW(hwnd, msg, reason, id) },
    }
}

fn deliver_lock(state: &State, ctx: &egui::Context) {
    if LOCK_EVENT.replace(false) && !state.pending.swap(true, Ordering::AcqRel) {
        ctx.request_repaint();
    }
}

struct MessageWindow {
    instance: HINSTANCE,
    class: Vec<u16>,
    hwnd: HWND,
    subscribed: bool,
}

impl MessageWindow {
    fn new() -> Option<Self> {
        // 同一进程内可以有多个独立监听器，窗口类随所属线程一起释放。
        let instance = unsafe { GetModuleHandleW(null()) };
        let class: Vec<u16> = format!("CryptoVault.Session.{}\0", unsafe { GetCurrentThreadId() })
            .encode_utf16()
            .collect();
        let wc = WNDCLASSW {
            hInstance: instance,
            lpszClassName: class.as_ptr(),
            lpfnWndProc: Some(window_proc),
            ..Default::default()
        };
        if instance.is_null() || unsafe { RegisterClassW(&wc) } == 0 {
            return None;
        }
        // HWND_MESSAGE 创建仅消息窗口，不显示、不激活、不进入任务栏。
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                class.as_ptr(),
                null(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                null_mut(),
                instance,
                null(),
            )
        };
        let window = Self {
            instance,
            class,
            hwnd,
            subscribed: false,
        };
        (!hwnd.is_null()).then_some(window)
    }

    fn listen(&mut self, state: &State, ctx: &egui::Context, stop: &OwnedHandle) {
        let event = stop.as_raw_handle();
        let mut message = MSG::default();
        loop {
            if !self.subscribed {
                self.subscribed = unsafe {
                    WTSRegisterSessionNotification(self.hwnd, NOTIFY_FOR_THIS_SESSION) != 0
                };
                state.registered.store(self.subscribed, Ordering::Release);
            }
            // Windows 服务可能晚于应用启动。成功订阅后只在消息或退出时唤醒。
            let timeout = if self.subscribed { INFINITE } else { 5_000 };
            let result = unsafe {
                MsgWaitForMultipleObjectsEx(1, &event, timeout, QS_ALLINPUT, MWMO_INPUTAVAILABLE)
            };
            if result == WAIT_TIMEOUT {
                continue;
            }
            if result != WAIT_OBJECT_0 + 1 {
                break; // 退出事件或等待失败
            }
            // PeekMessageW 本身也可能分发同步发送的消息，即便返回值为零。
            if unsafe { PeekMessageW(&mut message, null_mut(), 0, 0, PM_REMOVE) } != 0 {
                if message.message == WM_QUIT {
                    break;
                }
                unsafe { DispatchMessageW(&message) };
            }
            deliver_lock(state, ctx);
        }
    }
}

impl Drop for MessageWindow {
    fn drop(&mut self) {
        // SAFETY: 创建、退订和窗口销毁都在同一线程，类名缓冲区仍有效。
        unsafe {
            if self.subscribed {
                WTSUnRegisterSessionNotification(self.hwnd);
            }
            if !self.hwnd.is_null() {
                DestroyWindow(self.hwnd);
            }
            UnregisterClassW(self.class.as_ptr(), self.instance);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::UI::WindowsAndMessaging::WTS_SESSION_UNLOCK;

    #[test]
    fn lock_survives_unlock_until_consumed() {
        let monitor = SessionLock {
            state: Arc::default(),
            worker: None,
        };
        let ctx = egui::Context::default();
        // 只在本线程调用回调分支，不向 Windows 发送任何会话事件。
        let notify = |reason: u32| {
            unsafe { window_proc(null_mut(), WM_WTSSESSION_CHANGE, reason as usize, 0) };
            deliver_lock(&monitor.state, &ctx);
        };
        notify(WTS_SESSION_UNLOCK);
        assert!(!monitor.take_locked());
        notify(WTS_SESSION_LOCK);
        notify(WTS_SESSION_LOCK);
        notify(WTS_SESSION_UNLOCK);
        assert!(monitor.take_locked());
        assert!(!monitor.take_locked());
        notify(WTS_SESSION_LOCK);
        assert!(monitor.take_locked());
    }
}
