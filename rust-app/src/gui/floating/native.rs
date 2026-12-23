//! 独立的 Win32 工具窗口，使用应用 UI 线程已有的消息循环。
//! 不设主窗口为 owner，最小化主窗口时仍能响应点击。
use super::{paint, place, Event, Gesture, Pos, Release, WorkArea};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::ptr::{null, null_mut};
use std::rc::Rc;
use std::sync::{mpsc, OnceLock};
use windows_sys::{
    core::w,
    Win32::{
        Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM},
        Graphics::Gdi::{
            ClientToScreen, GetMonitorInfoW, MonitorFromPoint, MONITORINFO,
            MONITOR_DEFAULTTONEAREST,
        },
        System::LibraryLoader::GetModuleHandleW,
        UI::{
            Controls::{self, WM_MOUSELEAVE},
            HiDpi::GetDpiForWindow,
            Input::KeyboardAndMouse::{
                GetCapture, ReleaseCapture, SetCapture, TrackMouseEvent, TME_LEAVE, TRACKMOUSEEVENT,
            },
            WindowsAndMessaging::*,
        },
    },
};

const CLASS: *const u16 = w!("CryptoVault.RemoteButton");
const RESET: usize = 1;
const POLL_SESSIONS: usize = 2;

pub(super) struct Window {
    pub hwnd: HWND,
    pub events: mpsc::Receiver<Event>,
}

// 窗口回调可能重入。每次只短暂查表，窗口销毁时不再接受事件。
thread_local! {
    static WINDOWS: RefCell<HashMap<HWND, Rc<State>>> = RefCell::new(HashMap::new());
}

struct State {
    ctx: egui::Context,
    events: mpsc::Sender<Event>,
    sessions: fn() -> Vec<crate::win::HWND>,
    disconnect: fn() -> u32,
    pos: Cell<Pos>,
    gesture: RefCell<Gesture>,
    hot: Cell<bool>,
    result: Cell<Option<u32>>,
}

fn area([x, y]: Pos) -> Option<WorkArea> {
    let mut info = MONITORINFO {
        cbSize: size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    let monitor = unsafe { MonitorFromPoint(POINT { x, y }, MONITOR_DEFAULTTONEAREST) };
    if unsafe { GetMonitorInfoW(monitor, &mut info) } == 0 {
        return None;
    }
    let r = info.rcWork;
    Some([r.left, r.top, r.right, r.bottom])
}

fn side(hwnd: HWND) -> i32 {
    let dpi = unsafe { GetDpiForWindow(hwnd) }.clamp(96, 768);
    (52 * dpi as i32 + 48) / 96
}

impl Window {
    pub fn new(
        ctx: &egui::Context,
        saved: Option<Pos>,
        sessions: fn() -> Vec<crate::win::HWND>,
        disconnect: fn() -> u32,
    ) -> Option<Self> {
        static REGISTERED: OnceLock<bool> = OnceLock::new();
        let instance = unsafe { GetModuleHandleW(null()) };
        if !*REGISTERED.get_or_init(|| unsafe {
            RegisterClassW(&WNDCLASSW {
                hInstance: instance,
                lpszClassName: CLASS,
                lpfnWndProc: Some(window_proc),
                hCursor: LoadCursorW(null_mut(), IDC_HAND),
                ..Default::default()
            }) != 0
        }) {
            return None;
        }
        let [_, top, right, bottom] = area([0, 0])?;
        let [x, y] = saved.unwrap_or([right - 96, (top + bottom) / 2]);
        let hwnd = unsafe {
            CreateWindowExW(
                WS_EX_TOOLWINDOW | WS_EX_TOPMOST | WS_EX_LAYERED,
                CLASS,
                w!("CryptoVault · 关闭全部远程桌面"),
                WS_POPUP,
                x,
                y,
                52,
                52,
                null_mut(),
                null_mut(),
                instance,
                null(),
            )
        };
        if hwnd.is_null() {
            return None;
        }
        let (tx, events) = mpsc::channel();
        let state = Rc::new(State {
            ctx: ctx.clone(),
            events: tx,
            sessions,
            disconnect,
            pos: Cell::new(
                saved.unwrap_or([right - side(hwnd) * 3 / 2, (top + bottom - side(hwnd)) / 2]),
            ),
            gesture: RefCell::default(),
            hot: Cell::new(false),
            result: Cell::new(None),
        });
        let window = Self { hwnd, events };
        // 主窗口最小化时 egui 可能暂停绘制，隐藏的工具窗口仍能处理 WM_TIMER。
        if unsafe { SetTimer(hwnd, POLL_SESSIONS, 500, None) } == 0 {
            return None;
        }
        WINDOWS.with(|map| map.borrow_mut().insert(hwnd, state.clone()));
        unsafe { attach_hint(hwnd) };
        state.refresh_visibility(hwnd);
        Some(window)
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        WINDOWS.with(|map| map.borrow_mut().remove(&self.hwnd));
        unsafe { DestroyWindow(self.hwnd) };
    }
}

unsafe fn attach_hint(hwnd: HWND) {
    use Controls::*;
    let tip = CreateWindowExW(
        WS_EX_TOPMOST | WS_EX_NOACTIVATE,
        TOOLTIPS_CLASSW,
        null(),
        WS_POPUP | TTS_ALWAYSTIP | TTS_NOPREFIX,
        0,
        0,
        0,
        0,
        hwnd,
        null_mut(),
        GetModuleHandleW(null()),
        null(),
    );
    if !tip.is_null() {
        let tool = TTTOOLINFOW {
            cbSize: size_of::<TTTOOLINFOW>() as u32,
            uFlags: TTF_IDISHWND | TTF_SUBCLASS,
            hwnd,
            uId: hwnd as usize,
            lpszText: w!("单击关闭全部远程桌面  ·  拖动移动  ·  右键菜单").cast_mut(),
            ..Default::default()
        };
        SendMessageW(tip, TTM_ADDTOOLW, 0, &tool as *const _ as isize);
    }
}

// 全屏 mstsc 也可以置顶。仅在已校验的会话挡住按钮时调整层级，
// 不抢焦点、不移动位置，也不盖住其他应用的弹窗。
fn keep_above_sessions(hwnd: HWND, sessions: &[crate::win::HWND]) {
    let mut rect = RECT::default();
    unsafe {
        if GetWindowRect(hwnd, &mut rect) == 0 {
            return;
        }
        // 用实际窗口中心，兼容贴边收起的小拉手和不同显示器的缩放。
        let hit = WindowFromPoint(POINT {
            x: (rect.left + rect.right) / 2,
            y: (rect.top + rect.bottom) / 2,
        });
        if hit.is_null() || hit == hwnd {
            return;
        }
        let root = GetAncestor(hit, GA_ROOT);
        if !root.is_null() && sessions.contains(&(root as crate::win::HWND)) {
            SetWindowPos(
                hwnd,
                HWND_TOPMOST,
                0,
                0,
                0,
                0,
                SWP_NOACTIVATE | SWP_NOMOVE | SWP_NOSIZE | SWP_NOOWNERZORDER,
            );
        }
    }
}

impl State {
    fn send(&self, event: Event) {
        let _ = self.events.send(event);
        self.ctx.request_repaint();
    }

    fn redraw(&self, hwnd: HWND) -> bool {
        let Some(work) = area(self.pos.get()) else {
            return false;
        };
        let size = side(hwnd);
        let pos = place(self.pos.get(), work, size);
        self.pos.set(pos);
        paint::render(hwnd, pos, work, size, self.hot.get(), self.result.get())
    }

    fn refresh_visibility(&self, hwnd: HWND) -> bool {
        let sessions = (self.sessions)();
        let active = !sessions.is_empty();
        let visible = unsafe { IsWindowVisible(hwnd) } != 0;
        if active {
            if !visible && self.redraw(hwnd) {
                unsafe { ShowWindow(hwnd, SW_SHOWNOACTIVATE) };
            }
            if self.gesture.borrow().0.is_none() {
                keep_above_sessions(hwnd, &sessions);
            }
        } else if visible {
            // 自动隐藏只影响当前窗口，不发 Event::Hide，也不改用户保存的开关。
            self.gesture.borrow_mut().cancel();
            self.hot.set(false);
            self.result.set(None);
            unsafe {
                KillTimer(hwnd, RESET);
                if GetCapture() == hwnd {
                    ReleaseCapture();
                }
                ShowWindow(hwnd, SW_HIDE);
            }
        }
        active
    }

    fn disconnect(&self, hwnd: HWND) {
        // 用户可能在两次检查之间手动关掉了最后一个远程桌面。
        if !self.refresh_visibility(hwnd) {
            return;
        }
        // 不在最小化的主窗口中排队等待处理，避免恢复窗口时才断开新连接。
        let count = (self.disconnect)();
        self.result.set(Some(count));
        self.redraw(hwnd);
        unsafe { SetTimer(hwnd, RESET, 1800, None) };
        self.send(Event::Closed(count));
    }

    fn menu(&self, hwnd: HWND, [x, y]: Pos) {
        let action = unsafe {
            let menu = CreatePopupMenu();
            if menu.is_null() {
                return;
            }
            AppendMenuW(menu, MF_STRING, 1, w!("打开保险箱"));
            AppendMenuW(menu, MF_STRING, 2, w!("立即上锁"));
            AppendMenuW(menu, MF_SEPARATOR, 0, null());
            AppendMenuW(menu, MF_STRING, 3, w!("关闭全部远程桌面"));
            AppendMenuW(menu, MF_STRING, 4, w!("隐藏悬浮球"));
            SetForegroundWindow(hwnd);
            let id = TrackPopupMenu(
                menu,
                TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
                x,
                y,
                0,
                hwnd,
                null(),
            );
            DestroyMenu(menu);
            id
        };
        match action {
            1 => self.send(Event::Show),
            2 => self.send(Event::Lock),
            3 => self.disconnect(hwnd),
            4 => self.send(Event::Hide),
            _ => {}
        }
    }
}

fn pointer(hwnd: HWND, lp: LPARAM) -> (Pos, bool) {
    let x = lp as i16 as i32;
    let y = (lp >> 16) as i16 as i32;
    let mut pt = POINT { x, y };
    let size = side(hwnd);
    let inside = (0..size).contains(&x) && (0..size).contains(&y);
    let valid = unsafe { ClientToScreen(hwnd, &mut pt) } != 0;
    ([pt.x, pt.y], valid && inside)
}

unsafe extern "system" fn window_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    let Some(state) = WINDOWS.with(|map| map.borrow().get(&hwnd).cloned()) else {
        return DefWindowProcW(hwnd, msg, wp, lp);
    };
    match msg {
        WM_MOUSEMOVE => {
            let (at, _) = pointer(hwnd, lp);
            if !state.hot.replace(true) {
                TrackMouseEvent(&mut TRACKMOUSEEVENT {
                    cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
                    dwFlags: TME_LEAVE,
                    hwndTrack: hwnd,
                    dwHoverTime: 0,
                });
                if state.gesture.borrow().0.is_none() {
                    state.redraw(hwnd);
                }
            }
            let pos = state.gesture.borrow_mut().motion(at);
            if let Some([x, y]) = pos {
                SetWindowPos(
                    hwnd,
                    null_mut(),
                    x,
                    y,
                    0,
                    0,
                    SWP_NOACTIVATE | SWP_NOZORDER | SWP_NOSIZE,
                );
            }
        }
        WM_MOUSELEAVE => {
            state.hot.set(false);
            if state.gesture.borrow().0.is_none() {
                state.redraw(hwnd);
            }
        }
        WM_LBUTTONDOWN => {
            let (at, inside) = pointer(hwnd, lp);
            if inside {
                SetCapture(hwnd);
                let threshold = side(hwnd) / 10;
                if GetCapture() == hwnd {
                    state
                        .gesture
                        .borrow_mut()
                        .begin(at, state.pos.get(), threshold);
                }
            }
        }
        WM_LBUTTONUP => {
            let (at, inside) = pointer(hwnd, lp);
            let captured = GetCapture() == hwnd;
            let result = state.gesture.borrow_mut().finish(at, inside && captured);
            if captured {
                ReleaseCapture();
            }
            match result {
                Some(Release::Click) => state.disconnect(hwnd),
                Some(Release::Move(pos)) => {
                    state.pos.set(pos);
                    state.redraw(hwnd);
                    state.send(Event::Moved(state.pos.get()));
                }
                None => {}
            }
        }
        WM_CAPTURECHANGED | WM_CANCELMODE => {
            if state.gesture.borrow().0.is_some() {
                state.gesture.borrow_mut().cancel();
                state.redraw(hwnd);
            }
            return DefWindowProcW(hwnd, msg, wp, lp);
        }
        WM_RBUTTONUP => state.menu(hwnd, pointer(hwnd, lp).0),
        WM_TIMER if wp == POLL_SESSIONS => {
            state.refresh_visibility(hwnd);
        }
        WM_TIMER if wp == RESET => {
            KillTimer(hwnd, RESET);
            state.result.set(None);
            if state.gesture.borrow().0.is_none() {
                state.redraw(hwnd);
            }
        }
        WM_DPICHANGED | WM_DISPLAYCHANGE | WM_SETTINGCHANGE => {
            if state.gesture.borrow().0.is_none() {
                state.redraw(hwnd);
            }
        }
        WM_CLOSE => state.send(Event::Hide),
        _ => return DefWindowProcW(hwnd, msg, wp, lp),
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[test]
    #[ignore = "用临时置顶窗口模拟远程遮挡，不操作真实连接"]
    fn floating_recovers_only_when_covered_by_a_session() {
        use std::sync::atomic::AtomicIsize;
        static SESSION: AtomicIsize = AtomicIsize::new(0);
        let ctx = egui::Context::default();
        let window =
            Window::new(&ctx, None, || vec![SESSION.load(Ordering::SeqCst)], || 0).unwrap();
        let hwnd = window.hwnd;
        unsafe {
            let mut r = RECT::default();
            assert_ne!(GetWindowRect(hwnd, &mut r), 0);
            let center = POINT {
                x: (r.left + r.right) / 2,
                y: (r.top + r.bottom) / 2,
            };
            let overlay = CreateWindowExW(
                WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW | WS_EX_TOPMOST,
                w!("BUTTON"),
                null(),
                WS_POPUP,
                r.left,
                r.top,
                r.right - r.left,
                r.bottom - r.top,
                null_mut(),
                null_mut(),
                GetModuleHandleW(null()),
                null(),
            );
            assert!(!overlay.is_null());
            let cover = || {
                assert_ne!(
                    SetWindowPos(
                        overlay,
                        HWND_TOPMOST,
                        0,
                        0,
                        0,
                        0,
                        SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW
                    ),
                    0
                );
                assert_eq!(WindowFromPoint(center), overlay);
            };
            let poll = || SendMessageW(hwnd, WM_TIMER, POLL_SESSIONS, 0);
            cover();
            poll();
            assert_eq!(WindowFromPoint(center), overlay, "不盖住其他应用的弹窗");
            SESSION.store(overlay as isize, Ordering::SeqCst);
            for _ in 0..2 {
                cover();
                poll();
                assert_eq!(WindowFromPoint(center), hwnd, "全屏窗口遮挡后应恢复置顶");
                assert_ne!(GetForegroundWindow(), hwnd);
            }
            DestroyWindow(overlay);
        }
        assert!(window.events.try_recv().is_err());
    }

    #[test]
    #[ignore = "使用临时 Win32 窗口模拟会话变化，不连接或关闭真实桌面"]
    fn floating_tracks_sessions_without_a_vault_repaint() {
        static SESSIONS: AtomicU32 = AtomicU32::new(0);
        let ctx = egui::Context::default();
        let window = Window::new(
            &ctx,
            None,
            || vec![1; SESSIONS.load(Ordering::SeqCst) as usize],
            || SESSIONS.swap(0, Ordering::SeqCst),
        )
        .unwrap();
        let hwnd = window.hwnd;
        let visible = || unsafe { IsWindowVisible(hwnd) != 0 };
        assert!(!visible(), "没有远程会话时不应显示悬浮球");
        let check = |count| {
            SESSIONS.store(count, Ordering::SeqCst);
            unsafe { SendMessageW(hwnd, WM_TIMER, POLL_SESSIONS, 0) };
            assert_eq!(visible(), count > 0);
        };
        check(2);
        check(1);
        check(0);
        assert!(window.events.try_recv().is_err(), "自动隐藏不应关闭开关");
        check(1);
        let center = side(hwnd) / 2;
        let point = ((center << 16) | center) as isize;
        unsafe {
            SendMessageW(hwnd, WM_LBUTTONDOWN, 0, point);
            SendMessageW(hwnd, WM_LBUTTONUP, 0, point);
            SendMessageW(hwnd, WM_TIMER, POLL_SESSIONS, 0);
        }
        assert!(matches!(window.events.try_recv(), Ok(Event::Closed(1))));
        assert!(!visible(), "一键关闭后应自动隐藏");
        check(1);
        unsafe { SendMessageW(hwnd, WM_LBUTTONDOWN, 0, point) };
        check(0);
        assert_ne!(unsafe { GetCapture() }, hwnd);
        check(1);
        unsafe { SendMessageW(hwnd, WM_LBUTTONUP, 0, point) };
        assert!(
            window.events.try_recv().is_err(),
            "断开前的按下不能影响新会话"
        );
    }

    #[test]
    #[ignore = "使用临时 Win32 窗口和模拟回调，需交互桌面"]
    fn native_click_and_drag_use_a_counter_only() {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let ctx = egui::Context::default();
        let window = Window::new(
            &ctx,
            None,
            || vec![1],
            || COUNT.fetch_add(1, Ordering::SeqCst) + 1,
        )
        .unwrap();
        let hwnd = window.hwnd;
        let send = |msg, x: i32, y: i32| unsafe {
            SendMessageW(hwnd, msg, 0, ((y << 16) | i32::from(x as u16)) as isize)
        };
        let center = side(hwnd) / 2;
        let rect = || unsafe {
            let mut r = RECT::default();
            assert_ne!(GetWindowRect(hwnd, &mut r), 0);
            r
        };
        let before = rect();
        assert!(unsafe { IsWindowVisible(hwnd) } != 0);
        let style = unsafe { GetWindowLongW(hwnd, GWL_EXSTYLE) } as u32;
        assert_ne!(style & WS_EX_TOPMOST, 0);
        assert_ne!(style & WS_EX_TOOLWINDOW, 0);
        send(WM_LBUTTONDOWN, center, center);
        send(WM_MOUSEMOVE, center - 90, center);
        send(WM_LBUTTONUP, center, center);
        assert!(matches!(window.events.try_recv(), Ok(Event::Moved(_))));
        assert_eq!(rect().left, before.left - 90);
        send(WM_LBUTTONDOWN, center, center);
        send(WM_CANCELMODE, 0, 0);
        send(WM_LBUTTONUP, center, center);
        assert_eq!(COUNT.load(Ordering::SeqCst), 0);
        send(WM_LBUTTONDOWN, center, center);
        send(WM_LBUTTONUP, center, center);
        send(WM_LBUTTONUP, center, center);
        assert_eq!(COUNT.load(Ordering::SeqCst), 1);
        assert!(matches!(window.events.try_recv(), Ok(Event::Closed(1))));
        send(WM_CLOSE, 0, 0);
        assert!(matches!(window.events.try_recv(), Ok(Event::Hide)));
        drop(window);
        assert_eq!(unsafe { IsWindow(hwnd) }, 0);
    }
}
