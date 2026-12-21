# -*- coding: utf-8 -*-
"""Rust 版 CryptoVault E2E: Python 生成的 gatekey → Rust 解锁 → 闲置自动上锁

用 PostMessage 投递键盘消息(不抢前台、不打扰当前使用)。约定:
锁定 = 小窗「输入主密码解锁加密保险箱」(整窗只有密码框, 与旧版一致),
解锁后 = 主窗口「加密保险箱」(760x540)。标题用精确匹配——解锁后的标题
是锁定标题的子串。另断言锁定态窗口确实是小窗尺寸。
需先在 rust-app 目录 cargo build --release。
"""
import ctypes
import importlib.machinery
import importlib.util
import os
import shutil
import subprocess
import tempfile
import time
from ctypes import wintypes

user32 = ctypes.windll.user32
# 让测试进程 DPI 感知: 否则坐标会被系统虚拟化一次, 尺寸断言全部失真
try:
    user32.SetProcessDpiAwarenessContext.restype = ctypes.c_bool
    user32.SetProcessDpiAwarenessContext.argtypes = [wintypes.HANDLE]
    user32.SetProcessDpiAwarenessContext(wintypes.HANDLE(-4))  # PER_MONITOR_AWARE_V2
except Exception:
    pass
PASSWORD = "e2etest9"  # 纯 ASCII: WM_KEYDOWN 可表达
HERE = os.path.dirname(os.path.abspath(__file__))
EXE = os.path.join(HERE, "rust-app", "target", "release", "cryptovault.exe")
GATE_TITLE = "输入主密码解锁加密保险箱"   # 锁定态小窗
MAIN_TITLE = "加密保险箱"               # 解锁后主窗口
WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
WM_KEYDOWN, WM_KEYUP, WM_CHAR = 0x0100, 0x0101, 0x0102


def titles_of(pid):
    out = []

    @WNDENUMPROC
    def cb(hwnd, _):
        p = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(p))
        if p.value == pid and user32.IsWindowVisible(hwnd):
            n = user32.GetWindowTextLengthW(hwnd)
            buf = ctypes.create_unicode_buffer(n + 2)
            user32.GetWindowTextW(hwnd, buf, n + 1)
            out.append(buf.value)
        return True

    user32.EnumWindows(cb, 0)
    return out


def wait_title(pid, title, timeout):
    """精确匹配(子串会把锁定标题误判成解锁后标题)。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if any(t == title for t in titles_of(pid)):
            return True
        time.sleep(0.4)
    return False


def find_gate_window(pid, timeout):
    deadline = time.time() + timeout
    while time.time() < deadline:
        ws = []

        @WNDENUMPROC
        def cb(hwnd, _):
            p = wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(p))
            if p.value == pid and user32.IsWindowVisible(hwnd):
                ws.append(hwnd)
            return True

        user32.EnumWindows(cb, 0)
        for h in ws:
            n = user32.GetWindowTextLengthW(h)
            buf = ctypes.create_unicode_buffer(n + 2)
            user32.GetWindowTextW(h, buf, n + 1)
            if buf.value == GATE_TITLE:
                return h
        time.sleep(0.4)
    return None


def logical_size(hwnd):
    """外框物理尺寸 → 逻辑(points), DPI 无关。"""
    rc = wintypes.RECT()
    user32.GetWindowRect(hwnd, ctypes.byref(rc))
    dpi = user32.GetDpiForWindow(hwnd) or 96
    w = (rc.right - rc.left) * 96.0 / dpi
    h = (rc.bottom - rc.top) * 96.0 / dpi
    return w, h


def post_key(hwnd, ch):
    """模拟真实输入序列 KEYDOWN→WM_CHAR→KEYUP(winit 从关联的 WM_CHAR 取文本)。"""
    vk = user32.VkKeyScanW(ord(ch)) & 0xFF
    scan = user32.MapVirtualKeyW(vk, 0)
    lp_down = 1 | (scan << 16)
    lp_up = lp_down | (1 << 30) | (1 << 31)
    user32.PostMessageW(hwnd, WM_KEYDOWN, vk, lp_down)
    user32.PostMessageW(hwnd, WM_CHAR, ord(ch), lp_down)
    user32.PostMessageW(hwnd, WM_KEYUP, vk, lp_up)


def post_enter(hwnd):
    lp = 1 | (0x1C << 16)
    user32.PostMessageW(hwnd, WM_KEYDOWN, 0x0D, lp)
    user32.PostMessageW(hwnd, WM_CHAR, 0x0D, lp)
    user32.PostMessageW(hwnd, WM_KEYUP, 0x0D, lp | (1 << 30) | (1 << 31))


class MOUSEINPUT(ctypes.Structure):
    _fields_ = (("dx", wintypes.LONG), ("dy", wintypes.LONG), ("mouseData", wintypes.DWORD),
                ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD),
                ("dwExtraInfo", ctypes.POINTER(wintypes.ULONG)))


class INPUTUNION(ctypes.Union):
    _fields_ = (("mi", MOUSEINPUT),)


class INPUT(ctypes.Structure):
    _fields_ = (("type", wintypes.DWORD), ("union", INPUTUNION))


CLICK_FILE = None
DEBUG_LOG = os.path.join(os.environ.get("TEMP", "."), "cvault_rust_debug.log")


def read_debug_log():
    try:
        with open(DEBUG_LOG, encoding="utf-8", errors="replace") as f:
            return f.read().splitlines()
    except OSError:
        return []


def request_probe(x, y):
    """E2E 遮罩探针: 程序(调试模式)轮询该文件, 记录坐标处是否被弹窗遮罩挡住。"""
    with open(CLICK_FILE, "w") as f:
        f.write("%f,%f" % (x, y))


def wait_probe(prefix, timeout, start=0):
    """从日志第 start 行起找前缀行(start 用于避开同前缀的历史响应)。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        for line in read_debug_log()[start:]:
            if line.startswith(prefix):
                return line
        time.sleep(0.3)
    return None


def query_rect(name, timeout=6):
    """问程序要控件矩形(egui 逻辑坐标), 返回中心 (cx, cy) 或 None。

    真实点击坐标必须布局驱动: 硬编码坐标会随 DPI/侧栏宽度漂移
    (150% 缩放实测点在按钮旁边的空白处)。"""
    with open(CLICK_FILE, "w") as f:
        f.write("rect:" + name)
    line = wait_probe("e2e rect %s=" % name, timeout)
    if not line or line.endswith("=none"):
        return None
    x, y, w, h = (float(v) for v in line.split("=", 1)[1].split(","))
    return (x + w / 2.0, y + h / 2.0)


def modal_state(name, start, timeout=6):
    """问程序 surface 内弹窗开关状态("true"/"false"/None 超时)。

    egui 弹窗不是 OS 窗口, EnumWindows/find_by_title 找不到,
    只能由程序自报。"""
    with open(CLICK_FILE, "w") as f:
        f.write("modal:" + name)
    line = wait_probe("e2e modal %s=" % name, timeout, start)
    return None if line is None else line.split("=", 1)[1]


def real_click(hwnd, x, y):
    """真实输入点击: 借前台线程输入队列拿前台 → 移动光标 → SendInput。
    返回是否成功取得前台(用户正在操作时会失败)。"""
    kernel32 = ctypes.windll.kernel32
    dpi = user32.GetDpiForWindow(hwnd) or 96
    pt = wintypes.POINT(int(round(x * dpi / 96.0)), int(round(y * dpi / 96.0)))
    if not user32.ClientToScreen(hwnd, ctypes.byref(pt)):
        return False
    old = wintypes.POINT()
    user32.GetCursorPos(ctypes.byref(old))
    fg = user32.GetForegroundWindow()
    ft = user32.GetWindowThreadProcessId(fg, None)
    me = kernel32.GetCurrentThreadId()
    attached = ft != me and bool(user32.AttachThreadInput(me, ft, True))
    try:
        user32.SetForegroundWindow(hwnd)
        time.sleep(0.3)
        ok = user32.GetForegroundWindow() == hwnd
    finally:
        if attached:
            user32.AttachThreadInput(me, ft, False)
    if not ok:
        return False
    user32.SetCursorPos(pt.x, pt.y)
    time.sleep(0.1)
    for flags in (0x0002, 0x0004):  # LEFTDOWN / LEFTUP
        inp = INPUT(0, INPUTUNION(mi=MOUSEINPUT(0, 0, 0, flags, 0, None)))
        user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(INPUT))
        time.sleep(0.05)
    time.sleep(0.3)
    user32.SetCursorPos(old.x, old.y)
    return True


def find_by_title(pid, title, timeout):
    """按精确标题找属于 pid 的可见窗口。

    (历史注: 曾用于真实点击后找「更改密码」弹窗——但 egui 弹窗渲染在
    surface 内, 不是 OS 窗口, 枚举永远找不到; 现由 modal_state 探针替代。
    保留给需要原生对话框(msgbox 等)的用例。)"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        found = []

        @WNDENUMPROC
        def cb(hwnd, _):
            p = wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(p))
            if p.value == pid and user32.IsWindowVisible(hwnd):
                n = user32.GetWindowTextLengthW(hwnd)
                buf = ctypes.create_unicode_buffer(n + 2)
                user32.GetWindowTextW(hwnd, buf, n + 1)
                if buf.value == title:
                    found.append(hwnd)
            return True

        user32.EnumWindows(cb, 0)
        if found:
            return found[0]
        time.sleep(0.3)
    return None


with tempfile.TemporaryDirectory() as tmp:
    exe_copy = os.path.join(tmp, "cryptovault.exe")
    shutil.copy(EXE, exe_copy)
    vault = os.path.join(tmp, "加密文件")
    os.makedirs(vault)

    # 用现役 Python 实现生成 gatekey —— 跨实现兼容的直接证据
    loader = importlib.machinery.SourceFileLoader(
        "cve", os.path.join(HERE, "CryptoVault.pyw"))
    spec = importlib.util.spec_from_loader("cve", loader)
    cv = importlib.util.module_from_spec(spec)
    loader.exec_module(cv)
    with open(os.path.join(vault, ".gatekey"), "wb") as f:
        f.write(cv.make_gate_blob(PASSWORD))
    ENC_NAME = "互通测试文件.enc"
    with open(os.path.join(vault, ENC_NAME), "wb") as f:
        f.write(cv.encrypt_bytes("互通正文test".encode("utf-8"), PASSWORD))
    print("1) gatekey 与密文样本由 Python 版生成")

    click_file = os.path.join(tmp, "e2e_click.txt")
    open(click_file, "w").close()
    CLICK_FILE = click_file  # 模块级, 直接赋值即可
    if os.path.exists(DEBUG_LOG):
        os.remove(DEBUG_LOG)  # 只看本次运行的探针输出
    env = dict(os.environ, CRYPTOVAULT_LOCK_SECONDS="8",
               CRYPTOVAULT_DEBUG_LOG="1", CRYPTOVAULT_E2E_CLICK=click_file)
    proc = subprocess.Popen([exe_copy], env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        hwnd = find_gate_window(proc.pid, 30)
        assert hwnd, "未出现锁定小窗"
        w, h = logical_size(hwnd)
        assert w <= 560 and h <= 320, "锁定态应是密码框小窗, 实测 %.0fx%.0f" % (w, h)
        print("2) 锁定态密码框小窗就绪 (%.0fx%.0f)" % (w, h))

        for ch in PASSWORD:
            post_key(hwnd, ch)
            time.sleep(0.02)
        time.sleep(0.4)
        post_enter(hwnd)
        print("3) 已投递密码+回车…")

        assert wait_title(proc.pid, MAIN_TITLE, 20), \
            "输入正确密码后未解锁——Rust 解不开 Python 生成的 gatekey?"
        w, h = logical_size(hwnd)
        assert w >= 660 and h >= 480, "解锁后应是主窗口, 实测 %.0fx%.0f" % (w, h)
        print("4) 解锁成功, 切换为主窗口 (%.0fx%.0f)" % (w, h))

        # 5) 遮罩探针 + 点击验证: 按程序自报的「改密码…」按钮矩形取中心
        btn = query_rect("btn_change_pw")
        assert btn, "探针未回报「改密码…」按钮矩形"
        cx, cy = btn
        log_len = len(read_debug_log())
        request_probe(cx, cy)
        probe = wait_probe("e2e probe (", 6, log_len)
        assert probe, "探针无响应(程序未读到坐标文件)"
        assert "hit_mask=false" in probe, "主界面仍被遮罩挡住: " + probe
        print("5) 主界面无遮罩, 按钮中心可达(hit_mask=false)")
        # 密文路径拼接回归: 列表名(含 .enc)→路径, 曾经拼成 xxx.enc.enc 导致
        # 读取失败被当成密码错 → 解锁后仍要密码
        with open(CLICK_FILE, "w") as f:
            f.write("exists:" + ENC_NAME)
        ex = wait_probe("e2e exists %s=" % ENC_NAME, 6)
        assert ex, "exists 探针无响应"
        assert ex.endswith("=true"), "密文路径拼接错误: " + ex
        print("   密文路径拼接正确(%s)" % ex)
        # 真实点击(尽力而为: 用户正占用前台时跳过): 点「改密码…」→
        # 探针确认 surface 内弹窗已打开 → 点「取消」矩形中心关闭
        if real_click(hwnd, cx, cy):
            log_len = len(read_debug_log())
            st = modal_state("cpw", log_len)
            assert st == "true", "点击后改密码弹窗未打开: %r" % st
            cancel = query_rect("cpw_cancel")
            assert cancel, "弹窗已打开但未回报「取消」按钮矩形"
            if real_click(hwnd, *cancel):
                log_len = len(read_debug_log())
                st2 = modal_state("cpw", log_len)
                assert st2 == "false", "点击「取消」后弹窗未关闭: %r" % st2
                print("   真实点击验证通过(改密码弹窗已打开并经「取消」关闭)")
            else:
                print("   (第二次取前台失败, 弹窗开着; 后续闲置上锁会一并收起)")
        else:
            print("   (前台被其他程序占用, 真实点击部分跳过)")

        assert wait_title(proc.pid, GATE_TITLE, 20), "闲置后未自动上锁"
        w, h = logical_size(hwnd)
        assert w <= 560 and h <= 320, "上锁后应回到密码框小窗, 实测 %.0fx%.0f" % (w, h)
        assert proc.poll() is None, "上锁后进程不应退出"
        print("PASS: 小窗解锁 → 主窗口 → 闲置自动上锁回小窗 (全程互通)")

        # 6) 关窗 → 正常退出且 on_exit 运行(退出清理剪贴板/显示区/会话密码)
        user32.PostMessageW(hwnd, 0x0010, 0, 0)  # WM_CLOSE
        deadline = time.time() + 10
        while time.time() < deadline and proc.poll() is None:
            time.sleep(0.3)
        assert proc.poll() is not None, "WM_CLOSE 后进程未退出"
        assert any("on_exit" in l for l in read_debug_log()), \
            "on_exit 未运行——退出时不会清剪贴板"
        print("6) 关窗正常退出, on_exit 已运行(剪贴板/显示区/会话密码清理)")
    finally:
        proc.kill()
        proc.wait(5)
