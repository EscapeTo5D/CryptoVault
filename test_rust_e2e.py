# -*- coding: utf-8 -*-
"""Rust 版 CryptoVault E2E，验证旧版 gatekey、输错重试、解锁与闲置自动上锁。

需先在 rust-app 目录 cargo build --release，Python 需安装 PyNaCl。
仅向临时目录中的测试进程投递键盘消息。设置 CRYPTOVAULT_E2E_REAL_CLICK=1
可额外验证改密码弹窗的真实点击，仅在测试窗口已处于前台时移动鼠标。
"""
import ctypes
import os
import runpy
import shutil
import subprocess
import tempfile
import time
from ctypes import wintypes

user32 = ctypes.WinDLL("user32", use_last_error=True)
user32.GetForegroundWindow.restype = wintypes.HWND
user32.WindowFromPoint.restype = wintypes.HWND
user32.WindowFromPoint.argtypes = [wintypes.POINT]
user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
PASSWORD = "e2etest9"  # 纯 ASCII: WM_KEYDOWN 可表达
HERE = os.path.dirname(os.path.abspath(__file__))
EXE = os.path.join(HERE, "rust-app", "target", "release", "cryptovault.exe")
GATE_TITLE = "输入主密码解锁加密保险箱"   # 锁定态小窗
MAIN_TITLE = "加密保险箱"               # 解锁后主窗口
WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
WM_KEYDOWN, WM_KEYUP = 0x0100, 0x0101


def wait_window(proc, title, timeout=20):
    """按测试 PID 和完整标题定位窗口，等标题与 DPI 换算后的尺寸同时切换。"""
    matches = []

    @WNDENUMPROC
    def cb(hwnd, _):
        p = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(p))
        if p.value == proc.pid and user32.IsWindowVisible(hwnd):
            # 多留一位，防止较长的标题截断后恰好匹配。
            buf = ctypes.create_unicode_buffer(len(title) + 2)
            user32.GetWindowTextW(hwnd, buf, len(buf))
            if buf.value == title:
                matches.append(hwnd)
        return True

    deadline = time.monotonic() + timeout
    last_size = "未出现"
    while time.monotonic() < deadline:
        assert proc.poll() is None, f"等待「{title}」时进程退出，退出码 {proc.returncode}"
        matches.clear()
        user32.EnumWindows(cb, 0)
        for hwnd in matches:
            w, h = logical_size(hwnd)
            last_size = f"{w:.0f}x{h:.0f}"
            if title == GATE_TITLE and 0 < w <= 560 and 0 < h <= 320:
                return hwnd, last_size
            if title == MAIN_TITLE and w >= 660 and h >= 480:
                return hwnd, last_size
        time.sleep(0.1)
    raise AssertionError(f"等待「{title}」及相应尺寸超时，最后观测到 {last_size}")


def logical_size(hwnd):
    """外框物理尺寸 → 逻辑(points), DPI 无关。"""
    rc = wintypes.RECT()
    user32.GetWindowRect(hwnd, ctypes.byref(rc))
    dpi = user32.GetDpiForWindow(hwnd) or 96
    w = (rc.right - rc.left) * 96.0 / dpi
    h = (rc.bottom - rc.top) * 96.0 / dpi
    return w, h


def post_key(hwnd, ch):
    """让 Windows TranslateMessage 生成 WM_CHAR，手动同时发送会偶发双字符。"""
    vk = user32.VkKeyScanW(ord(ch)) & 0xFF
    scan = user32.MapVirtualKeyW(vk, 0)
    lp_down = 1 | (scan << 16)
    lp_up = lp_down | (1 << 30) | (1 << 31)
    if not user32.PostMessageW(hwnd, WM_KEYDOWN, vk, lp_down):
        raise ctypes.WinError(ctypes.get_last_error())
    time.sleep(0.055)  # 让 winit 在 KEYUP 前处理对应的字符消息
    if not user32.PostMessageW(hwnd, WM_KEYUP, vk, lp_up):
        raise ctypes.WinError(ctypes.get_last_error())
    time.sleep(0.01)


def submit_password(hwnd, password):
    for ch in password + "\r":
        post_key(hwnd, ch)


class MOUSEINPUT(ctypes.Structure):
    _fields_ = (("dx", wintypes.LONG), ("dy", wintypes.LONG), ("mouseData", wintypes.DWORD),
                ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD),
                ("dwExtraInfo", ctypes.POINTER(wintypes.ULONG)))


class INPUTUNION(ctypes.Union):
    _fields_ = (("mi", MOUSEINPUT),)


class INPUT(ctypes.Structure):
    _fields_ = (("type", wintypes.DWORD), ("union", INPUTUNION))


class UiProbe:
    """每次测试独享探针和日志，按顺序消费响应，避免读到上轮结果。"""

    def __init__(self, tmp):
        self.command_file = os.path.join(tmp, "e2e_click.txt")
        self.log_file = os.path.join(tmp, "cvault_rust_debug.log")
        self.start = 0

    def read_log(self):
        try:
            with open(self.log_file, encoding="utf-8", errors="replace") as f:
                return f.read().splitlines()
        except FileNotFoundError:
            return []

    def wait_log(self, prefix, timeout=10):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            lines = self.read_log()
            for i in range(self.start, len(lines)):
                if lines[i].startswith(prefix):
                    self.start = i + 1
                    return lines[i]
            time.sleep(0.1)
        raise AssertionError(f"等待调试日志超时，预期行前缀 {prefix!r}")

    def query(self, command, prefix):
        self.start = len(self.read_log())
        with open(self.command_file, "w", encoding="utf-8") as f:
            f.write(command)
        return self.wait_log(prefix, 6)

    def center(self, name):
        """取 egui 逻辑坐标的控件中心，避免硬编码坐标随 DPI 或侧栏宽度漂移。"""
        line = self.query("rect:" + name, f"e2e rect {name}=")
        assert not line.endswith("=none"), f"探针未回报控件 {name} 的矩形"
        x, y, w, h = (float(v) for v in line.split("=", 1)[1].split(","))
        return x + w / 2, y + h / 2

    def modal_state(self, name):
        """egui 弹窗在应用窗口内绘制，需要通过探针读取开关状态。"""
        return self.query("modal:" + name, f"e2e modal {name}=").split("=", 1)[1]


def real_click(hwnd, x, y):
    """仅在显式开启且目标点属于前台测试窗口时点击。"""
    if os.environ.get("CRYPTOVAULT_E2E_REAL_CLICK") != "1":
        return False
    dpi = user32.GetDpiForWindow(hwnd) or 96
    pt = wintypes.POINT(int(round(x * dpi / 96.0)), int(round(y * dpi / 96.0)))
    if not user32.ClientToScreen(hwnd, ctypes.byref(pt)):
        return False
    if user32.GetForegroundWindow() != hwnd or user32.WindowFromPoint(pt) != hwnd:
        return False
    old = wintypes.POINT()
    if not user32.GetCursorPos(ctypes.byref(old)) or not user32.SetCursorPos(pt.x, pt.y):
        return False
    try:
        time.sleep(0.1)
        current = wintypes.POINT()
        if (not user32.GetCursorPos(ctypes.byref(current))
                or (current.x, current.y) != (pt.x, pt.y)
                or user32.GetForegroundWindow() != hwnd or user32.WindowFromPoint(pt) != hwnd):
            return False
        inputs = (INPUT * 2)()
        inputs[0].union.mi.dwFlags = 0x0002  # LEFTDOWN
        inputs[1].union.mi.dwFlags = 0x0004  # LEFTUP
        if user32.SendInput(2, inputs, ctypes.sizeof(INPUT)) != 2:
            return False
        time.sleep(0.3)
        return True
    finally:
        current = wintypes.POINT()
        if user32.GetCursorPos(ctypes.byref(current)) and (current.x, current.y) == (pt.x, pt.y):
            user32.SetCursorPos(old.x, old.y)


def check_exe_icon(exe):
    """桌面快捷方式应能直接从单文件 EXE 提取默认图标。"""
    extract = ctypes.WinDLL("shell32").ExtractIconExW
    extract.argtypes = [wintypes.LPCWSTR, ctypes.c_int, ctypes.POINTER(wintypes.HICON),
                        ctypes.POINTER(wintypes.HICON), wintypes.UINT]
    extract.restype = wintypes.UINT
    icon = wintypes.HICON()
    assert extract(exe, 0, ctypes.byref(icon), None, 1) == 1 and icon.value, "EXE 缺少快捷方式图标"
    user32.DestroyIcon(icon)


def run_e2e(tmp):
    # 启用每显示器 DPI 感知，避免系统再次虚拟化窗口坐标。
    if hasattr(user32, "SetProcessDpiAwarenessContext"):
        user32.SetProcessDpiAwarenessContext(wintypes.HANDLE(-4))  # PER_MONITOR_AWARE_V2
    exe_copy = os.path.join(tmp, "cryptovault.exe")
    shutil.copy(EXE, exe_copy)
    check_exe_icon(exe_copy)
    vault = os.path.join(tmp, "加密文件")
    os.makedirs(vault)

    # 由旧版 Python 生成样本，验证新旧实现互通。
    cv = runpy.run_path(os.path.join(HERE, "CryptoVault.pyw"))
    with open(os.path.join(vault, ".gatekey"), "wb") as f:
        f.write(cv["make_gate_blob"](PASSWORD))
    ENC_NAME = "互通测试文件.enc"
    with open(os.path.join(vault, ENC_NAME), "wb") as f:
        f.write(cv["encrypt_bytes"]("互通正文test".encode("utf-8"), PASSWORD))
    print("1) gatekey 与密文样本由 Python 版生成")

    # 只改变子进程的临时目录，让 std::env::temp_dir() 与本次测试对齐。
    probe = UiProbe(tmp)
    env = dict(os.environ, TEMP=tmp, TMP=tmp, CRYPTOVAULT_LOCK_SECONDS="8",
               CRYPTOVAULT_DEBUG_LOG="1", CRYPTOVAULT_E2E_CLICK=probe.command_file)
    proc = subprocess.Popen([exe_copy], env=env, cwd=tmp)
    try:
        hwnd, size = wait_window(proc, GATE_TITLE, 30)
        initial_size = size
        probe.wait_log("unlock ready")
        print(f"2) 锁定小窗密码框已获焦点 ({size})")

        submit_password(hwnd, "wrongpw8")
        probe.wait_log("unlock rejected", 20)
        hwnd, _ = wait_window(proc, GATE_TITLE)
        probe.wait_log("unlock ready")
        print("3) 错误密码被拒绝，密码框再次获得焦点")

        submit_password(hwnd, PASSWORD)
        hwnd, size = wait_window(proc, MAIN_TITLE)
        print(f"4) 重试解锁成功，切换为主窗口 ({size})")

        # 5) 遮罩探针 + 点击验证: 按程序自报的「改密码…」按钮矩形取中心
        # 先等视口切换后的完整一帧，避免拿到锁窗尺寸下的旧矩形。
        assert probe.modal_state("cpw") == "false", "改密码弹窗不应在解锁时打开"
        cx, cy = probe.center("btn_change_pw")
        hit = probe.query(f"{cx},{cy}", "e2e probe (")
        assert "hit_mask=false" in hit, "主界面仍被遮罩挡住: " + hit
        print("5) 主界面无遮罩, 按钮中心可达(hit_mask=false)")
        # 密文路径拼接回归: 列表名(含 .enc)→路径, 曾经拼成 xxx.enc.enc 导致
        # 读取失败被当成密码错 → 解锁后仍要密码
        ex = probe.query("exists:" + ENC_NAME, f"e2e exists {ENC_NAME}=")
        assert ex.endswith("=true"), "密文路径拼接错误: " + ex
        print("   密文路径拼接正确(%s)" % ex)
        # 真实点击(尽力而为: 用户正占用前台时跳过): 点「改密码…」→
        # 探针确认 surface 内弹窗已打开 → 点「取消」矩形中心关闭
        if os.environ.get("CRYPTOVAULT_E2E_REAL_CLICK") != "1":
            print("   未启用真实点击，跳过改密码弹窗检查")
        elif real_click(hwnd, cx, cy):
            st = probe.modal_state("cpw")
            assert st == "true", "点击后改密码弹窗未打开: %r" % st
            cancel = probe.center("cpw_cancel")
            if real_click(hwnd, *cancel):
                st2 = probe.modal_state("cpw")
                assert st2 == "false", "点击「取消」后弹窗未关闭: %r" % st2
                print("   真实点击验证通过(改密码弹窗已打开并经「取消」关闭)")
            else:
                print("   跳过第二次点击，闲置上锁会一并收起弹窗")
        else:
            print("   未能点击前台测试窗口，跳过改密码弹窗检查")

        hwnd, size = wait_window(proc, GATE_TITLE)
        probe.wait_log("unlock ready")
        assert size == initial_size, f"上锁后小窗尺寸从 {initial_size} 变为 {size}"
        print(f"6) 闲置自动上锁，回到小窗 ({size})")

        # 7) 关窗 → 正常退出且 on_exit 运行(退出清理剪贴板/显示区/会话密码)
        user32.PostMessageW(hwnd, 0x0010, 0, 0)  # WM_CLOSE
        exit_code = proc.wait(timeout=10)
        assert exit_code == 0, f"WM_CLOSE 后进程异常退出，退出码 {exit_code}"
        probe.wait_log("on_exit", 1)
        print("7) 正常退出，on_exit 已运行")
        print("PASS: 旧版互通、输错重试、闲置上锁与退出检查通过")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(5)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        run_e2e(tmp)
