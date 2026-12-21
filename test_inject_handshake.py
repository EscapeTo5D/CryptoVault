# -*- coding: utf-8 -*-
"""提权注入 Rust 助手(cv_inject)与 Python 端交接协议集成测试

覆盖: 参数校验 / socket 一次性令牌交接 / 伪造同名凭据窗口被宿主校验拒绝 /
错误令牌拿不到密码。需先在 cv_inject 目录 cargo build --release。"""
import ctypes
import importlib.machinery
import importlib.util
import os
import socket
import subprocess
import time
from ctypes import wintypes

loader = importlib.machinery.SourceFileLoader(
    "cvi", os.path.join(os.path.dirname(os.path.abspath(__file__)), "CryptoVault.pyw"))
spec = importlib.util.spec_from_loader("cvi", loader)
cv = importlib.util.module_from_spec(spec)
loader.exec_module(cv)

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32
kernel32.GetModuleHandleW.restype = wintypes.HINSTANCE
WM_GETTEXT = 0x000D
WS_POPUP = 0x80000000
WS_VISIBLE = 0x10000000
WS_CHILD = 0x40000000
ES_PASSWORD = 0x20

helper = cv._inject_helper_path()
assert helper, "cv_inject.exe 未构建: 先在 cv_inject 目录 cargo build --release"

# ---- 1) 参数校验: 无参数退出码 2
r = subprocess.run([helper], capture_output=True)
assert r.returncode == 2, "无参数应 exit=2 got=%s" % r.returncode
print("PASS: 无参数退出码 2 (%s)" % os.path.basename(helper))


# ---- 2) 注册伪造同名凭据窗口类 → 真助手必须拒绝(b"0"), 密码不进钓鱼窗口
class WNDCLASSW(ctypes.Structure):
    _fields_ = (("style", wintypes.UINT), ("lpfnWndProc", ctypes.c_void_p),
                ("cbClsExtra", ctypes.c_int), ("cbWndExtra", ctypes.c_int),
                ("hInstance", wintypes.HINSTANCE), ("hIcon", wintypes.HICON),
                ("hCursor", ctypes.c_void_p), ("hbrBackground", wintypes.HBRUSH),
                ("lpszMenuName", wintypes.LPCWSTR), ("lpszClassName", wintypes.LPCWSTR))


wc = WNDCLASSW()
wc.lpfnWndProc = ctypes.cast(user32.DefWindowProcW, ctypes.c_void_p)
wc.hInstance = kernel32.GetModuleHandleW(None)
wc.lpszClassName = "Credential Dialog Xaml Host"
assert user32.RegisterClassW(ctypes.byref(wc)), "注册伪造凭据窗口类失败"

parent = user32.CreateWindowExW(0, "Credential Dialog Xaml Host", "CredUI",
                                WS_POPUP | WS_VISIBLE, 150, 150, 420, 90, 0, 0, 0, 0)
edit = user32.CreateWindowExW(0, "EDIT", "", WS_CHILD | WS_VISIBLE | ES_PASSWORD,
                              10, 10, 400, 28, parent, 0, 0, 0)
assert parent and edit, "创建伪造凭据窗口失败"
try:
    user32.ShowWindow(parent, 5)
    fg = user32.GetForegroundWindow()
    fg_tid = user32.GetWindowThreadProcessId(fg, None)
    our_tid = kernel32.GetCurrentThreadId()
    if fg_tid != our_tid:
        user32.AttachThreadInput(our_tid, fg_tid, True)
    try:
        user32.SetForegroundWindow(parent)
        user32.SetFocus(edit)
    finally:
        if fg_tid != our_tid:
            user32.AttachThreadInput(our_tid, fg_tid, False)
    time.sleep(0.3)
    assert user32.GetForegroundWindow() == parent, "无法取得前台"

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    token = "IntegrationToken123"

    proc = subprocess.Popen([helper, str(port), token])
    t0 = time.time()
    result = cv.serve_inject_handshake(srv, token, "Rdp密码Inject9", 30)
    proc.wait(10)
    srv.close()
    assert result == b"0", "伪造窗口应被拒绝, result=%r" % result
    assert proc.returncode == 1, "被拒时应 exit=1 got=%s" % proc.returncode
    assert time.time() - t0 < 20, "拒绝路径应快速返回"
    buf = ctypes.create_unicode_buffer(128)
    user32.SendMessageW(edit, WM_GETTEXT, 128, buf)
    assert buf.value == "", "密码不应进入伪造窗口 got=%r" % buf.value
    print("PASS: 真实助手拒绝伪造凭据窗口(宿主校验生效, 密码未泄漏)")
finally:
    user32.DestroyWindow(parent)
    user32.UnregisterClassW.argtypes = [wintypes.LPCWSTR, wintypes.HINSTANCE]
    user32.UnregisterClassW("Credential Dialog Xaml Host", wc.hInstance)

# ---- 3) 错误令牌: 服务端不发密码直接断开, 助手读不到数据退出
srv2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv2.bind(("127.0.0.1", 0))
srv2.listen(1)
port2 = srv2.getsockname()[1]
proc2 = subprocess.Popen([helper, str(port2), "WrongToken999"])
result2 = cv.serve_inject_handshake(srv2, "expected-token", "绝密密码Xy8", 10)
proc2.wait(10)
srv2.close()
assert result2 == b"", "错误令牌应返回空, got=%r" % result2
assert proc2.returncode == 3, "读不到载荷应 exit=3 got=%s" % proc2.returncode
print("PASS: 错误令牌拿不到密码(服务端立即断开)")

print("\n全部集成测试通过")
