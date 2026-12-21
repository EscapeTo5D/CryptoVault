# -*- coding: utf-8 -*-
"""远程桌面自动填入: 按键注入机制测试"""
import ctypes
import importlib.util
import os
import time
from ctypes import wintypes
from importlib.machinery import SourceFileLoader

loader = SourceFileLoader("cvr", os.path.join(os.path.dirname(os.path.abspath(__file__)), "CryptoVault.pyw"))
spec = importlib.util.spec_from_loader("cvr", loader)
cv = importlib.util.module_from_spec(spec)
loader.exec_module(cv)

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32
WM_GETTEXT = 0x000D
WS_POPUP = 0x80000000
WS_VISIBLE = 0x10000000
ES_PASSWORD = 0x20

PASSWORD = "Abc123!@#测试p@ss"


def grab_foreground(hwnd):
    """用 AttachThreadInput 借前台线程输入队列夺取前台(重试时复用)。"""
    fg = user32.GetForegroundWindow()
    fg_tid = user32.GetWindowThreadProcessId(fg, None)
    our_tid = kernel32.GetCurrentThreadId()
    if fg_tid != our_tid:
        user32.AttachThreadInput(our_tid, fg_tid, True)
    try:
        user32.SetForegroundWindow(hwnd)
    finally:
        if fg_tid != our_tid:
            user32.AttachThreadInput(our_tid, fg_tid, False)

hwnd = user32.CreateWindowExW(0, "EDIT", "", WS_POPUP | WS_VISIBLE | ES_PASSWORD,
                              200, 200, 400, 32, 0, 0, 0, 0)
assert hwnd, "创建测试 Edit 窗口失败"
try:
    user32.ShowWindow(hwnd, 5)  # SW_SHOW

    # 前台窗口可能是别的进程(控制台), 用 AttachThreadInput 借它的输入队列拿到焦点
    fg = user32.GetForegroundWindow()
    fg_tid = user32.GetWindowThreadProcessId(fg, None)
    our_tid = kernel32.GetCurrentThreadId()
    if fg_tid != our_tid:
        user32.AttachThreadInput(our_tid, fg_tid, True)
    try:
        user32.SetForegroundWindow(hwnd)
        user32.SetFocus(hwnd)
    finally:
        if fg_tid != our_tid:
            user32.AttachThreadInput(our_tid, fg_tid, False)
    time.sleep(0.3)

    if user32.GetForegroundWindow() != hwnd:
        n = user32.GetWindowTextLengthW(user32.GetForegroundWindow())
        t = ctypes.create_unicode_buffer(n + 2)
        user32.GetWindowTextW(user32.GetForegroundWindow(), t, n + 1)
        print("SKIP: 无法取得前台(当前前台: %r), 环境阻止焦点切换" % t.value)
        raise SystemExit(0)

    cv._type_text(PASSWORD)
    time.sleep(0.4)
    # 无消息泵的窗口收不到 WM_CHAR: 手动泵队列让 Edit 处理注入的按键
    msg = wintypes.MSG()
    while user32.PeekMessageW(ctypes.byref(msg), 0, 0, 0, 1):  # PM_REMOVE
        user32.TranslateMessage(ctypes.byref(msg))
        user32.DispatchMessageW(ctypes.byref(msg))
    buf = ctypes.create_unicode_buffer(128)
    user32.SendMessageW(hwnd, WM_GETTEXT, 128, buf)
    if buf.value != PASSWORD:
        print("FAIL: 注入结果 %r != %r" % (buf.value, PASSWORD))
        raise SystemExit(1)
    print("PASS: UNICODE 注入 → 密码框内容一致 (%d 字符, 含中文/特殊符号)" % len(PASSWORD))
finally:
    user32.DestroyWindow(hwnd)

# ---- 场景2: Windows 安全窗口形态 —— 账号栏 + 密码栏, _autofill 双栏全填
WS_CHILD = 0x40000000
USERNAME2 = "administrator@corp"
PASSWORD2 = "Pw#双栏测试!9"

parent = user32.CreateWindowExW(0, "STATIC", "CredDialog",
                                WS_POPUP | WS_VISIBLE, 150, 150, 420, 160, 0, 0, 0, 0)
user_edit = user32.CreateWindowExW(0, "EDIT", "", WS_CHILD | WS_VISIBLE,
                                   10, 10, 400, 28, parent, 0, 0, 0)
pw_edit = user32.CreateWindowExW(0, "EDIT", "", WS_CHILD | WS_VISIBLE | ES_PASSWORD,
                                 10, 50, 400, 28, parent, 0, 0, 0)
assert parent and user_edit and pw_edit, "创建双栏测试窗口失败"
try:
    user32.ShowWindow(parent, 5)
    grab_foreground(parent)
    time.sleep(0.3)
    assert user32.GetForegroundWindow() == parent, "无法取得前台"

    ok = False
    for _ in range(3):  # 环境瞬时抢焦点时重试(产品侧行为是焦点一丢即中止, 属安全设计)
        ok = cv._autofill(parent, PASSWORD2, edit=pw_edit, username=USERNAME2)
        if ok:
            break
        user32.SetWindowTextW(user_edit, "")  # 清掉可能打了一半的内容再重试
        user32.SetWindowTextW(pw_edit, "")
        grab_foreground(parent)
        time.sleep(0.3)
    time.sleep(0.4)
    msg = wintypes.MSG()
    while user32.PeekMessageW(ctypes.byref(msg), 0, 0, 0, 1):
        user32.TranslateMessage(ctypes.byref(msg))
        user32.DispatchMessageW(ctypes.byref(msg))

    u = ctypes.create_unicode_buffer(128)
    p = ctypes.create_unicode_buffer(128)
    user32.SendMessageW(user_edit, WM_GETTEXT, 128, u)
    user32.SendMessageW(pw_edit, WM_GETTEXT, 128, p)
    assert ok, "_autofill 返回失败"
    assert cv._username_edit(parent) == user_edit, "_username_edit 未找到账号栏"
    if u.value != USERNAME2 or p.value != PASSWORD2:
        print("FAIL: 账号栏=%r 密码栏=%r" % (u.value, p.value))
        raise SystemExit(1)
    print("PASS: _autofill 双栏注入 → 账号/密码各归其位")
finally:
    user32.DestroyWindow(parent)

# ---- 场景3: 系统托管凭据框盲打 —— 焦点已在密码栏, 直接注入
PASSWORD3 = "Blind#盲打9"
parent3 = user32.CreateWindowExW(0, "STATIC", "CredUI",
                                 WS_POPUP | WS_VISIBLE, 150, 150, 420, 100, 0, 0, 0, 0)
edit3 = user32.CreateWindowExW(0, "EDIT", "", WS_CHILD | WS_VISIBLE | ES_PASSWORD,
                               10, 10, 400, 28, parent3, 0, 0, 0)
try:
    user32.ShowWindow(parent3, 5)
    fg = user32.GetForegroundWindow()
    fg_tid = user32.GetWindowThreadProcessId(fg, None)
    our_tid = kernel32.GetCurrentThreadId()
    if fg_tid != our_tid:
        user32.AttachThreadInput(our_tid, fg_tid, True)
    try:
        user32.SetForegroundWindow(parent3)
        user32.SetFocus(edit3)  # 模拟"焦点默认在密码栏"
    finally:
        if fg_tid != our_tid:
            user32.AttachThreadInput(our_tid, fg_tid, False)
    time.sleep(0.3)
    ok = cv._autofill_blind(parent3, PASSWORD3)
    time.sleep(0.4)
    msg = wintypes.MSG()
    while user32.PeekMessageW(ctypes.byref(msg), 0, 0, 0, 1):
        user32.TranslateMessage(ctypes.byref(msg))
        user32.DispatchMessageW(ctypes.byref(msg))
    b3 = ctypes.create_unicode_buffer(128)
    user32.SendMessageW(edit3, WM_GETTEXT, 128, b3)
    assert ok, "_autofill_blind 返回失败"
    if b3.value != PASSWORD3:
        print("FAIL: 盲打结果 %r != %r" % (b3.value, PASSWORD3))
        raise SystemExit(1)
    print("PASS: _autofill_blind 盲打 → 焦点控件收到密码")
finally:
    user32.DestroyWindow(parent3)

# ---- 场景4: 前台盲打 —— 伪造同名窗口类应被宿主校验拒绝; 盲打机制本身可用
PASSWORD4 = "FgBlind$测试7"

# 自注册与系统凭据框同名的窗口类: 窗口类名是进程内命名空间, 同用户进程
# 完全可以伪造一个 "Credential Dialog Xaml Host" 前台窗口来钓盲打的密码
kernel32.GetModuleHandleW.restype = wintypes.HINSTANCE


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

parent4 = user32.CreateWindowExW(0, "Credential Dialog Xaml Host", "CredUI",
                                 WS_POPUP | WS_VISIBLE, 150, 150, 420, 90, 0, 0, 0, 0)
edit4 = user32.CreateWindowExW(0, "EDIT", "", WS_CHILD | WS_VISIBLE | ES_PASSWORD,
                               10, 10, 400, 28, parent4, 0, 0, 0)
assert parent4 and edit4, "创建伪造凭据窗口失败"
try:
    user32.ShowWindow(parent4, 5)
    fg = user32.GetForegroundWindow()
    fg_tid = user32.GetWindowThreadProcessId(fg, None)
    our_tid = kernel32.GetCurrentThreadId()
    if fg_tid != our_tid:
        user32.AttachThreadInput(our_tid, fg_tid, True)
    try:
        user32.SetForegroundWindow(parent4)
        user32.SetFocus(edit4)
    finally:
        if fg_tid != our_tid:
            user32.AttachThreadInput(our_tid, fg_tid, False)
    time.sleep(0.3)
    assert user32.GetForegroundWindow() == parent4, "无法取得前台"
    assert cv._win_class(parent4) == "Credential Dialog Xaml Host", "伪造类名未生效"

    def pump():
        msg = wintypes.MSG()
        while user32.PeekMessageW(ctypes.byref(msg), 0, 0, 0, 1):
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))

    b4 = ctypes.create_unicode_buffer(128)
    # 1) 默认宿主校验: 伪造窗口必须被拒绝, 密码一个字都不能进
    assert not cv._is_credential_broker_window(parent4), "伪造窗口不应通过宿主校验"
    ok = cv._autofill_blind_fg(PASSWORD4, timeout=2)
    pump()
    user32.SendMessageW(edit4, WM_GETTEXT, 128, b4)
    assert not ok, "伪造凭据窗口应被拒绝注入"
    assert b4.value == "", "密码不应进入伪造窗口 got=%r" % b4.value
    print("PASS: 伪造同名窗口类被宿主校验拒绝(密码未泄漏)")
    # 2) 机制验证(免校验): 前台盲打本身可用
    ok = cv._autofill_blind_fg(PASSWORD4, timeout=2, require_broker=False)
    time.sleep(0.4)
    pump()
    user32.SendMessageW(edit4, WM_GETTEXT, 128, b4)
    assert ok, "_autofill_blind_fg(免校验) 返回失败"
    if b4.value != PASSWORD4:
        print("FAIL: 前台盲打结果 %r != %r" % (b4.value, PASSWORD4))
        raise SystemExit(1)
    print("PASS: _autofill_blind_fg 前台盲打(免校验) → 密码送达, 未依赖窗口枚举")
finally:
    user32.DestroyWindow(parent4)
    user32.UnregisterClassW.argtypes = [wintypes.LPCWSTR, wintypes.HINSTANCE]
    user32.UnregisterClassW("Credential Dialog Xaml Host", wc.hInstance)
