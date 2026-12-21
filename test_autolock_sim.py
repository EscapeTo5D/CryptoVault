# -*- coding: utf-8 -*-
"""自动上锁 E2E: 短超时副本 → 模拟输入解锁 → 闲置 → 验证重新上锁"""
import ctypes
import importlib.machinery
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import time
from ctypes import wintypes

user32 = ctypes.windll.user32
WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
GATE_TITLE = "输入主密码解锁加密保险箱"
MAIN_TITLE = "加密保险箱"
PASSWORD = "解锁密码Test123"

HERE = os.path.dirname(os.path.abspath(__file__))


def enum_windows(pid):
    out = []

    @WNDENUMPROC
    def cb(hwnd, _):
        p = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(p))
        if p.value == pid and user32.IsWindowVisible(hwnd):
            out.append(hwnd)
        return True

    user32.EnumWindows(cb, 0)
    return out


def win_title(hwnd):
    n = user32.GetWindowTextLengthW(hwnd)
    buf = ctypes.create_unicode_buffer(n + 2)
    user32.GetWindowTextW(hwnd, buf, n + 1)
    return buf.value


def find_window(pid, needle, timeout):
    deadline = time.time() + timeout
    while time.time() < deadline:
        for h in enum_windows(pid):
            if needle in win_title(h):
                return h
        time.sleep(0.4)
    return None


class KEYBDINPUT(ctypes.Structure):
    _fields_ = (("wVk", wintypes.WORD), ("wScan", wintypes.WORD),
                ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD),
                ("dwExtraInfo", ctypes.POINTER(wintypes.ULONG)))


class INPUTUNION(ctypes.Union):
    _fields_ = (("ki", KEYBDINPUT),)


class INPUT(ctypes.Structure):
    _fields_ = (("type", wintypes.DWORD), ("union", INPUTUNION))


def type_text(text):  # UNICODE 事件注入, 与被测应用同一机制
    for ch in text:
        u = ord(ch)
        for flags in (0x0004, 0x0004 | 0x0002):
            inp = INPUT(1, INPUTUNION(ki=KEYBDINPUT(0, u, flags, 0, None)))
            user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(INPUT))
        time.sleep(0.005)


def press_enter():
    for flags in (0, 0x0002):
        inp = INPUT(1, INPUTUNION(ki=KEYBDINPUT(0x0D, 0, flags, 0, None)))
        user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(INPUT))


with tempfile.TemporaryDirectory() as tmp:
    shutil.copy(os.path.join(HERE, "CryptoVault.pyw"), tmp)
    vault = os.path.join(tmp, "加密文件")
    os.makedirs(vault)

    loader = importlib.machinery.SourceFileLoader("cvg", os.path.join(HERE, "CryptoVault.pyw"))
    spec = importlib.util.spec_from_loader("cvg", loader)
    cv = importlib.util.module_from_spec(spec)
    loader.exec_module(cv)
    with open(os.path.join(vault, ".gatekey"), "wb") as f:
        f.write(cv.make_gate_blob(PASSWORD))

    env = dict(os.environ, CRYPTOVAULT_LOCK_SECONDS="3")
    proc = subprocess.Popen([sys.executable, os.path.join(tmp, "CryptoVault.pyw")],
                            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        print("1) 等待解锁框…")
        dlg = find_window(proc.pid, GATE_TITLE, 20)
        assert dlg, "未出现解锁框"
        user32.SetForegroundWindow(dlg)
        time.sleep(0.5)
        type_text(PASSWORD)
        time.sleep(0.2)
        press_enter()
        print("2) 等待主窗口(解锁成功)…")
        main = find_window(proc.pid, MAIN_TITLE, 15)
        assert main, "解锁后未出现主窗口"
        print("3) 闲置 6 秒(超时 3 秒)等待自动上锁…")
        relock = find_window(proc.pid, GATE_TITLE, 20)
        assert relock, "闲置后未自动上锁"
        titles = [win_title(h) for h in enum_windows(proc.pid)]
        assert not any(MAIN_TITLE == t for t in titles), \
            "上锁后主窗口不应可见: %s" % titles
        assert proc.poll() is None, "上锁后进程不应退出"
        print("PASS: 解锁 → 闲置 3 秒自动上锁(主窗口隐藏, 仅剩解锁框)")
    finally:
        proc.kill()
