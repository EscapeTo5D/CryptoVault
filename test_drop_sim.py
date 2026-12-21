# -*- coding: utf-8 -*-
"""模拟 shell 拖放: 向 CryptoVault 窗口投递 WM_DROPFILES, 验证拖拽不闪退"""
import ctypes
import os
import subprocess
import sys
import time
from ctypes import wintypes

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32
kernel32.GlobalAlloc.restype = ctypes.c_void_p
kernel32.GlobalLock.restype = ctypes.c_void_p
kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, ctypes.c_void_p, wintypes.LPARAM]
WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
WM_DROPFILES = 0x0233

HERE = os.path.dirname(os.path.abspath(__file__))
TEST_FILE = os.path.join(HERE, "_拖拽测试 中文.txt")
open(TEST_FILE, "w", encoding="utf-8").write("drag-drop crash test")


class DROPFILES(ctypes.Structure):
    _fields_ = (("pFiles", wintypes.DWORD), ("pt", wintypes.POINT),
                ("fNC", wintypes.BOOL), ("fWide", wintypes.BOOL))


def windows_of_pid(pid):
    out = []

    @WNDENUMPROC
    def cb(hwnd, _):
        p = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(p))
        if p.value == pid:
            out.append(hwnd)
        return True

    user32.EnumWindows(cb, 0)
    return out


proc = subprocess.Popen([sys.executable, os.path.join(HERE, "CryptoVault.pyw")],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
print(f"子进程 pid={proc.pid}, 等待窗口…")
hwnd = None
for _ in range(40):
    time.sleep(0.5)
    if proc.poll() is not None:
        print("FAIL: 进程提前退出"); raise SystemExit(1)
    tops = [h for h in windows_of_pid(proc.pid) if user32.IsWindowVisible(h)]
    for h in tops:
        child = user32.GetWindow(h, 5)  # GW_CHILD = tk 内层窗口(windnd 挂钩对象)
        if child:
            hwnd = child
            break
    if hwnd:
        break
if not hwnd:
    print("FAIL: 未找到窗口"); proc.kill(); raise SystemExit(1)
print(f"目标 hwnd={hwnd}, 投递 WM_DROPFILES ({TEST_FILE})")

payload = bytes(DROPFILES(20, wintypes.POINT(0, 0), 0, 1)) + \
    TEST_FILE.encode("utf-16-le") + b"\x00\x00"
hglob = kernel32.GlobalAlloc(0x0002, len(payload))  # GMEM_MOVEABLE
mem = kernel32.GlobalLock(hglob)
ctypes.memmove(mem, payload, len(payload))
kernel32.GlobalUnlock(hglob)
user32.PostMessageW(hwnd, WM_DROPFILES, hglob, 0)

for i in range(8):
    time.sleep(0.5)
    if proc.poll() is not None:
        print(f"FAIL: 投递后进程崩溃 (exit={proc.returncode})")
        err = proc.stderr.read().decode("utf-8", "replace")
        print("stderr:", err[-1500:] or "(无输出)")
        raise SystemExit(1)
print("PASS: 拖放消息处理后进程存活 4 秒（无闪退）")
proc.kill()
os.remove(TEST_FILE)
