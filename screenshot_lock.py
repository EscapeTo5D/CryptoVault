# -*- coding: utf-8 -*-
"""锁定小窗视觉验证: 截图锁定态与首次设置态两个窗口形态。"""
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
gdi32 = ctypes.windll.gdi32
try:
    user32.SetProcessDpiAwarenessContext.restype = ctypes.c_bool
    user32.SetProcessDpiAwarenessContext.argtypes = [wintypes.HANDLE]
    user32.SetProcessDpiAwarenessContext(wintypes.HANDLE(-4))
except Exception:
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
EXE = os.path.join(HERE, "rust-app", "target", "release", "cryptovault.exe")
OUT = os.path.join(os.environ["TEMP"], "cv_shot")
os.makedirs(OUT, exist_ok=True)
WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)


def find_window(pid, title, timeout):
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


def screenshot(hwnd, path):
    rc = wintypes.RECT()
    user32.GetWindowRect(hwnd, ctypes.byref(rc))
    w, h = rc.right - rc.left, rc.bottom - rc.top
    hwnd_dc = user32.GetWindowDC(hwnd)
    mem_dc = gdi32.CreateCompatibleDC(hwnd_dc)
    bmp = gdi32.CreateCompatibleBitmap(hwnd_dc, w, h)
    gdi32.SelectObject(mem_dc, bmp)
    user32.PrintWindow(hwnd, mem_dc, 3)  # PW_RENDERFULLCONTENT: GPU 合成窗口
    from PIL import Image
    bi = BITMAPINFO()
    bi.bmiHeader.biSize = 40
    bi.bmiHeader.biWidth = w
    bi.bmiHeader.biHeight = -h
    bi.bmiHeader.biPlanes = 1
    bi.bmiHeader.biBitCount = 32
    buf = ctypes.create_string_buffer(w * h * 4)
    gdi32.GetDIBits(mem_dc, bmp, 0, h, buf, ctypes.byref(bi), 0)
    img = Image.frombytes("RGBA", (w, h), buf.raw)
    img.convert("RGB").save(path)
    gdi32.DeleteObject(bmp)
    gdi32.DeleteDC(mem_dc)
    user32.ReleaseDC(hwnd, hwnd_dc)
    return w, h


class BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [("biSize", wintypes.DWORD), ("biWidth", wintypes.LONG),
                ("biHeight", wintypes.LONG), ("biPlanes", wintypes.WORD),
                ("biBitCount", wintypes.WORD), ("biCompression", wintypes.DWORD),
                ("biSizeImage", wintypes.DWORD), ("biXPelsPerMeter", wintypes.LONG),
                ("biYPelsPerMeter", wintypes.LONG), ("biClrUsed", wintypes.DWORD),
                ("biClrImportant", wintypes.DWORD)]


class BITMAPINFO(ctypes.Structure):
    _fields_ = [("bmiHeader", BITMAPINFOHEADER), ("bmiColors", wintypes.DWORD * 3)]


PASSWORD = "shotTest9"

with tempfile.TemporaryDirectory() as tmp:
    # 形态1: 已有 gatekey → 锁定小窗
    exe1 = os.path.join(tmp, "a", "cryptovault.exe")
    os.makedirs(os.path.dirname(exe1))
    shutil.copy(EXE, exe1)
    vault1 = os.path.join(os.path.dirname(exe1), "加密文件")
    os.makedirs(vault1)
    loader = importlib.machinery.SourceFileLoader(
        "cvs", os.path.join(HERE, "CryptoVault.pyw"))
    spec = importlib.util.spec_from_loader("cvs", loader)
    cv = importlib.util.module_from_spec(spec)
    loader.exec_module(cv)
    with open(os.path.join(vault1, ".gatekey"), "wb") as f:
        f.write(cv.make_gate_blob(PASSWORD))
    p1 = subprocess.Popen([exe1], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        h = find_window(p1.pid, "输入主密码解锁加密保险箱", 20)
        assert h, "锁定小窗未出现"
        time.sleep(1.0)
        w, hh = screenshot(h, os.path.join(OUT, "lock.png"))
        print("锁定小窗截图: %dx%d px" % (w, hh))
    finally:
        p1.kill()
        p1.wait(5)

    # 形态2: 无 gatekey → 首次设置窗
    exe2 = os.path.join(tmp, "b", "cryptovault.exe")
    os.makedirs(os.path.dirname(exe2))
    shutil.copy(EXE, exe2)
    os.makedirs(os.path.join(os.path.dirname(exe2), "加密文件"))
    p2 = subprocess.Popen([exe2], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        h = find_window(p2.pid, "设置主密码", 20)
        assert h, "设置窗未出现"
        time.sleep(1.0)
        w, hh = screenshot(h, os.path.join(OUT, "setup.png"))
        print("设置窗截图: %dx%d px" % (w, hh))
    finally:
        p2.kill()
        p2.wait(5)

print("saved:", OUT)
