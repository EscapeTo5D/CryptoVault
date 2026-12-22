# -*- coding: utf-8 -*-
"""仅截取临时副本的客户区。先在 rust-app 下 cargo build --release，再运行
uv run --with pynacl --with pillow python screenshot_lock.py [--out 目录]
"""
import argparse
import ctypes as ct
import os
import runpy
import shutil
import subprocess
import tempfile
import time
from contextlib import contextmanager, ExitStack
from ctypes import wintypes as wt
from pathlib import Path

from PIL import Image
from test_rust_e2e import post_key

HERE = Path(__file__).resolve().parent
EXE = HERE / "rust-app" / "target" / "release" / "cryptovault.exe"
PASSWORD = "shottest9"
GATE_TITLE = "输入主密码解锁加密保险箱"
MAIN_TITLE = "加密保险箱"
SAMPLES = (
    "Recovery Codes.txt.enc",
    "个人备忘录.txt.enc",
    "家庭设备清单.xlsx.enc",
    "工作资料.zip.enc",
    "项目交接清单与设备配置说明（含历史归档和附录）.pdf.ENC",
)

user32 = ct.WinDLL("user32", use_last_error=True)
gdi32 = ct.WinDLL("gdi32", use_last_error=True)
WNDENUMPROC = ct.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
# 64 位下句柄不能用 ctypes 默认的 c_int 接收。
gdi32.CreateCompatibleDC.argtypes = [wt.HDC]
gdi32.CreateCompatibleDC.restype = wt.HDC
gdi32.CreateDIBSection.argtypes = [
    wt.HDC, ct.c_void_p, wt.UINT, ct.POINTER(ct.c_void_p), wt.HANDLE, wt.DWORD,
]
gdi32.CreateDIBSection.restype = wt.HBITMAP
gdi32.SelectObject.argtypes = [wt.HDC, wt.HGDIOBJ]
gdi32.SelectObject.restype = wt.HGDIOBJ
gdi32.DeleteObject.argtypes = [wt.HGDIOBJ]
gdi32.DeleteDC.argtypes = [wt.HDC]
user32.PrintWindow.argtypes = [wt.HWND, wt.HDC, wt.UINT]
user32.GetWindowThreadProcessId.argtypes = [wt.HWND, ct.POINTER(wt.DWORD)]
user32.GetClientRect.argtypes = user32.GetWindowRect.argtypes = [wt.HWND, wt.LPRECT]
user32.SetWindowPos.argtypes = [wt.HWND, wt.HWND, ct.c_int, ct.c_int, ct.c_int, ct.c_int, wt.UINT]
user32.GetDpiForWindow.argtypes = [wt.HWND]


class BitmapInfoHeader(ct.Structure):
    _fields_ = [
        ("size", wt.DWORD), ("width", wt.LONG), ("height", wt.LONG),
        ("planes", wt.WORD), ("bit_count", wt.WORD), ("compression", wt.DWORD),
        ("size_image", wt.DWORD), ("x_ppm", wt.LONG), ("y_ppm", wt.LONG),
        ("colors_used", wt.DWORD), ("colors_important", wt.DWORD),
    ]


def checked(value):
    if not value:
        raise ct.WinError(ct.get_last_error())
    return value


def belongs_to(hwnd, proc):
    pid = wt.DWORD()
    user32.GetWindowThreadProcessId(hwnd, ct.byref(pid))
    return proc.poll() is None and pid.value == proc.pid


def find_window(proc, title, timeout=20):
    found = []

    @WNDENUMPROC
    def visit(hwnd, _):
        if belongs_to(hwnd, proc) and user32.IsWindowVisible(hwnd):
            buf = ct.create_unicode_buffer(256)
            user32.GetWindowTextW(hwnd, buf, len(buf))
            if buf.value == title:
                found.append(hwnd)
                return False
        return True

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"测试进程已退出，退出码 {proc.returncode}")
        user32.EnumWindows(visit, 0)
        if found:
            return found[0]
        time.sleep(0.15)
    raise TimeoutError(f"未找到测试窗口「{title}」")


def check_window(hwnd, proc):
    if not belongs_to(hwnd, proc):
        raise RuntimeError("测试窗口已关闭或句柄已失效")


def dimensions(hwnd, get_rect=user32.GetClientRect):
    rect = wt.RECT()
    checked(get_rect(hwnd, ct.byref(rect)))
    return rect.right - rect.left, rect.bottom - rect.top


def screenshot(proc, hwnd, path):
    time.sleep(0.7)  # 等待窗口尺寸切换和 egui 首帧绘制完成
    check_window(hwnd, proc)
    w, h = dimensions(hwnd)
    # 直接绘制到自顶向下 32 位 DIB，不读取桌面，也不捕获覆盖在上面的窗口。
    info = BitmapInfoHeader(ct.sizeof(BitmapInfoHeader), w, -h, 1, 32)
    pixels = ct.c_void_p()
    with ExitStack() as cleanup:
        dc = checked(gdi32.CreateCompatibleDC(None))
        cleanup.callback(gdi32.DeleteDC, dc)
        bitmap = checked(gdi32.CreateDIBSection(dc, ct.byref(info), 0, ct.byref(pixels), None, 0))
        cleanup.callback(gdi32.DeleteObject, bitmap)
        old = checked(gdi32.SelectObject(dc, bitmap))
        cleanup.callback(gdi32.SelectObject, dc, old)
        checked(user32.PrintWindow(hwnd, dc, 3))  # PW_CLIENTONLY | PW_RENDERFULLCONTENT
        checked(gdi32.GdiFlush())
        img = Image.frombytes("RGB", (w, h), ct.string_at(pixels, w * h * 4), "raw", "BGRX")
    if img.getcolors(1) is not None:
        raise RuntimeError(f"{path.name} 截图为空，请检查窗口是否已绘制")
    img.save(path)
    print(f"{path.name}  {w}×{h} px")


def unlock(proc, hwnd):
    # 只把测试密码投递给本次启动的小窗，不移动鼠标、不修改剪贴板。
    for ch in PASSWORD + "\r":
        check_window(hwnd, proc)
        post_key(hwnd, ch)
    return find_window(proc, MAIN_TITLE)


def resize_client(proc, hwnd, width, height):
    check_window(hwnd, proc)
    scale = checked(user32.GetDpiForWindow(hwnd)) / 96
    w, h = dimensions(hwnd)
    outer_w, outer_h = dimensions(hwnd, user32.GetWindowRect)
    target_w = round(width * scale) + outer_w - w
    target_h = round(height * scale) + outer_h - h
    # SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE
    checked(user32.SetWindowPos(hwnd, None, 0, 0, target_w, target_h, 0x16))


@contextmanager
def test_app(gate=None, sample=None):
    with tempfile.TemporaryDirectory(prefix="cv_preview_") as tmp:
        exe = Path(tmp) / EXE.name
        shutil.copyfile(EXE, exe)
        vault = exe.parent / "加密文件"
        vault.mkdir()
        if gate is not None:
            (vault / ".gatekey").write_bytes(gate)
        if sample is not None:
            for name in SAMPLES:
                (vault / name).write_bytes(sample)
        env = dict(os.environ, TEMP=tmp, TMP=tmp, CRYPTOVAULT_DEBUG_LOG="0",
                   CRYPTOVAULT_LOCK_SECONDS="600")
        with subprocess.Popen([exe], cwd=tmp, env=env) as proc:
            try:
                yield proc
            finally:
                if proc.poll() is None:
                    proc.terminate()


def main():
    parser = argparse.ArgumentParser(description="生成加密保险箱窗口截图")
    parser.add_argument("--out", type=Path, default=Path(tempfile.gettempdir()) / "cv_shot")
    out = parser.parse_args().out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    user32.SetProcessDpiAwarenessContext(wt.HANDLE(-4))
    cv = runpy.run_path(str(HERE / "CryptoVault.pyw"))
    gate = cv["make_gate_blob"](PASSWORD)
    sample = cv["encrypt_bytes"](b"Preview sample", PASSWORD)

    with test_app(gate, sample) as proc:
        hwnd = find_window(proc, GATE_TITLE)
        screenshot(proc, hwnd, out / "lock.png")
        hwnd = unlock(proc, hwnd)
        screenshot(proc, hwnd, out / "main.png")
        resize_client(proc, hwnd, 760, 480)
        screenshot(proc, hwnd, out / "main-small.png")
    with test_app(gate) as proc:
        hwnd = find_window(proc, GATE_TITLE)
        time.sleep(0.7)
        screenshot(proc, unlock(proc, hwnd), out / "main-empty.png")
    with test_app() as proc:
        screenshot(proc, find_window(proc, "设置主密码"), out / "setup.png")
    with test_app(sample=sample) as proc:
        screenshot(proc, find_window(proc, "设置主密码"), out / "setup-existing.png")
    print(f"截图目录 {out}")


if __name__ == "__main__":
    main()
