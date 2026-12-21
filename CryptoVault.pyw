# -*- coding: utf-8 -*-
"""加密保险箱 — 桌面敏感文件加密工具

加密: Argon2id 密码派生 + XSalsa20-Poly1305 认证加密 (libsodium / PyNaCl)
文件格式: [魔数 ENC3][Argon2 盐 16B][nonce 24B][密文 + MAC 16B]
明文只存在于内存中, 关闭窗口即清空显示区。
"""
import base64
import ctypes
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from ctypes import wintypes

from nacl import utils as nacl_utils
from nacl.bindings import crypto_secretbox_MACBYTES
from nacl.exceptions import CryptoError
from nacl.pwhash import argon2id
from nacl.secret import SecretBox

try:  # 可选依赖: 拖拽文件入窗口 (缺失时其余功能正常)
    from windnd import hook_dropfiles as _hook_dropfiles
except ImportError:
    _hook_dropfiles = None

MAGIC = b"ENC3"
SALT_SIZE = 16
KEY_SIZE = SecretBox.KEY_SIZE
OPS_LIMIT = argon2id.OPSLIMIT_MODERATE   # 256 MiB 内存、3 轮, 抗 GPU 暴力破解
MEM_LIMIT = argon2id.MEMLIMIT_MODERATE


# ---------------------------------------------------------------- 加密核心

def derive_key(password: str, salt: bytes) -> bytes:
    return argon2id.kdf(KEY_SIZE, password.encode("utf-8"), salt,
                        opslimit=OPS_LIMIT, memlimit=MEM_LIMIT)


def encrypt_bytes(plaintext: bytes, password: str) -> bytes:
    salt = nacl_utils.random(SALT_SIZE)
    box = SecretBox(derive_key(password, salt))
    return MAGIC + salt + bytes(box.encrypt(plaintext))


def decrypt_bytes(blob: bytes, password: str) -> bytes:
    header = len(MAGIC) + SALT_SIZE
    if len(blob) < header + SecretBox.NONCE_SIZE + crypto_secretbox_MACBYTES:
        raise CryptoError("文件不完整")
    if blob[: len(MAGIC)] != MAGIC:
        raise CryptoError("不是本工具生成的密文文件")
    key = derive_key(password, blob[len(MAGIC): header])
    return SecretBox(key).decrypt(blob[header:])


def _write_atomic(dst: str, data: bytes) -> None:
    """先写临时文件再原子替换, 失败不留半截文件。"""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(dst)) or ".",
                               prefix=".encvault_", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, dst)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def encrypt_file(src: str, password: str, dst: str = None) -> str:
    """加密 src; dst 缺省为 src + '.enc' (GUI 传入程序目录下的密文路径)。"""
    with open(src, "rb") as f:
        plaintext = f.read()
    blob = encrypt_bytes(plaintext, password)
    del plaintext
    dst = dst or (src + ".enc")
    _write_atomic(dst, blob)
    return dst


def decrypt_file(src: str, password: str) -> bytes:
    with open(src, "rb") as f:
        return decrypt_bytes(f.read(), password)


def reencrypt_file(path: str, old_password: str, new_password: str) -> None:
    """密文换密码: 旧密码解开 → 新密码加密 → 原子替换。

    任何一步失败(含旧密码不符抛 CryptoError)原文件保持不动。"""
    with open(path, "rb") as f:
        blob = f.read()
    plaintext = decrypt_bytes(blob, old_password)
    new_blob = encrypt_bytes(plaintext, new_password)
    del plaintext
    _write_atomic(path, new_blob)


GATE_MARKER = b"CryptoVault-Gate-v1"


def make_gate_blob(password: str) -> bytes:
    """开锁验证文件(.gatekey)内容: 用主密码加密固定标记。

    安全性与 .enc 同级——攻击者拿它试密码的成本和拿任一密文试一样,
    不新增离线破解面。"""
    return encrypt_bytes(GATE_MARKER, password)


def check_gate_blob(blob: bytes, password: str) -> bool:
    try:
        return decrypt_bytes(blob, password) == GATE_MARKER
    except CryptoError:
        return False


PROFILES_FILE = ".rdp_profiles"


def load_profiles(password):
    """已保存的远程桌面连接(加密存于 vault_dir/.rdp_profiles)。

    返回 (profiles, ok): ok=False 表示记录文件存在但该密码打不开(或损坏),
    此时 profiles 为 []——调用方不得直接覆盖写回, 否则会静默清空旧记录。"""
    try:
        with open(os.path.join(vault_dir(), PROFILES_FILE), "rb") as f:
            blob = f.read()
    except OSError:
        return [], True  # 没有记录文件 = 空清单, 正常
    try:
        data = decrypt_bytes(blob, password)
    except CryptoError:
        return [], False
    try:
        return json.loads(data.decode("utf-8")), True
    except ValueError:
        return [], True  # 密码正确但内容损坏: 视作空


def save_profiles(profiles, password):
    blob = encrypt_bytes(json.dumps(profiles, ensure_ascii=False).encode("utf-8"),
                         password)
    _write_atomic(os.path.join(vault_dir(), PROFILES_FILE), blob)


def overwrite_delete(path: str) -> None:
    """覆写随机数据后删除明文原件。(SSD 因磨损均衡不保证不可恢复)"""
    size = os.path.getsize(path)
    with open(path, "r+b", buffering=0) as f:
        remaining = size
        while remaining > 0:
            chunk = nacl_utils.random(min(1 << 20, remaining))
            f.write(chunk)
            remaining -= len(chunk)
        f.flush()
        os.fsync(f.fileno())
    os.remove(path)


def decode_text(data: bytes) -> str:
    for enc in ("utf-8", "utf-16", "gbk"):
        try:
            return data.decode(enc)
        except (UnicodeDecodeError, UnicodeError):
            continue
    return data.decode("utf-8", errors="replace")


def blob_to_paste(blob: bytes) -> str:
    """ENC3 二进制密文 → 可粘贴的 Base64 字符串。"""
    return base64.urlsafe_b64encode(blob).decode("ascii")


def paste_to_blob(text: str) -> bytes:
    """粘贴的 Base64 → 二进制密文; 容忍换行/空格/缺填充/标准字母表。"""
    compact = "".join(text.split())
    return base64.urlsafe_b64decode(compact + "=" * (-len(compact) % 4))


_CLIP_EXCLUDE_FORMAT = "ExcludeClipboardContentFromMonitorProcessing"


def clipboard_set_secret(text: str) -> bool:
    """明文写入剪贴板, 并标记排除出 Win+V 历史与云同步(Win10 1809+)。

    直接走 Win32 而非 Tk: 排除格式必须与文本在同一次剪贴板设置中附加。
    系统不认该格式时文本仍正常写入(只是少了排除标记)。"""
    user32 = ctypes.WinDLL("user32")
    kernel32 = ctypes.WinDLL("kernel32")
    CF_UNICODETEXT, GMEM_MOVEABLE = 13, 0x0002
    kernel32.GlobalAlloc.restype = ctypes.c_void_p
    kernel32.GlobalAlloc.argtypes = [ctypes.c_uint, ctypes.c_size_t]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalFree.argtypes = [ctypes.c_void_p]
    user32.SetClipboardData.restype = ctypes.c_void_p
    user32.SetClipboardData.argtypes = [ctypes.c_uint, ctypes.c_void_p]
    user32.RegisterClipboardFormatW.restype = ctypes.c_uint

    def alloc(data: bytes):
        h = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(data))
        if h:
            mem = kernel32.GlobalLock(h)
            if mem:
                ctypes.memmove(mem, data, len(data))
                kernel32.GlobalUnlock(h)
        return h

    h_text = alloc(text.encode("utf-16-le") + b"\x00\x00")
    h_excl = alloc(b"\x00\x00\x00\x00")
    if not h_text:
        if h_excl:
            kernel32.GlobalFree(h_excl)
        return False
    ok = False
    if user32.OpenClipboard(None):
        try:
            user32.EmptyClipboard()
            if user32.SetClipboardData(CF_UNICODETEXT, h_text):
                h_text = None  # 所有权移交系统, 不能再释放
                ok = True
                fmt = user32.RegisterClipboardFormatW(_CLIP_EXCLUDE_FORMAT)
                if fmt and user32.SetClipboardData(fmt, h_excl):
                    h_excl = None
        finally:
            user32.CloseClipboard()
    if h_text:
        kernel32.GlobalFree(h_text)
    if h_excl:
        kernel32.GlobalFree(h_excl)
    return ok


VAULT_SUBDIR = "加密文件"
CLIP_AUTO_CLEAR_MS = 60_000  # 明文进剪贴板后自动清除的延时


def _env_int(name: str, default: int) -> int:
    """环境变量整数解析: 缺失/为空/非数字都回落默认值, 不让启动直接崩。"""
    try:
        return int(os.environ.get(name) or default)
    except ValueError:
        return default


LOCK_IDLE_SECONDS = max(1, _env_int("CRYPTOVAULT_LOCK_SECONDS", 600))
LOCK_POLL_MS = max(1, min(15, LOCK_IDLE_SECONDS // 3)) * 1000


def program_dir() -> str:
    """程序所在目录: 打包后取 exe 路径, 开发时取脚本路径。"""
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def vault_dir() -> str:
    """密文默认存放目录: 程序目录下的「加密文件」子目录, 不存在则创建。"""
    d = os.path.join(program_dir(), VAULT_SUBDIR)
    os.makedirs(d, exist_ok=True)
    return d


def list_vault_files():
    """「加密文件」目录下的 .enc 文件名清单(按名排序), 供 GUI 列表。"""
    d = vault_dir()
    try:
        names = os.listdir(d)
    except OSError:
        return []
    return sorted(n for n in names
                  if n.lower().endswith(".enc") and not n.startswith(".")
                  and os.path.isfile(os.path.join(d, n)))


# ---------------------------------------------------------------- 远程桌面 (mstsc) 自动填入
# 密码只通过按键注入(UNICODE 事件, 绕开输入法), 临时 .rdp 中不含密码。

_user32 = ctypes.windll.user32
_WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
_GWL_STYLE = -16
_ES_PASSWORD = 0x0020
_BM_CLICK = 0x00F5
_KEYEVENTF_UNICODE = 0x0004
_KEYEVENTF_KEYUP = 0x0002
_INPUT_KEYBOARD = 1
_VK_RETURN = 0x0D
_MOUSEEVENTF_LEFTDOWN = 0x0002
_MOUSEEVENTF_LEFTUP = 0x0004


class _MOUSEINPUT(ctypes.Structure):
    _fields_ = (("dx", ctypes.c_long), ("dy", ctypes.c_long),
                ("mouseData", wintypes.DWORD), ("dwFlags", wintypes.DWORD),
                ("time", wintypes.DWORD),
                ("dwExtraInfo", ctypes.POINTER(wintypes.ULONG)))


class _KEYBDINPUT(ctypes.Structure):
    _fields_ = (("wVk", wintypes.WORD), ("wScan", wintypes.WORD),
                ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD),
                ("dwExtraInfo", ctypes.POINTER(wintypes.ULONG)))


class _INPUTUNION(ctypes.Union):
    _fields_ = (("mi", _MOUSEINPUT), ("ki", _KEYBDINPUT))


class _INPUT(ctypes.Structure):
    _fields_ = (("type", wintypes.DWORD), ("union", _INPUTUNION))


def _win_class(hwnd):
    buf = ctypes.create_unicode_buffer(64)
    _user32.GetClassNameW(hwnd, buf, 64)
    return buf.value


def _win_title(hwnd):
    n = _user32.GetWindowTextLengthW(hwnd)
    buf = ctypes.create_unicode_buffer(n + 2)
    _user32.GetWindowTextW(hwnd, buf, n + 1)
    return buf.value


def _windows_of_pid(pid):
    result = []

    @_WNDENUMPROC
    def cb(hwnd, _):
        p = wintypes.DWORD()
        _user32.GetWindowThreadProcessId(hwnd, ctypes.byref(p))
        if p.value == pid and _user32.IsWindowVisible(hwnd):
            result.append(hwnd)
        return True

    _user32.EnumWindows(cb, 0)
    return result


def _children(hwnd):
    result = []

    @_WNDENUMPROC
    def cb(child, _):
        result.append(child)
        return True

    _user32.EnumChildWindows(hwnd, cb, 0)
    return result


def _type_text(text, expected_hwnd=None):
    """逐字符 UNICODE 事件注入, 不受中文输入法/键盘布局影响。"""
    units = []
    for ch in text:
        u = ord(ch)
        if u > 0xFFFF:
            u -= 0x10000
            units.append(0xD800 + (u >> 10))
            units.append(0xDC00 + (u & 0x3FF))
        else:
            units.append(u)
    for u in units:
        for flags in (_KEYEVENTF_UNICODE, _KEYEVENTF_UNICODE | _KEYEVENTF_KEYUP):
            if expected_hwnd is not None and _user32.GetForegroundWindow() != expected_hwnd:
                return False
            inp = _INPUT(_INPUT_KEYBOARD, _INPUTUNION(ki=_KEYBDINPUT(0, u, flags, 0, None)))
            if _user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(_INPUT)) != 1:
                return False
        time.sleep(0.003)
    return True


def _press_enter(expected_hwnd=None):
    for flags in (0, _KEYEVENTF_KEYUP):
        if expected_hwnd is not None and _user32.GetForegroundWindow() != expected_hwnd:
            return False
        inp = _INPUT(_INPUT_KEYBOARD, _INPUTUNION(ki=_KEYBDINPUT(_VK_RETURN, 0, flags, 0, None)))
        if _user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(_INPUT)) != 1:
            return False
    return True


def _bring_foreground(hwnd):
    _user32.SetForegroundWindow(hwnd)
    for _ in range(10):
        if _user32.GetForegroundWindow() == hwnd:
            return True
        time.sleep(0.05)
    return False


def _click_center(hwnd):
    rect = wintypes.RECT()
    _user32.GetWindowRect(hwnd, ctypes.byref(rect))
    _user32.SetCursorPos((rect.left + rect.right) // 2, (rect.top + rect.bottom) // 2)
    time.sleep(0.05)
    _user32.mouse_event(_MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0)
    _user32.mouse_event(_MOUSEEVENTF_LEFTUP, 0, 0, 0, 0)


def _click_button(dlg, keywords):
    for c in _children(dlg):
        if _win_class(c) == "Button":
            t = _win_title(c).replace("&", "").lower()
            if any(k in t for k in keywords):
                _user32.SendMessageW(c, _BM_CLICK, 0, 0)
                return True
    return False


def _password_edit(dlg):
    for c in _children(dlg):
        if _win_class(c) == "Edit" and _user32.GetWindowLongW(c, _GWL_STYLE) & _ES_PASSWORD:
            return c
    return None


def _username_edit(dlg):
    """凭据窗口里的账号栏: 第一个非密码 Edit (没有则返回 None)。"""
    for c in _children(dlg):
        if _win_class(c) == "Edit" and not (_user32.GetWindowLongW(c, _GWL_STYLE) & _ES_PASSWORD):
            return c
    return None


def _has_progress(dlg):
    return any(_win_class(c) == "msctls_progress32" for c in _children(dlg))


def _autofill(dlg, password, edit, username=None):
    """向已识别的凭据窗口注入: 有账号栏则先填账号, 再点击密码栏填密码, 回车。"""
    if not _bring_foreground(dlg):
        return False
    if username:
        user_edit = _username_edit(dlg)
        if user_edit:
            _click_center(user_edit)
            time.sleep(0.12)
            if not _type_text(username, expected_hwnd=dlg):
                return False
            time.sleep(0.05)
    _click_center(edit)
    time.sleep(0.15)
    if _user32.GetForegroundWindow() != dlg:
        return False
    if not _type_text(password, expected_hwnd=dlg):
        return False
    time.sleep(0.05)
    return _press_enter(expected_hwnd=dlg)


def _autofill_blind(dlg, password):
    """向系统托管的 Windows 安全中心凭据框盲打密码+回车。

    仅在账号已被 .rdp 预填(对话框焦点默认停在密码栏)时调用。"""
    if not _bring_foreground(dlg):
        return False
    time.sleep(0.4)  # 等对话框渲染/焦点稳定
    if not _type_text(password, expected_hwnd=dlg):
        return False
    time.sleep(0.05)
    return _press_enter(expected_hwnd=dlg)


def _autofill_blind_fg(password, timeout=30.0, require_broker=True):
    """已提权进程向系统凭据框盲打: 等前台成为凭据窗并校验宿主后注入。

    expected_hwnd 保证注入期间前台一旦变化立即中止, 不把密码打进
    切换进来的其他窗口; 伪造同名窗口类过不了宿主校验。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        fg = _user32.GetForegroundWindow()
        if fg and _win_class(fg) == "Credential Dialog Xaml Host":
            if require_broker and not _is_credential_broker_window(fg):
                return False
            if not _type_text(password, expected_hwnd=fg):
                return False
            time.sleep(0.05)
            return _press_enter(expected_hwnd=fg)
        time.sleep(0.4)
    return False


def _is_elevated():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _is_credential_broker_window(hwnd):
    """校验句柄确由系统自带的 CredentialUIBroker 宿主——窗口类名是进程内
    命名空间, 同用户进程可自注册同名类伪造凭据框钓走盲打的密码。"""
    pid = wintypes.DWORD()
    _user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    if not pid.value:
        return False
    h = ctypes.windll.kernel32.OpenProcess(0x1000, False, pid.value)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return False
    try:
        buf = ctypes.create_unicode_buffer(512)
        size = wintypes.DWORD(len(buf))
        if not ctypes.windll.kernel32.QueryFullProcessImageNameW(
                h, 0, buf, ctypes.byref(size)):
            return False
        expected = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                                "System32", "CredentialUIBroker.exe")
        return os.path.normcase(os.path.abspath(buf.value)) == \
            os.path.normcase(os.path.abspath(expected))
    finally:
        ctypes.windll.kernel32.CloseHandle(h)


_ELEV_INJECT_MARKER = b"CV-ELEV-INJECT-v1"
_INJECT_TASK_NAME = "cvault_inject_task"


def _inject_task_path():
    return os.path.join(tempfile.gettempdir(), _INJECT_TASK_NAME)


def _inject_helper_path():
    """Rust 提权注入助手 cv_inject.exe 路径; 找不到返回 None(回落文件方案)。

    打包态从 onefile 解包目录取(与主程序同源, 同等可信); 开发态取源码树
    cargo 构建产物或程序目录。"""
    candidates = []
    if getattr(sys, "frozen", False):
        candidates.append(os.path.join(getattr(sys, "_MEIPASS", "") or "", "cv_inject.exe"))
    candidates.append(os.path.join(program_dir(), "cv_inject", "target",
                                   "release", "cv_inject.exe"))
    candidates.append(os.path.join(program_dir(), "cv_inject.exe"))
    for p in candidates:
        if p and os.path.isfile(p):
            return p
    return None


def serve_inject_handshake(srv, token, password, timeout):
    """在已监听的回环 socket 上与提权助手完成一次性交接, 返回助手结果字节。

    协议: 助手 connect → 发 token+\\n → 服务端校验后回
    [4B 小端长度][marker\\n密码] → 助手注入后回 1 字节结果(b"1"/b"0")。
    令牌不符立即断开、不发密码——密码不出现在磁盘和命令行。"""
    payload = _ELEV_INJECT_MARKER + b"\n" + password.encode("utf-8")
    srv.settimeout(timeout)
    try:
        conn, _ = srv.accept()
    except OSError:
        return b""
    try:
        conn.settimeout(timeout)
        buf = b""
        while b"\n" not in buf:
            chunk = conn.recv(64)
            if not chunk:
                return b""
            buf += chunk
            if len(buf) > 256:
                return b""
        if buf.split(b"\n", 1)[0] != token.encode("ascii"):
            return b""  # 令牌不符: 直接断开, 一个字都不发
        conn.sendall(struct.pack("<I", len(payload)) + payload)
        try:
            return conn.recv(1)
        except OSError:
            return b""
    finally:
        try:
            conn.close()
        except OSError:
            pass


def _elevated_inject_via_helper(helper, password, status_cb=None, timeout=90.0):
    """Rust 助手路径: 回环 socket 一次性令牌交接, 密码不落盘不进命令行,
    助手侧注入完成后显式零化内存再退出。"""
    def report(msg):
        if status_cb:
            status_cb(msg)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
    except OSError as exc:
        report("准备注入通道失败: %s" % exc)
        return
    try:
        port = srv.getsockname()[1]
        token = base64.urlsafe_b64encode(nacl_utils.random(24)).decode("ascii")
        report("需要管理员权限来自动填入凭据，请在 UAC 弹窗中点「是」…")
        ret = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", helper, "%d %s" % (port, token), None, 0)
        if ret <= 32:
            report("未获得管理员权限（UAC 取消），请在凭据框手动输入密码")
            return
        result = serve_inject_handshake(srv, token, password, timeout + 20)
        if result == b"1":
            report("已向系统凭据框发送输入（连接若失败请检查地址/账号）")
        elif result == b"0":
            report("自动输入未成功，请在远程桌面窗口手动输入")
        else:
            report("提权助手未回报结果（超时或异常退出），未填入请手动输入")
    finally:
        try:
            srv.close()
        except OSError:
            pass


def _elevated_inject(ip, username, password, status_cb=None, timeout=90.0):
    """提权注入总入口: 优先 Rust 助手(socket 交接), 无助手时回落加密任务文件。

    CredentialUIBroker 完整性级别高于普通进程, UIPI 静默丢弃普通进程的
    SendInput —— 只有提权进程的按键能进凭据框(2026-10-22 真机日志:
    filled=True 但凭据框未收到, 前台 class=Credential Dialog Xaml Host)。"""
    helper = _inject_helper_path()
    if helper:
        _elevated_inject_via_helper(helper, password, status_cb, timeout)
        return
    _elevated_inject_via_file(ip, username, password, status_cb, timeout)


def _elevated_inject_via_file(ip, username, password, status_cb=None, timeout=90.0):
    """回落路径(源码运行且未构建 Rust 助手时): 待注入凭据用一次性随机密钥
    加密落到固定文件, UAC 拉起自身的 '--cred-inject' 实例(管理员)执行。

    密钥只经命令行传给提权实例、绝不落盘: 同用户进程能从进程列表读到它,
    但那类代码本就能键盘记录, 不劣于现状; 而残留的任务文件(拒绝 UAC/
    助手异常)没有密钥就不可解。不能用 IP 当口令——IP 可从注册表 mstsc
    历史等处还原, 等于明文。"""
    def report(msg):
        if status_cb:
            status_cb(msg)

    task = {"ip": ip, "username": username, "password": password,
            "marker": _ELEV_INJECT_MARKER.decode("ascii")}
    one_time_key = base64.urlsafe_b64encode(
        nacl_utils.random(SecretBox.KEY_SIZE)).decode("ascii")
    task_file = _inject_task_path()
    try:
        _write_atomic(task_file, encrypt_bytes(
            json.dumps(task).encode("utf-8"), one_time_key))
    except OSError as exc:
        report("准备提权任务失败: %s" % exc)
        return

    exe = sys.executable
    if getattr(sys, "frozen", False):
        params = "--cred-inject key=%s" % one_time_key
    else:
        params = '"%s" --cred-inject key=%s' % (os.path.abspath(__file__),
                                                one_time_key)
    report("需要管理员权限来自动填入凭据，请在 UAC 弹窗中点「是」…")
    ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params,
                                              None, 0)  # 0=SW_HIDE 助手无窗口
    if ret <= 32:
        _try_remove(task_file)  # 拒绝提权也清掉任务文件, 不留残留
        report("未获得管理员权限（UAC 取消），请在凭据框手动输入密码")
        return
    # 等助手完成(任务文件被助手删除视为完成); 超时兜底再删一次防残留
    deadline = time.time() + timeout + 20
    while time.time() < deadline:
        if not os.path.exists(task_file):
            report("提权注入流程已执行，请确认凭据框是否已填入")
            return
        time.sleep(0.5)
    _try_remove(task_file)
    report("提权注入超时，请在凭据框手动输入密码")


def run_cred_inject_task():
    """--cred-inject 入口(提权运行): 读任务→等凭据框成为前台→盲打→清理。

    任何退出路径都删除任务文件; 注入前校验前台窗口确由系统
    CredentialUIBroker 宿主, 拒绝同用户进程自注册同名窗口类的伪造。"""
    task_file = _inject_task_path()
    try:
        with open(task_file, "rb") as f:
            blob = f.read()
    except OSError:
        return 1
    one_time_key = None
    for a in sys.argv:
        if a.startswith("key="):
            one_time_key = a.split("=", 1)[1]
    if not one_time_key:
        _try_remove(task_file)
        return 1
    try:
        task = json.loads(decrypt_bytes(blob, one_time_key).decode("utf-8"))
    except (CryptoError, ValueError):
        _try_remove(task_file)  # 密钥对不上/内容损坏: 清掉残留
        return 1
    if task.get("marker") != _ELEV_INJECT_MARKER.decode("ascii"):
        _try_remove(task_file)
        return 1

    deadline = time.time() + 90
    typed = False
    try:
        while time.time() < deadline and not typed:
            fg = _user32.GetForegroundWindow()
            if fg and _win_class(fg) == "Credential Dialog Xaml Host":
                if not _is_credential_broker_window(fg):
                    break  # 同名窗口类但宿主不是系统凭据代理: 拒绝注入
                typed = (_type_text(task["password"], expected_hwnd=fg)
                         and _press_enter(expected_hwnd=fg))
                break
            time.sleep(0.4)
    finally:
        time.sleep(2)
        _try_remove(task_file)
    return 0 if typed else 1


def _all_visible_windows():
    result = []

    @_WNDENUMPROC
    def cb(hwnd, _):
        if _user32.IsWindowVisible(hwnd) and _user32.GetWindowTextLengthW(hwnd) > 0:
            result.append(hwnd)
        return True

    _user32.EnumWindows(cb, 0)
    return result


# Win11 的凭据框运行在安全桌面(Secure Desktop)上: 普通进程 EnumWindows 看不到它
# (2026-10-22 侦察实证: 凭据框显示时全窗口列表里没有它)。因此无法按句柄定位,
# 只能在"凭据 UI 大概率在场"的时间窗内向当前前台直接注入——
# 前台即凭据框本身(焦点默认在密码栏, 账号已被 .rdp 预填)。
_CRED_UI_TITLE_KEYS = ("windows 安全中心", "windows security")
_CRED_UI_QUIET = 6.0  # 距上次 mstsc 事件超过该秒数才盲打, 降低误注入风险
# 绝对路径启动 mstsc: CreateProcess 会先搜索程序所在目录/当前目录,
# 相对名可被同目录放置的伪造 mstsc.exe 配合自动填入钓走密码
MSTSC_EXE = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                         "System32", "mstsc.exe")


def _try_remove(path):
    try:
        os.remove(path)
    except OSError:
        pass


def _log_rdp(lines):
    """窗口事件时间线写入 %TEMP%\\cvault_rdp_debug.log (不含密码), 供失败排查。"""
    try:
        path = os.path.join(tempfile.gettempdir(), "cvault_rdp_debug.log")
        try:
            if os.path.getsize(path) > 64 * 1024:
                os.remove(path)  # 超过 64KiB 重新起一份, 防无限增长
        except OSError:
            pass
        with open(path, "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    except OSError:
        pass


def rdp_connect(ip, username, password, status_cb=None, timeout=60.0):
    """临时 .rdp(不含密码) → mstsc → 自动点警告 → 自动填密码。

    两路注入: mstsc 进程内 #32770 且有原生密码框 → 点击定位注入;
    系统托管的 Windows 安全中心凭据框(#32770+标题, 账号已预填时) → 盲打。
    其余形态提示手动输入, 避免把密码发送到未确认的控件。
    """
    def report(msg):
        if status_cb:
            status_cb(msg)

    log = [time.strftime("---- %Y-%m-%d %H:%M:%S ----")]

    def note(msg):
        log.append(time.strftime("%H:%M:%S ") + msg)

    fd, tmp = tempfile.mkstemp(prefix="cvault_rdp_", suffix=".rdp")
    try:
        with os.fdopen(fd, "w") as f:
            f.write("full address:s:%s\r\n" % ip)
            if username:
                f.write("username:s:%s\r\n" % username)
            f.write("prompt for credentials:i:1\r\n")
    except OSError as exc:
        report("写入临时 .rdp 失败: %s" % exc)
        _try_remove(tmp)
        return

    try:
        proc = subprocess.Popen([MSTSC_EXE, tmp])
    except OSError as exc:
        report("启动 mstsc 失败: %s" % exc)
        _try_remove(tmp)
        return

    report("已启动远程桌面，期间请不要移动鼠标/键盘…")
    note("pid=%s" % proc.pid)
    clicked_ok = clicked_connect = False
    filled = False
    injection_attempted = False
    seen = set()
    last_event_at = start = time.time()
    deadline = start + timeout
    try:
        while time.time() < deadline and proc.poll() is None:
            dialogs = []
            for hwnd in _windows_of_pid(proc.pid):
                cls = _win_class(hwnd)
                title = _win_title(hwnd)
                key = "%s|%s" % (cls, title)
                if key not in seen:
                    seen.add(key)
                    note("window %s" % key)
                if cls == "#32770":
                    dialogs.append(hwnd)
                    last_event_at = time.time()
            for hwnd in dialogs:
                if _has_progress(hwnd):
                    continue
                edit = _password_edit(hwnd)
                if edit:
                    note("cred dialog with native password edit")
                    injection_attempted = True
                    filled = _autofill(hwnd, password, edit=edit, username=username)
                    if not filled:
                        note("password input injection failed")
                    break
                if not clicked_ok and _click_button(hwnd, ("ok", "确定")):
                    clicked_ok = True
                    note("clicked OK (dismiss file warning)")
                elif not clicked_connect and _click_button(hwnd, ("connect", "连接")):
                    clicked_connect = True
                    note("clicked Connect (security warning)")
            if filled or injection_attempted:
                break
            # Win11 凭据框在安全桌面 + CredentialUIBroker 宿主(UIPI 拦截普通
            # 进程输入, 真机日志 filled=True 但框内无字)。策略: mstsc 侧安静
            # 数秒后, 未提权则 UAC 拉起提权助手执行注入; 已提权直接打前台。
            quiet = time.time() - last_event_at > _CRED_UI_QUIET
            waited = clicked_connect or clicked_ok or time.time() - start > 8
            if username and waited and quiet:
                fg = _user32.GetForegroundWindow()
                fg_cls = _win_class(fg) if fg else "?"
                note("foreground class=%s elevated=%s"
                     % (fg_cls, _is_elevated()))
                if fg_cls == "Credential Dialog Xaml Host" or _is_elevated():
                    injection_attempted = True
                    if _is_elevated():
                        filled = _autofill_blind_fg(password)
                    else:
                        _elevated_inject(ip, username, password, report)
                        filled = True  # 助手接管, 不再重试
                    if not filled:
                        note("blind injection failed")
                    break
            time.sleep(0.3)
    finally:
        if filled:
            report("已向识别到的密码框发送输入（连接若失败请检查地址/账号）")
        elif injection_attempted:
            report("自动输入未成功，请在远程桌面窗口手动输入")
        else:
            report("未出现密码框——可能已用系统保存的凭据自动登录；"
                   "若画面黑屏，请点击窗口内并稍候远程端响应")
        note("filled=%s elapsed=%.1fs" % (filled, time.time() - start))
        _log_rdp(log)
        time.sleep(3)
        _try_remove(tmp)


# ---------------------------------------------------------------- GUI

def launch_gui() -> None:
    import tkinter as tk
    from tkinter import filedialog, messagebox, simpledialog, ttk

    try:  # 高分屏不模糊
        from ctypes import windll
        windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass

    class PasswordDialog(simpledialog.Dialog):
        def __init__(self, master, title: str, confirm: bool = False):
            self.confirm = confirm
            self.result = None
            super().__init__(master, title=title)

        def body(self, master):
            fields = ("密码", "确认密码") if self.confirm else ("密码",)
            self.entries = []
            for i, name in enumerate(fields):
                tk.Label(master, text=name).grid(row=i, column=0, sticky="e", padx=6, pady=4)
                entry = tk.Entry(master, show="●", width=30)
                entry.grid(row=i, column=1, padx=6, pady=4)
                self.entries.append(entry)
            self.entries[0].focus_set()
            return self.entries[0]

        def validate(self):
            first = self.entries[0].get()
            if not first:
                messagebox.showerror("错误", "密码不能为空", parent=self)
                return False
            if self.confirm and first != self.entries[1].get():
                messagebox.showerror("错误", "两次输入的密码不一致", parent=self)
                return False
            if len(first) < 8 and not messagebox.askyesno(
                    "弱密码警告", "密码少于 8 位, 抗暴力破解能力弱。\n确定使用这个密码吗？", parent=self):
                return False
            self.result = first
            return True

    class TextEntryDialog(simpledialog.Dialog):
        """多行文本输入框, result 返回输入的文本。"""

        def __init__(self, master, title: str):
            self.result = None
            super().__init__(master, title=title)

        def body(self, master):
            self.text = tk.Text(master, width=56, height=10, wrap="char",
                                font=("Consolas", 11))
            self.text.pack(padx=8, pady=(8, 0))
            self.text.focus_set()
            return self.text

        def validate(self):
            content = self.text.get("1.0", "end-1c")
            if not content.strip():
                messagebox.showerror("错误", "内容不能为空", parent=self)
                return False
            self.result = content
            return True

    class RdpDialog(simpledialog.Dialog):
        """远程桌面连接: 已保存连接列表(双击直连/选中预填) + 手动输入 + 记住连接。"""

        def __init__(self, master, profiles, last=None):
            self.profiles = profiles  # list[dict]; 删除操作直接反映到该列表
            self.last = last          # 上次连接的 (ip, username)
            self.result = None        # (ip, username, password, remember)
            super().__init__(master, title="远程桌面连接")

        def body(self, master):
            ttk.Label(master, text="已保存连接（双击直接连接）").grid(
                row=0, column=0, columnspan=2, sticky="w", padx=6, pady=(4, 0))
            self.listbox = tk.Listbox(master, height=4, width=34, exportselection=False)
            self.listbox.grid(row=1, column=0, sticky="w", padx=6, pady=2)
            tk.Button(master, text="删除所选", command=self._delete_selected).grid(
                row=1, column=1, sticky="nw", padx=2)
            self.entries = []
            for i, (name, masked) in enumerate((("服务器地址", False),
                                                 ("用户名 (可选)", False),
                                                 ("密码", True)), start=2):
                tk.Label(master, text=name).grid(row=i, column=0, sticky="e", padx=6, pady=4)
                e = tk.Entry(master, show="●" if masked else "", width=32)
                e.grid(row=i, column=1, padx=6, pady=4)
                self.entries.append(e)
            self.remember = tk.BooleanVar(value=True)
            tk.Checkbutton(master, text="记住这个连接（加密保存到保险箱）",
                           variable=self.remember).grid(
                row=5, column=0, columnspan=2, sticky="w", padx=6, pady=2)
            self.listbox.bind("<<ListboxSelect>>", self._on_select_profile)
            self.listbox.bind("<Double-Button-1>", lambda _e: self.ok())
            self._refresh_list()
            if self.last:
                for i, p in enumerate(self.profiles):
                    if (p.get("ip"), p.get("username")) == self.last:
                        self.listbox.selection_set(i)
                        self._on_select_profile()
                        break
            self.entries[0].focus_set()
            return self.entries[0]

        def _refresh_list(self):
            self.listbox.delete(0, "end")
            for p in self.profiles:
                self.listbox.insert("end", "%s · %s" % (p.get("ip", ""), p.get("username", "")))

        def _on_select_profile(self, _event=None):
            sel = self.listbox.curselection()
            if not sel:
                return
            p = self.profiles[sel[0]]
            for idx, key in enumerate(("ip", "username", "password")):
                self.entries[idx].delete(0, "end")
                self.entries[idx].insert(0, p.get(key, ""))

        def _delete_selected(self):
            sel = self.listbox.curselection()
            if sel:
                del self.profiles[sel[0]]
                self._refresh_list()

        def validate(self):
            ip = self.entries[0].get().strip()
            pw = self.entries[2].get()
            if not ip:
                messagebox.showerror("错误", "请填写服务器地址", parent=self)
                return False
            if not pw:
                messagebox.showerror("错误", "请填写密码", parent=self)
                return False
            self.result = (ip, self.entries[1].get().strip(), pw, self.remember.get())
            return True

    class ChangePwDialog(simpledialog.Dialog):
        """改密码对话框; 会话已缓存当前密码时只问新密码。result = (旧密码, 新密码)"""

        def __init__(self, master, ask_old: bool, current_pw: str = None):
            self.ask_old = ask_old
            self.current_pw = current_pw
            self.result = None
            super().__init__(master, title="更改加密密码")

        def body(self, master):
            rows = ([("当前密码",)] if self.ask_old else []) + [("新密码",), ("确认新密码",)]
            self.entries = []
            for i, (name,) in enumerate(rows):
                tk.Label(master, text=name).grid(row=i, column=0, sticky="e", padx=6, pady=4)
                e = tk.Entry(master, show="●", width=30)
                e.grid(row=i, column=1, padx=6, pady=4)
                self.entries.append(e)
            self.entries[0].focus_set()
            return self.entries[0]

        def validate(self):
            vals = [e.get() for e in self.entries]
            old_pw = vals[0] if self.ask_old else self.current_pw
            new_pw, new_pw2 = (vals[-2], vals[-1])
            if self.ask_old and not old_pw:
                messagebox.showerror("错误", "请输入当前密码", parent=self)
                return False
            if not new_pw:
                messagebox.showerror("错误", "请输入新密码", parent=self)
                return False
            if new_pw != new_pw2:
                messagebox.showerror("错误", "两次输入的新密码不一致", parent=self)
                return False
            if old_pw and new_pw == old_pw:
                messagebox.showerror("错误", "新密码与当前密码相同", parent=self)
                return False
            if len(new_pw) < 8 and not messagebox.askyesno(
                    "弱密码警告", "新密码少于 8 位, 抗暴力破解能力弱。\n确定使用这个密码吗？", parent=self):
                return False
            self.result = (old_pw, new_pw)
            return True

    class App(tk.Tk):
        def __init__(self):
            super().__init__()
            self.title("加密保险箱")
            self.geometry("760x540")
            self.minsize(640, 400)

            # 工具栏: 全局/创建类操作 (对象操作在列表右键菜单)
            bar = ttk.Frame(self, padding=(10, 10, 10, 4))
            bar.pack(fill="x")
            for text, cmd in (("加密文件…", self.on_encrypt),
                              ("加密文本…", self.on_encrypt_text),
                              ("加密→Base64…", self.on_encrypt_to_b64),
                              ("Base64→解密…", self.on_decrypt_b64),
                              ("改密码…", self.on_change_pw),
                              ("远程桌面…", self.on_rdp)):
                ttk.Button(bar, text=text, width=12, command=cmd).pack(side="left", padx=(0, 8))

            self.session_pw = None
            self._clip_secret = None  # 本工具放入剪贴板的明文(上锁/退出时清除)
            self._clip_clear_job = None  # 剪贴板延时自动清除的 after 任务句柄

            main = ttk.Frame(self, padding=(10, 0, 10, 4))
            main.pack(fill="both", expand=True)

            # 左栏: 密文列表
            list_col = ttk.Frame(main)
            list_col.pack(side="left", fill="y", padx=(0, 8))
            ttk.Label(list_col, text="密文列表（双击查看 · 右键管理）").pack(anchor="w", pady=(0, 2))
            list_row = ttk.Frame(list_col)
            list_row.pack(fill="both", expand=True)
            self.file_list = tk.Listbox(list_row, width=24, exportselection=False)
            fl_scroll = ttk.Scrollbar(list_row, orient="vertical", command=self.file_list.yview)
            self.file_list.configure(yscrollcommand=fl_scroll.set)
            self.file_list.pack(side="left", fill="both", expand=True)
            fl_scroll.pack(side="left", fill="y")
            self.file_list.bind("<Double-Button-1>", self._on_list_double_click)
            self.file_list.bind("<Button-3>", self._on_list_right_click)

            # 右栏: 内容显示区
            text_col = ttk.Frame(main)
            text_col.pack(side="left", fill="both", expand=True)
            self.text = tk.Text(text_col, wrap="none", state="disabled",
                                font=("Consolas", 11), relief="sunken", borderwidth=1)
            yscroll = ttk.Scrollbar(text_col, orient="vertical", command=self.text.yview)
            xscroll = ttk.Scrollbar(self, orient="horizontal", command=self.text.xview)
            self.text.configure(yscrollcommand=yscroll.set, xscrollcommand=xscroll.set)
            self.text.grid(row=0, column=0, sticky="nsew")
            yscroll.grid(row=0, column=1, sticky="ns")
            text_col.rowconfigure(0, weight=1)
            text_col.columnconfigure(0, weight=1)
            xscroll.pack(fill="x")

            status_row = ttk.Frame(self)
            status_row.pack(fill="x", side="bottom")
            self.pw_state = ttk.Label(status_row, text="", relief="sunken",
                                      anchor="e", padding=(6, 2))
            self.pw_state.pack(side="right")
            self.status = ttk.Label(status_row, text="就绪", relief="sunken",
                                    anchor="w", padding=(6, 2))
            self.status.pack(side="left", fill="x")
            self.protocol("WM_DELETE_WINDOW", self.on_close)

            # 窗口激活时刷新列表(目录可能被资源管理器增删过)
            self.bind("<FocusIn>", lambda _e: self.refresh_file_list())
            self.bind("<Activate>", lambda _e: self.refresh_file_list())
            self.refresh_file_list()

            # 拖拽文件入窗口自动加密 (force_unicode=True 保证中文路径无损)。
            # 回调运行在窗口过程内, Tk 主循环处于特殊解释器状态, 绝不能在
            # 其中调用任何 Tk/Tcl (实测 self.after 即触发致命 GIL 错误闪退) ——
            # 只入队, 由 150ms 定时器在正常事件上下文取走执行。
            if _hook_dropfiles is not None:
                drop_queue = []

                def _on_files_drop(files):
                    for p in files:
                        if isinstance(p, str) and os.path.isfile(p):
                            drop_queue.append(p)

                _hook_dropfiles(self, func=_on_files_drop, force_unicode=True)

                def _poll_drops():
                    if drop_queue:
                        if self.unlocked:
                            paths = drop_queue[:]
                            del drop_queue[:]
                            self.encrypt_paths(paths)
                        else:
                            del drop_queue[:]  # 上锁状态忽略拖入
                    self.after(150, _poll_drops)

                self.after(150, _poll_drops)

            self.unlocked = False
            self._startup_gate()
            if not self.unlocked:
                return
            self._last_activity = time.time()
            # bind_all 覆盖所有子控件; 鼠标滚轮是独立事件类型
            for seq in ("<Any-KeyPress>", "<Any-ButtonPress>", "<MouseWheel>"):
                self.bind_all(seq, self._touch_activity, add="+")
            self.after(LOCK_POLL_MS, self._auto_lock_check)

        def _touch_activity(self, _event=None):
            self._last_activity = time.time()

        def _auto_lock_check(self):
            if self.unlocked and time.time() - self._last_activity > LOCK_IDLE_SECONDS:
                self._lock_now()
            self.after(LOCK_POLL_MS, self._auto_lock_check)

        def _lock_now(self):
            """闲置自动上锁: 清会话密码与明文显示, 销毁所有弹窗, 重新走解锁。"""
            self.unlocked = False
            self._set_session_pw(None)
            self.show_text("")
            self._clear_clipboard_if_secret()
            for w in self.winfo_children():  # 关掉可能残留输入的对话框
                if isinstance(w, tk.Toplevel):
                    w.destroy()
            self._startup_gate()
            self._last_activity = time.time()
            if not self.unlocked:  # 解锁框点了取消 → 退出程序
                self.destroy()

        def _set_secret_clipboard(self, text):
            """明文入剪贴板(带排除历史/云同步标记), 失败时回落 Tk 方式;
            同时武装 60 秒自动清除。"""
            if not clipboard_set_secret(text):
                self.clipboard_clear()
                self.clipboard_append(text)
                self.update()
            self._clip_secret = text
            self._arm_clip_auto_clear()

        def _arm_clip_auto_clear(self):
            """明文进剪贴板后延时自动清除(期间用户复制过别的内容则不动)。"""
            if self._clip_clear_job is not None:
                self.after_cancel(self._clip_clear_job)
            self._clip_clear_job = self.after(
                CLIP_AUTO_CLEAR_MS, self._on_clip_auto_clear)

        def _on_clip_auto_clear(self):
            self._clip_clear_job = None
            self._clear_clipboard_if_secret()

        def _clear_clipboard_if_secret(self):
            """上锁/退出时清掉由本工具放入剪贴板的明文。

            用户此后复制过别的内容(剪贴板已非我们的文本)则不动, 避免误清。"""
            secret, self._clip_secret = self._clip_secret, None
            if secret is None:
                return
            try:
                if self.clipboard_get() == secret:
                    self.clipboard_clear()
                    self.clipboard_append("")
            except Exception:
                pass  # 剪贴板已非文本(如图片): 里面早已不是我们的明文

        def _gate_path(self):
            return os.path.join(vault_dir(), ".gatekey")

        def _startup_gate(self):
            """开窗解锁: 输对主密码才能进入; 首次运行则设置并写入验证文件。

            取消解锁 = 直接退出程序。"""
            self.withdraw()
            gate_path = self._gate_path()
            blob = None
            if os.path.isfile(gate_path):
                try:
                    with open(gate_path, "rb") as f:
                        blob = f.read()
                except OSError:
                    blob = None
            if blob is None:
                existing = list_vault_files()
                if existing:
                    pw = self.ask_password("设置开锁密码（建议与你现有密文的主密码一致）")
                    if pw:
                        matched = False
                        for name in existing:
                            try:
                                decrypt_file(os.path.join(vault_dir(), name), pw)
                                matched = True
                                break
                            except (CryptoError, OSError):
                                continue
                        if (not matched) and pw and not messagebox.askyesno(
                                "提示",
                                "这个密码打不开现有密文（可能记错了，或部分文件另有密码）。\n"
                                "仍用它作为开锁密码吗？", parent=self):
                            pw = None
                else:
                    pw = self.ask_password("设置主密码", confirm=True)
                if not pw:
                    return
                try:
                    _write_atomic(gate_path, make_gate_blob(pw))
                except OSError:
                    pass  # 验证文件写失败不阻塞本次使用, 下次启动再要求设置
            else:
                pw = None
                while not pw:
                    entered = self.ask_password("输入主密码解锁加密保险箱")
                    if not entered:
                        return
                    if check_gate_blob(blob, entered):
                        pw = entered
                    else:
                        messagebox.showerror("解锁失败", "主密码错误，请重试", parent=self)
            self._set_session_pw(pw)
            self.unlocked = True
            self.deiconify()

        def encrypt_paths(self, raw_paths):
            """拖拽落入的文件批量加密到「加密文件」目录 (自动复用会话主密码)。"""
            paths = [p for p in raw_paths if os.path.isfile(p)]
            if not paths:
                if raw_paths:
                    self.set_status("拖入的不是文件（暂不支持文件夹），未处理")
                return
            src_list = [p for p in paths if not p.lower().endswith(".enc")]
            skipped = len(paths) - len(src_list)
            if not src_list:
                self.set_status("拖入的已是密文文件，无需加密")
                return
            password = self.get_password("设置加密密码", confirm=True)
            if not password:
                self.set_status("已取消")
                return
            ok_list, fail_list = [], []
            for src in src_list:
                dst = os.path.join(vault_dir(), os.path.basename(src) + ".enc")
                if os.path.exists(dst) and not messagebox.askyesno(
                        "覆盖确认", f"「{os.path.basename(dst)}」已存在，覆盖吗？", parent=self):
                    continue
                try:
                    encrypt_file(src, password, dst=dst)
                    ok_list.append(src)
                except OSError as exc:
                    fail_list.append(f"{os.path.basename(src)}：{exc}")
            self.refresh_file_list()
            if not ok_list:
                self.set_status("未加密任何文件")
                return
            if len(ok_list) == 1:
                src = ok_list[0]
                dst = os.path.join(vault_dir(), os.path.basename(src) + ".enc")
                if messagebox.askyesno(
                        "删除明文原件？",
                        f"加密完成，密文已存入：\n{dst}\n\n是否删除明文原件"
                        f"「{os.path.basename(src)}」？\n"
                        "（会尝试覆写后删除；SSD、快照或备份中仍可能留有副本）", parent=self):
                    try:
                        overwrite_delete(src)
                        self.set_status(f"已加密并删除原件：{dst}")
                    except OSError as exc:
                        messagebox.showerror("删除失败",
                                             f"密文已生成，但原件删除失败：\n{exc}", parent=self)
                        self.set_status(f"已加密（原件删除失败）：{dst}")
                else:
                    self.set_status(f"已加密：{dst}")
                return
            msg = (f"已加密 {len(ok_list)} 个文件到「加密文件」目录。\n\n"
                   + "\n".join("· " + os.path.basename(s) for s in ok_list))
            if fail_list:
                msg += "\n\n失败：\n" + "\n".join(fail_list)
            if skipped:
                msg += f"\n\n跳过 {skipped} 个已是密文的文件"
            if messagebox.askyesno(
                    "加密完成",
                    msg + "\n\n是否删除这些明文原件？（会尝试覆写后删除）",
                    parent=self):
                deleted = 0
                for src in ok_list:
                    try:
                        overwrite_delete(src)
                        deleted += 1
                    except OSError:
                        pass
                self.set_status(f"已加密 {len(ok_list)} 个文件，删除原件 {deleted}/{len(ok_list)}")
            else:
                self.set_status(f"已加密 {len(ok_list)} 个文件（原件未删除）")

        def set_status(self, msg: str):
            self.status.configure(text=msg)
            self.update_idletasks()

        def show_text(self, content: str):
            self.text.configure(state="normal")
            self.text.delete("1.0", "end")
            self.text.insert("1.0", content)
            self.text.configure(state="disabled")

        def ask_password(self, title: str, confirm=False):
            dlg = PasswordDialog(self, title, confirm=confirm)
            return dlg.result

        def _set_session_pw(self, pw):
            self.session_pw = pw
            self.pw_state.configure(text="🔑 主密码已缓存（关窗即忘）" if pw else "")

        def get_password(self, title, confirm=False):
            """带会话缓存: 本次开窗输过一次后, 加密/解密直接复用不再询问。"""
            if self.session_pw:
                return self.session_pw
            dlg = PasswordDialog(self, title, confirm=confirm)
            if dlg.result:
                self._set_session_pw(dlg.result)
            return dlg.result

        def refresh_file_list(self):
            self.file_list.delete(0, "end")
            for n in list_vault_files():  # 列表内均为 .enc, 显示时去掉后缀
                self.file_list.insert("end", n[:-4])

        def selected_vault_file(self):
            for i in self.file_list.curselection():
                path = os.path.join(vault_dir(), self.file_list.get(i) + ".enc")
                if os.path.isfile(path):
                    return path
            return None

        def _on_list_double_click(self, _event=None):
            path = self.selected_vault_file()
            if path:
                self._view_file(path)

        def _on_list_right_click(self, event):
            """右键菜单 = 纯对象操作; 创建/导入类在顶部工具栏。"""
            if self.file_list.size() == 0:
                return
            index = self.file_list.nearest(event.y)
            self.file_list.selection_clear(0, "end")
            self.file_list.selection_set(index)
            self.file_list.activate(index)
            path = self.selected_vault_file()
            if not path:
                return
            menu = tk.Menu(self, tearoff=0)
            menu.add_command(label="查看 / 解密（同双击）",
                             command=lambda: self._view_file(path))
            menu.add_command(label="还原文件…", command=self.on_restore)
            menu.add_command(label="复制到…", command=lambda: self._copy_enc_to(path))
            menu.add_command(label="重命名…", command=lambda: self._rename_enc(path))
            menu.add_separator()
            menu.add_command(label="打开所在文件夹", command=lambda: self._reveal_enc(path))
            menu.add_command(label="删除", command=lambda: self._delete_enc(path))
            try:
                menu.tk_popup(event.x_root, event.y_root)
            finally:
                menu.grab_release()

        def _copy_enc_to(self, path):
            dst_dir = filedialog.askdirectory(parent=self, title="复制密文文件到…")
            if not dst_dir:
                return
            base = os.path.basename(path)
            stem = base[:-4]
            dst = os.path.join(dst_dir, base)
            i = 1
            while os.path.exists(dst):  # 同名自动加 (n) 后缀
                dst = os.path.join(dst_dir, "%s (%d).enc" % (stem, i))
                i += 1
            try:
                shutil.copy2(path, dst)
            except OSError as exc:
                messagebox.showerror("复制失败", str(exc), parent=self)
                self.set_status("复制失败")
                return
            self.set_status(f"已复制到：{dst}")

        def _rename_enc(self, path):
            old = os.path.basename(path)[:-4]
            new = simpledialog.askstring("重命名", "新名称（无需 .enc 后缀）：",
                                         initialvalue=old, parent=self)
            if new is None:
                return
            new = new.strip()
            if not new or new == old:
                return
            if set('\\/:*?"<>|') & set(new):
                messagebox.showerror("重命名",
                                     '名称不能包含：\\ / : * ? " < > |', parent=self)
                return
            dst = os.path.join(os.path.dirname(path), new + ".enc")
            if os.path.exists(dst):
                messagebox.showerror("重命名", f"「{new}」已存在", parent=self)
                return
            try:
                os.rename(path, dst)
            except OSError as exc:
                messagebox.showerror("重命名", str(exc), parent=self)
                return
            self.refresh_file_list()
            self.set_status(f"已重命名为：{new}")

        def _delete_enc(self, path):
            name = os.path.basename(path)[:-4]
            if not messagebox.askyesno(
                    "删除密文",
                    f"确定删除「{name}」？\n\n密文删除后，里面的内容将永远无法找回"
                    "（即使记得密码）。", parent=self):
                return
            try:
                os.remove(path)
            except OSError as exc:
                messagebox.showerror("删除失败", str(exc), parent=self)
                return
            self.refresh_file_list()
            self.set_status(f"已删除：{name}")

        def _reveal_enc(self, path):
            subprocess.Popen(["explorer", "/select,", path])

        def _decrypt_interactive(self, read_blob, err_title):
            """read_blob(password)->bytes。会话密码打不开时清缓存重问一次;
            返回数据, 失败/取消返回 None(提示已由本方法给出)。"""
            retried = False
            while True:
                password = self.get_password("输入密码")
                if not password:
                    self.set_status("已取消")
                    return None
                try:
                    return read_blob(password)
                except CryptoError:
                    if self.session_pw and not retried:
                        retried = True
                        self._set_session_pw(None)
                        continue
                    messagebox.showerror(err_title, "密码错误或文件已损坏", parent=self)
                    self.set_status(err_title)
                    return None
                except OSError as exc:
                    messagebox.showerror(err_title, str(exc), parent=self)
                    self.set_status(err_title)
                    return None

        def _view_file(self, src):
            self.set_status("正在解密…")
            data = self._decrypt_interactive(lambda pw: decrypt_file(src, pw), "打开失败")
            if data is None:
                return
            text = decode_text(data)
            self.show_text(text)
            self._set_secret_clipboard(text)
            self.set_status(f"已解密并复制到剪贴板：{os.path.basename(src)}"
                            f"（{len(data)} 字节，内容仅在内存与剪贴板）")

        def on_encrypt(self):
            src = filedialog.askopenfilename(parent=self, title="选择要加密的文件")
            if not src:
                return
            password = self.get_password("设置加密密码", confirm=True)
            if not password:
                return
            dst = os.path.join(vault_dir(), os.path.basename(src) + ".enc")
            if os.path.exists(dst) and not messagebox.askyesno(
                    "覆盖确认", f"「{os.path.basename(dst)}」已存在，覆盖吗？", parent=self):
                return
            self.set_status("正在加密…")
            try:
                encrypt_file(src, password, dst=dst)
            except OSError as exc:
                messagebox.showerror("加密失败", str(exc), parent=self)
                self.set_status("加密失败")
                return
            self.refresh_file_list()
            name = os.path.basename(dst)
            if messagebox.askyesno(
                    "删除明文原件？",
                    f"加密完成，密文已存入：\n{dst}\n\n是否删除明文原件"
                    f"「{os.path.basename(src)}」？\n"
                    "（会尝试覆写后删除；SSD、快照或备份中仍可能留有副本）", parent=self):
                try:
                    overwrite_delete(src)
                    self.set_status(f"已加密并删除原件：{dst}")
                except OSError as exc:
                    messagebox.showerror("删除失败",
                                         f"密文已生成，但原件删除失败：\n{exc}", parent=self)
                    self.set_status(f"已加密（原件删除失败）：{dst}")
            else:
                self.set_status(f"已加密：{dst}（明文原件仍在，建议确认后手动删除）")

        def on_encrypt_text(self):
            dlg = TextEntryDialog(self, "输入要加密的文本（如一条密码 / IP 列表）")
            content = dlg.result
            if content is None:
                return
            password = self.get_password("设置加密密码", confirm=True)
            if not password:
                return
            dst = filedialog.asksaveasfilename(
                parent=self, title="保存密文文件", initialdir=vault_dir(),
                initialfile="文本密码.enc",
                defaultextension=".enc",
                filetypes=[("加密文件", "*.enc")], confirmoverwrite=True)
            if not dst:
                self.set_status("已取消")
                return
            self.set_status("正在加密…")
            try:
                _write_atomic(dst, encrypt_bytes(content.encode("utf-8"), password))
            except OSError as exc:
                messagebox.showerror("加密失败", str(exc), parent=self)
                self.set_status("加密失败")
                return
            self.refresh_file_list()
            self.set_status(f"已加密：{os.path.basename(dst)}（文本未落盘为明文）")
            messagebox.showinfo(
                "完成", f"密文已保存到：\n{dst}\n\n之后用「查看密文…」打开即可，"
                        "文件名本身不会加密，起名时避免写敏感信息。", parent=self)

        def on_encrypt_to_b64(self):
            dlg = TextEntryDialog(self, "输入要加密的文本（生成可粘贴的密文字符串）")
            content = dlg.result
            if content is None:
                return
            password = self.get_password("设置加密密码", confirm=True)
            if not password:
                return
            self.set_status("正在加密…")
            code = blob_to_paste(encrypt_bytes(content.encode("utf-8"), password))
            self.show_text(code)
            if not clipboard_set_secret(code):  # 密文也排除出剪贴板历史
                self.clipboard_clear()
                self.clipboard_append(code)
                self.update()  # 立即渲染, 确保窗口关闭后剪贴板仍可用
            self.set_status(f"密文已生成并复制到剪贴板（{len(code)} 字符），可直接粘贴发送")
            messagebox.showinfo(
                "完成", "密文已复制到剪贴板，并显示在窗口中。\n\n"
                        "把这段字符串连同密码发给对方，对方用本工具"
                        "「Base64→解密…」即可还原。", parent=self)

        def on_decrypt_b64(self):
            dlg = TextEntryDialog(self, "粘贴 Base64 密文字符串")
            code = dlg.result
            if code is None:
                return
            self.set_status("正在解密…")
            try:
                blob = paste_to_blob(code)
            except ValueError:
                messagebox.showerror("解密失败", "这不是有效的 Base64 密文", parent=self)
                self.set_status("解密失败")
                return
            data = self._decrypt_interactive(lambda pw: decrypt_bytes(blob, pw), "解密失败")
            if data is None:
                return
            text = decode_text(data)
            self.show_text(text)
            self._set_secret_clipboard(text)
            self.set_status(f"已解密并复制到剪贴板（{len(data)} 字节），可直接粘贴使用")

        def on_view(self):
            src = self.selected_vault_file() or filedialog.askopenfilename(
                parent=self, title="选择密文文件", initialdir=vault_dir(),
                filetypes=[("加密文件", "*.enc"), ("所有文件", "*.*")])
            if not src:
                return
            self._view_file(src)

        def on_restore(self):
            src = self.selected_vault_file() or filedialog.askopenfilename(
                parent=self, title="选择密文文件", initialdir=vault_dir(),
                filetypes=[("加密文件", "*.enc"), ("所有文件", "*.*")])
            if not src:
                return
            self.set_status("正在解密…")
            data = self._decrypt_interactive(lambda pw: decrypt_file(src, pw), "还原失败")
            if data is None:
                return
            default_name = os.path.basename(src)
            if default_name.lower().endswith(".enc"):
                default_name = default_name[:-4]
            dst = filedialog.asksaveasfilename(
                parent=self, title="保存还原的文件", initialfile=default_name,
                initialdir=os.path.join(os.path.expanduser("~"), "Desktop"),
                confirmoverwrite=True)
            if not dst:
                self.set_status("已取消")
                return
            try:
                with open(dst, "wb") as f:
                    f.write(data)
            except OSError as exc:
                messagebox.showerror("保存失败", str(exc), parent=self)
                self.set_status("保存失败")
                return
            self.set_status(f"已还原：{dst}（注意：明文已落盘，用完记得删除）")
            messagebox.showinfo("还原完成",
                                f"已保存到：{dst}\n\n注意：这是明文文件，使用完毕请删除"
                                "或重新加密。", parent=self)

        def on_change_pw(self):
            if getattr(self, "_pw_busy", False):
                return
            files = list_vault_files()
            if not files:
                messagebox.showinfo("更改密码", "「加密文件」目录下没有密文文件。", parent=self)
                return
            dlg = ChangePwDialog(self, ask_old=not self.session_pw,
                                 current_pw=self.session_pw)
            if not dlg.result:
                return
            old_pw, new_pw = dlg.result
            if not messagebox.askyesno(
                    "确认更改密码",
                    f"将把「加密文件」目录下 {len(files)} 个密文全部换用新密码。\n"
                    "用当前密码打不开的文件会保持原样（单独设过密码的）。\n\n"
                    "确定继续？", parent=self):
                return
            self._pw_busy = True
            self.set_status("正在更改密码…")

            def st(msg):
                self.after(0, lambda m=msg: self.set_status(m))

            def worker():
                ok_list, skip_list = [], []
                # 动手前整体备份: 中途崩溃(断电/强杀)可凭备份用旧密码恢复。
                # 目录名以 . 开头, 不会出现在密文列表里; 正常完成即删除。
                backup_dir = os.path.join(vault_dir(), ".pwchange_backup")
                try:
                    os.makedirs(backup_dir, exist_ok=True)
                    for name in files:
                        dst = os.path.join(backup_dir, name)
                        if not os.path.exists(dst):
                            shutil.copy2(os.path.join(vault_dir(), name), dst)
                except OSError:
                    pass  # 备份失败不阻塞换密码, 仅失去崩溃恢复能力
                for i, name in enumerate(files, 1):
                    st(f"正在更改密码…（{i}/{len(files)}）")
                    try:
                        reencrypt_file(os.path.join(vault_dir(), name), old_pw, new_pw)
                        ok_list.append(name)
                    except (CryptoError, OSError):
                        skip_list.append(name)

                def done():
                    self._pw_busy = False
                    shutil.rmtree(backup_dir, ignore_errors=True)  # 完成后清掉备份
                    if ok_list:
                        if self.unlocked:  # 运行期间可能已自动上锁
                            self._set_session_pw(new_pw)
                        try:
                            _write_atomic(self._gate_path(), make_gate_blob(new_pw))
                        except OSError:
                            pass
                        try:  # 远程桌面连接记录同步换密码
                            kept, kept_ok = load_profiles(old_pw)
                            if kept_ok and kept:
                                save_profiles(kept, new_pw)
                        except OSError:
                            pass
                    msg = f"已更换 {len(ok_list)} 个密文的密码。"
                    if skip_list:
                        msg += (f"\n\n以下 {len(skip_list)} 个文件用当前密码打不开"
                                "（密码不同或已损坏），未改动：\n" + "\n".join(skip_list))
                    messagebox.showinfo("更改密码", msg, parent=self)
                    self.set_status(f"密码更改完成：{len(ok_list)} 成功 / "
                                    f"{len(skip_list)} 跳过"
                                    + ("（主密码缓存已更新）" if ok_list else ""))

                self.after(0, done)

            threading.Thread(target=worker, daemon=True).start()

        def on_rdp(self):
            if getattr(self, "_rdp_busy", False):
                return
            profiles, profiles_ok = (load_profiles(self.session_pw)
                                     if self.session_pw else ([], True))
            dlg = RdpDialog(self, profiles, last=getattr(self, "_rdp_last", None))
            if self.session_pw and profiles_ok:
                try:  # 对话框里可能删除过连接, 取消也保留删除结果
                    save_profiles(profiles, self.session_pw)
                except OSError:
                    pass
            if not dlg.result:
                return
            ip, username, password, remember = dlg.result
            if self.session_pw and remember:
                if not profiles_ok and not messagebox.askyesno(
                        "连接记录",
                        "已保存的连接记录用当前主密码打不开（可能在别的密码时期保存）。\n"
                        "保存本次连接会覆盖并丢失那些旧记录。仍要保存吗？", parent=self):
                    self.set_status("已连接（连接记录未保存，旧记录原样保留）")
                else:
                    profiles = [p for p in profiles
                                if (p.get("ip"), p.get("username")) != (ip, username)]
                    profiles.append({"ip": ip, "username": username, "password": password})
                    try:
                        save_profiles(profiles, self.session_pw)
                    except OSError:
                        pass
            self._rdp_last = (ip, username)

            def st(msg):  # worker 线程只经 after 回主线程刷状态
                self.after(0, lambda m=msg: self.set_status(m))

            self.set_status("正在启动远程桌面…")
            self._rdp_busy = True  # 防止并发连接撞注入通道

            def _run_rdp():
                try:
                    rdp_connect(ip, username, password, st)
                finally:
                    self.after(0, lambda: setattr(self, "_rdp_busy", False))

            threading.Thread(target=_run_rdp, daemon=True).start()

        def on_close(self):
            self._set_session_pw(None)  # 会话密码随窗口销毁
            self._clear_clipboard_if_secret()  # 剪贴板里的明文一并清掉
            self.text.configure(state="normal")
            self.text.delete("1.0", "end")  # 清空显示区, 不留明文
            self.destroy()

    app = App()
    if not app.unlocked:  # 取消解锁 → 直接退出
        app.destroy()
        return
    app.mainloop()


if __name__ == "__main__":
    if "--cred-inject" in sys.argv:  # 提权助手模式: 注入后即退出, 不开 GUI
        sys.exit(run_cred_inject_task())
    launch_gui()
