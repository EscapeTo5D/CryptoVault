# -*- coding: utf-8 -*-
"""CryptoVault 加密核心测试"""
import importlib.util
import os
import sys
import tempfile
from importlib.machinery import SourceFileLoader

from nacl.exceptions import CryptoError

HERE = os.path.dirname(os.path.abspath(__file__))
loader = SourceFileLoader("cryptovault", os.path.join(HERE, "CryptoVault.pyw"))
spec = importlib.util.spec_from_loader("cryptovault", loader)
cv = importlib.util.module_from_spec(spec)
loader.exec_module(cv)

passed = 0

def check(name, cond):
    global passed
    if not cond:
        print(f"FAIL: {name}")
        sys.exit(1)
    passed += 1
    print(f"PASS: {name}")

# 1. 中文敏感内容往返 (密码 + IP)
plaintext = "阿里云服务器\nIP: 10.23.45.67\nroot 密码: Kx9#mP2$wQ!z\n管理员 IP 列表:\n192.168.1.101 admin\n192.168.1.102 ops".encode("utf-8")
blob = cv.encrypt_bytes(plaintext, "正确密码Pass123")
check("文件头魔数", blob[:4] == b"ENC3")
check("解密还原一致", cv.decrypt_bytes(blob, "正确密码Pass123") == plaintext)

# 2. 错误密码被拒绝
try:
    cv.decrypt_bytes(blob, "错误密码Bad999")
    check("错误密码被拒绝", False)
except CryptoError:
    check("错误密码被拒绝", True)

# 3. 密文篡改被检测 (改末尾 MAC 和中间密文各一字节)
for pos, label in ((len(blob) - 1, "篡改MAC"), (len(blob) // 2, "篡改密文")):
    broken = bytearray(blob)
    broken[pos] ^= 0xFF
    try:
        cv.decrypt_bytes(bytes(broken), "正确密码Pass123")
        check(f"{label}被检测", False)
    except CryptoError:
        check(f"{label}被检测", True)

# 4. 截断文件被检测
try:
    cv.decrypt_bytes(blob[: len(blob) - 5], "正确密码Pass123")
    check("截断文件被检测", False)
except CryptoError:
    check("截断文件被检测", True)

# 5. 非ENC3文件被拒绝
try:
    cv.decrypt_bytes(b"garbage-file-not-encrypted-here-0000000000000", "正确密码Pass123")
    check("非密文文件被拒绝", False)
except CryptoError:
    check("非密文文件被拒绝", True)

# 6. 二进制数据往返
binary = os.urandom(65536)
check("二进制往返一致", cv.decrypt_bytes(cv.encrypt_bytes(binary, "bin密码8位"), "bin密码8位") == binary)

# 7. 中文文件名 + 文件级往返 + 覆写删除
with tempfile.TemporaryDirectory() as tmp:
    src = os.path.join(tmp, "服务器密码本.txt")
    with open(src, "wb") as f:
        f.write(plaintext)
    dst = cv.encrypt_file(src, "文件密码Abc456")
    check("生成 .enc 文件", os.path.exists(dst) and dst.endswith(".enc"))
    check("文件解密往返一致", cv.decrypt_file(dst, "文件密码Abc456") == plaintext)
    cv.overwrite_delete(src)
    check("覆写删除后文件消失", not os.path.exists(src))

# 8. 每次加密盐不同 (同明文同密码密文不同)
b1 = cv.encrypt_bytes(plaintext, "同一密码Xyz789")
b2 = cv.encrypt_bytes(plaintext, "同一密码Xyz789")
check("随机盐生效(密文不同)", b1 != b2)

# 9. 文本解码回退链
check("GBK 解码回退", cv.decode_text("密码:测试123".encode("gbk")) == "密码:测试123")
check("UTF-16 解码回退", cv.decode_text("密码:测试123".encode("utf-16")) == "密码:测试123")

# 10. Base64 粘贴码往返 (去掉填充 + 每40字符插入换行, 模拟聊天窗口粘贴)
code = cv.blob_to_paste(blob)
stripped = code.replace("=", "")
wrapped = "\n".join(stripped[i:i + 40] for i in range(0, len(stripped), 40))
check("Base64粘贴码往返(去填充+换行)", cv.decrypt_bytes(cv.paste_to_blob(wrapped), "正确密码Pass123") == plaintext)

# 11. 垃圾字符串被拒绝 (非ASCII→ValueError, 纯符号/过短→CryptoError)
for garbage in ("这不是密文!!", "!!!!!", "a"):
    try:
        cv.decrypt_bytes(cv.paste_to_blob(garbage), "正确密码Pass123")
        check(f"垃圾粘贴码被拒绝({garbage[:4]})", False)
    except (CryptoError, ValueError):
        check(f"垃圾粘贴码被拒绝({garbage[:4]})", True)

# 12. 密文列表: 排序 + 只列 .enc 文件 + 排除隐藏项/目录
with tempfile.TemporaryDirectory() as tmp:
    _fake = os.path.join(tmp, "加密文件")
    os.makedirs(_fake)
    for _name in ("b.txt.enc", "a.enc", "c.txt", ".hidden.enc"):
        open(os.path.join(_fake, _name), "wb").write(b"x")
    os.makedirs(os.path.join(_fake, "sub.enc"))  # 同名目录不应列出
    _orig = cv.vault_dir
    cv.vault_dir = lambda: _fake
    try:
        listed = cv.list_vault_files()
    finally:
        cv.vault_dir = _orig
    check("密文列表(排序+过滤) got=%s" % listed, listed == ["a.enc", "b.txt.enc"])

# 13. 密文换密码: 新密码可解、旧密码失效、旧密码错误时原文件不动
with tempfile.TemporaryDirectory() as tmp:
    p = os.path.join(tmp, "改密测试.enc")
    cv._write_atomic(p, cv.encrypt_bytes(plaintext, "旧密码Old123"))
    cv.reencrypt_file(p, "旧密码Old123", "新密码New123")
    check("换密码后新密码可解且内容一致", cv.decrypt_file(p, "新密码New123") == plaintext)
    try:
        cv.decrypt_file(p, "旧密码Old123")
        check("换密码后旧密码失效", False)
    except CryptoError:
        check("换密码后旧密码失效", True)
    before = open(p, "rb").read()
    try:
        cv.reencrypt_file(p, "错误旧密码X9", "其他密码Oth99")
        check("旧密码错误时原文件不动", False)
    except CryptoError:
        check("旧密码错误时原文件不动", open(p, "rb").read() == before)

# 14. 开锁验证文件: 正确密码通过 / 错误密码拒绝 / 篡改拒绝
g = cv.make_gate_blob("开锁密码Key1")
check("开锁验证: 正确密码通过", cv.check_gate_blob(g, "开锁密码Key1"))
check("开锁验证: 错误密码拒绝", not cv.check_gate_blob(g, "错误密码999"))
_bad = bytearray(g)
_bad[-1] ^= 0xFF
check("开锁验证: 篡改拒绝", not cv.check_gate_blob(bytes(_bad), "开锁密码Key1"))

# 15. 远程桌面连接记录: 加密存取往返 / 错密码返回空且标记不可覆盖写回
cv.save_profiles([{"ip": "1.2.3.4", "username": "u", "password": "p"}], "档案密码Pw1")
got, ok = cv.load_profiles("档案密码Pw1")
check("连接记录: 加密保存读取一致",
      ok and got == [{"ip": "1.2.3.4", "username": "u", "password": "p"}])
got2, ok2 = cv.load_profiles("错误密码xx")
check("连接记录: 错误密码返回空+ok=False(防覆盖清空)", not ok2 and got2 == [])
try:
    os.remove(os.path.join(cv.vault_dir(), ".rdp_profiles"))
except OSError:
    pass

# 16. 提权注入任务文件: 一次性随机密钥加密, 用 IP(公开信息)解不开
task_blob = cv.encrypt_bytes(b'{"password": "secret"}',
                             cv.base64.urlsafe_b64encode(cv.nacl_utils.random(32)).decode("ascii"))
try:
    cv.decrypt_bytes(task_blob, "1.2.3.4")  # IP 当口令必须失败
    check("注入任务文件: IP 解不开一次性密钥密文", False)
except CryptoError:
    check("注入任务文件: IP 解不开一次性密钥密文", True)

# 17. 环境变量整数解析容错 (缺失/为空/非数字回落默认)
os.environ["CVT_ENV_TEST"] = "abc"
check("_env_int: 非数字回落默认", cv._env_int("CVT_ENV_TEST", 600) == 600)
os.environ["CVT_ENV_TEST"] = "42"
check("_env_int: 正常解析", cv._env_int("CVT_ENV_TEST", 600) == 42)
del os.environ["CVT_ENV_TEST"]
check("_env_int: 缺失用默认", cv._env_int("CVT_ENV_TEST", 600) == 600)

# 18. 剪贴板明文写入 + 排除 Win+V 历史/云同步标记 (会短暂占用真实剪贴板, 结束时尽力恢复)
import ctypes as _ct


def _clip_state():
    u32, k32 = _ct.WinDLL("user32"), _ct.WinDLL("kernel32")
    k32.GlobalLock.restype = _ct.c_void_p
    k32.GlobalLock.argtypes = [_ct.c_void_p]
    k32.GlobalUnlock.argtypes = [_ct.c_void_p]
    k32.lstrlenW.argtypes = [_ct.c_void_p]
    k32.lstrlenW.restype = _ct.c_ssize_t
    u32.GetClipboardData.restype = _ct.c_void_p
    u32.GetClipboardData.argtypes = [_ct.c_uint]
    if not u32.OpenClipboard(None):
        return None, False
    try:
        text = None
        h = u32.GetClipboardData(13)  # CF_UNICODETEXT
        if h:
            mem = k32.GlobalLock(h)
            if mem:
                n = k32.lstrlenW(mem)
                text = _ct.string_at(mem, n * 2).decode("utf-16-le", "replace")
                k32.GlobalUnlock(h)
        fmt = u32.RegisterClipboardFormatW(cv._CLIP_EXCLUDE_FORMAT)
        excluded = bool(fmt) and bool(u32.IsClipboardFormatAvailable(fmt))
        return text, excluded
    finally:
        u32.CloseClipboard()


before_text = _clip_state()[0]
ok = cv.clipboard_set_secret("剪贴板排除测试Secret77")
text, excluded = _clip_state()
check("剪贴板: 明文写入成功", ok and text == "剪贴板排除测试Secret77")
check("剪贴板: 已标记排除历史/云同步", excluded)
cv.clipboard_set_secret(before_text or "")  # 尽力恢复原剪贴板内容

print(f"\n全部 {passed} 项测试通过")
