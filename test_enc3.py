"""验证旧 ENC3 解密及 ENC5 与 PyNaCl 的双向互通。运行 uv run --with pynacl python test_enc3.py。

只使用合成数据和临时目录，无需启动应用或打开保险箱。
"""
import base64
import json
import os
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from nacl.bindings import (
    crypto_secretstream_xchacha20poly1305_ABYTES as OVERHEAD,
    crypto_secretstream_xchacha20poly1305_TAG_FINAL as FINAL,
    crypto_secretstream_xchacha20poly1305_TAG_MESSAGE as MESSAGE,
    crypto_secretstream_xchacha20poly1305_TAG_PUSH as PUSH,
    crypto_secretstream_xchacha20poly1305_TAG_REKEY as REKEY,
    crypto_secretstream_xchacha20poly1305_init_pull as init_pull,
    crypto_secretstream_xchacha20poly1305_init_push as init_push,
    crypto_secretstream_xchacha20poly1305_pull as pull,
    crypto_secretstream_xchacha20poly1305_push as push,
    crypto_secretstream_xchacha20poly1305_state as StreamState,
)
from nacl.exceptions import CryptoError
from nacl.pwhash import argon2id
from nacl.secret import SecretBox

PASSWORD = "互通测试-only-3"
PASTE = "粘贴码.txt"
GATE_KIND, FILE_KIND, PASTE_KIND, PROFILES_KIND = 1, 2, 3, 4
CHUNK = 1024 * 1024
HEADER = struct.Struct("<4sBB16s24sQ")


def derive(password, salt):
    return argon2id.kdf(32, password.encode("utf-8"), salt,
                        opslimit=3, memlimit=256 * 1024 * 1024)


def legacy_blob(password, data):
    salt = os.urandom(16)
    box = SecretBox(derive(password, salt))
    return b"ENC3" + salt + bytes(box.encrypt(data))


def records(data):
    for pos in range(0, max(1, len(data)), CHUNK):
        yield data[pos:pos + CHUNK], FINAL if pos + CHUNK >= len(data) else MESSAGE


def stream_blob(password, kind, data, first_tag=None):
    salt = os.urandom(16)
    state = StreamState()
    prefix = init_push(state, derive(password, salt))
    header = HEADER.pack(b"ENC5", 1, kind, salt, prefix, len(data))
    result = bytearray(header)
    for index, (plain, tag) in enumerate(records(data)):
        if index == 0 and first_tag is not None:
            tag = first_tag
        result.extend(push(state, plain, ad=header, tag=tag))
    return bytes(result)


class Enc3Interop(unittest.TestCase):
    def check_stream(self, blob, password, kind, data):
        header = blob[:HEADER.size]
        magic, version, actual, salt, prefix, length = HEADER.unpack(header)
        self.assertEqual((magic, version, actual, length), (b"ENC5", 1, kind, len(data)))
        state = StreamState()
        init_pull(state, prefix, derive(password, salt))
        pos = HEADER.size
        for expected, expected_tag in records(data):
            end = pos + len(expected) + OVERHEAD
            plain, tag = pull(state, blob[pos:end], ad=header)
            self.assertEqual(tag, expected_tag)
            self.assertTrue(plain == expected, "SecretStream 还原内容不符")
            pos = end
        self.assertEqual(pos, len(blob))

    def test_exchange(self):
        profiles = [{"ip": "192.0.2.1", "username": "测试", "password": "example-only"}]
        block = bytes(range(256)) * (CHUNK // 256)
        samples = {
            "普通.bin.enc": (PASSWORD, FILE_KIND, bytes(range(256)) * 256),
            "空文件.enc": (PASSWORD, FILE_KIND, b""),
            "整块.enc": (PASSWORD, FILE_KIND, block),
            "跨块.enc": (PASSWORD, FILE_KIND, block + block[::-1] + b"tail"),
            "独立.enc": ("独立测试-only-3", FILE_KIND, b"independent"),
            PASTE: (PASSWORD, PASTE_KIND, "跨语言文本\n😊".encode()),
            ".gatekey": (PASSWORD, GATE_KIND, b"CryptoVault-Gate-v1"),
            ".rdp_profiles": (PASSWORD, PROFILES_KIND, json.dumps(
                profiles, ensure_ascii=False, separators=(",", ":")).encode()),
        }
        # Windows 的 Rust temp_dir() 优先使用 TMP。
        root = os.getenv("TMP") if os.name == "nt" else None
        with tempfile.TemporaryDirectory(prefix="cv-enc3-", dir=root) as tmp:
            directory = Path(tmp).resolve()
            for name, (password, kind, data) in samples.items():
                for filename, blob in [
                    ("legacy-" + name, legacy_blob(password, data)),
                    (name, stream_blob(password, kind, data)),
                ]:
                    with (directory / filename).open("xb") as out:
                        out.write(base64.encodebytes(blob) if name == PASTE else blob)

            # 认证正确但标签违反 ENC5 格式，读取时必须拒绝。
            for case, data, tag in [
                ("early-final", block + b"x", FINAL),
                ("missing-final", b"", MESSAGE),
                ("push", block + b"x", PUSH),
                ("rekey", block + b"x", REKEY),
            ]:
                with (directory / f"invalid-{case}").open("xb") as out:
                    out.write(stream_blob(PASSWORD, FILE_KIND, data, first_tag=tag))

            subprocess.run(
                ["cargo", "test", "--release", "--locked", "--bin", "cryptovault",
                 "crypto::interop::exchange_with_pynacl", "--", "--exact", "--ignored"],
                cwd=Path(__file__).resolve().parent / "rust-app",
                env=dict(os.environ, CRYPTOVAULT_ENC3_TEST_DIR=str(directory)),
                check=True,
            )

            for name, (password, kind, data) in samples.items():
                with self.subTest(name=name):
                    blob = (directory / "rust" / name).read_bytes()
                    if name == PASTE:
                        code = blob
                        blob = base64.urlsafe_b64decode(code + b"=" * (-len(code) % 4))
                        self.assertEqual(base64.urlsafe_b64encode(blob).rstrip(b"="), code)
                    self.check_stream(blob, password, kind, data)
                    if password != PASSWORD:
                        with self.assertRaises(CryptoError):
                            self.check_stream(blob, PASSWORD, kind, data)


if __name__ == "__main__":
    unittest.main()
