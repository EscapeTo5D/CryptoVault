# -*- coding: utf-8 -*-
"""独立验证 ENC4 文件容器与 PyNaCl 双向互通。运行 uv run --with pynacl python test_enc4.py。

修订版 1 使用固定测试密钥，修订版 2、3、4 共用临时密钥文件，分别用 1 GiB Argon2id 派生密钥。
所有样本均为合成数据，无需保险箱或硬件设备。
"""
import hashlib
import os
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from nacl.bindings import (
    crypto_aead_xchacha20poly1305_ietf_decrypt as decrypt,
    crypto_aead_xchacha20poly1305_ietf_encrypt as encrypt,
    crypto_secretstream_xchacha20poly1305_ABYTES as STREAM_OVERHEAD,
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
from nacl.pwhash import argon2id

CHUNK = 1024 * 1024
V1_KEY = bytes([7]) * 32
V1_PROFILE = b"ENC4" + bytes([1, 1, 0]) + bytes([7]) * 32
# 39 字节派生参数、文件类型、流 nonce、原文长度。
HEADER = struct.Struct("<39sB19sQ")
STREAM_HEADER = struct.Struct("<39sB24sQ")


def derive_profile(revision, secret):
    salt = os.urandom(32)
    profile = b"ENC4" + bytes([revision, 1, 0]) + salt
    password = f"临时互通测试-only-ENC4-v{revision}".encode("utf-8")
    if revision == 2:
        message = b"CryptoVault ENC4 password\0" + profile + password
        password_input = hashlib.blake2b(message, key=secret, digest_size=32).digest()
    elif revision in (3, 4):
        password_input = hashlib.sha256(hashlib.sha256(password).digest() + secret).digest()
    else:
        raise ValueError("未知的 ENC4 密钥派生版本")
    key = argon2id.kdf(32, password_input, salt[:16], opslimit=3, memlimit=1024**3)
    return profile, key


def records(prefix, name, data):
    """STREAM BE32 使用大端计数器和一字节结束标记，空文件也有结束记录。"""
    yield prefix + struct.pack(">IB", 0, False), name.encode("utf-8").ljust(1024, b"\0")
    for index, pos in enumerate(range(0, max(1, len(data)), CHUNK), start=1):
        last = pos + CHUNK >= len(data)
        yield prefix + struct.pack(">IB", index, last), data[pos:pos + CHUNK]


def stream_records(name, data):
    yield MESSAGE, name.encode("utf-8").ljust(1024, b"\0")
    for pos in range(0, max(1, len(data)), CHUNK):
        yield (FINAL if pos + CHUNK >= len(data) else MESSAGE), data[pos:pos + CHUNK]


def write_stream(out, profile, key, name, data, override=None):
    state = StreamState()
    header = STREAM_HEADER.pack(profile, 2, init_push(state, key), len(data))
    out.write(header)
    for index, (tag, plain) in enumerate(stream_records(name, data)):
        if override is not None and index == override[0]:
            tag = override[1]
        out.write(push(state, plain, ad=header, tag=tag))


class Enc4Interop(unittest.TestCase):
    def test_files(self):
        length = 2 * CHUNK + 13
        binary = (bytes(range(251)) * (length // 251 + 1))[:length]
        root = os.getenv("TMP") if os.name == "nt" else None
        with tempfile.TemporaryDirectory(prefix="cv-enc4-", dir=root) as tmp:
            directory = Path(tmp).resolve()
            secret = os.urandom(32)
            with (directory / "sample.cvkey").open("xb") as out:
                out.write(b"CVKEY4\r\n" + secret)
            stream_profile, stream_key = derive_profile(4, secret)
            samples = {
                "空文件.txt": (b"", V1_PROFILE, V1_KEY),
                "多分块.bin": (binary, V1_PROFILE, V1_KEY),
                "新版.txt": ("跨语言文本\n😊".encode(), *derive_profile(2, secret)),
                "第三版.txt": ("第三版互通\n🔑".encode(), *derive_profile(3, secret)),
                "第四版空.txt": (b"", stream_profile, stream_key),
                "第四版整块.bin": (binary[:CHUNK], stream_profile, stream_key),
                "第四版跨块.bin": (binary, stream_profile, stream_key),
            }
            for name, (data, profile, key) in samples.items():
                with (directory / f"python-{name}").open("xb") as out:
                    if profile[4] == 4:
                        write_stream(out, profile, key, name, data)
                        continue
                    prefix = os.urandom(19)
                    header = HEADER.pack(profile, 2, prefix, len(data))
                    out.write(header)
                    for nonce, plain in records(prefix, name, data):
                        out.write(encrypt(plain, header, nonce, key))

            # 由库合法认证但违反 ENC4 的标签规则，单靠验证 MAC 无法拒绝这些样本。
            for case, data, override in [
                ("metadata-final", b"x", (0, FINAL)),
                ("early-final", binary[:CHUNK + 1], (1, FINAL)),
                ("missing-final", b"", (1, MESSAGE)),
                ("push", b"x", (0, PUSH)),
                ("rekey", b"x", (0, REKEY)),
            ]:
                with (directory / f"invalid-{case}").open("xb") as out:
                    write_stream(out, stream_profile, stream_key, "test.bin", data, override)

            subprocess.run(
                ["cargo", "test", "--release", "--locked", "--bin", "cryptovault",
                 "enhanced::interop::exchange_with_pynacl", "--", "--exact", "--ignored"],
                cwd=Path(__file__).resolve().parent / "rust-app",
                env=dict(os.environ, CRYPTOVAULT_ENC4_TEST_DIR=str(directory)),
                check=True,
            )

            for name, (data, profile, key) in samples.items():
                with self.subTest(name=name), (directory / f"rust-{name}").open("rb") as src:
                    layout = STREAM_HEADER if profile[4] == 4 else HEADER
                    header = src.read(layout.size)
                    actual, kind, prefix, length = layout.unpack(header)
                    self.assertEqual(actual, profile)
                    self.assertEqual(kind, 2)
                    self.assertEqual(length, len(data))
                    if profile[4] == 4:
                        state = StreamState()
                        init_pull(state, prefix, key)
                        for expected_tag, plain in stream_records(name, data):
                            sealed = src.read(len(plain) + STREAM_OVERHEAD)
                            message, tag = pull(state, sealed, ad=header)
                            self.assertEqual(tag, expected_tag)
                            self.assertTrue(message == plain, "SecretStream 原文不符")
                    else:
                        for nonce, plain in records(prefix, name, data):
                            sealed = src.read(len(plain) + 16)
                            self.assertTrue(decrypt(sealed, header, nonce, key) == plain, "原文不符")
                    self.assertEqual(src.read(1), b"")


if __name__ == "__main__":
    unittest.main()
