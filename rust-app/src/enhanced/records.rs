//! 每个对象独立初始化。首条记录是文件名，正文至少有一条，空文件也须认证结束。
use super::{
    aead, io_error, random, validate_name, Key, Kind, Profile, Result, AUTH, CHUNK, INVALID, META,
    PREFIX, SECRETSTREAM,
};
use libsodium_rs::{crypto_secretstream::xchacha20poly1305 as ss, SodiumError};
use std::io::{Read, Write};
use zeroize::{Zeroize, Zeroizing};

const OFFSET: usize = PREFIX + 1;
const LEGACY_NONCE: usize = aead::NPUBBYTES - 5;
const STREAM_INIT: &str = "无法初始化 SecretStream";

/// (完整认证头长度，每条记录附加字节数)。版本来自已校验的 Profile。
pub(super) fn layout(profile: Profile) -> (usize, usize) {
    if profile.0[4] == SECRETSTREAM {
        (OFFSET + ss::HEADERBYTES + 8, ss::ABYTES)
    } else {
        (OFFSET + LEGACY_NONCE + 8, aead::ABYTES)
    }
}

enum Codec<'a, S> {
    Be32(&'a aead::Key),
    Stream(S),
}

// 类型区分读、写状态。SecretStream 的 push/pull 必须按顺序处理同一对象。
pub(super) struct Object<'a, S> {
    header: Vec<u8>,
    codec: Codec<'a, S>,
    pub(super) len: u64,
}

fn stream_key(key: &Key) -> Result<ss::Key> {
    ss::Key::from_bytes(key.cipher.as_bytes()).map_err(|_| STREAM_INIT.into())
}

fn tag(last: bool) -> u8 {
    if last {
        ss::TAG_FINAL
    } else {
        ss::TAG_MESSAGE
    }
}

// v1–v3 专用。v4 的 nonce 和密钥轮换完全由 libsodium 管理。
fn be32_nonce(header: &[u8], index: u32, last: bool) -> aead::Nonce {
    let mut nonce = [0; aead::NPUBBYTES];
    nonce[..LEGACY_NONCE].copy_from_slice(&header[OFFSET..OFFSET + LEGACY_NONCE]);
    nonce[LEGACY_NONCE..LEGACY_NONCE + 4].copy_from_slice(&index.to_be_bytes());
    nonce[LEGACY_NONCE + 4] = u8::from(last);
    aead::Nonce::from_bytes(nonce)
}

fn check_len(len: u64) -> Result<()> {
    if len > u64::from(u32::MAX - 1) * CHUNK as u64 {
        return Err(INVALID.into());
    }
    Ok(())
}

impl<'a> Object<'a, ss::PushState> {
    pub(super) fn start(
        key: &'a Key,
        kind: Kind,
        name: &str,
        len: u64,
        out: &mut impl Write,
    ) -> Result<Self> {
        check_len(len)?;
        if kind == Kind::File {
            validate_name(name)?;
        } else if !name.is_empty() {
            return Err(INVALID.into());
        }
        let mut header = Vec::with_capacity(layout(key.profile).0);
        header.extend_from_slice(&key.profile.0);
        header.push(kind as u8);
        let codec = if key.profile.0[4] == SECRETSTREAM {
            let (state, stream_header) =
                ss::PushState::init_push(&stream_key(key)?).map_err(|_| STREAM_INIT)?;
            header.extend_from_slice(&stream_header);
            Codec::Stream(state)
        } else {
            header.extend_from_slice(&random::<LEGACY_NONCE>()?);
            Codec::Be32(&key.cipher)
        };
        header.extend_from_slice(&len.to_le_bytes());
        out.write_all(&header).map_err(io_error)?;
        let mut obj = Self { header, codec, len };
        let mut meta = Zeroizing::new([0u8; META]);
        meta[..name.len()].copy_from_slice(name.as_bytes());
        obj.write(0, false, &*meta, out)?;
        Ok(obj)
    }

    pub(super) fn write(
        &mut self,
        i: u32,
        last: bool,
        data: &[u8],
        out: &mut impl Write,
    ) -> Result<()> {
        let sealed = match &mut self.codec {
            Codec::Be32(key) => aead::encrypt(
                data,
                Some(&self.header),
                &be32_nonce(&self.header, i, last),
                key,
            ),
            Codec::Stream(state) => state.push(data, Some(&self.header), tag(last)),
        }
        .map_err(|_| "加密失败")?;
        out.write_all(&sealed).map_err(io_error)
    }

    pub(super) fn encrypt(mut self, src: &mut impl Read, out: &mut impl Write) -> Result<()> {
        chunks(self.len, 0, src, |i, last, data| {
            self.write(i, last, data, out)
        })
    }
}

impl<'a> Object<'a, ss::PullState> {
    pub(super) fn read(key: &'a Key, kind: Kind, src: &mut impl Read) -> Result<(Self, String)> {
        let (size, overhead) = layout(key.profile);
        let mut header = vec![0; size];
        src.read_exact(&mut header).map_err(io_error)?;
        if Profile::parse(&header)? != key.profile || header[PREFIX] != kind as u8 {
            return Err(INVALID.into());
        }
        let len = u64::from_le_bytes(header[size - 8..].try_into().map_err(|_| INVALID)?);
        check_len(len)?;
        let codec = if key.profile.0[4] == SECRETSTREAM {
            let stream_header = header[OFFSET..size - 8].try_into().map_err(|_| INVALID)?;
            Codec::Stream(
                ss::PullState::init_pull(stream_header, &stream_key(key)?)
                    .map_err(|_| STREAM_INIT)?,
            )
        } else {
            Codec::Be32(&key.cipher)
        };
        let mut obj = Self { header, codec, len };
        let mut sealed = vec![0; META + overhead];
        src.read_exact(&mut sealed).map_err(io_error)?;
        let meta = obj.open_record(0, false, &sealed)?;
        let name = std::str::from_utf8(&meta)
            .map_err(|_| INVALID)?
            .trim_end_matches('\0')
            .to_owned();
        if kind == Kind::File {
            validate_name(&name)?;
        } else if !name.is_empty() {
            return Err(INVALID.into());
        }
        Ok((obj, name))
    }

    pub(super) fn open_record(
        &mut self,
        i: u32,
        last: bool,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let error = |err| match err {
            SodiumError::OperationError(_) => AUTH,
            _ => INVALID,
        };
        match &mut self.codec {
            Codec::Be32(key) => aead::decrypt(
                sealed,
                Some(&self.header),
                &be32_nonce(&self.header, i, last),
                key,
            )
            .map(Zeroizing::new)
            .map_err(|e| error(e).into()),
            Codec::Stream(state) => {
                let (plain, actual) = state.pull(sealed, Some(&self.header)).map_err(error)?;
                let plain = Zeroizing::new(plain);
                // 只有最后一个正文块使用 FINAL，拒绝提前结束、缺失结束及 PUSH、REKEY。
                if actual != tag(last) {
                    return Err(INVALID.into());
                }
                Ok(plain)
            }
        }
    }

    pub(super) fn read_chunks(
        mut self,
        src: &mut impl Read,
        mut consume: impl FnMut(u32, bool, &[u8]) -> Result<()>,
    ) -> Result<()> {
        let overhead = match self.codec {
            Codec::Be32(_) => aead::ABYTES,
            Codec::Stream(_) => ss::ABYTES,
        };
        chunks(self.len, overhead, src, |i, last, buf| {
            let plain = self.open_record(i, last, buf)?;
            consume(i, last, &plain)
        })
    }

    pub(super) fn decrypt(self, src: &mut impl Read, out: &mut impl Write) -> Result<()> {
        self.read_chunks(src, |_, _, plain| out.write_all(plain).map_err(io_error))
    }
}

// 长度取自已认证头或本地明文文件。不能靠 EOF 推断末块，否则无法检测截断。
pub(super) fn chunks(
    mut remaining: u64,
    overhead: usize,
    src: &mut impl Read,
    mut consume: impl FnMut(u32, bool, &[u8]) -> Result<()>,
) -> Result<()> {
    let mut buffer = Zeroizing::new(Vec::with_capacity(
        remaining.min(CHUNK as u64) as usize + overhead,
    ));
    let mut i = 1;
    loop {
        let n = remaining.min(CHUNK as u64) as usize;
        remaining -= n as u64;
        buffer.resize(n + overhead, 0);
        src.read_exact(&mut buffer).map_err(io_error)?;
        consume(i, remaining == 0, &buffer)?;
        buffer.zeroize();
        if remaining == 0 {
            break;
        }
        i += 1;
    }
    if src.read(&mut [0]).map_err(io_error)? != 0 {
        return Err("文件长度已改变或含多余数据".into());
    }
    Ok(())
}
