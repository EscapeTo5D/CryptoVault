//! 普通模式 ENC5。每个对象单独派生密钥，记录格式与普通文件名无关。
//! 认证完整头部，按长度读到 FINAL 后再确认 EOF，不能用 EOF 代替 FINAL。
use super::{derive_key, CryptoError, Kind, MAGIC, SALT_SIZE};
use libsodium_rs::{crypto_secretstream::xchacha20poly1305 as ss, SodiumError};
use std::fs::File;
use std::io::{self, Cursor, Read, Seek, Write};
use std::path::Path;
use zeroize::Zeroizing;

pub const STREAM_MAGIC: &[u8; 4] = b"ENC5";
const REVISION: u8 = 1;
const CHUNK: usize = 1 << 20;
const SALT: usize = 6; // magic, revision, kind
const STREAM: usize = SALT + SALT_SIZE;
const LENGTH: usize = STREAM + ss::HEADERBYTES;
pub(crate) const HEADER: usize = LENGTH + 8;
type Header = [u8; HEADER];
type Result<T> = std::result::Result<T, CryptoError>;

fn key(password: &str, header: &Header) -> Result<ss::Key> {
    let raw = derive_key(password, &header[SALT..STREAM])?;
    ss::Key::from_bytes(&raw).map_err(|_| CryptoError::Backend("密钥长度异常"))
}

fn tag(last: bool) -> u8 {
    if last {
        ss::TAG_FINAL
    } else {
        ss::TAG_MESSAGE
    }
}

fn stored_len(len: u64) -> Result<u64> {
    let blocks = len.div_ceil(CHUNK as u64).max(1);
    let extra = blocks * ss::ABYTES as u64 + HEADER as u64;
    len.checked_add(extra).ok_or(CryptoError::Corrupt)
}

fn plain_len(header: &Header) -> u64 {
    u64::from_le_bytes(header[LENGTH..].try_into().expect("固定的 8 字节长度"))
}

// 解锁保护与解密共用同一格式、用途和长度检查，不处理未知修订版。
pub(crate) fn matches_header(header: &Header, size: u64, kind: Kind) -> bool {
    header.starts_with(STREAM_MAGIC)
        && header[4] == REVISION
        && header[5] == kind as u8
        && stored_len(plain_len(header)).ok() == Some(size)
}

fn seal(
    src: &mut impl Read,
    len: u64,
    password: &str,
    kind: Kind,
    out: &mut impl Write,
) -> Result<(Header, ss::Key)> {
    stored_len(len)?;
    let mut header = [0u8; HEADER];
    header[..4].copy_from_slice(STREAM_MAGIC);
    header[4] = REVISION;
    header[5] = kind as u8;
    getrandom::getrandom(&mut header[SALT..STREAM])
        .map_err(|_| CryptoError::Backend("系统随机源不可用"))?;
    let key = key(password, &header)?;
    let (mut state, stream_header) = ss::PushState::init_push(&key)
        .map_err(|_| CryptoError::Backend("无法初始化 SecretStream"))?;
    header[STREAM..LENGTH].copy_from_slice(&stream_header);
    header[LENGTH..].copy_from_slice(&len.to_le_bytes());
    out.write_all(&header)?;
    let mut remaining = len;
    let mut buffer = Zeroizing::new(vec![0u8; len.min(CHUNK as u64) as usize]);
    loop {
        let count = remaining.min(CHUNK as u64) as usize;
        remaining -= count as u64;
        src.read_exact(&mut buffer[..count])?;
        let sealed = state
            .push(&buffer[..count], Some(&header), tag(remaining == 0))
            .map_err(|_| CryptoError::Backend("SecretStream 加密失败"))?;
        out.write_all(&sealed)?;
        if remaining == 0 {
            break;
        }
    }
    if src.read(&mut [0])? != 0 {
        return Err(CryptoError::Invalid("加密期间文件长度发生变化"));
    }
    Ok((header, key))
}

pub fn encrypt_kind(data: &[u8], password: &str, kind: Kind) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    seal(&mut &data[..], data.len() as u64, password, kind, &mut out)?;
    Ok(out)
}

struct Reader<R> {
    src: R,
    header: Header,
    state: ss::PullState,
    remaining: u64,
    plain: Zeroizing<Vec<u8>>,
    pos: usize,
}

impl<R: Read> Reader<R> {
    fn open(
        mut src: R,
        size: u64,
        kind: Kind,
        get_key: impl FnOnce(&Header) -> Result<ss::Key>,
    ) -> Result<Self> {
        if size < HEADER as u64 {
            return Err(CryptoError::Corrupt);
        }
        let mut header = [0; HEADER];
        src.read_exact(&mut header)?;
        if !matches_header(&header, size, kind) {
            return Err(CryptoError::Corrupt);
        }
        let remaining = plain_len(&header);
        if kind == Kind::Gate && remaining != crate::vault::GATE_MARKER.len() as u64 {
            return Err(CryptoError::Corrupt);
        }
        let stream_header = header[STREAM..LENGTH].try_into().unwrap();
        let state = ss::PullState::init_pull(stream_header, &get_key(&header)?)
            .map_err(|_| CryptoError::Backend("无法初始化 SecretStream"))?;
        let mut reader = Self {
            src,
            header,
            state,
            remaining,
            plain: Zeroizing::new(Vec::new()),
            pos: 0,
        };
        // 打开时即验证首块，独立密码文件能在出现保存对话框之前重试。
        reader.next_record(true)?;
        Ok(reader)
    }

    fn next_record(&mut self, first: bool) -> Result<()> {
        let n = self.remaining.min(CHUNK as u64) as usize;
        let last = self.remaining == n as u64;
        let mut sealed = vec![0; n + ss::ABYTES];
        self.src.read_exact(&mut sealed)?;
        let (data, actual) = self
            .state
            .pull(&sealed, Some(&self.header))
            .map_err(|e| match e {
                SodiumError::OperationError(_) if first => CryptoError::Authentication,
                SodiumError::OperationError(_) => CryptoError::Corrupt,
                _ => CryptoError::Backend("SecretStream 读取失败"),
            })?;
        let plain = Zeroizing::new(data);
        if actual != tag(last) || plain.len() != n || (last && self.src.read(&mut [0])? != 0) {
            return Err(CryptoError::Corrupt);
        }
        self.plain = plain;
        self.pos = 0;
        self.remaining -= n as u64;
        Ok(())
    }
}

impl<R: Read> Read for Reader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.pos == self.plain.len() {
            if self.remaining == 0 {
                return Ok(0);
            }
            self.next_record(false).map_err(io::Error::other)?;
        }
        let n = out.len().min(self.plain.len() - self.pos);
        out[..n].copy_from_slice(&self.plain[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

pub(super) fn decrypt(blob: &[u8], password: &str, kind: Kind) -> Result<Vec<u8>> {
    let mut reader = Reader::open(blob, blob.len() as u64, kind, |h| key(password, h))?;
    let mut plain = Zeroizing::new(Vec::with_capacity(
        reader.plain.len() + reader.remaining as usize,
    ));
    reader.read_to_end(&mut plain)?;
    Ok(std::mem::take(&mut *plain))
}

enum Input {
    Legacy(Cursor<Zeroizing<Vec<u8>>>),
    Stream(Reader<File>),
}

pub struct OpenedFile {
    input: Input,
    len: u64,
}

impl OpenedFile {
    pub fn len(&self) -> u64 {
        self.len
    }
}

impl Read for OpenedFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match &mut self.input {
            Input::Legacy(data) => data.read(buf),
            Input::Stream(reader) => reader.read(buf),
        }
    }
}

fn open_path(path: &Path, password: &str, kind: Kind) -> Result<OpenedFile> {
    let mut file = File::open(path)?;
    let size = file.metadata()?.len();
    let mut magic = [0; 4];
    if size < 4 {
        return Err(CryptoError::Invalid("密文不完整"));
    }
    file.read_exact(&mut magic)?;
    file.rewind()?;
    if &magic == STREAM_MAGIC {
        let reader = Reader::open(file, size, kind, |h| key(password, h))?;
        let len = reader.plain.len() as u64 + reader.remaining;
        Ok(OpenedFile {
            input: Input::Stream(reader),
            len,
        })
    } else if &magic == MAGIC {
        let mut blob = Vec::new();
        file.read_to_end(&mut blob)?;
        let data = Zeroizing::new(super::decrypt_kind(&blob, password, kind)?);
        Ok(OpenedFile {
            len: data.len() as u64,
            input: Input::Legacy(Cursor::new(data)),
        })
    } else {
        Err(CryptoError::Invalid("不是普通模式生成的密文文件"))
    }
}

pub fn open_file(path: &Path, password: &str) -> Result<OpenedFile> {
    open_path(path, password, Kind::File)
}

pub fn open_matching_file(
    path: &Path,
    password: &str,
) -> std::result::Result<Option<OpenedFile>, String> {
    match open_file(path, password) {
        Ok(file) => Ok(Some(file)),
        Err(CryptoError::Authentication | CryptoError::Invalid(_)) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub fn verify_matching(path: &Path, password: &str, kind: Kind) -> Result<bool> {
    let mut input = match open_path(path, password, kind) {
        Ok(input) => input,
        Err(CryptoError::Authentication | CryptoError::Invalid(_) | CryptoError::Corrupt) => {
            return Ok(false)
        }
        Err(e) => return Err(e),
    };
    drain(&mut input, &mut io::sink())?;
    Ok(true)
}

// 用可擦除的缓冲完成文件复制和读回验证。所有记录及结束标记都必须通过认证。
fn drain(src: &mut impl Read, out: &mut impl Write) -> io::Result<()> {
    let mut buf = Zeroizing::new(vec![0u8; 64 << 10]);
    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        out.write_all(&buf[..n])?;
    }
}

pub fn seal_file_to(
    input: &mut impl Read,
    len: u64,
    password: &str,
    out: &mut File,
) -> std::result::Result<(), String> {
    let (header, key) = seal(input, len, password, Kind::File, out)?;
    out.sync_all().map_err(|e| e.to_string())?;
    let size = out.metadata().map_err(|e| e.to_string())?.len();
    out.rewind().map_err(|e| e.to_string())?;
    let mut check = Reader::open(out, size, Kind::File, |stored| {
        if stored != &header {
            return Err(CryptoError::Corrupt);
        }
        Ok(key)
    })?;
    drain(&mut check, &mut io::sink()).map_err(|e| e.to_string())
}

pub fn encrypt_file(src: &Path, dst: &Path, password: &str) -> std::result::Result<(), String> {
    let mut input = File::open(src).map_err(|e| e.to_string())?;
    let len = input.metadata().map_err(|e| e.to_string())?.len();
    super::atomic(dst, true, |out| {
        seal_file_to(&mut input, len, password, out)
    })
}

pub fn restore_file(mut file: OpenedFile, dst: &Path) -> std::result::Result<(), String> {
    super::atomic(dst, true, |out| {
        drain(&mut file, out).map_err(|e| e.to_string())
    })
}

/// 发布包自检。使用临时口令和全新的盐，只在内存中运行。
pub fn check_standard_backend() -> Result<()> {
    let sample = b"CryptoVault ENC5 self-test";
    let password = "synthetic-only";
    let blob = encrypt_kind(sample, password, Kind::Paste)?;
    if !blob.starts_with(STREAM_MAGIC) || decrypt(&blob, password, Kind::Paste)? != sample {
        return Err(CryptoError::Corrupt);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn rejects_malformed_headers_and_cross_stream_splicing() {
        let pw = "ENC5 test";
        let source = vec![0x6d; 2 * CHUNK + 9];
        let mut blob = encrypt_kind(&source, pw, Kind::File).unwrap();
        let decrypt_file = |b: &[u8]| decrypt(b, pw, Kind::File);
        assert_eq!(stored_len(source.len() as u64).unwrap(), blob.len() as u64);
        assert!(stored_len(u64::MAX).is_err());
        for p in [4, 5, SALT, STREAM, LENGTH, HEADER - 1] {
            blob[p] ^= 1;
            assert!(decrypt_file(&blob).is_err());
            blob[p] ^= 1;
        }
        assert!(decrypt_file(&blob[..blob.len() - 1]).is_err());
        blob.push(0);
        assert!(decrypt_file(&blob).is_err());
        blob.pop();
        let record = CHUNK + ss::ABYTES;
        let (first, rest) = blob[HEADER..].split_at_mut(record);
        first.swap_with_slice(&mut rest[..record]);
        assert!(decrypt_file(&blob).is_err());
        let other = encrypt_kind(&source, pw, Kind::File).unwrap();
        blob[..HEADER + record].copy_from_slice(&other[..HEADER + record]);
        assert!(decrypt_file(&blob).is_err());
    }

    #[test]
    fn file_writes_are_verified_and_never_publish_partial_streams() {
        let dir = tempfile::tempdir().unwrap();
        let dst = dir.path().join("sample.enc");
        let pw = "temporary";
        fs::write(&dst, b"unchanged").unwrap();
        for len in [0, 2] {
            let result =
                super::super::atomic(&dst, true, |out| seal_file_to(&mut &b"a"[..], len, pw, out));
            assert!(result.is_err());
            assert_eq!(fs::read(&dst).unwrap(), b"unchanged");
        }
        let src = dir.path().join("empty");
        fs::write(&src, []).unwrap();
        encrypt_file(&src, &dst, pw).unwrap();
        assert_eq!(fs::metadata(&dst).unwrap().len(), 71);
        let plain = dir.path().join("restored");
        restore_file(open_file(&dst, pw).unwrap(), &plain).unwrap();
        assert_eq!(fs::metadata(plain).unwrap().len(), 0);
    }

    #[test]
    #[ignore = "使用约 3 GiB 临时磁盘空间，完整导入、验证、还原普通模式的 1 GiB 合成文件"]
    fn standard_one_gib_file_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("input");
        let enc = dir.path().join("sample.enc");
        let dst = dir.path().join("output");
        let len = 1u64 << 30;
        let mut input = File::create_new(&src).unwrap();
        io::copy(&mut io::repeat(0x6d).take(len), &mut input).unwrap();
        drop(input);
        encrypt_file(&src, &enc, "synthetic").unwrap();
        assert_eq!(fs::metadata(&enc).unwrap().len(), stored_len(len).unwrap());
        let opened = open_file(&enc, "synthetic").unwrap();
        assert_eq!(opened.len(), len);
        restore_file(opened, &dst).unwrap();
        let mut output = File::open(&dst).unwrap();
        assert_eq!(output.metadata().unwrap().len(), len);
        let mut buf = vec![0; CHUNK];
        for _ in 0..1024 {
            output.read_exact(&mut buf).unwrap();
            assert!(buf.iter().all(|&byte| byte == 0x6d));
        }
    }
}
