//! ENC4 只接受预定义的配置，派生后由记录认证整个头部。失败时不降级。
use super::{aead, Key, Profile, Result, COMPOSITE, INVALID, LEGACY, SECRETSTREAM, SODIUM};
use libsodium_rs::{crypto_generichash, crypto_pwhash::argon2id};
use zeroize::Zeroizing;

pub(super) fn derive(profile: Profile, password: &str, secret: &[u8]) -> Result<Key> {
    let expected = if profile.hardware() { 52 } else { 32 };
    if secret.len() != expected {
        return Err("增强模式的外部凭据不完整".into());
    }
    let (material, factor_id) = match profile.0[4] {
        LEGACY => legacy(profile, password, secret)?,
        SODIUM => {
            let input = keyed_hash(
                secret,
                b"CryptoVault ENC4 password\0",
                profile,
                password.as_bytes(),
            )?;
            sodium(profile, &input, secret)?
        }
        COMPOSITE | SECRETSTREAM => {
            let salt = profile.0[7..].try_into().map_err(|_| INVALID)?;
            let input = composite_input(password, secret, salt)?;
            sodium(profile, &*input, secret)?
        }
        _ => return Err(INVALID.into()),
    };
    let cipher = aead::Key::from_bytes(&material).map_err(|_| "密钥长度异常")?;
    Ok(Key {
        profile,
        factor_id,
        cipher,
    })
}

type Material = (Zeroizing<Vec<u8>>, [u8; 32]);

unsafe extern "C" {
    fn cv_kpxc_composite(
        password: *const u16,
        units: usize,
        secret: *const u8,
        secret_len: usize,
        salt: *const u8,
        output: *mut u8,
    ) -> i32;
}

// v3、v4 共用 KeePassXC 组合规则，硬件响应由原有 ykman 流程取得。
fn composite_input(password: &str, secret: &[u8], salt: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let mut utf16 = Zeroizing::new(Vec::with_capacity(password.len()));
    utf16.extend(password.encode_utf16());
    let mut output = Zeroizing::new([0; 32]);
    // SAFETY: 调用期间输入只借用，盐和输出均为 32 字节。原生层核对两个变长
    // 缓冲的长度，不保留指针，捕获 C++ 异常。仅成功时才使用写入的组合值。
    let status = unsafe {
        cv_kpxc_composite(
            utf16.as_ptr(),
            utf16.len(),
            secret.as_ptr(),
            secret.len(),
            salt.as_ptr(),
            output.as_mut_ptr(),
        )
    };
    if status != 1 {
        return Err("KeePassXC 无法组合密钥，请检查系统资源后重试".into());
    }
    Ok(output)
}

// v2 兼容和解锁保护专用。v3、v4 仅用它识别外部凭据，不参与加密密钥的派生。
fn keyed_hash(
    secret: &[u8],
    context: &[u8],
    profile: Profile,
    data: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let mut state =
        crypto_generichash::State::new(Some(secret), 32).map_err(|_| "无法初始化增强凭据计算")?;
    state.update(context);
    state.update(&profile.0);
    state.update(data);
    Ok(Zeroizing::new(state.finalize()))
}

fn sodium(profile: Profile, input: &[u8], secret: &[u8]) -> Result<Material> {
    // 使用前 16 字节作为 Argon2id 盐，32 字节全部用于硬件挑战和头部认证。
    let salt = &profile.0[7..7 + argon2id::SALTBYTES];
    let memory = usize::from(profile.gib()) * (1 << 30);
    let material = Zeroizing::new(
        argon2id::pwhash(aead::KEYBYTES, input, salt, 3, memory)
            .map_err(|_| "增强密钥派生失败，请检查可用内存后重试")?,
    );
    let factors = keyed_hash(secret, b"CryptoVault ENC4 factors\0", profile, &[])?;
    Ok((
        material,
        factors.as_slice().try_into().map_err(|_| INVALID)?,
    ))
}

// 修订版 1 的盐长度、secret 输入和并行度无法由 libsodium 的 pwhash 接口复现。
// 保留历史派生及 BLAKE2s 标识，保证原密文和已启用的解锁保护仍可使用。
fn legacy(profile: Profile, password: &str, secret: &[u8]) -> Result<Material> {
    use argon2::{Algorithm, Argon2, Block, Params, Version};
    use blake2::{Blake2s256, Digest};
    let salt = &profile.0[7..];
    let blocks = u32::from(profile.gib()) * 1024 * 1024;
    let params = Params::new(blocks, 3, 4, Some(32)).map_err(|e| e.to_string())?;
    let argon = Argon2::new_with_secret(secret, Algorithm::Argon2id, Version::V0x13, params)
        .map_err(|e| e.to_string())?;
    let mut memory = Zeroizing::new(Vec::<Block>::new());
    memory
        .try_reserve_exact(blocks as usize)
        .map_err(|_| "可用内存不足，请关闭其他应用后重试")?;
    memory.resize(blocks as usize, Block::default());
    let mut material = Zeroizing::new(vec![0; 32]);
    argon
        .hash_password_into_with_memory(password.as_bytes(), salt, &mut material, &mut memory)
        .map_err(|e| e.to_string())?;
    let factors = Blake2s256::new()
        .chain_update(salt)
        .chain_update(secret)
        .finalize();
    Ok((material, factors.into()))
}

/// 固定合成数据校验实际链接的 C++ 组合函数，不访问硬件或保险箱。
pub fn check_composite_backend() -> bool {
    let pw = "测试🔑-composite-key-01";
    let file_key: [u8; 32] = std::array::from_fn(|i| i as u8);
    let response: [u8; 20] = std::array::from_fn(|i| 0x80 + i as u8);
    // PyKeePass 4.2.0 compute_key_composite(pw, BytesIO(bytes(range(32)))).
    if !composite_input(pw, &file_key, &[1; 32]).is_ok_and(|actual| {
        *actual
            == [
                0x36, 0x64, 0xdf, 0x45, 0x39, 0x72, 0x99, 0x1a, 0x2b, 0x97, 0x90, 0x0a, 0x6a, 0x84,
                0x74, 0x7c, 0x81, 0x86, 0xa5, 0x0f, 0x1c, 0xb1, 0x97, 0xe7, 0x18, 0xec, 0xfc, 0x55,
                0x01, 0x88, 0x48, 0xee,
            ]
    }) {
        return false;
    }
    // 按 KeePassXC KDBX4 的挑战响应规则，用 Python hashlib 独立生成。
    let hardware = [file_key.as_slice(), response.as_slice()].concat();
    if !composite_input(pw, &hardware, &[1; 32]).is_ok_and(|actual| {
        *actual
            == [
                0xd4, 0xf3, 0xcf, 0xb7, 0xca, 0xc8, 0xa7, 0x39, 0x71, 0x95, 0xe9, 0x77, 0x16, 0x98,
                0xd6, 0xb6, 0xaf, 0x59, 0xfb, 0xbb, 0x59, 0x18, 0x4c, 0x24, 0x57, 0xc0, 0x20, 0xa6,
                0x5e, 0xcb, 0x72, 0xb0,
            ]
    }) {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpp_matches_previous_v3_for_unicode_and_binary_inputs() {
        use libsodium_rs::crypto_hash::sha256;
        libsodium_rs::ensure_init().unwrap();
        let salt = std::array::from_fn(|i| i as u8);
        let mut factors = [0u8; 52];
        for (i, b) in factors.iter_mut().enumerate() {
            *b = (i * 31) as u8;
        }
        for pw in [
            "",
            "ascii",
            "\u{feff}前导字符",
            "a\0b",
            "e\u{301}𐐷😀中文",
            "é",
        ] {
            for secret in [&factors[..32], &factors[..]] {
                // 旧版算法仅用作测试对照。发布程序没有 Rust 备用组合路径。
                let mut state = sha256::State::new();
                state.update(&sha256::hash(pw.as_bytes()));
                state.update(&secret[..32]);
                if secret.len() == 52 {
                    state.update(&sha256::hash(&secret[32..]));
                }
                assert_eq!(
                    *composite_input(pw, secret, &salt).unwrap(),
                    state.finalize()
                );
            }
        }
        assert!(composite_input("test", &factors[..31], &salt).is_err());
        assert!(composite_input("test", &factors[..51], &salt).is_err());
    }

    #[test]
    fn composite_matches_pykeepass_and_optional_response_vector() {
        assert!(check_composite_backend());
    }
}
