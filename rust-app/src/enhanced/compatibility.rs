//! 切换到 KeePassXC C++ 代码前由三个版本分别生成的验证文件和三类密文。
use super::*;
use crate::vault::{self, attempts, GATE_MARKER, PROFILES_FILE};
use std::fs;

// 不复用本项目的 nonce、分块和末块逻辑。让上游 STREAM 状态机解出
// 完整的文件名及正文，包括只有空末块和恰好到分块边界的情况。
#[test]
fn upstream_stream_be32_reads_enc4_records() {
    use chacha20poly1305::{
        aead::{stream::DecryptorBE32, Payload},
        XChaCha20Poly1305,
    };

    let mut key = test_key(7);
    let mut meta = [0u8; 1024];
    let name = "文件.bin";
    meta[..name.len()].copy_from_slice(name.as_bytes());
    const BLOCK: usize = 1 << 20;
    for revision in [1, 2, 3] {
        key.profile.0[4] = revision;
        for len in [0, BLOCK, BLOCK + 1] {
            let mut data = vec![0x37; len];
            if let Some(last) = data.last_mut() {
                *last = 0xfe;
            }
            let blob = seal(&key, Kind::File, name, &data).unwrap();
            let (aad, records) = blob.split_at(67);
            let prefix: [u8; 19] = aad[40..59].try_into().unwrap();
            let mut reader =
                DecryptorBE32::<XChaCha20Poly1305>::new(&[7u8; 32].into(), &prefix.into());
            let (msg, mut body) = records.split_at(1024 + 16);
            assert_eq!(reader.decrypt_next(Payload { msg, aad }).unwrap(), meta);
            let mut expected = data.as_slice();
            if len > BLOCK {
                let (msg, tail) = body.split_at(BLOCK + 16);
                let first = reader.decrypt_next(Payload { msg, aad }).unwrap();
                assert!(first == expected[..BLOCK]);
                body = tail;
                expected = &expected[BLOCK..];
            }
            let last = reader.decrypt_last(Payload { msg: body, aad }).unwrap();
            assert!(last == expected);
        }
    }
}

#[test]
fn external_factors_include_the_hardware_response() {
    libsodium_rs::ensure_init().unwrap();
    let profile = Profile::new(1, true).unwrap();
    let mut factors = [0x37; 52];
    assert!(kdf::derive(profile, "test", &factors[..32]).is_err());
    let first = kdf::derive(profile, "test", &factors).unwrap();
    // 模拟第二个设备返回不同的 20 字节响应，不调用真实设备。
    factors[51] ^= 1;
    let second = kdf::derive(profile, "test", &factors).unwrap();
    assert_ne!(first.factor_id, second.factor_id);
    let gate = seal(&first, Kind::Gate, "", GATE_MARKER).unwrap();
    assert!(!check_gate(&second, &gate, GATE_MARKER).unwrap());
}

#[test]
#[ignore = "完整处理 1 GiB 合成数据，内存只保留当前分块"]
fn one_gib_stream_roundtrip() {
    let key = test_key(12);
    let len = 1_u64 << 30;
    let mut header = Vec::new();
    let mut object = Object::start(&key, Kind::File, "sample.bin", len, &mut header).unwrap();
    let (mut reader, name) = Object::read(&key, Kind::File, &mut header.as_slice()).unwrap();
    assert_eq!(name, "sample.bin");
    let mut data = io::repeat(0x5a).take(len);
    let mut total = 0;
    let mut record = Vec::with_capacity(CHUNK + layout(key.profile).1);
    records::chunks(len, 0, &mut data, |i, last, plain| {
        assert_eq!(u64::from(i), total / CHUNK as u64 + 1);
        record.clear();
        object.write(i, last, plain, &mut record)?;
        let got = reader.open_record(i, last, &record)?;
        assert!(got.as_slice() == plain);
        total += got.len() as u64;
        assert_eq!(last, total == len);
        Ok(())
    })
    .unwrap();
    assert_eq!(total, len);
}

#[test]
fn v4_has_fresh_headers_and_requires_the_complete_final_record() {
    let key = test_key(29);
    for kind in [Kind::Gate, Kind::Paste, Kind::Profiles, Kind::File] {
        let name = if kind == Kind::File { "empty.txt" } else { "" };
        let a = seal(&key, kind, name, b"").unwrap();
        let b = seal(&key, kind, name, b"").unwrap();
        assert_eq!(a[4], 4);
        assert_eq!(a.len(), 72 + 1024 + 17 + 17);
        assert_ne!(a[40..64], b[40..64]);
        let end = a.len() - 17;
        assert!(open(&key, kind, &a[..end]).is_err());
        let mut splice = a.clone();
        splice[end..].copy_from_slice(&b[end..]);
        assert!(open(&key, kind, &splice).is_err());
        let mut extra = a.clone();
        extra.extend_from_slice(&a[end..]);
        assert!(open(&key, kind, &extra).is_err());
        assert!(open(&key, kind, &a).unwrap().1.is_empty());
    }
}

#[test]
fn confirmed_gate_key_with_damaged_body_is_not_a_password_failure() {
    for revision in [1, 2, 3, 4] {
        let mut key = test_key(49);
        key.profile.0[4] = revision;
        let mut gate = seal(&key, Kind::Gate, "", GATE_MARKER).unwrap();
        assert!(check_gate(&key, &gate, GATE_MARKER).unwrap());
        let mut wrong = test_key(50);
        wrong.profile = key.profile;
        assert!(!check_gate(&wrong, &gate, GATE_MARKER).unwrap());
        *gate.last_mut().unwrap() ^= 1;
        assert!(check_gate(&key, &gate, GATE_MARKER).is_err());
        gate.pop();
        assert!(check_gate(&key, &gate, GATE_MARKER).is_err());
    }
}

#[test]
fn reencrypt_multiblock_be32_to_secretstream_is_atomic() {
    let dir = tempfile::tempdir().unwrap();
    let new = test_key(43);
    let data = vec![0x64; 2 * CHUNK + 31];
    for revision in [1, 2, 3] {
        let mut old = test_key(42);
        old.profile.0[4] = revision;
        let src = dir.path().join(format!("old-{revision}.enc"));
        let dst = dir.path().join(format!("new-{revision}.enc"));
        let mut blob = seal(&old, Kind::File, "跨块.bin", &data).unwrap();
        *blob.last_mut().unwrap() ^= 1;
        fs::write(&src, &blob).unwrap();
        assert!(reencrypt(&old, &new, &src, &dst).is_err());
        assert!(!dst.exists());
        assert!(fs::read(&src).unwrap() == blob);
        *blob.last_mut().unwrap() ^= 1;
        fs::write(&src, &blob).unwrap();
        reencrypt(&old, &new, &src, &dst).unwrap();
        assert!(fs::read(&src).unwrap() == blob);
        let converted = fs::read(&dst).unwrap();
        assert_eq!(converted[4], 4);
        let (name, plain) = open(&new, Kind::File, &converted).unwrap();
        assert_eq!(name, "跨块.bin");
        assert!(plain.as_slice() == data);
    }
}

#[test]
fn versions_are_explicit_and_bounded() {
    let mut profile = Profile::new(2, true).unwrap().0;
    assert_eq!(profile[4], 4);
    for version in [0, 1, 2, 3, 4, 5, 255] {
        profile[4] = version;
        assert_eq!(Profile::parse(&profile).is_ok(), matches!(version, 1..=4));
    }
    for version in [1, 2, 3, 4] {
        profile[4] = version;
        for mem in [0, 3, 255] {
            profile[5] = mem;
            assert!(Profile::parse(&profile).is_err());
        }
        profile[5] = 1;
        profile[6] = 2;
        assert!(Profile::parse(&profile).is_err());
        profile[6] = 0;
    }
}

#[test]
fn revision_one_vault_opens_and_rotates_to_composite() {
    check_rotation(1, include_str!("../../test-vectors/legacy-rust-enc4.hex"));
}

#[test]
fn revision_two_vault_opens_and_rotates_to_composite() {
    check_rotation(
        2,
        include_str!("../../test-vectors/legacy-sodium-enc4-v2.hex"),
    );
}

#[test]
fn previous_rust_v3_opens_with_original_cpp_and_can_rotate() {
    check_rotation(
        3,
        include_str!("../../test-vectors/legacy-sodium-enc4-v3.hex"),
    );
}

fn check_rotation(version: u8, fixture: &str) {
    let mut samples = fixture.lines().map(|line| {
        (0..line.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
            .collect::<Vec<_>>()
    });
    let [factors, gate, file, paste, records] = std::array::from_fn(|_| samples.next().unwrap());
    assert!(samples.next().is_none());
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join(vault::VAULT_SUBDIR);
    fs::create_dir(&dir).unwrap();
    let keyfile = root.path().join("fixture.cvkey");
    fs::write(&keyfile, [KEY_MAGIC.as_slice(), &[0xa7; 32]].concat()).unwrap();
    let original = [
        (".gatekey", &gate),
        ("old.enc", &file),
        (PROFILES_FILE, &records),
    ];
    for (name, data) in original {
        fs::write(dir.join(name), data).unwrap();
    }
    let pw = "旧版增强测试-only-4";
    let old = Profile::from_file(&dir.join(".gatekey"))
        .unwrap()
        .unlock(pw, &keyfile)
        .unwrap();
    assert_eq!(old.profile.0[4], version);
    assert!(old.profile.needs_upgrade());
    assert_eq!(old.factor_id.as_slice(), factors);
    attempts::configure(&dir, pw, Some(&old), true).unwrap();
    assert_eq!(attempts::inspect(&dir).remaining(), Some(5));
    attempts::check(&dir, pw, Some(&old), attempts::inspect(&dir)).unwrap();
    let (name, plain) = open(&old, Kind::File, &file).unwrap();
    assert_eq!(name, "旧版文档.txt");
    assert_eq!(plain.as_slice(), "旧版全文\n🛡".as_bytes());
    assert_eq!(
        open(&old, Kind::Paste, &paste).unwrap().1.as_slice(),
        b"old paste"
    );
    let profiles = open(&old, Kind::Profiles, &records).unwrap().1;
    assert_eq!(
        serde_json::from_slice::<Vec<vault::RdpProfile>>(&profiles).unwrap()[0].username,
        "example"
    );
    let more = seal(&old, Kind::Paste, "", b"new paste").unwrap();
    assert_eq!(&more[..PREFIX], &gate[..PREFIX]);
    assert_eq!(
        open(&old, Kind::Paste, &more).unwrap().1.as_slice(),
        b"new paste"
    );
    for (name, data) in original {
        assert_eq!(&fs::read(dir.join(name)).unwrap(), data);
    }

    // 仅显式轮换才切换派生版本。旧的粘贴码和离线备份仍由原凭据打开。
    let next_pw = "updated test only 2026";
    let new = Profile::new(1, false)
        .unwrap()
        .unlock(next_pw, &keyfile)
        .unwrap();
    let report = vault::upgrade::run(&dir, root.path(), pw, Some(&old), &new, |_, _| {}).unwrap();
    assert_eq!(report.changed, 1);
    assert!(report.skipped.is_empty());
    assert_eq!(attempts::inspect(&dir), attempts::View::Suspended);
    for (name, data) in original {
        assert_eq!(&fs::read(report.backup.join(name)).unwrap(), data);
    }
    let updated = fs::read(dir.join(".gatekey")).unwrap();
    assert_eq!(updated[4], 4);
    let key = Profile::parse(&updated)
        .unwrap()
        .unlock(next_pw, &keyfile)
        .unwrap();
    assert!(!key.profile.needs_upgrade());
    assert_eq!(
        open(&key, Kind::Gate, &updated).unwrap().1.as_slice(),
        GATE_MARKER
    );
    attempts::check(&dir, next_pw, Some(&key), attempts::inspect(&dir)).unwrap();
    attempts::configure(&dir, next_pw, Some(&key), true).unwrap();
    assert_eq!(attempts::inspect(&dir).remaining(), Some(5));
    let new_records = fs::read(dir.join(PROFILES_FILE)).unwrap();
    assert_eq!(
        open(&key, Kind::Profiles, &new_records).unwrap().1,
        profiles
    );
    let files = vault::list_vault_files_in(&dir);
    assert_eq!(files.len(), 1);
    let dst = root.path().join("restored.txt");
    let src = dir.join(&files[0]);
    assert_eq!(metadata(&key, &src).unwrap(), name);
    restore_file(&key, &src, &dst).unwrap();
    assert_eq!(fs::read(dst).unwrap(), *plain);
    assert!(open(&key, Kind::Paste, &paste).is_err());
    assert_eq!(
        open(&old, Kind::Paste, &paste).unwrap().1.as_slice(),
        b"old paste"
    );
}
