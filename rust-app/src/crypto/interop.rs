//! 由 test_enc3.py 显式启动，只读写本次测试的临时样本。
use super::{blob_to_paste, decrypt_kind, encrypt_kind, paste_to_blob, Kind};
use crate::vault::{RdpProfile, GATE_MARKER, PROFILES_FILE};
use std::{env, fs, io::Write};

const PASSWORD: &str = "互通测试-only-3";
const PASTE: &str = "粘贴码.txt";

#[test]
#[ignore = "需由 test_enc3.py 生成临时 PyNaCl 样本"]
fn exchange_with_pynacl() {
    let path = env::var_os("CRYPTOVAULT_ENC3_TEST_DIR").expect("请运行 test_enc3.py");
    let dir = fs::canonicalize(path).unwrap();
    assert_eq!(
        dir.parent().unwrap(),
        env::temp_dir().canonicalize().unwrap()
    );
    assert!(dir
        .file_name()
        .unwrap()
        .to_string_lossy()
        .starts_with("cv-enc3-"));
    let output = dir.join("rust");
    fs::create_dir(&output).unwrap();

    let binary = (0..=u8::MAX).collect::<Vec<_>>().repeat(256);
    let block = binary.repeat(16);
    let mut multi = block.clone();
    multi.extend(block.iter().rev());
    multi.extend_from_slice(b"tail");
    let profiles = serde_json::to_vec(&[RdpProfile {
        ip: "192.0.2.1".into(),
        username: "测试".into(),
        password: "example-only".into(),
    }])
    .unwrap();
    let samples: [(&str, &str, Kind, &[u8]); 8] = [
        ("普通.bin.enc", PASSWORD, Kind::File, &binary),
        ("空文件.enc", PASSWORD, Kind::File, b""),
        ("整块.enc", PASSWORD, Kind::File, &block),
        ("跨块.enc", PASSWORD, Kind::File, &multi),
        ("独立.enc", "独立测试-only-3", Kind::File, b"independent"),
        (PASTE, PASSWORD, Kind::Paste, "跨语言文本\n😊".as_bytes()),
        (".gatekey", PASSWORD, Kind::Gate, GATE_MARKER),
        (PROFILES_FILE, PASSWORD, Kind::Profiles, &profiles),
    ];
    for (name, password, kind, data) in samples {
        for prefix in ["legacy-", ""] {
            let src = dir.join(format!("{prefix}{name}"));
            assert!(src.symlink_metadata().unwrap().is_file());
            let blob = if name == PASTE {
                paste_to_blob(&fs::read_to_string(src).unwrap()).unwrap()
            } else {
                fs::read(src).unwrap()
            };
            if password != PASSWORD {
                assert!(decrypt_kind(&blob, PASSWORD, kind).is_err());
            }
            let plain = decrypt_kind(&blob, password, kind).unwrap();
            assert!(plain == data, "{prefix}{name} 还原内容不符");
            if prefix.is_empty() {
                let other = match kind {
                    Kind::File => Kind::Paste,
                    _ => Kind::File,
                };
                assert!(decrypt_kind(&blob, password, other).is_err());
            }
        }

        let mut sealed = encrypt_kind(data, password, kind).unwrap();
        if name == PASTE {
            sealed = blob_to_paste(&sealed).into_bytes();
        }
        fs::File::create_new(output.join(name))
            .unwrap()
            .write_all(&sealed)
            .unwrap();
    }
    for case in ["early-final", "missing-final", "push", "rekey"] {
        let src = dir.join(format!("invalid-{case}"));
        assert!(src.symlink_metadata().unwrap().is_file());
        let blob = fs::read(src).unwrap();
        assert!(
            decrypt_kind(&blob, PASSWORD, Kind::File).is_err(),
            "不应接受标签错误的普通密文 {case}"
        );
    }
}
