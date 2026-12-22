//! 由 test_enc4.py 显式启动，样本仅保存在本次测试的临时目录。
use super::{open, seal, test_key, Kind, Profile, CHUNK};
use std::{env, fs, io::Write};

#[test]
#[ignore = "需由 test_enc4.py 生成临时 PyNaCl 样本"]
fn exchange_with_pynacl() {
    let path = env::var_os("CRYPTOVAULT_ENC4_TEST_DIR").expect("请运行 test_enc4.py");
    let dir = fs::canonicalize(path).unwrap();
    assert_eq!(
        dir.parent().unwrap(),
        env::temp_dir().canonicalize().unwrap()
    );
    assert!(dir
        .file_name()
        .unwrap()
        .to_string_lossy()
        .starts_with("cv-enc4-"));
    let keyfile = dir.join("sample.cvkey");
    assert!(keyfile.symlink_metadata().unwrap().is_file());

    let binary: Vec<_> = (0..2 * CHUNK + 13).map(|i| (i % 251) as u8).collect();
    let samples: [(&str, u8, &[u8]); 7] = [
        ("空文件.txt", 1, b""),
        ("多分块.bin", 1, &binary),
        ("新版.txt", 2, "跨语言文本\n😊".as_bytes()),
        ("第三版.txt", 3, "第三版互通\n🔑".as_bytes()),
        ("第四版空.txt", 4, b""),
        ("第四版整块.bin", 4, &binary[..CHUNK]),
        ("第四版跨块.bin", 4, &binary),
    ];
    // 同一保险箱中的不同文件共用一次派生结果，流状态必须逐文件初始化。
    let mut key = test_key(7);
    key.profile.0[4] = 1;
    for (name, revision, data) in samples {
        let src = dir.join(format!("python-{name}"));
        assert!(src.symlink_metadata().unwrap().is_file());
        let enc = fs::read(src).unwrap();
        let profile = Profile::parse(&enc).unwrap();
        assert_eq!(&profile.0[4..7], &[revision, 1, 0]);
        if profile != key.profile {
            assert_ne!(revision, 1);
            let password = format!("临时互通测试-only-ENC4-v{revision}");
            key = profile.unlock(&password, &keyfile).unwrap();
        }
        let (label, plain) = open(&key, Kind::File, &enc).unwrap();
        assert_eq!(label, name);
        assert!(plain.as_slice() == data, "{name} 原文不符");

        let blob = seal(&key, Kind::File, name, data).unwrap();
        fs::File::create_new(dir.join(format!("rust-{name}")))
            .unwrap()
            .write_all(&blob)
            .unwrap();
    }

    assert_eq!(key.profile.0[4], 4);
    for case in [
        "metadata-final",
        "early-final",
        "missing-final",
        "push",
        "rekey",
    ] {
        let src = dir.join(format!("invalid-{case}"));
        assert!(src.symlink_metadata().unwrap().is_file());
        let enc = fs::read(src).unwrap();
        assert!(Profile::parse(&enc).unwrap() == key.profile);
        assert!(
            open(&key, Kind::File, &enc).is_err(),
            "SecretStream 接受了不应出现的标签组合 {case}"
        );
    }
}
