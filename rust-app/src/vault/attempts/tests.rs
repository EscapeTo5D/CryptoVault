use super::*;
use crate::vault::{self, Kind, PROFILES_FILE, VAULT_SUBDIR};
use std::fs;

fn sample() -> (tempfile::TempDir, std::path::PathBuf, Key) {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join(VAULT_SUBDIR);
    fs::create_dir(&dir).unwrap();
    let key = enhanced::test_key(11);
    fs::write(
        dir.join(".gatekey"),
        enhanced::seal(&key, Kind::Gate, "", GATE_MARKER).unwrap(),
    )
    .unwrap();
    fs::write(
        dir.join("sample.ENC"),
        enhanced::seal(&key, Kind::File, "notes", b"test").unwrap(),
    )
    .unwrap();
    (root, dir, key)
}

// 模拟同一组随机外部凭据与错误主密码，避免重复分配实际 Argon2id 内存。
fn different_password(k: &Key) -> Key {
    let mut other = enhanced::test_key(12);
    other.profile = k.profile;
    other.factor_id = k.factor_id;
    other
}

fn failure(dir: &Path, wrong: &Key, t: u64) -> String {
    check_at(dir, "bad", Some(wrong), inspect(dir), || t).unwrap_err()
}

#[test]
fn third_pauses_then_fifth_clears_only_vault_records_once() {
    let (root, dir, k) = sample();
    let wrong = different_password(&k);
    let old = crypto::encrypt_bytes(b"independent", "other").unwrap();
    fs::write(dir.join(".hidden.enc"), &old).unwrap();
    fs::write(
        dir.join("legacy.enc"),
        crypto::legacy_test_blob(b"legacy", "other"),
    )
    .unwrap();
    fs::write(dir.join("truncated.enc"), &old[..old.len() - 1]).unwrap();
    fs::write(
        dir.join(PROFILES_FILE),
        enhanced::seal(&k, Kind::Profiles, "", b"[]").unwrap(),
    )
    .unwrap();
    fs::write(root.path().join("outside.enc"), &old).unwrap();
    fs::create_dir(dir.join("nested")).unwrap();
    fs::write(dir.join("nested/backup.enc"), &old).unwrap();
    fs::write(dir.join("plain.txt"), b"test").unwrap();
    fs::write(dir.join("unrelated.enc"), b"other").unwrap();
    fs::write(dir.join("key.cvkey"), [1; 40]).unwrap();
    fs::hard_link(root.path().join("outside.enc"), dir.join("link.enc")).unwrap();

    assert_eq!(inspect(&dir), View::Off);
    configure(&dir, "", Some(&k), true).unwrap();
    for n in 1..=3 {
        let message = failure(&dir, &wrong, 1000);
        assert!(!message.contains("删除"));
        assert_eq!(inspect(&dir).remaining(), Some(5 - n));
    }
    let frozen = inspect(&dir);
    assert_eq!(frozen.seconds_at(1000), 30);
    assert_eq!(frozen.seconds_at(30999), 1);
    assert_eq!(frozen.seconds_at(31000), 0);
    assert!(check_at(&dir, "", Some(&k), frozen, || 30_999).is_err());
    failure(&dir, &wrong, 30_999);
    assert_eq!(inspect(&dir), frozen);
    assert_eq!(failure(&dir, &wrong, 31_000), "主密码错误，请重试");
    assert_eq!(inspect(&dir).remaining(), Some(1));
    assert!(dir.join("sample.ENC").exists());
    assert!(dir.join(".hidden.enc").exists());
    assert!(dir.join(PROFILES_FILE).exists());
    // 并发窗口显示的旧计数不能作为最后一次提交。
    assert!(check_at(&dir, "", Some(&wrong), frozen, || 32_000).is_err());
    assert_eq!(inspect(&dir).remaining(), Some(1));
    let result = failure(&dir, &wrong, 32_000);
    assert_eq!(result, "主密码错误，已达到连续错误次数上限");
    for name in ["sample.ENC", ".hidden.enc", "legacy.enc", PROFILES_FILE] {
        assert!(!dir.join(name).exists(), "{name}");
    }
    for name in [
        "nested/backup.enc",
        "link.enc",
        "key.cvkey",
        "plain.txt",
        "unrelated.enc",
        "truncated.enc",
        ".gatekey",
    ] {
        assert!(dir.join(name).is_file(), "{name}");
    }
    assert_eq!(fs::read(root.path().join("outside.enc")).unwrap(), old);
    assert_eq!(inspect(&dir), View::Off);
    fs::write(dir.join("later.enc"), &old).unwrap();
    assert_eq!(
        failure(&dir, &wrong, 33_000),
        "无法解锁，请检查主密码和密钥文件"
    );
    assert!(dir.join("later.enc").exists());
    check_at(&dir, "", Some(&k), inspect(&dir), || 34_000).unwrap();
    let report = take_report_after_unlock(&dir).unwrap();
    assert!(report.contains("已删除 4 项"), "{report}");
    assert!(report.contains("跳过或失败 3 项"), "{report}");
    assert!(take_report_after_unlock(&dir).is_none());
    assert_eq!(inspect(&dir), View::Off);
}

#[test]
fn absent_or_changed_factors_do_not_consume_the_last_attempt() {
    let (_root, dir, key) = sample();
    configure(&dir, "", Some(&key), true).unwrap();
    let mut wrong = different_password(&key);
    for now in [1000, 2000, 3000, 33_000] {
        failure(&dir, &wrong, now);
    }
    let before = inspect(&dir);
    assert_eq!(before.remaining(), Some(1));
    for idx in [0, 15, 31] {
        wrong.factor_id[idx] ^= 1;
        assert!(failure(&dir, &wrong, 34_000).contains("未计次"));
        wrong.factor_id[idx] ^= 1;
        assert_eq!(inspect(&dir), before);
    }
    assert!(check_at(&dir, "", None, before, || 34_000)
        .unwrap_err()
        .contains("未计次"));
    assert_eq!(inspect(&dir), before);
    assert!(dir.join("sample.ENC").is_file());
    check_at(&dir, "", Some(&key), before, || 35_000).unwrap();
    assert_eq!(inspect(&dir).remaining(), Some(5));
}

#[test]
fn success_resets_and_wrong_factor_does_not_count() {
    let (_root, dir, key) = sample();
    let wrong = different_password(&key);
    for _ in 0..6 {
        failure(&dir, &wrong, 0);
    }
    assert_eq!(inspect(&dir), View::Off);
    assert!(dir.join("sample.ENC").is_file());
    assert!(configure(&dir, "", Some(&wrong), true).is_err());
    configure(&dir, "", Some(&key), true).unwrap();
    failure(&dir, &wrong, 1000);
    let was = inspect(&dir);
    for _ in 0..5 {
        assert!(failure(&dir, &enhanced::test_key(8), 2000).contains("未计次"));
    }
    assert_eq!(inspect(&dir), was);
    check_at(&dir, "", Some(&key), was, || 2000).unwrap();
    assert_eq!(inspect(&dir).remaining(), Some(5));
    configure(&dir, "", Some(&key), false).unwrap();
    assert_eq!(inspect(&dir), View::Off);
}

#[test]
fn damaged_or_copied_state_and_interrupted_migration_never_delete() {
    let (_root, dir, key) = sample();
    let wrong = different_password(&key);
    configure(&dir, "", Some(&key), true).unwrap();
    for t in [1000, 2000, 3000, 33_000] {
        failure(&dir, &wrong, t);
    }
    fs::create_dir(dir.join(".pwchange_backup")).unwrap();
    assert!(failure(&dir, &wrong, 34_000).contains("取消"));
    assert!(dir.join("sample.ENC").is_file());
    let (_temp, copy, _) = sample();
    fs::copy(dir.join(CONFIG), copy.join(CONFIG)).unwrap();
    fs::copy(dir.join(".gatekey"), copy.join(".gatekey")).unwrap();
    assert_eq!(inspect(&copy), View::Suspended);
    fs::write(dir.join(".gatekey"), b"malformed").unwrap();
    assert_eq!(inspect(&dir), View::Suspended);
    failure(&dir, &wrong, 35_000);
    fs::write(dir.join(CONFIG), b"corrupt").unwrap();
    assert_eq!(inspect(&dir), View::Suspended);
    assert!(dir.join("sample.ENC").is_file());
}

#[test]
fn changed_kdf_revision_does_not_consume_an_attempt() {
    let (_root, dir, key) = sample();
    configure(&dir, "", Some(&key), true).unwrap();
    let before = inspect(&dir);
    let mut previous = different_password(&key);
    let mut header = fs::read(dir.join(".gatekey")).unwrap();
    header[4] = 1;
    previous.profile = enhanced::Profile::parse(&header).unwrap();
    assert!(check_at(&dir, "test", Some(&previous), before, || 0).is_err());
    assert_eq!(inspect(&dir), before);
}

#[test]
fn invalid_legacy_gate_does_not_consume_the_last_attempt() {
    let (_root, dir, _) = sample();
    let gate = b"ENC3truncated";
    fs::write(dir.join(".gatekey"), gate).unwrap();
    Record {
        version: 1,
        binding: binding(&dir, gate).unwrap(),
        factors: None,
        armed: true,
        failures: LIMIT - 1,
        until: 0,
        report: None,
    }
    .save(&dir)
    .unwrap();

    let before = inspect(&dir);
    assert_eq!(before.remaining(), Some(1));
    assert!(check_at(&dir, "test", None, before, || 0).is_err());
    assert_eq!(inspect(&dir), before);
    assert!(dir.join("sample.ENC").is_file());
}

#[test]
fn ordinary_lock_survives_restart_and_resets_with_correct_password() {
    for blob in [
        crypto::legacy_test_blob(GATE_MARKER, "legacy-test"),
        vault::make_gate_blob("legacy-test").unwrap(),
    ] {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join(VAULT_SUBDIR);
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join(".gatekey"), &blob).unwrap();
        configure(&dir, "legacy-test", None, true).unwrap();
        for _ in 0..3 {
            assert!(check_at(&dir, "bad", None, inspect(&dir), || 1000).is_err());
        }
        assert_eq!(inspect(&dir).seconds_at(1000), 30);
        check_at(&dir, "legacy-test", None, inspect(&dir), || 31000).unwrap();
        assert_eq!(inspect(&dir).remaining(), Some(5));
        assert_eq!(fs::read(dir.join(".gatekey")).unwrap(), blob);
    }
}
