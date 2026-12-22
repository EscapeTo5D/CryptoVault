//! 文件导入、查看、还原及文本加密。打开单独设密的文件不会替换会话主密码。
use super::*;
use std::collections::HashSet;
use std::io::Read;

// 普通模式允许预览大文本。UTF-8 直接复用已验证的缓冲区，避免再复制整份明文。
fn decode_standard(mut data: Zeroizing<Vec<u8>>) -> Zeroizing<String> {
    match String::from_utf8(std::mem::take(&mut *data)) {
        Ok(text) => Zeroizing::new(text),
        Err(e) => {
            *data = e.into_bytes();
            Zeroizing::new(decode_text(&data))
        }
    }
}

fn open_standard(request: OpenRequest, pw: &str, protected: bool) -> Msg {
    use crypto::CryptoError;
    let result = match &request {
        OpenRequest::View(path) => crypto::open_file(path, pw).and_then(|mut file| {
            // 读取到末块并验证 EOF 后才允许显示或自动复制，后续错误不重试密码。
            let len = usize::try_from(file.len())
                .map_err(|_| CryptoError::Invalid("文件过大，请使用「还原文件」导出"))?;
            let mut data = Zeroizing::new(Vec::new());
            data.try_reserve_exact(len)
                .map_err(|_| CryptoError::Backend("可用内存不足，请使用「还原文件」导出"))?;
            if file.read_to_end(&mut data)? != len {
                return Err(CryptoError::Corrupt);
            }
            Ok(Msg::Preview(Preview {
                protected,
                title: vault::strip_enc(&path.file_name().unwrap_or_default().to_string_lossy())
                    .to_owned(),
                content: decode_standard(data),
            }))
        }),
        OpenRequest::Restore(path) => crypto::open_file(path, pw)
            .map(|file| Msg::DecryptedRestore(Box::new(file), path.clone())),
        OpenRequest::DecryptB64(blob) => crypto::decrypt_kind(blob, pw, Kind::Paste).map(|data| {
            Msg::Preview(Preview {
                protected,
                title: "Base64 解密结果".into(),
                content: decode_standard(Zeroizing::new(data)),
            })
        }),
    };
    match result {
        Ok(msg) => msg,
        Err(CryptoError::Authentication) => Msg::WrongPw(request),
        Err(e) => Msg::Error(e.to_string()),
    }
}

fn restore_standard(file: crypto::OpenedFile, src: &Path, dst: &Path) -> Result<(), String> {
    enhanced::validate_restore_path(src, dst)?;
    crypto::restore_file(file, dst)
}

fn batch_targets(dir: &Path, sources: Vec<PathBuf>) -> Vec<(PathBuf, PathBuf)> {
    let mut reserved = HashSet::new();
    sources
        .into_iter()
        .filter_map(|src| {
            let name = src.file_name()?.to_str()?;
            if vault::has_enc_extension(name)
                || name.to_ascii_lowercase().ends_with(".cvkey")
                || name.eq_ignore_ascii_case(".gatekey")
                || name.eq_ignore_ascii_case(vault::PROFILES_FILE)
            {
                return None;
            }
            // 列表不显示点开头的内部文件，让 .env 等普通文件的密文仍可见。
            let prefix = if name.starts_with('.') { "_" } else { "" };
            let mut base = format!("{prefix}{name}.enc");
            let mut i = 1;
            while !reserved.insert(base.to_lowercase()) {
                base = format!("{prefix}{name} ({i}).enc");
                i += 1;
            }
            Some((src, dir.join(base)))
        })
        .collect()
}

impl VaultApp {
    pub(super) fn handle_drops(&mut self) {
        if self.modal.is_some() || self.processing() {
            return;
        }
        let dropped = self.ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|d| d.path.clone())
                .collect::<Vec<_>>()
        });
        if !dropped.is_empty() {
            self.import_files(dropped);
        }
    }

    pub(super) fn on_encrypt_file(&mut self) {
        if let Some(files) = FileDialog::new().set_title("选择要加密的文件").pick_files() {
            self.import_files(files);
        }
    }

    fn import_files(&mut self, mut sources: Vec<PathBuf>) {
        let Some(pw) = self.session_pw.clone() else {
            return;
        };
        sources.retain(|p| p.is_file() && !enhanced::is_keyfile(p));
        let key = self.key.clone();
        let mut jobs = batch_targets(&vault::vault_dir(), sources);
        if jobs.is_empty() {
            self.set_status("请选择普通文件，文件夹、密文和保险箱配置会自动跳过");
            return;
        }
        if key.is_some() {
            for (_, dst) in &mut jobs {
                match enhanced::random_filename() {
                    Ok(name) => dst.set_file_name(name),
                    Err(e) => {
                        self.set_status(e);
                        return;
                    }
                }
            }
        }
        jobs.retain(|(_, dst)| {
            !dst.exists()
                || yes_no(
                    "覆盖确认",
                    &format!(
                        "「{}」已存在，覆盖吗？",
                        dst.file_name().unwrap_or_default().to_string_lossy()
                    ),
                )
        });
        if jobs.is_empty() {
            self.set_status("已取消加密");
            return;
        }
        self.set_status("正在加密…");
        self.file_job(move |tx, ctx| {
            let mut done = vec![];
            let mut failed = vec![];
            let count = jobs.len();
            for (i, (src, dst)) in jobs.into_iter().enumerate() {
                let original = Original::capture(src.clone()).ok();
                let result = if let Some(k) = &key {
                    let name = src.file_name().unwrap_or_default().to_string_lossy();
                    enhanced::encrypt_file(k, &src, &name, &dst)
                        .and_then(|()| enhanced::verify_file(k, &dst))
                } else {
                    crypto::encrypt_file(&src, &dst, &pw)
                };
                match result {
                    Ok(()) => done.extend(original),
                    Err(e) => failed.push(format!("{}：{e}", src.display())),
                }
                let _ = tx.send(Msg::Status(format!("正在加密  {} / {count}", i + 1)));
                ctx.request_repaint();
            }
            let _ = tx.send(Msg::FilesChanged);
            if !failed.is_empty() {
                let _ = tx.send(Msg::Error(format!(
                    "{} 个文件加密失败，已保留全部原件。\n{}",
                    failed.len(),
                    failed.join("\n")
                )));
            } else if done.len() != count {
                let _ = tx.send(Msg::Status(
                    "加密完成，部分原件无法安全删除，已保留全部原件".into(),
                ));
            } else {
                let _ = tx.send(Msg::ConfirmDeleteOriginal(done));
            }
        });
    }

    pub(super) fn start_open(&mut self, request: OpenRequest, pw: Zeroizing<String>) {
        self.open_with(request, pw, None);
    }

    pub(super) fn open_with(
        &mut self,
        request: OpenRequest,
        pw: Zeroizing<String>,
        other: Option<(Profile, PathBuf)>,
    ) {
        let session_key = self.key.clone();
        if !matches!(request, OpenRequest::Restore(_)) {
            self.preview = None;
        }
        self.set_status("正在解密…");
        self.file_job(move |tx, _| {
            let profile = match &request {
                OpenRequest::View(path) | OpenRequest::Restore(path)
                    if enhanced::is_enhanced(path) =>
                {
                    Some(Profile::from_file(path))
                }
                OpenRequest::DecryptB64(blob) if blob.starts_with(enhanced::MAGIC) => {
                    Some(Profile::parse(blob))
                }
                _ => None,
            };
            if let Some(profile) = profile {
                let result = (|| {
                    let profile = profile?;
                    let key = if let Some((other_profile, path)) = other {
                        if profile != other_profile {
                            return Err("文件已更改，请重新打开".into());
                        }
                        Arc::new(profile.unlock(&pw, &path)?)
                    } else if let Some(key) = session_key.filter(|k| k.profile == profile) {
                        key
                    } else {
                        return Ok(Msg::OtherKey(request, profile));
                    };
                    match request {
                        OpenRequest::View(path) => {
                            let (title, plain) = enhanced::preview(&key, &path)?;
                            Ok(Msg::Preview(Preview {
                                protected: true,
                                title,
                                content: Zeroizing::new(decode_text(&plain)),
                            }))
                        }
                        OpenRequest::Restore(path) => {
                            let name = enhanced::metadata(&key, &path)?;
                            Ok(Msg::RestoreStream(key, path, name))
                        }
                        OpenRequest::DecryptB64(blob) => {
                            let (_, plain) = enhanced::open(&key, Kind::Paste, &blob)?;
                            Ok(Msg::Preview(Preview {
                                protected: true,
                                title: "Base64 解密结果".into(),
                                content: Zeroizing::new(decode_text(&plain)),
                            }))
                        }
                    }
                })();
                let _ = tx.send(result.unwrap_or_else(Msg::Error));
                return;
            }
            let _ = tx.send(open_standard(request, &pw, session_key.is_some()));
        });
    }

    pub(super) fn save_standard(&mut self, file: crypto::OpenedFile, src: PathBuf) {
        let base = src.file_name().unwrap_or_default().to_string_lossy();
        let desktop = std::env::var("USERPROFILE")
            .map(|h| PathBuf::from(h).join("Desktop"))
            .unwrap_or_else(|_| PathBuf::from("."));
        let Some(dst) = FileDialog::new()
            .set_title("保存还原的文件")
            .set_file_name(vault::strip_enc(&base))
            .set_directory(desktop)
            .save_file()
        else {
            self.set_status("已取消还原");
            return;
        };
        self.set_status("正在验证并还原文件…");
        self.file_job(move |tx, _| {
            let msg = match restore_standard(file, &src, &dst) {
                Ok(()) => {
                    let _ = tx.send(Msg::Status(format!("明文已保存到 {}", dst.display())));
                    Msg::Info(format!(
                        "已保存到 {}\n\n这是明文文件，使用完毕请删除或重新加密。",
                        dst.display()
                    ))
                }
                Err(e) => Msg::Error(e),
            };
            let _ = tx.send(msg);
        });
    }

    pub(super) fn restore_stream(&mut self, key: ActiveKey, path: PathBuf, name: String) {
        let Some(dst) = FileDialog::new()
            .set_title("保存还原的明文文件")
            .set_file_name(name)
            .save_file()
        else {
            self.set_status("已取消还原");
            return;
        };
        self.set_status("正在验证并还原文件…");
        self.file_job(move |tx, _| {
            let msg = match enhanced::restore_file(&key, &path, &dst) {
                Ok(()) => Msg::Status(format!("明文已保存到 {}", dst.display())),
                Err(e) => Msg::Error(e),
            };
            let _ = tx.send(msg);
        });
    }

    pub(super) fn encrypt_text(
        &mut self,
        content: Zeroizing<String>,
        dst: Option<PathBuf>,
        name: String,
    ) {
        let Some(pw) = self.session_pw.clone() else {
            return;
        };
        self.set_status("正在加密…");
        let key = self.key.clone();
        self.file_job(move |tx, _| {
            let result = if let Some(k) = &key {
                if dst.is_some() {
                    enhanced::seal(k, Kind::File, &name, content.as_bytes())
                } else {
                    enhanced::seal(k, Kind::Paste, "", content.as_bytes())
                }
            } else {
                let kind = if dst.is_some() { Kind::File } else { Kind::Paste };
                crypto::encrypt_kind(content.as_bytes(), &pw, kind).map_err(String::from)
            };
            let blob = match result {
                Ok(b) => b,
                Err(e) => {
                    let _ = tx.send(Msg::Error(e));
                    return;
                }
            };
            let Some(dst) = dst else {
                let _ = tx.send(Msg::Preview(Preview {
                    protected: key.is_some(),
                    title: "Base64 密文".into(),
                    content: Zeroizing::new(crypto::blob_to_paste(&blob)),
                }));
                return;
            };
            match crypto::write_atomic(&dst, &blob) {
                Ok(()) => {
                    let _ = tx.send(Msg::FilesChanged);
                    if key.is_some() {
                        let _ = tx.send(Msg::Status("文本和文件名均已加密".into()));
                        return;
                    }
                    let _ = tx.send(Msg::Status(format!(
                        "已加密：{}（文本未落盘为明文）",
                        dst.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
                    )));
                    let _ = tx.send(Msg::Info(format!(
                        "密文已保存到：\n{}\n\n之后双击列表即可查看；\n文件名本身不会加密，起名时避免写敏感信息。",
                        dst.display()
                    )));
                }
                Err(e) => {
                    let _ = tx.send(Msg::Status("加密失败".into()));
                    let _ = tx.send(Msg::Error(e.to_string()));
                }
            }
        });
    }

    pub(super) fn copy_enc_to(&mut self, path: &Path) {
        let Some(dst_dir) = FileDialog::new().set_title("复制密文文件到…").pick_folder()
        else {
            return;
        };
        let base = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let stem = vault::strip_enc(&base);
        let mut dst = dst_dir.join(&base);
        let mut i = 1;
        while dst.exists() {
            dst = dst_dir.join(format!("{} ({}).enc", stem, i));
            i += 1;
        }
        match std::fs::copy(path, &dst) {
            Ok(_) => self.set_status(format!("已复制到：{}", dst.display())),
            Err(e) => error_box("复制失败", &e.to_string()),
        }
    }

    pub(super) fn delete_enc(&mut self, path: &Path, name: &str) {
        let display = name;
        if !yes_no(
            "删除密文",
            &format!(
                "确定删除「{}」？\n\n密文删除后，里面的内容将永远无法找回（即使记得密码）。",
                display
            ),
        ) {
            return;
        }
        match std::fs::remove_file(path) {
            Ok(()) => {
                self.preview = None;
                self.refresh_files();
                self.set_status(format!("已删除：{}", display));
            }
            Err(e) => error_box("删除失败", &e.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn legacy_files_keep_their_text_decoder_and_original_bytes_on_restore() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy.txt.enc");
        let pw = "legacy password";
        let data = [0x87, 0x65]; // UTF-16LE 文
        fs::write(&path, crypto::legacy_test_blob(&data, pw)).unwrap();
        let Msg::Preview(preview) = open_standard(OpenRequest::View(path.clone()), pw, false)
        else {
            panic!("应兼容旧版 ENC3 文本");
        };
        assert_eq!(preview.content.as_str(), "文");
        let Msg::DecryptedRestore(file, src) = open_standard(OpenRequest::Restore(path), pw, false)
        else {
            panic!("应允许还原旧版 ENC3");
        };
        let dst = dir.path().join("restored.txt");
        restore_standard(*file, &src, &dst).unwrap();
        assert_eq!(fs::read(dst).unwrap(), data);
    }

    #[test]
    fn standard_preview_and_restore_reject_a_damaged_final_record() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sample.txt.enc");
        let pw = "sample password";
        let content = vec![b'x'; (1 << 20) + 1];
        let mut blob = crypto::encrypt_kind(&content, pw, Kind::File).unwrap();
        fs::write(&path, &blob).unwrap();
        let view = || OpenRequest::View(path.clone());
        assert!(matches!(
            open_standard(view(), "other", false),
            Msg::WrongPw(OpenRequest::View(_))
        ));
        let Msg::Preview(preview) = open_standard(view(), pw, true) else {
            panic!("普通密文应能在增强会话内打开");
        };
        assert_eq!(preview.title, "sample.txt");
        assert!(preview.protected && preview.content.as_bytes() == content);

        *blob.last_mut().unwrap() ^= 1;
        fs::write(&path, blob).unwrap();
        assert!(matches!(open_standard(view(), pw, false), Msg::Error(_)));
        let Msg::DecryptedRestore(file, src) =
            open_standard(OpenRequest::Restore(path.clone()), pw, false)
        else {
            panic!("首块应已通过验证");
        };
        let dst = dir.path().join("restored.txt");
        fs::write(&dst, b"existing").unwrap();
        assert_eq!(src, path);
        assert!(restore_standard(*file, &src, &dst).is_err());
        assert_eq!(fs::read(dst).unwrap(), b"existing");
    }

    #[test]
    fn standard_paste_requires_the_paste_record_kind() {
        let pw = "sample password";
        let blob = crypto::encrypt_kind(b"sample", pw, Kind::Paste).unwrap();
        let Msg::Preview(preview) = open_standard(OpenRequest::DecryptB64(blob), pw, false) else {
            panic!("粘贴码应能解密");
        };
        assert_eq!(preview.content.as_str(), "sample");
        let file = crypto::encrypt_kind(b"sample", pw, Kind::File).unwrap();
        assert!(matches!(
            open_standard(OpenRequest::DecryptB64(file), pw, false),
            Msg::Error(_)
        ));
    }

    #[test]
    fn dotfiles_stay_visible_and_vault_metadata_is_never_an_input() {
        let paths = [".env", ".GateKey", ".rdp_profiles", "_.env"];
        let targets = batch_targets(
            Path::new("vault"),
            paths.into_iter().map(PathBuf::from).collect(),
        );
        assert_eq!(targets.len(), 2);
        assert_eq!(targets[0].1, Path::new("vault/_.env.enc"));
        assert_eq!(targets[1].1, Path::new("vault/_.env (1).enc"));
    }

    #[test]
    fn batch_names_do_not_overwrite_a_previous_input() {
        let pairs = batch_targets(
            Path::new("vault"),
            vec![
                "one/A.txt".into(),
                "two/a.txt".into(),
                "three/a.txt (1)".into(),
                "test.ENC".into(),
            ],
        );
        assert_eq!(pairs.len(), 3);
        let unique: HashSet<_> = pairs
            .iter()
            .map(|(_, p)| p.to_string_lossy().to_lowercase())
            .collect();
        assert_eq!(unique.len(), 3);
    }
}
