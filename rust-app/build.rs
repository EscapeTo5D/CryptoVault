use std::fmt::Write;
use std::path::{Path, PathBuf};
use std::{env, fs};

const UPSTREAM: &str = "native/keepassxc-2.7.9/src";

fn original(file: &str) -> String {
    fs::read_to_string(Path::new(UPSTREAM).join(file)).expect("KeePassXC source missing")
}

// Keep the complete upstream CompositeKey, PasswordKey and CryptoHash units.
// Their virtual interfaces also reference file parsing, seed generation and
// USB code. Compile only the support definitions needed to use in-memory keys.
fn support_unit(out: &Path) -> PathBuf {
    let mut code = String::from(
        r#"
#include "keys/FileKey.h"
#include "keys/ChallengeResponseKey.h"
#include "crypto/kdf/Kdf.h"
#include "format/KeePass2.h"
#include <QDataStream>
#include <stdexcept>
"#,
    );
    let sources = [
        ("keys/FileKey.cpp", "QUuid FileKey::UUID", "/**"),
        ("keys/FileKey.cpp", "QByteArray FileKey::rawKey()", "/**"),
        (
            "keys/ChallengeResponseKey.cpp",
            "QUuid ChallengeResponseKey::UUID",
            "bool ChallengeResponseKey::challenge(",
        ),
        (
            "keys/ChallengeResponseKey.cpp",
            "QByteArray ChallengeResponseKey::serialize()",
            "",
        ),
        (
            "crypto/kdf/Kdf.cpp",
            "Kdf::Kdf(",
            "void Kdf::randomizeSeed()",
        ),
        (
            "format/KeePass2.cpp",
            "const QUuid KeePass2::KDF_AES_KDBX3",
            "const QUuid KeePass2::KDF_AES_KDBX4",
        ),
        (
            "format/KeePass2.cpp",
            "const QUuid KeePass2::KDF_ARGON2ID",
            "const QByteArray KeePass2::INNER_STREAM",
        ),
    ];
    for (file, start, end) in sources {
        let src = original(file);
        let offset = src.find(start).expect("unexpected KeePassXC source");
        let body = &src[offset..];
        let selected = if end.is_empty() {
            body
        } else {
            body.split_once(end).expect("missing KeePassXC section").0
        };
        let line = src[..offset].lines().count() + 1;
        writeln!(code, "#line {line} \"{file}\"\n{selected}").unwrap();
    }
    // No second hardware driver, no alternate source of KDF salts.
    code.push_str(
        r#"
bool ChallengeResponseKey::challenge(const QByteArray&) { return false; }
void Kdf::randomizeSeed() { throw std::logic_error("ENC4 supplies its own salt"); }
"#,
    );
    let file = out.join("kpxc_support.cpp");
    fs::write(&file, code).unwrap();
    file
}

// Explorer and shortcuts read the executable's icon resource before any window exists.
fn embed_icon(out: &Path) {
    println!("cargo:rerun-if-changed=app.rc");
    println!("cargo:rerun-if-changed=../icon.ico");
    let resource = out.join("app.res");
    let target = env::var("TARGET").unwrap();
    let status = cc::windows_registry::find(&target, "rc.exe")
        .expect("Windows SDK resource compiler (rc.exe) not found")
        .args(["/nologo", "/fo"])
        .arg(&resource)
        .arg("app.rc")
        .status()
        .expect("Failed to start rc.exe");
    assert!(status.success(), "Failed to compile app.rc: {status}");
    println!(
        "cargo:rustc-link-arg-bin=cryptovault={}",
        resource.display()
    );
}

fn main() {
    println!("cargo:rerun-if-changed=native/keepassxc-2.7.9");
    println!("cargo:rerun-if-changed=native/composite.cpp");
    let deps = Path::new("target/kpxc");
    let qt = deps.join("qt/build/lib");
    let botan = deps.join("botan/lib");
    for lib in [
        qt.join("Qt5Core.lib"),
        qt.join("qtpcre2.lib"),
        botan.join("botan-3.lib"),
    ] {
        assert!(
            lib.is_file(),
            "Missing {}. Run build.bat to prepare native dependencies.",
            lib.display()
        );
        println!("cargo:rerun-if-changed={}", lib.display());
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    embed_icon(&out);
    let mut cpp = cc::Build::new();
    cpp.cpp(true)
        .static_crt(true)
        .flag("/std:c++20")
        .flag("/utf-8")
        .flag("/EHsc")
        .flag("/permissive-")
        .flag("/Gy")
        .flag("/Zc:__cplusplus")
        .define("QT_STATIC", None)
        .define("QT_CORE_LIB", None)
        .define("QT_NO_DEBUG", None)
        .define("UNICODE", None)
        .define("_UNICODE", None)
        .define("NOMINMAX", None)
        .include(UPSTREAM)
        .include(deps.join("botan/include"));
    for base in ["qt/build/include", "qt/src/include"] {
        cpp.include(deps.join(base))
            .include(deps.join(base).join("QtCore"));
    }
    for unit in [
        "keys/CompositeKey.cpp",
        "keys/PasswordKey.cpp",
        "crypto/CryptoHash.cpp",
    ] {
        cpp.file(Path::new(UPSTREAM).join(unit));
    }
    cpp.file(support_unit(&out))
        .file("native/composite.cpp")
        .compile("cv_kpxc");
    for path in [qt, botan] {
        println!(
            "cargo:rustc-link-search=native={}",
            path.canonicalize().unwrap().display()
        );
    }
    for lib in ["Qt5Core", "qtpcre2", "botan-3"] {
        println!("cargo:rustc-link-lib=static={lib}");
    }
    for lib in [
        "mpr", "userenv", "version", "netapi32", "ws2_32", "advapi32", "kernel32", "ole32",
        "shell32", "uuid", "user32", "winmm",
    ] {
        println!("cargo:rustc-link-lib={lib}");
    }
}
