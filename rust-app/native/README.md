# ENC4 v3 和 v4 的 KeePassXC 组合代码

## 源码与验证

使用 KeePassXC 2.7.9 [官方源码包](https://github.com/keepassxreboot/keepassxc/releases/download/2.7.9/keepassxc-2.7.9-src.tar.xz)。导入时已用 [KeePassXC 发布密钥](https://keepassxc.org/verifying-signatures/)核验分离签名。主密钥指纹为 `BF5A669F2272CF4324C1FDA8CFB4C2166397D0D2`，源码包 SHA-256 为 `3c44e45f22c00ddac63d8bc11054b4b0ada0222ffac08d3ed70f196cb9ed46fd`。

所需文件按原字节保存在 [keepassxc-2.7.9](keepassxc-2.7.9/) 中。`build.bat` 调用 [prepare-native.ps1](prepare-native.ps1)，按[清单](keepassxc-2.7.9.sha256)核对文件，再准备 Qt Core 5.15.19 与 Botan 3.14.1。更新时先核验新发布包的签名，再从该包重新提取文件、生成清单，并检查下列接口与兼容性测试。

## 代码边界

- [build.rs](../build.rs) 直接编译完整的 [CompositeKey.cpp](keepassxc-2.7.9/src/keys/CompositeKey.cpp)、[PasswordKey.cpp](keepassxc-2.7.9/src/keys/PasswordKey.cpp) 和 [CryptoHash.cpp](keepassxc-2.7.9/src/crypto/CryptoHash.cpp)。它还从上游源码提取内存密钥、挑战响应、KDF 基类和 UUID 所需的定义，生成 `OUT_DIR/kpxc_support.cpp`。未接入的 USB 查询和随机盐生成入口会报错。
- [composite.cpp](composite.cpp) 是 CryptoVault 的接口代码。它把密码、去掉文件头后的 32 字节密钥和可选的 20 字节硬件响应交给 `CompositeKey::transform`。硬件挑战仍由 CryptoVault 通过 ykman 发出，沿用 ENC4 的 32 字节盐。接口校验挑战一致后提供响应，接收组合结果并传回 Rust。
- [kdf.rs](../src/enhanced/kdf.rs) 继续调用 libsodium Argon2id 生成加密密钥。旧版 v3 的 Rust 组合代码只用于测试对照。v1 和 v2 的兼容逻辑按文件头选择，组合出错不会切换版本。
- [兼容性测试](../src/enhanced/compatibility.rs) 使用历史程序生成的合成密文，覆盖 v1、v2、旧 v3 及其向 v4 的迁移。v4 继续使用原组合规则，分块加密交给 [libsodium SecretStream](../src/enhanced/records.rs)。运行 `CryptoVault.exe --sodium-info` 会用合成数据检查两种组合、SecretStream 往返及截断拒绝，其中硬件响应为模拟值。自检不访问实际设备或保险箱。

## 评估和分发

[KeePassXC 的评估](https://keepassxc.org/audits/)仅适用于指定版本和平台，不覆盖 CryptoVault 的接口、构建结果、硬件调用和 ENC4 格式。

KeePassXC 组件采用 [GPL-2.0 或 GPL-3.0](keepassxc-2.7.9/COPYING)，此构建按 Qt Core 的 GPL-3.0 选项静态链接。向他人提供可执行文件前，应核对整个程序的许可兼容性，按 [GPL-3.0 第 5、6 条](keepassxc-2.7.9/LICENSE.GPL-3)提供相应源码、构建脚本和许可声明。另见 [Qt 第三方声明](licenses/QT-NOTICES.txt)、[Botan 许可](licenses/BOTAN-LICENSE.txt)及 [libsodium 许可](../SODIUM-LICENSES.txt)。可用 `CryptoVault.exe --native-licenses` 查看嵌入程序的声明。
