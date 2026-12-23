# 加密保险箱 (CryptoVault)

Windows 桌面文件与文本加密工具。主程序使用 Rust，增强模式 v3 和 v4 的密钥组合使用 KeePassXC 2.7.9 的 C++ 源码。程序和数据都在本地。
默认使用普通模式。更新程序不会改写已有密文，原密码可继续使用。普通模式新写入使用 ENC5，增强安全模式新建时使用 ENC4 v4。两者都调用 libsodium SecretStream。

| 项目 | 普通模式 ENC5 | 增强安全模式 ENC4 |
| --- | --- | --- |
| 解锁 | 主密码 | 主密码 + 独立的 `.cvkey` 密钥文件，可额外绑定 YubiKey |
| 密钥派生 | Argon2id，256 MiB，3 轮，1 通道 | Argon2id，默认 2 GiB，可选 1 GiB，3 轮，v2 至 v4 使用 1 通道，v1 使用 4 通道 |
| 认证加密 | SecretStream XChaCha20-Poly1305，1 MiB 分块。兼容读取 ENC3 SecretBox | v4 使用 SecretStream XChaCha20-Poly1305，1 MiB 分块。v1 至 v3 保留 STREAM BE32 |
| 文件名 | 原名加 `.enc` | 磁盘使用随机名称，原名加密保存 |
| 查看文本 | 自动复制，60 秒后尝试清除 | 手动复制，15 秒后尝试清除 |

两种模式的文件、文本、Base64 粘贴码、解锁验证和连接记录均通过 `libsodium-rs` 调用静态链接的 [libsodium 1.0.23](https://github.com/jedisct1/libsodium/releases/tag/1.0.23-RELEASE) 加解密。

**普通模式无需手动开启 SecretStream。** 即便原保险箱的验证文件仍是 ENC3，新加密的文件、文本、Base64 粘贴码和新写入的连接记录都会使用 ENC5。普通模式只需密码，文件名和 `.enc` 扩展名规则不变。旧 ENC3 文件与新 ENC5 文件可以混用。只查看、解锁或还原不会转换旧密文。

如需批量转换已有普通文件，先在保险箱外备份整个目录，再使用「修改密码」设置不同的新主密码。列表中能用原主密码打开的普通文件、连接记录及验证文件会转为 ENC5。独立密码文件、外部副本和已发出的粘贴码仍使用原凭据。改密后如看到「保护已暂停」，请重新设置解锁保护。

**新建增强保险箱和主动升级时使用 ENC4 v4，文件、文本、验证文件和连接记录都使用 libsodium SecretStream。** 旧版 v1、v2、v3 仍可用原密码、原密钥文件和原有硬件解锁。更新 EXE 不会重新加密现有文件。旧保险箱在升级前仍按原版本写入，以保持同一套解锁凭据和格式。

要把旧增强保险箱升级到 v4，请先关闭其他实例，解锁后点「增强可升级」，设置凭据并选择保险箱外的备份目录，再点「备份并更新」。可以沿用原 `.cvkey`。每次升级都会生成新的随机盐和各对象的独立流头。请用新版程序重新解锁并抽查还原。原先开启的解锁失败保护会暂停，如需继续使用，请重新设置。

### 评估范围

v3 和 v4 采用 [KDBX 4 的主密码与文件密钥组合规则](https://keepass.info/help/kb/kdbx.html#keys)。程序内置 KeePassXC 2.7.9 的 [CompositeKey](https://github.com/keepassxreboot/keepassxc/blob/2.7.9/src/keys/CompositeKey.cpp#L79-L149)、PasswordKey 和 CryptoHash 原版实现。CryptoVault 读取 `.cvkey` 中的 32 字节密钥，按原流程获取可选的 YubiKey 响应，再交给 C++ 组合。之后仍用 libsodium 执行 Argon2id 和文件加解密。无需安装 KeePassXC，文件仍为 ENC4 格式，不能作为 KDBX 数据库打开。

[Synacktiv 技术评估报告第 35–36 页](https://keepassxc.org/assets/pdf/Synacktiv-ANSSI-CSPN-KeePassXC-RTE-v1.3.pdf#page=35)记录了主密码和文件密钥的处理与组合过程。[评估范围](https://keepassxc.org/audits/)限于指定的 KeePassXC 版本和平台。该报告未对这里的三项组合、CryptoVault 的接口代码或重新编译的程序给出认证。

[2017 年独立安全审计](https://www.privateinternetaccess.com/blog/wp-content/uploads/2017/08/libsodium.pdf#page=4)的范围是 libsodium 1.0.12 和 1.0.13 的变更。报告讨论了 SecretBox，并审查了[引入 Argon2id 的变更](https://www.privateinternetaccess.com/blog/wp-content/uploads/2017/08/libsodium.pdf#page=16)。本次使用的具体版本、Rust 绑定、CryptoVault 的凭据组合、容器格式和程序本身均不在该报告的审计范围内。

设置或修改密码、确认解锁保护设置和核对外部凭据标识时，程序使用 libsodium 的 [`sodium_memcmp`](https://doc.libsodium.org/helpers) 比较等长内容。不同长度会直接判为不匹配。该函数的使用见[审计报告第 8 页](https://www.privateinternetaccess.com/blog/wp-content/uploads/2017/08/libsodium.pdf#page=8)。主密码解锁始终通过密钥派生和密文认证完成。

## 启用增强安全模式

1. 首次使用可在设置主密码窗口点「增强安全模式」。已有保险箱先用原密码解锁，再点顶部「增强安全」。
2. 设置独立的新主密码，至少 16 个字符并包含至少 6 种不同字符。建议用密码管理器生成。新建或首次升级时默认选 2 GiB。若需要在可用内存较少的电脑上解锁，可选 1 GiB。该设置决定解锁时的工作内存，与文件大小无关。已有增强保险箱沿用原设置。
3. 使用「生成密钥文件」保存到独立位置，例如专用 U 盘，另做离线副本。也可选择本程序已生成的密钥。程序不覆盖已有密钥，也不允许把它放在保险箱内。每次解锁都要选择对应的文件。
4. 可选的 YubiKey 需要安装默认路径下的 [YubiKey Manager CLI](https://docs.yubico.com/software/yubikey/tools/ykman/Using_the_ykman_CLI.html)，预先在 OTP 槽 2 配置 HMAC-SHA1 挑战响应。先备好具有相同配置的备用设备。程序只调用 [otp calculate](https://docs.yubico.com/software/yubikey/tools/ykman/OTP_Commands.html)，不会配置设备。若设备闪烁，请在 30 秒内触摸。没有备用设备时建议先不勾选。
5. 新建时点「创建增强保险箱」。升级时先关闭其他实例，选择保险箱外的备份目录，确认凭据已备份，再点「备份并升级」。迁移期间保持供电，别拔出备份盘。完成后检查未迁移清单，重新上锁、解锁，抽查还原，再妥善离线保管备份。

**丢失任一必需凭据且没有副本，无法恢复对应的增强密文。** 密钥文件内含 32 字节随机秘密，请将它与保险箱及其备份分开存放。已解锁时，程序会在内存中持有会话凭据。拔出密钥设备不会自动上锁，离开前请按 Ctrl+L。

### 兼容、备份与恢复

- 新版支持普通模式 ENC3、ENC5 及增强模式 ENC4 修订版 1 至 4 的 `.gatekey`、`.enc`、`.rdp_profiles` 和 Base64 粘贴码。旧程序和早期 Python 版（`CryptoVault.pyw`）无法读取 ENC5。使用同一保险箱的电脑应都更新到新版。
- 增强模式升级会在所选位置新建 `CryptoVault-随机编号` 子目录，复制并核对原密文、验证文件和连接记录，再生成新密文并验证，最后切换验证文件。需给外部备份和本地暂存各预留足够空间。迁移 ENC3 时，解密仍需整文件读入，新密文的写入和读回校验均分块处理。ENC5 的文件导入、还原、改密及升级到增强模式均按块处理。普通文本预览仍需将全文装入内存，建议大文件使用「还原文件」。ENC4 文本预览上限 8 MiB。
- 无法用当前密码解开的旧文件和其他保险箱的增强文件会保留原样，继续使用各自原来的凭据。若连接记录无法解密，升级会停止。保险箱外的副本和已发出的 Base64 码不会随迁移或改密更新。
- 备份保留原来的保护方式和文件名。请保留对应的旧密码、旧密钥及所需硬件。增强模式中点「增强已启用」可以更换凭据或调整内存设置，也会先备份。
- 写入失败会尝试回退。多文件切换期间断电可能留下不完整状态。请保留当前目录、`.pwchange_backup` 和外部备份。需要恢复时，在**新的空目录**中放一份新版程序，把完整备份目录复制到旁边并命名为「加密文件」，包括隐藏的 `.gatekey` 和原有的 `.rdp_profiles`。使用备份时的凭据解锁，检查文件后再决定如何处理原目录。

### 格式说明

普通模式 ENC5 的 54 字节头为 `ENC5 | 修订号 1 B | 用途 1 B | 盐 16 B | SecretStream 流头 24 B | 明文长度 8 B`。修订号为 1，明文长度按小端存储。用途 1、2、3、4 分别为验证文件、文件（含保存为文件的文本）、Base64 粘贴码和连接记录。每个对象使用独立随机盐和流头，使用 Argon2id 派生 32 字节密钥。每个分块将完整头部作为附加认证数据，开销 17 字节。正文按 1 MiB 分块，除末块外均为 `TAG_MESSAGE`。末块必须为 `TAG_FINAL`，空文件也需要一个空末块。必须验证完整长度和文件尾。格式、用途、版本或认证不符时不会降级尝试其他算法。

旧版普通模式 ENC3 使用 `ENC3 | 盐 16 B | nonce 24 B | MAC 16 B | 密文`。Base64 只是对相应二进制密文的编码。

ENC4 的前 39 字节依次为魔数、修订号、内存 GiB 数、硬件标记和 32 字节随机盐。密钥文件中的 32 字节秘密和可选的 20 字节 YubiKey 响应共同构成外部凭据。硬件挑战始终使用完整的 32 字节盐。

- 修订版 1 保留 RustCrypto 的 Argon2id v1.3，使用 32 字节盐、4 通道及单独的 `secret` 输入。解锁保护的外部凭据标识也沿用原算法。
- 修订版 2 用外部凭据作为 [BLAKE2b](https://doc.libsodium.org/hashing/generic_hashing) 密钥，对 `CryptoVault ENC4 password\0`（以零字节结尾）、39 字节派生参数及 UTF-8 密码依次计算 32 字节摘要。
- 修订版 3 和 4 先对 UTF-8 主密码做 SHA-256，再将摘要与从 `.cvkey` 中提取的 32 字节密钥顺序拼接。若启用硬件，则再附加 20 字节响应的 SHA-256 摘要。最后对拼接结果做 SHA-256。密钥文件的 8 字节标识不参与组合。

修订版 2 至 4 均将各自得到的摘要作为 [libsodium Argon2id](https://doc.libsodium.org/password_hashing/default_phf) 的输入，使用盐的前 16 字节，派生 32 字节密钥。解锁保护使用单独的 BLAKE2b 外部凭据标识，前缀为 `CryptoVault ENC4 factors\0`，输入包含 39 字节派生参数，不含密码。该标识不参与生成加密密钥。程序只使用头部指明的版本，派生失败不会降级或尝试其他版本。

修订版 4 直接调用 [libsodium SecretStream XChaCha20-Poly1305](https://doc.libsodium.org/secret-key_cryptography/secretstream)。每个对象单独初始化，完整的 72 字节头由 39 字节派生参数、1 字节对象类型、24 字节流头和 8 字节小端明文长度组成。每条记录都认证完整头部，增加 17 字节。首条记录保存补零至 1024 字节的文件名，其他类型使用全零元数据。元数据和非末块使用 `TAG_MESSAGE`。最后的正文块必须使用 `TAG_FINAL`，空文件也要写入空末块。程序拒绝错位标签、截断、重排和尾随数据。CryptoVault 负责容器格式、分块及长度校验，libsodium 管理流状态、nonce 与自动换钥。

修订版 1 至 3 继续使用 libsodium [XChaCha20-Poly1305 IETF](https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305/xchacha20-poly1305_construction)，保留 [STREAM BE32](https://docs.rs/aead/0.5.2/aead/stream/index.html) 的记录布局。每条记录以完整的 67 字节头为附加认证数据。nonce 由对象的 19 字节随机前缀、4 字节大端计数器和 1 字节末块标记组成。记录 0 存放加密文件名，正文从 1 开始，空文件也有结束记录。

各版本的文件数量、长度、时间和派生参数仍可见。ENC4、ENC5 容器及本程序未经过独立安全审计。SecretStream 自 libsodium 1.0.14 引入，不在上述 2017 年报告范围内。[兼容性测试](rust-app/src/enhanced/compatibility.rs)用 RustCrypto 原版 `DecryptorBE32` 独立读取 v1 至 v3 的记录，此依赖只用于测试。[普通模式互通测试](test_enc3.py)及[增强模式互通测试](test_enc4.py)通过 PyNaCl 与原生 SecretStream 双向互通，覆盖空文件、整块、跨块以及认证有效但标签错误的记录。

## 使用

双击 `CryptoVault.exe`（Windows 单文件，无需另装运行时）。桌面快捷方式无需改动。

**开窗即锁**。启动时显示解锁小窗，首次使用会提示设置主密码。
按 Enter 或点击「解锁」进入主界面。点击「立即上锁」可以随时锁定，
默认 **10 分钟无操作自动上锁**
（`CRYPTOVAULT_LOCK_SECONDS` 可覆盖，非数字自动回落默认值）——清掉会话密码与明文显示、
尝试清除剪贴板里由本工具放入的明文、缩回密码框小窗。程序收到 Windows 会话锁定通知时也会锁定。若系统通知注册失败，状态栏会提示「锁屏联动不可用」。

**密文默认存放在程序目录下的「加密文件」子目录**。

- 「加密文件」支持多选，也可以把文件拖进窗口。文件夹、已有密文和保险箱配置会跳过。普通模式下同批同名文件自动编号，`.env` 等点开头的文件会生成可见的 `_.env.enc`。加密成功后可以选择覆写删除原件。
- 在左侧按文件名搜索。单击后可查看或还原，双击直接查看。右键可复制密文、重命名、打开所在文件夹或删除。增强安全模式下和查看 ENC4 内容时都需要手动复制。
- 「加密文本」将内容保存为密文文件。「Base64 加密」生成可粘贴的密文，「Base64 解密」将粘贴码还原为文本。预览区可再次复制或清空内容。
- 遇到另外设过密码的文件时，补输的密码仅用于这次解密。后续加密仍使用主密码。

| 快捷键 | 操作 |
| --- | --- |
| Ctrl+L | 立即上锁，清空预览和未提交的输入 |
| Ctrl+F | 搜索文件名，唯一匹配时按 Enter 查看 |
| F5 | 刷新文件列表 |
| Ctrl+Enter | 提交文本或 Base64 输入 |
| Esc | 取消弹窗，在锁定小窗中退出 |

### 解锁失败保护（可选）

**默认关闭。任何能向锁屏窗口提交错误主密码的人都可能故意触发删除。** 若需要这项功能，请先确认外部备份可用。用主密码解锁，在主窗口底部点「解锁保护」，阅读并勾选风险提示，输入当前主密码，点「启用自动删除」。普通和增强保险箱都可以单独设置。停用时点「自动删除已开启」，输入当前主密码后点「停用自动删除」。

| 连续输错主密码 | 程序行为 |
| --- | --- |
| 第 1、2 次 | 显示剩余次数 |
| 第 3 次 | 暂停 30 秒。倒计时期间不能提交，重启后继续计时 |
| 第 4 次 | 提示主密码错误，显示剩余 1 次尝试 |
| 第 5 次 | 立即永久删除本保险箱的密文及连接记录，不再弹窗确认，不进回收站 |

- 锁定窗口仅显示验证信息、剩余次数和倒计时。第 5 次输错后显示已达到连续错误次数上限。下次成功解锁后，主窗口状态栏显示上次处理结果。
- 正确解锁后计数清零。单个文件密码、空输入、初始设置、缺少或误选密钥文件、硬件验证异常及读写错误不会计入。增强模式须使用启用时的外部凭据才能计次。
- 只处理当前「加密文件」目录顶层可识别的 CryptoVault `.enc` 文件和 `.rdp_profiles`，包括旧版、独立密码及其他保险箱的密文。保留 `.gatekey`、独立密钥文件、明文原件、子目录和外部备份。链接、无法识别或无法独占打开的文件会跳过。触发后报告结果并停用，避免重启后再次删除。
- 保护设置和计数使用 [Windows DPAPI](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata) 保存在保险箱的 `.unlock_guard` 中，绑定当前 Windows 用户、目录和验证文件。更改主密码、升级或轮换凭据、移动目录或更换设备后，请解锁并检查状态。看到「保护已暂停」时需重新启用。状态缺失或异常不会触发删除。
- 此功能只约束本程序的解锁窗口。它不能限制对离线副本的访问，也不能保证物理介质上没有残留。删除可能因断电、文件被占用或权限不足而部分完成，已有外部副本不会随之消失。

### 内存与剪贴板

- 普通模式修改主密码时，原密文会先备份到 `加密文件\.pwchange_backup`。写入失败时会尝试回退。若程序中断或回退失败，请保留原密码和备份。程序不会覆盖已有备份目录。
- 手动清空预览、上锁或正常退出时，程序会尝试清除本次复制且仍未改变的剪贴板内容。会附加 Windows 排除格式 `ExcludeClipboardContentFromMonitorProcessing`。第三方剪贴板工具或其他正在运行的程序仍可能读取明文。还原会在目标目录写入临时明文，验证全部分块后才替换目标文件。

### 远程桌面（mstsc）自动填入

填 IP / 用户名 / 密码 → 自动启动 mstsc（绝对路径，防同目录伪造程序）→
自动点掉安全警告 → 自动填凭据。连接记录加密保存在 `.rdp_profiles`，
主密码打不开时不会静默覆盖旧记录。

**单击桌面悬浮球会立即关闭本机全部可关闭的 Windows 远程桌面窗口，包括手动打开的连接。**
这个操作与主界面和解锁小窗的「关闭远程」按钮相同，无需确认或解锁，
只结束程序路径与系统 `System32\mstsc.exe` 一致的进程。保险箱自动上锁不会断开连接。

- 「悬浮球」默认开启。检测到 Windows 自带远程桌面（mstsc）的会话窗口时，悬浮球自动置顶显示，初始位置在屏幕右侧。只打开连接设置时不会显示。
- 切换到全屏后，如果远程桌面挡住悬浮球，程序会在下次检查时恢复置顶，保留当前键盘焦点和悬浮球位置。
- 同时连接多台电脑时，关闭最后一个远程窗口后悬浮球自动隐藏，下次连接时再出现。每半秒检查一次，最小化远程窗口仍算连接。主窗口最小化或保险箱锁定时同样有效。
- 按住左键拖动可换位置，松手不会关闭远程。拖到屏幕左边或右边会收成小拉手，移入鼠标即可展开。
- 单击后，主窗口或解锁小窗会显示关闭结果。
- 右键菜单可打开保险箱窗口、立即上锁、关闭全部远程桌面或隐藏悬浮球。打开窗口仍需正常解锁。
- 右键选择「隐藏悬浮球」会关闭自动显示。可在解锁小窗顶部或主界面底部重新开启「悬浮球」。位置和开关偏好保存在当前用户的
  `%LOCALAPPDATA%\CryptoVault\remote-button.json`，其中不含连接地址、账号或密码。

预填用户名时，程序每隔约 100 毫秒检查 Windows 系统凭据框。只有本次启动
远程桌面后出现、由系统 `CredentialUIBroker.exe` 托管、可确认归属于本次
`mstsc` 进程且唯一可见的凭据框，才会在前台稳定至少 400 毫秒后进入自动填入流程。
切换窗口、出现远程桌面对话框或检测中断都会重新计时。若系统没有提供可核实的
窗口归属信息，等待后会提示手动输入。上述时长不含网络连接和用户确认时间。

需要管理员权限时，程序通过 UAC 启动自身的 `--cred-inject` 实例。
密码通过本机回环 socket 和一次性随机令牌交接，不写入临时文件、命令行或环境变量。
授权后会再次核对原窗口句柄、宿主进程和窗口归属。输入期间每次按键都检查前台，
焦点改变时停止。拒绝授权或校验失败时，请在远程桌面窗口手动输入。

临时 `.rdp` 只含 IP+用户名（地址/用户名拒绝控制字符，防 `\r\n` 注入 `.rdp`
指令）。失败排查日志 `%TEMP%\cvault_rdp_debug.log`（不含密码，64 KiB 封顶）
默认关闭——因其中含窗口标题（RDP 地址）等信息，需先设置
`CRYPTOVAULT_DEBUG_LOG=1` 再复现问题才会写入。

### 内存卫生

Rust 侧主密码与派生密钥使用 `Zeroizing` 缓冲。C++ 接口借用 UTF-16 密码，复制出组合结果后擦除结果缓冲。Qt 和上游 C++ 代码产生的临时副本无法保证全部擦除。egui 输入框的撤销历史
会留存整段文本快照（`password` 模式不豁免），密码提交与上锁时会连控件
状态一并擦除。系统程序（mstsc/CredentialUIBroker）路径用
`GetWindowsDirectoryW` 查询而非环境变量，防恶意父进程用伪造
`SystemRoot` 指向假的 System32 钓走注入的密码。

## 开发

在 Windows x64 上运行项目根目录的 `build.bat`。需要 Rust 的 `x86_64-pc-windows-msvc` 工具链、Visual Studio C++ x64 构建工具和 Windows SDK、Ninja、Python 3、Perl、Windows PowerShell、`curl.exe` 和 `tar.exe`。脚本会查找 Visual Studio 的 CMake 工具附带的 Ninja 和 Git for Windows 附带的 Perl。

首次构建联网下载 Cargo 依赖、libsodium MSVC 静态库、Qt 5.15.19、jom 和 Botan 3.14.1。脚本核对固定的 SHA-256 摘要，`libsodium-sys-stable` 在解包时验证签名。C++ 库缓存在 `rust-app/target/kpxc`，清理后需重新构建。发布程序静态链接这些库，仍为单个 EXE。

在 PowerShell 运行 `.\CryptoVault.exe --sodium-info | Out-String` 可查看版本并用合成凭据自检，运行 `.\CryptoVault.exe --native-licenses | Out-String` 可查看许可。两条命令都不会打开保险箱。对外分发前请查看[源码来源、构建范围及 GPL 许可说明](rust-app/native/README.md)和 [libsodium 许可](rust-app/SODIUM-LICENSES.txt)。

```bat
:: 以下命令在项目根目录的 cmd.exe 中执行
cd rust-app
set "SODIUM_DIST_DIR=%CD%\target\sodium-dist-1.0.23"
powershell.exe -NoProfile -NonInteractive -File prepare-sodium.ps1
powershell.exe -NoProfile -NonInteractive -File native\prepare-native.ps1
cargo test --release --locked
cargo test --release --locked enhanced_setup_reopen_and_recover_gate_2gib -- --ignored
cargo test --release --locked one_gib_stream_roundtrip -- --ignored
:: 普通模式 1 GiB 完整导入还原测试约需 3 GiB 临时空间
cargo test --release --locked standard_one_gib_file_roundtrip -- --ignored
cargo build --release --locked

:: Windows E2E 需要 Python 和 PyNaCl，窗口截图还需 Pillow
cd ..
python test_enc3.py -v    :: ENC3 历史密文读取和 ENC5 SecretStream 跨语言读写
python test_enc4.py -v    :: v1 至 v4 跨语言读写，包含 v4 SecretStream 标签检查
python test_rust_e2e.py
python screenshot_lock.py --out rust-app\target\cv_shots

:: 重新打包 (构建并把 rust-app\target\release\cryptovault.exe 复制为 CryptoVault.exe)
build.bat
```

| 路径 | 说明 |
| --- | --- |
| `rust-app/src/crypto.rs`、`crypto/stream.rs` | 普通模式 Argon2id、ENC5 SecretStream 分块读写、旧 ENC3 SecretBox 解密 |
| `rust-app/src/enhanced.rs`、`enhanced/kdf.rs`、`enhanced/records.rs`、`hardware.rs`、`session_lock.rs` | ENC4 容器、各版派生与分块加解密、可选 YubiKey 与 Windows 锁屏通知 |
| `rust-app/src/vault.rs`、`vault/change.rs`、`vault/upgrade.rs` | 目录、清单、gatekey、连接记录、改密备份和回退 |
| `rust-app/src/win.rs` | Win32 FFI：剪贴板排除标记、UNICODE 注入、窗口识别、宿主校验 |
| `rust-app/src/rdp.rs` | mstsc 自动化 + 回环 socket 提权交接 + `--cred-inject` |
| `rust-app/src/gui.rs` | 应用状态、后台消息、会话与自动上锁 |
| `rust-app/src/gui/` | 窗口布局、主题、解锁、弹窗与文件操作 |
| `rust-app/native/`、`rust-app/build.rs` | KeePassXC 源文件、C++ 接口、依赖校验与静态链接 |
| `rust-app/test-vectors/` | 旧版 Rust 和 Python 生成的 ENC3 样本、ENC4 修订版 1、2 和原 Rust 实现的 v3 密文样本 |
| `CryptoVault.pyw` 等 | legacy Python 版（含其测试），保留作参考 |

已知边界：egui 文本框的内部撤销缓冲可能短暂持有输入内容（同进程内存）；
SSD 上覆写删除不保证不可恢复。
界面测试在独立的临时目录运行。测试脚本仅向测试窗口投递键盘事件，由 Windows
生成对应字符。默认不移动鼠标。设置 `CRYPTOVAULT_E2E_REAL_CLICK=1`
可在测试窗口处于前台时额外点击「修改密码」和「取消」。
E2E 使用遮罩探针验证可点击性。`CRYPTOVAULT_DEBUG_LOG=1` 时程序轮询
`CRYPTOVAULT_E2E_CLICK` 文件，指令四种——"x,y" 记录该坐标是否被弹窗遮罩
挡住；"exists:文件名" 检查密文路径拼接；"rect:控件名" 回报控件矩形
（真实点击取按钮中心，硬编码坐标会随 DPI/侧栏宽度漂移）；"modal:名"
回报 surface 内弹窗的开关状态（egui 弹窗不是 OS 窗口，枚举找不到）。
