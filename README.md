# 加密保险箱 (CryptoVault)

桌面敏感文件（密码、IP 列表等）加密工具。**Rust 版为现役实现**（`rust-app/`），
Python 版（`CryptoVault.pyw`）保留为 legacy 参考，两者密文完全互通。

- **算法**：Argon2id 密钥派生（256 MiB / 3 轮）+ XSalsa20-Poly1305 认证加密
  （RustCrypto 纯 Rust 实现，无 C 依赖）
- **密文格式**：`[ENC3][盐16B][nonce24B][密文+MAC16B]`，与旧版逐字节兼容；
  Base64 粘贴码为同一格式套 urlsafe Base64
- **互通已验证**：`.gatekey` / `.enc` / `.rdp_profiles` 新旧程序互相可开
  （`rust-app/test-vectors/` + `test_rust_e2e.py`）

## 使用

双击 `CryptoVault.exe`（约 3.5 MB 单文件，无需运行时）。桌面快捷方式无需改动。

**开窗即锁 + 闲置自动上锁**：启动时只弹出一个密码框小窗（与旧版一致，不显示主界面）；
输入主密码解锁后展开为完整主窗口；**10 分钟无操作自动上锁**
（`CRYPTOVAULT_LOCK_SECONDS` 可覆盖，非数字自动回落默认值）——清掉会话密码与明文显示、
清除剪贴板里由本工具放入的明文、缩回密码框小窗。

**密文统一存放在程序目录下的「加密文件」子目录**。顶部工具栏 = 全局/创建类操作；
右键列表条目 = 查看/还原/复制到/重命名/打开所在文件夹/删除（二次确认）。
**拖拽文件到窗口 = 自动加密**（复用会话主密码，加密后可选覆写删除原件；
`.enc` 和文件夹跳过）。双击条目即查看并复制到剪贴板。

六个功能：加密文件 / 加密文本 / 加密→Base64 / Base64→解密 / 查看密文 / 还原文件，
外加「远程桌面」。

**密码是唯一密钥，忘了无法找回。**

### 内存与剪贴板

- 会话主密码、RDP 密码以 `Zeroizing` 缓冲持有，drop 即零化；
  派生密钥同样零化。改密码前自动备份到 `加密文件\.pwchange_backup`，完成即删。

- 明文复制到剪贴板时附加 Windows 排除格式
  （`ExcludeClipboardContentFromMonitorProcessing`，Win10 1809+ 生效），
  **开着 Win+V 历史也不会留痕**；60 秒后/上锁/退出时自动清除
  （期间你复制过别的内容则不动）。

### 远程桌面（mstsc）自动填入

填 IP / 用户名 / 密码 → 自动启动 mstsc（绝对路径，防同目录伪造程序）→
自动点掉安全警告 → 自动填凭据。连接记录加密保存在 `.rdp_profiles`，
主密码打不开时不会静默覆盖旧记录。

**一键关闭远程**：主窗口工具栏与锁定态密码框小窗均有「关闭远程」按钮，
无需确认、锁定态无需解锁——强制结束本机**全部** mstsc 进程（含手动打开
的；只结束映像路径与真实 System32\mstsc.exe 一致的进程，同名假程序不碰），
服务端会话保留、可随时重连。闲置自动上锁不联动关闭远程桌面。

Windows 安全中心凭据框（安全桌面）需提权注入：程序弹 UAC 拉起**自身的**
`--cred-inject` 子命令实例（单文件自重启，无第二个可替换的提权面）。
密码经本机回环 socket + 一次性随机令牌交接——**不落盘、不进命令行与环境**；
注入前校验凭据框确由系统 `CredentialUIBroker.exe` 宿主（防同名窗口类伪造），
注入期间前台变化即中止，助手用毕零化内存退出。拒绝 UAC 则提示手动输入。

临时 `.rdp` 只含 IP+用户名（地址/用户名拒绝控制字符，防 `\r\n` 注入 `.rdp`
指令）。失败排查日志 `%TEMP%\cvault_rdp_debug.log`（不含密码，64 KiB 封顶）
默认关闭——因其中含窗口标题（RDP 地址）等信息，需先设置
`CRYPTOVAULT_DEBUG_LOG=1` 再复现问题才会写入。

### 内存卫生

主密码以 `Zeroizing` 持有，失败即清零；剪贴板明文带排除标记（不入
Win+V 历史/云同步），上锁/60 秒/退出三道清理。egui 输入框的撤销历史
会留存整段文本快照（`password` 模式不豁免），密码提交与上锁时会连控件
状态一并擦除。系统程序（mstsc/CredentialUIBroker）路径用
`GetWindowsDirectoryW` 查询而非环境变量，防恶意父进程用伪造
`SystemRoot` 指向假的 System32 钓走注入的密码。

## 开发

```bat
:: 依赖: Rust 工具链 (https://rustup.rs, MSVC 目标)
cd rust-app
cargo test --release      :: 加密核心 + Python 兼容向量等 9 项单测
cargo build --release

:: E2E: Python 生成的 gatekey → Rust 解锁 → 闲置自动上锁 (PostMessage 注入, 不抢前台)
cd ..
python test_rust_e2e.py

:: 重新打包 (构建并把 rust-app\target\release\cryptovault.exe 复制为 CryptoVault.exe)
build.bat
```

| 路径 | 说明 |
| --- | --- |
| `rust-app/src/crypto.rs` | Argon2id + XSalsa20-Poly1305，ENC3 格式（含 Python 向量单测） |
| `rust-app/src/vault.rs` | 目录/清单/gatekey/连接记录 |
| `rust-app/src/win.rs` | Win32 FFI：剪贴板排除标记、UNICODE 注入、窗口识别、宿主校验 |
| `rust-app/src/rdp.rs` | mstsc 自动化 + 回环 socket 提权交接 + `--cred-inject` |
| `rust-app/src/gui.rs` | egui 界面（全部功能、自动上锁、拖拽） |
| `rust-app/test-vectors/` | Python 版生成的兼容性测试向量 |
| `CryptoVault.pyw` 等 | legacy Python 版（含其测试），保留作参考 |

已知边界：egui 文本框的内部撤销缓冲可能短暂持有输入内容（同进程内存）；
SSD 上覆写删除不保证不可恢复；注入式 UI 自动化（SendInput/WM_KEYDOWN 投递
鼠标按键消息）对本程序窗口不可用（winit 输入管道限制——键盘需 KEYDOWN+WM_CHAR
成对投递，鼠标按键消息则完全不进事件管道），对 mstsc 等原生窗口不受影响。
E2E 因此用"遮罩探针"验证可点击性：`CRYPTOVAULT_DEBUG_LOG=1` 时程序轮询
`CRYPTOVAULT_E2E_CLICK` 文件，指令四种——"x,y" 记录该坐标是否被弹窗遮罩
挡住；"exists:文件名" 检查密文路径拼接；"rect:控件名" 回报控件矩形
（真实点击取按钮中心，硬编码坐标会随 DPI/侧栏宽度漂移）；"modal:名"
回报 surface 内弹窗的开关状态（egui 弹窗不是 OS 窗口，枚举找不到）。
