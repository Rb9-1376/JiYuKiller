# JiYuKiller v3.2.0 发行说明（测试版）

> 面向**已获授权**的机房运维与网络安全教学测试环境。作者 **Rb9-1376**。
> 发布日期：2026-12-11

## 这一版做了什么

一句话：**把 Z 盘那批「极域反控制工具」的核心手法逐条拆开、逐条实现、逐条测试**，并把窗口化与键鼠屏蔽做得比原来的"改样式"更接近真实样本。

### 1. 容器式窗口化（重写）

| 项 | 旧实现 | v3.2 |
|---|---|---|
| 手法 | 改 `GWL_STYLE` + `SetWindowPos` | **自建容器窗口 + `SetParent`**，零侵入 |
| 画面 | 学生端仍按全屏尺寸绘制 → 裁切/黑边 | `FindRenderChild()` 找 `TDDesk Render Window`/`试卷` 子窗口，`Form.Resize → Follow()` 实时拉满 |
| 守护 | 一次性扫描 | **500ms 周期守护**，老师换广播模式（屏幕→黑屏→考试）自动补包裹 |
| 还原 | 恢复样式 | 恢复样式 + 原始 RECT + 注销容器 |

> 关键坑（已修）：只 `SetParent` 不改样式时，`SWP_FRAMECHANGED` 会让窗口管理器把窗口当顶层窗口挂回桌面，`GetParent()` 立刻变 0；必须先 `style &= ~WS_POPUP` 再 `WS_CHILD`。
> 第二个坑：容器 `Form` 若无人强引用会被 GC 回收，句柄销毁导致包裹"凭空失效"。

**自测**：`JiYuKiller.App.exe --prove-windowize` → **9 通过 / 0 失败**（识别→包裹→父窗口变容器→幂等→还原），证据图见 `_proof/windowize.png`。

### 2. 键鼠钩子自愈

`WH_KEYBOARD_LL` 每 **500ms 卸载重挂**（样本同款），并增加 `Block` / `Allow` 双态，避免被极域一次性卸掉后永久失效。

### 3. 进程级解除（12 项，落到「① 本机防御 → 进阶解除」）

- 逐线程强杀 `StudentMain`（对抗零保护进程，`TerminateThread` 逐线程）
- `NtSuspendProcess` 挂起 / `NtResumeProcess` 恢复（三态判定）
- 卸载极域注入的 hook（`LibTDProcHook64/32.dll`、`LibTDKeybd.dll`）
- 解除 `TDNetFilter` 限网（设备 `\\.\TDNetFilter`，IOCTL `0x120014`）
- 软解禁 U 盘（`TDFileFilterPort` 发 16 字节、首 DWORD `8`）
- 解 `TDKeybd` 键鼠驱动锁（IOCTL `0x220000`）
- 本窗口防截屏 / 关闭（`SetWindowDisplayAffinity` `WDA_EXCLUDEFROMCAPTURE`）
- 开关远程桌面（`fDenyTSConnections` + `TermService` + 防火墙组）
- 隐身桌面（`CreateDesktopW` 独立桌面 + 拉 explorer，30 秒看门狗自动切回）
- 杀「机房管理助手」随机名进程（按版本推算 + 启发式匹配）
- 工具箱同款策略解禁 10 项（CMD/注册表/任务管理器/锁定工作站/运行/限制软件/注销/关机按钮 + 2 个 IFEO debugger）
- `SCLTK 一键系统恢复` 补齐为三件套（原来只清了 IFEO）

### 4. 自检扩容

`JiYuKiller.Tests`：**89 通过 / 0 失败**（16 组），新增进程级操作、策略解禁、助手随机名推算、命令宏展开等 17 项。

## 下载

| 文件 | 用途 | 说明 |
|---|---|---|
| `JiYuKiller-3.2.0-setup-x64.exe` | **安装程序（推荐）** | 64 位；写开始菜单/桌面快捷方式 + 卸载项 |
| `JiYuKiller-3.2.0-setup-x86.exe` | 安装程序 | 32 位 |
| `JiYuKiller-3.2.0-portable-x64.exe` | **单文件免安装** | 双击即用，首次运行自解压到 `%LOCALAPPDATA%`，不写注册表 |
| `JiYuKiller-3.2.0-portable-x86.exe` | 单文件免安装 | 32 位 |

运行环境：Windows 10/11（x64 或 x86），需已安装 **.NET 10 Desktop Runtime**（4 个 exe 内已内置 App/Agent/Host 全部文件，但运行时仍需 Desktop Runtime）。

静默安装 / 卸载：

```bat
JiYuKiller-3.2.0-setup-x64.exe --silent
JiYuKiller-3.2.0-setup-x64.exe --uninstall
```

校验：见 `SHA256SUMS.txt`。

## 已知限制

1. **测试版**：接口与界面仍可能变动。
2. **H.264 屏幕流**只做帧计数与接口预留，未内置解码器（JPEG 路径完整可用）；要 H264 需自行接 ffmpeg。
3. **教师机远程控制**仍受协议限制：教师端不监听学生侧指令，只能走「2016 教师端 RCE / 4806 预认证写文件 / SMB 弱口令投放 Agent」三条路。
4. 进程级操作多数需要**管理员权限**；沙箱/受限账户下会优雅失败并给出提示。
5. 部分功能（PXE、DHCP 伪造、ARP 级手法）需要真实二层网络，虚拟环境只能验证报文正确性。

## 免责声明

本软件仅供**学习交流 / 技术研究 / 网络安全教学 / 自有设备运维自检**。禁止用于入侵、控制、干扰他人电脑与网络，禁止考试作弊、牟利、报复或任何违法用途。首次启动会强制阅读并确认免责声明九章条款。

© 2026 **Rb9-1376** 版权所有。未经书面许可不得去除作者署名、不得商业销售；转载或二次开发须保留署名与本声明。
