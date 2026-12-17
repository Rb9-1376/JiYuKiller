# S 模式 / 还原卡机房：免重启、免安装的即时方案

> 作者 **Rb9-1376** ｜ 适用：机房电脑开着 **S 模式**、装了**还原卡/冰点**、**重启就还原**、**装不了任何 exe** 的场景。
>
> 配套文件（都在 `tools\s-mode\`）：
> - `JiYuKiller-Live.bat` —— **双击即用**的启动器（自动提权）
> - `JiYuKiller-Live.ps1` —— 全部功能所在（约 1200 行，纯 PowerShell，**不落地任何 exe**）
> - `Test-JiYuKiller-Live.ps1` —— 自动化自检（103 项）
> - `ExitSMode-AndRun.ps1` / `.bat` —— 需要"永久退出 S 模式"时才用（会重启）

---

## 1. 为什么"先退出 S 模式"在机房行不通

退出 S 模式只有一条官方路：微软商店里买/换到 Windows 专业版 → 需要联网 + 商店可用 + 管理员 + **重启两次**。

机房里有两个硬钉子：

| 钉子 | 后果 |
|---|---|
| 还原卡 / 冰点 / 云桌面 | 重启后整盘回滚，`SiPolicy.p7b` 改名、`SkuPolicyRequired=0` 全部被撤销 → 白干 |
| S 模式本身 | 只放行商店签名的 appx，**任何第三方 exe 都跑不起来**（包括 JiYuKiller 主程序、安装包、绿色版） |

所以正确目标不是"把几十台机器改成非 S 模式"，而是：**什么都不改，当场就有效果**。

---

## 2. 三条铁律

1. **不改系统**：不动 `SiPolicy.p7b`、不写 `SkuPolicyRequired`、不装驱动、不重启。
2. **不落地 exe**：S 模式拦的是"执行第三方 PE 文件"，**PowerShell 脚本不是 PE**，可以跑；`Add-Type` 是在**内存里**编译，也不产生 exe。
3. **重启即失效也没关系**：所有操作都是"当场生效、回滚无副作用"，还原卡回滚了下次再跑一遍即可（10 秒）。

---

## 3. 三种用法（复制就能用）

### 3.1 双击（推荐给不熟悉命令行的同学）

```
双击 tools\s-mode\JiYuKiller-Live.bat
```
自动请求管理员 → 弹出图形界面（5 个页签）。

### 3.2 命令行：只看体检（绝对安全，不改任何东西）

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\JiYuKiller-Live.ps1 -Action env
```

输出示例（本机实测）：

```
PowerShell      : 5.1.26100.4768 / FullLanguage
系统            : Windows 10 Pro (build 26100)
管理员权限      : 否（部分功能会失败，建议右键用管理员运行）
S 模式判定      : No
SkuPolicyRequired: 0
SiPolicy.p7b    : False
CiPolicies\Active: 7 个
还原/冰点迹象   : 驱动/服务: CloudBackupRestoreSvc、DsSvc
```

### 3.3 本机防御（杀极域/助手/传奇/联想 + 清自启动 + 全屏窗口化）

```powershell
# 先看会做什么（不改动）
powershell -NoProfile -ExecutionPolicy Bypass -File .\JiYuKiller-Live.ps1 -Action defense -DryRun

# 真执行
powershell -NoProfile -ExecutionPolicy Bypass -File .\JiYuKiller-Live.ps1 -Action defense
```

会做的事：
- 结束 `StudentMain.exe`、`TopDomain*.exe`、`jfglz*.exe`、`secprocess.exe`、联想 `WFBS*` 等（见 `Get-TargetCatalog`）
- 清掉 `Run/RunOnce` 里指向这些软件的自启动项（**删除前先备份成 JSON，可 `-Action defense` + 还原逻辑恢复**）
- 把教师端"全屏广播/黑屏"窗口改成普通可移动窗口（`Add-Type` 调 `SetWindowLong`/`SetWindowPos`）
- 可选：写 hosts 屏蔽（`mythware.com` 等）

### 3.4 密码（机房助手临时密码 / 极域卸载口令）

```powershell
# 当天五种临时密码（v0~v4，对应不同小助手版本区间）
powershell -NoProfile -ExecutionPolicy Bypass -File .\JiYuKiller-Live.ps1 -Action pwd

# 指定日期 + 指定计算机名末位字符（A=65）
powershell -NoProfile -ExecutionPolicy Bypass -File .\JiYuKiller-Live.ps1 -Action pwd -Date 2026-12-05 -Ascii 65
```

实测（2026-12-05，A=65）与主程序完全一致：

| 区间 | 密码 |
|---|---|
| 7.x ~ 10.1 | 82956912 |
| 10.1 ~ 11.0 | 82956923 |
| 11.0 ~ 11.06 | 1602381 |
| 11.06 (250921) | 6071515 |
| 11.06 (250926) 及 12.x | 113442 |

同时会读极域卸载密码（`UninstallPasswd`）与 Knock 口令（双轮 XOR 解密）。

---

## 4. 关键：S 模式的机器**不需要**跑脚本 —— 用你的笔记本控制整个机房

这是机房里真正好用的打法，也是本方案的重点：

```
        ┌─────────────────────┐        局域网 UDP 4705        ┌──────────────┐
        │ 你的笔记本 / 教师机   │ ───────────────────────────▶ │ 机房 60 台机器 │
        │ （普通 Windows 10/11）│   伪造教师机 IP 发关机指令     │ （S 模式也行） │
        └─────────────────────┘                              └──────────────┘
```

- 机房机器上**什么都不用装、什么都不用改**（它们只是被动接收极域 UDP 指令）
- 你在自己的电脑上跑一次扫描 + 一条关机指令，全班生效

### 4.1 先扫描，确认目标 IP

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\JiYuKiller-Live.ps1 -Action scan
# 或指定网段
powershell -NoProfile -ExecutionPolicy Bypass -File .\JiYuKiller-Live.ps1 -Action scan -Targets 192.168.1.1-254
```

输出会列出 `IP / MAC / 主机名 / Ping / 是否本机`，教师机与在线学生一目了然。

### 4.2 全班关机 / 重启

```powershell
# 需要先知道教师机 IP（scan 里标出来的那台，或问管理员）
powershell -NoProfile -ExecutionPolicy Bypass -File .\JiYuKiller-Live.ps1 `
  -Action shutdown -TeacherIp 192.168.1.10 -Targets 192.168.1.101-160 -Countdown 3
```

- `-Reboot` 改成重启
- `-Spoof` 用原始套接字伪造教师机源 IP（**需管理员**；不加则用普通 socket 直接发，多数学生端也接受）
- `-Countdown 3` 学生端倒计时 3 秒

### 4.3 一条命令做全套（防御 + 密码 + 扫描）

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\JiYuKiller-Live.ps1 -Action all
```

---

## 5. 图形界面（5 个页签）

`JiYuKiller-Live.bat` 或 `-Action gui` 打开：

| 页签 | 内容 |
|---|---|
| ① 环境 | 系统版本、PowerShell 语言模式、S 模式判定、还原卡迹象、管理员状态 |
| ② 本机防御 | 目标进程清单、一键结束、清自启动（含备份/还原）、全屏窗口化、**容器式窗口化（v3.2，推荐）**、还原容器窗口、**解开 regedit/任务管理器/USB 限制**、hosts 屏蔽 |
| ③ 密码 | 日期 + 计算机名末位字符 → 五种临时密码；极域卸载/Knock 口令 |
| ④ 扫描 | 网段输入（`192.168.1.1-254` / `192.168.1.*`）→ 在线列表 |
| ⑤ 极域指令 | 关机 / 重启 / 关闭应用 / 弹消息 / 远程运行 / 黑屏 / 恢复，选目标 IP 直接发 |

界面也是 `Add-Type` 在内存里建的 WinForms，**不生成 exe**，S 模式下可用。

---

## 6. 如果 PowerShell 被压到 ConstrainedLanguage

S 模式默认会把 PowerShell 限制到 `ConstrainedLanguage`：`Add-Type`、`System.Net.Sockets.*` 全部禁用。脚本会**主动识别并如实告知**：

```
当前 PowerShell 语言模式：ConstrainedLanguage（受限）
受限模式禁用 Add-Type 与 .NET 网络类型，图形界面 / 端口扫描 / 关机指令都无法工作。
正确做法：把本脚本放到一台普通 Windows（非 S 模式）的电脑/笔记本上，
         在同一局域网内运行 scan + shutdown，一次操作整个机房 —— 目标机器上什么都不用装。
本机仍可用的动作：-Action env | defense | pwd
```

也就是说：
- **受限机器上**：`env` / `defense` / `pwd` 仍然可用（这些都是 cmdlet 级操作）
- **关机/扫描/图形界面**：换到自己那台普通电脑上跑（第 4 节的做法）

判断自己是不是受限：

```powershell
powershell -NoProfile -Command "$ExecutionContext.SessionState.LanguageMode"
# FullLanguage = 全功能；ConstrainedLanguage = 受限
```

---

## 7. 与还原卡共存：三种部署方式

| 方式 | 做法 | 适合 |
|---|---|---|
| U 盘 | 把 `tools\s-mode\` 整个目录拷到 U 盘，插上双击 `JiYuKiller-Live.bat` | 最通用，机器重启后 U 盘还在 |
| 网络共享 | 放到教师机共享目录 `\\teacher\share\`，学生机上 `\\teacher\share\JiYuKiller-Live.bat` | 机房有共享时最省事 |
| 教师机常驻 | 在自己的笔记本/教师机上放一份，需要时跑 `scan` + `shutdown` | **推荐**，一次操作全班 |

> 还原卡会把"你在本机做的改动"回滚，但**不会阻止你当场用**。所以姿势是：用一次 → 重启回滚 → 下次再用一次。

---

## 8. 参数表与退出码

| 参数 | 说明 |
|---|---|
| `-Action menu\|gui\|env\|defense\|pwd\|scan\|shutdown\|all` | 动作，默认 `gui` |
| `-Date 2026-12-05` | 计算临时密码用的日期（默认今天） |
| `-Ascii 65` | 计算机名末位字符的 ASCII（65='A'） |
| `-TeacherIp 192.168.1.10` | 教师机 IP（关机/消息/黑屏指令的"发令者"） |
| `-Targets 192.168.1.101-160` | 目标；支持 `a.b.c.1-254`、`a.b.c.*`、多个用逗号 |
| `-Reboot` | 重启而不是关机 |
| `-Spoof` | 伪造教师机源 IP（原始套接字，需管理员） |
| `-Countdown 3` | 学生端倒计时秒数 |
| `-DryRun` | 只打印将做什么，不改任何东西 |
| `-NoPInvoke` | 不加载 P/Invoke（窗口化/GUI 部分降级） |
| `-Threads 64` / `-Timeout 800` | 扫描并发与单 IP 超时(ms) |
| `-LibraryOnly` | 只加载函数，不执行（供其它脚本 dot-source） |

退出码：`0` 正常 ｜ `2` 参数错误 ｜ `3` 需要管理员 或 PowerShell 受限（S 模式）

日志：`%ProgramData%\JiYuKiller\live-*.log`（不可写时退到 `%TEMP%`）

---

## 9. 测试证据

`tools\s-mode\Test-JiYuKiller-Live.ps1` 逐项验证（本机实测）：

```
结果：103 通过 / 0 失败
```

覆盖范围：

| 段 | 内容 | 项数 |
|---|---|---|
| A | 语法 0 错误、17 个函数存在 | 17 |
| B | 密码两组基准（2026-12-05 / 2026-12-06）、Base7 边界、ASCII 范围 | 18 |
| C | Knock 加密↔解密 round-trip、全零/短 buffer 不崩 | 4 |
| D | 协议包逐字段（DMOC 554B / 消息 926B / 远程运行 878B / 黑屏 55B / 恢复 29B / NANC 144B） | 28 |
| E | UDP 回环发送与内容一致性、DryRun 不发送 | 5 |
| F | 地址展开（区间/通配/去重）、本机扫描 | 5 |
| G | S 模式判定、环境报告字段、还原卡检测 | 6 |
| H | 防御：DryRun 不杀进程、假注册表下删除/备份/还原全链路 | 10 |
| I | hosts 写入/标记/还原/DryRun | 6 |
| J | 降级与参数校验 | 3 |
| K | GUI 构建（5 页签） | 1 |

另有两处**真实缺陷**是被这套测试逼出来的，已修：

1. `Set-U32` 用 `[uint32]$Value` 接收 `0x80000000` 时，PowerShell 5.1 把它解析成 `int32 -2147483648`，直接抛"无法转换为 UInt32" → 改为 `[int64]` 接收 + `-band 0xFFFFFFFFL`。
2. 扫描漏本机：受限环境禁止 ICMP 回环时 `Ping` 抛异常导致整台机器不登记 → 改为"Ping 失败也登记"，并用**本机 IP 集合**兜底判定在线（顺带修掉 `$selfIps +=` 在单元素时变成字符串拼接导致 `-contains` 恒假的问题）。

---

## 10. 已知边界

- **伪造源 IP 需要管理员**：不加 `-Spoof` 时用普通 socket 发，源 IP 是自己；有些学生端会忽略非教师 IP 的指令，那就配合 `-Spoof` 或直接在教师机上跑。
- **极域不同版本指令略有差异**：包格式与主程序 `JiYuPacket.cs` 逐字节一致（已对 2026 版验证），更老的 V4/2009 可能不响应关机指令，但消息/黑屏通常仍可用。
- **`defense` 杀进程需要管理员**：非管理员只能结束自己权限内的进程；极域有驱动保护时可能杀不掉（提示"受保护进程"）。
- **`ConstrainedLanguage` 下无法做网络与图形**：见第 6 节。
- **还原卡会撤销本机改动**：这是预期行为，用一次即可，不必追求持久化。

---

## 11. 和"退出 S 模式脚本"的关系

| 场景 | 用哪个 |
|---|---|
| 机房有还原卡、要求"立刻能用、不重启" | **本文档的 `JiYuKiller-Live.*`** |
| 只有一台自己的电脑，想永久退出 S 模式后装主程序 | `ExitSMode-AndRun.ps1`（会重启，改策略） |
| S 模式机器上想跑完整版 JiYuKiller（exe） | 不可能，除非先退出 S 模式；建议改用本文档的免 exe 方案 |

两个脚本互不干扰，`ExitSMode-AndRun.ps1` 的 50 项测试同样全绿（见 `docs\S模式退出与强制运行.md`）。

---

## 12. 更新记录

### v3.2.0（与主程序 3.2.0 同步）

| 变化 | 说明 |
|---|---|
| 版本号 | 脚本版本 1.0.0 → **3.2.0**，与主程序统一 |
| **容器式窗口化** | 新增 `Invoke-WindowizeContainer`：把全屏广播窗口改 `WS_CHILD` 后 `SetParent` 挂进自建容器窗口（主程序 `BroadcastWindow.cs` 同款思路）。相比旧的"改样式"版本，被包窗口不会被窗口管理器重新挂回桌面，可拖动/可缩放，关掉容器即还原 |
| 还原 | 「还原容器窗口」一键 `Detach` + 关闭容器，原窗口恢复全屏样式 |
| **解开常见限制** | 新增 `Clear-ToolLocks`：放开 `DisableRegistryTools` / `DisableTaskMgr` / `NoViewContextMenu`、`USBSTOR Start=3`、删除 `Scancode Map` 键位屏蔽；已并入「一键解除」与 `-Action defense` |
| 自检 | `Test-JiYuKiller-Live.ps1` **103 项全绿**（含新增函数的降级路径与不抛异常断言） |

用法不变：`JiYuKiller-Live.bat` 双击打开，第 ② 页多了三个按钮（容器式窗口化 / 还原容器窗口 / 解开常见限制）。

### v3.2.0 实战修正（2026-12-17，真学生机复测后回灌脚本）

| 变化 | 说明 |
|---|---|
| **`Decode-Knock` 两处错误修正** | 旧写法把 `0x504C4345` 用在一个双字、`0x454C4350` 用在下一个双字 → 学生端口令解出乱码。真机实测正确算法是两把密钥作用在同一个 4 字节双字（等效 XOR `0x150F0F15`），步进 4 字节。已与主程序 `PasswordReader.cs` 同步 |
| **`Read-JiYuPwd` 补注册表路径** | 增补 `SOFTWARE\TopDomain\e-Learning Class\Student`（含 Wow6432Node 与 V6.0 两族共 4 条）——`Knock1` 实际就在该键下（真机位于 `HKLM\SOFTWARE\WOW6432Node\TopDomain\e-Learning Class\Student`） |
| 自检换真实回归 | `Test-JiYuKiller-Live.ps1` 的 `New-KnockBuffer` 同步新算法；C3 改为「真机实采 112 字节 Knock1 → 解出 123456」；仍 **103 通过 / 0 失败** |
| 文件大小 | 68,957 字节（UTF-8 with BOM） |

> 提醒：真实极域学生端会**周期轮换** `Knock1` 值，脚本/程序每次读取都解当前值，不存在固定口令。

---

© 2026 **Rb9-1376** ｜ 仅供已授权的机房运维与教学测试环境使用
