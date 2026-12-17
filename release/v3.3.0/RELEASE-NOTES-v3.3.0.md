# JiYuKiller 3.3.0（测试版 / Beta）发布说明

> 作者：**Rb9-1376** ｜ 日期：2026-12-17 ｜ 主题：**真机实战回灌** —— 在装有真实极域教师端 V6.0 2016 的机房环境里，把工具箱每一个能安全执行的功能跑了一遍，按实测缺陷修完再测，直到全部通过。

## 一、这一版修了什么

| # | 真机现象 | 根因 | 修复 | 复测结果 |
|---|---|---|---|---|
| 1 | ② 密码破解 / Host `uninstall-passwd`：Knock 学生端口令解出乱码 | 解密时把 `0x504C4345`、`0x454C4350` 各作用在一个双字上；且 `ReadKnockPassword` 只查 `e-Learning Class`，真机 `Knock1` 在 `…\e-Learning Class\Student` 下 | 正确算法：两把密钥连续 XOR **同一个** 4 字节双字（等效 `0x150F0F15`），步进 4；注册表路径补 `Student` 与 `V6.0` 族。S 模式即时脚本 `Decode-Knock` / `Read-JiYuPwd` 同步 | 真机 112 字节 `Knock1` 解出 `123456`；极域周期轮换后新值解出 `snfjzx`；卸载密码 `123456` |
| 2 | ① 本机防御状态栏：极域明明在线却显示「未运行」；真教师机报文被误判为「教师端在线」 | 进程状态用「无 .exe 的进程名」与检测表（`StudentMain.exe`）比较；假教师端把广播的 `OONC/CANC` 当成在线教师 | 状态栏比较前统一去 `.exe` 并忽略大小写；`FakeTeacherServer` 只在 `ConfiguredTeacherIp` 明确配置时才把该 IP 当教师 | 状态栏正确显示 `极域：学生端在线 ｜ 机房小助手：运行中` |
| 3 | `jiyu <ip> msg` 抛 `System.FormatException: The input string '' was not in a correct format. at JiYuPacket.IpBytes`，Host 未处理异常退出 | `new FakeTeacherServer()` 的 `TeacherIp` 默认空串，`BuildMessage("")` 解析 IP 失败 | `TeacherIp` getter 未配置时兜底本机第一个非回环 IPv4；过滤逻辑改用 `ConfiguredTeacherIp`；GUI 批量发消息改用 `_jy.TeacherIp` | Host `jiyu 192.168.110.141 msg …` 正常发出 926B DMOC；单测 2 项回归 |
| 4 | ③ 局域网扫描：`.224–.239` 十余个不存在地址全部「在线」，MAC 都是 `01-00-5E-6E-A8-C0`；本机不在结果里；主机名带 `.localdomain` | `SendARP` 对未解析地址返回组播 MAC 被当存活证据；`ScanSubnetAsync` 遇本机直接 `return`；反向 DNS 返回 FQDN | 新增 `IsUsableMac`（拒绝组播位/全 F/全 0），`ResolveMac` 过滤；本机带网卡 MAC 入列；主机名取首段；`GetLocalMac(ip)` 改为按 IP 找对应网卡 | 真机 `scan 192.168.110`：**共 4 台**（192.168.110.1 `LXW`、.2、.140 `DESKTOP-67BJ5VG`、本机 .141 `STUDENT 00-0C-29-02-57-AE`），无幽灵条目 |
| 5 | ⑨ SMB 弱口令扫描：27 个口令 **48ms** 报「未命中」 | .NET 10 默认不带 GBK 代码页；`SmbPwn.Run` 里 `Encoding.GetEncoding("GBK")` 抛 `NotSupportedException` 被 catch 吞掉 → `net use` 一次都没执行 | 新增 `Core\EncodingSetup.cs`（`[ModuleInitializer]` 注册 `CodePagesEncodingProvider`）；`SmbPwn` 编码读取失败回退 UTF-8；`TryAll` 对「全部 <3ms 返回」给出明确告警而非假阴性 | 真机对教师机 27 口令实跑 **3678ms**（`net use` 真实执行），未命中；本地单测新增 GBK 断言 |
| 6 | `ghost-test` 在真学生机上 3 过 1 败 | 断言要求本机不能有 `StudentMain.exe`，但真机房学生端本来就在运行 | 发现真实学生端在跑时改为验证「幽灵端上线 + 花名册解析」，不接管真学生端进程 | 真机 `ghost-test` **3 通过 / 0 失败** |

## 二、真机实战记录（学生机 `Student` 192.168.110.141 → 教师机 192.168.110.140）

| 功能 | 命令 / 入口 | 真机结果 |
|---|---|---|
| 扫描 | `scan 192.168.110` | 修复后 4 台在线，含本机与教师机，耗时约 57s |
| 密码 | `uninstall-passwd` / `jfglzs` | 卸载密码 `123456`；Knock 学生端口令随轮换解出 `123456` → `snfjzx`；助手临时密码五套公式输出正常 |
| 假教师端 | `sim-teacher` | **5 通过 / 0 失败**（3 台模拟学生注册、关机/消息/黑屏下发、信息解析）；真教师机在线时花名册多出真教师，属预期 |
| 幽灵学生 | `ghost-test` | **3 通过 / 0 失败**（教师端看到 3 台在线主机、主机名 `GHOST-PC-07`、OS 解析） |
| 静默关机 | `silent-demo` | **4 通过 / 0 失败**（伪造源 IP 被学生端接受并按源 IP 鉴权；非教师 IP 同包被拒；原始 socket 伪造需管理员） |
| PXE / DHCP / TFTP | `pxe-test` | **9 通过 / 0 失败**（TFTP 1200B/3 块一致） |
| 文件读取 | `media-down 192.168.110.140 C:\Windows\win.ini` | 4806 预认证读成功，92 字节，内容正确；随后教师机 `TeacherMain`（PID 5624）仍存活 |
| 教师机盲打 RCE | `teacher-vuln 192.168.110.140 calc 80` | 发送 240 个数据报；教师机会话 1 在数秒内出现 **10 个 `calc.exe`**（盲打命中）；`TeacherMain` **未崩溃、仍在运行**；已通过运维通道清理全部 calc 进程 |
| Agent 控制面 | `demo`（会话 1 交互桌面） | info / exec / screenshot（**19,423 B**）/ screenstart（2fps×3.2s 收到 **6 帧**）/ fileput+fileget / kill 全通过 |
| Agent 控制面（会话 0） | `demo`（Nezha SYSTEM 会话 0） | `screenshot: ok=False bytes=0`、`收到帧=0`，Agent 日志「截图失败: 句柄无效」—— Windows 会话 0 隔离限制，非代码缺陷；服务方式部署时截屏/看屏需在交互会话另起 Agent |
| 13 个页签 | `--tab N --snapshot`（会话 1） | 13 张真机截图全部成功，无空白页、无控件截断 |

## 三、测试账本

| 测试集 | 结果 |
|---|---|
| `JiYuKiller.Tests`（主程序，含本版新增 9 项：2 项 TeacherIp、4 项扫描 MAC、3 项 SMB/GBK） | **102 通过 / 0 失败** |
| `Test-JiYuKiller-Live.ps1`（S 模式即时脚本，已同步 Knock 修复并升 3.3.0） | **103 通过 / 0 失败** |
| `Test-ExitSMode.ps1`（免 S 模式引导） | 50 通过 / 0 失败（未改动，沿用） |
| 真机 Host 实测 | scan / uninstall-passwd / jfglzs / sim-teacher / ghost-test / silent-demo / pxe-test / media-down / teacher-vuln / demo 见上表 |

## 四、交付文件（SHA256 见同目录 `SHA256SUMS.txt`）

| 文件 | 大小 | 说明 |
|---|---|---|
| `JiYuKiller-3.3.0-setup-x64.exe` | 见目录列表 | 安装程序（64 位引导），内嵌 App + Agent + Host 全部 payload |
| `JiYuKiller-3.3.0-setup-x86.exe` | 见目录列表 | 安装程序（32 位引导） |
| `JiYuKiller-3.3.0-portable-x64.exe` | 见目录列表 | 单文件免安装（64 位引导） |
| `JiYuKiller-3.3.0-portable-x86.exe` | 见目录列表 | 单文件免安装（32 位引导） |
| `JiYuKiller-SMode-Live-v3.3.0.zip` | 见目录列表 | S 模式 / 还原卡机房免 exe 即时脚本套件（Live.ps1 升 3.3.0） |

静默安装与卸载：

```powershell
JiYuKiller-3.3.0-setup-x64.exe --silent        # 默认装到 Program Files\JiYuKiller
JiYuKiller-3.3.0-setup-x64.exe --uninstall     # 静默卸载
```

## 五、已知限制（如实说明）

1. **盲打 RCE 无回显**：`teacher-vuln` 只能确认「教师机弹出了 calc」，不能返回执行输出；命中率与教师端版本、内存布局有关，本版仅对 2016 版 4705 端口实测，2021 版 4988 未实测。
2. **SMB 横向三连（smb-kill / smb-exec / smb-push）** 需要先命中弱口令；本机房教师机 27 个常见口令未命中，因此这三条只做了代码路径与单测，未在真机拿到凭据执行。
3. **`media-up`（4806 上传）** 注释明确写「上传后教师端必崩溃一次」，属破坏性操作，未在真教师机执行；仅验证了只读的 `media-down`。
4. **会话 0 隔离**：以服务 / SYSTEM 会话方式运行的 Agent 无法截屏与推流（Windows 限制）；交互会话 1 中实测正常。通过 `smb-push` 注册的服务版 Agent 若需要看屏，需再在用户会话拉起一份。
5. **Knock 是动态口令**：真极域学生端会周期轮换 `Knock1`，每次读取当前值解密，不存在固定口令。
6. 本地开发机单测中 `NtSuspendProcess(自身)` 因非管理员返回 `OpenProcess 失败：5`，属预期降级；真机以管理员运行时可用。

## 六、免责声明与版权

本软件仅供**已授权的机房运维、教学研究与 CTF/安全测试**使用；禁止用于非法控制他人计算机。所有渗透类功能必须在你拥有或已获明确书面授权的设备上使用。真机实测中弹出的计算器进程已全部清理，教师端主程序全程存活。

© 2026 **Rb9-1376** ｜ 联系：1709854716@qq.com ｜ 许可证：LICENSE（非商业许可 v1.0）
