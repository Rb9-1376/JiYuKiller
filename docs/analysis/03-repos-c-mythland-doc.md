# 逆向分析报告：三个极域相关仓库 + Mythland V1.5 套件

> 分析对象：
> 1. `D:\MyGitProjects\JiYuKiller\_src\repos\MythKit`
> 2. `D:\MyGitProjects\JiYuKiller\_src\repos\Third-party-JiYu-Teacher-Endpoint`
> 3. `D:\MyGitProjects\JiYuKiller\_src\repos\MythwareTeacherVuln-2016`
> 4. `D:\MyGitProjects\JiYuKiller\_src\mythland\Mythland_Release_V1.5`

---

## 一、MythKit（机房工具包）

### 1.1 语言 / 构建方式
- **语言**：C#（WPF 桌面应用），目标框架 .NET Framework 4.7.2。
- **UI 框架**：iNKORE.UI.WPF.Modern（Fluent Design 风格），Windows 7~11。
- **构建**：`MythKit.sln` + `MythKit/MythKit.csproj`；依赖通过 `packages.config` 管理，用 **Costura.Fody** 将依赖 DLL 嵌入 EXE（Fody 编织器，见 `MythKit/FodyWeavers.xml`）。
- **版本**：`App.xaml.cs:20-21` → `VERSION = "1.3.1"`，`VERSION_SUFFIX = "Snapshot 3"`。
- **单实例**：`SingleInstanceManager.cs` 支持第二实例把 `mythkit://` URI 参数转发给已运行实例（`App.xaml.cs:86-102`）。

### 1.2 功能清单
1. **主页（Home）**：极域学生端状态检测（Running/NotRunning/Invalid）、启动/结束 StudentMain.exe、**读取极域教师密码**（卸载密码/加密密码两种算法）。
2. **任务管理（TaskManager）**：后台任务框架，管理攻击任务生命周期（`Tasks/TaskManager.cs`、`Pages/TaskManager/`）。
3. **重放攻击（ReplayAttack）**：向局域网内学生端/教师端发送构造好的极域 UDP/TCP 报文，内置 7 种攻击模式（见下）。支持 URI 协议 `mythkit://attack/recommend?target=<IP>&params=<JSON>` 一键导入参数（`App.xaml.cs:104-143`，LITE 编译版禁用）。
4. **限制解除（RestrictionsRemoving）**：恢复被机房管理软件（jfglzs 助手、极域、组策略、增霸卡）限制的系统设置。
5. **关于（About）**：更新日志、依赖许可。
- README 鸣谢：liveless（ZBK 密码逻辑）、JiYuTrainer（imengyu，极域加密密码解密，`TrainerWorker.cpp#L1145`）。

### 1.3 极域协议细节（MythKit 内置包模板）

**通用发送器** `MythKit/Pages/ReplayAttack/AttackPacket.cs`：
- `AttackPacket.cs:17` `TargetPort`；`:40-58` `SendToTarget()` 按 `AttackProtocolType` 用 `UdpClient.Send` 或 `TcpClient.Connect+Write` 发到目标端口（默认极域端口）。
- `AttackManagedTask.cs:192` 任务循环逐包发送；支持 `${ip}`/`${cycle}`/`${group}`/`${ip.0..3}` 占位符（`AttackPacket.FormatString`）。

#### ① 黑屏/恢复（black_screen）—— `AttackPatterns/BlackScreenAttack.xaml.cs`
- 目标端口：**5000 + 频道号 × 512**（`BlackScreenAttack.xaml.cs:72,76`），UDP。
- 黑屏包 55 字节（`:55-61`）：
```
4D 45 53 53 | 01 00 00 00 | 01 00 00 00 | [教师IP 4B]     ← MESS + 版本 + @12=教师IP
27 00 00 00 | 20 00 00 00 | 00 00 00 80 | 01 00 00 00     ← @16 total_len=0x27(39)；@20 type=0x20(黑屏)；@24 flags=0x80000000(启动)
01 00 00 00 | 0A 00 00 00 | 00 00 00 00 | FF FF FF 00     ← @28 lock_input=1；@32 timeout=10；@36 has_text=0；@40 颜色 0x00FFFF00(黄)
00 00 00 00 | 00 00 00                                     ← 尾部填充
```
- 恢复包 29 字节（`:62-66`）：前 16 字节相同，`@16 total_len=0x0D`、`@20 type=0x20`、`@24 flags=0x90000000`（取消），结束。
- 含义：MESS 消息通道 type=0x20 黑屏命令，flags 最高位区分开关。

#### ② 关机/重启/关闭应用（dmoc_extra_attack）—— `AttackPatterns/PowerAttack.xaml.cs`
- 582 字节 UDP DMOC 包，头部（`:82-103`）：
```
44 4D 4F 43 | 00 00 01 00 | 2A 02 00 00       ← "DMOC" + 版本0x00010000 + bodyLen=0x22A
[16B 随机 GUID]                                 ← @12 事务GUID（不校验）
20 4E 00 00 | C0 A8 89 80                      ← @28 超时0x4E20(20000ms)；@32 教师IP 0xC0A88980
1D 02 00 00 | 1D 02 00 00                      ← @36/@40 = 0x21D
00 02 00 00 | 00 00 00 00                      ← @44 category=0x200(应用命令)
```
- 动态字段：`@0x34` 操作类型（`PowerAttack.xaml.cs:110`）：`0x02`=关闭所有应用 / `0x14`=关机 / `0x13`=重启；`@0x37`=0x10 立即执行（`:113`）；`@0x38` 倒计时(uint32 LE，`:115-119`)；`@0x44` 起 UTF-16LE 提示消息（`:124`）。

#### ③ 远程运行命令（remote_command）—— `AttackPatterns/CommandAttack.xaml.cs`
- 906 字节 DMOC 包：头 `DMOC + 0x00010000 + len=0x36E`（`:52-56`）+16B GUID；payload（`:65-71`）：
```
20 4E 00 00 | C0 A8 E2 80 | 61 03 00 00 | 61 03 00 00     ← 超时；教师IP 0xC0A8E280；长度0x361×2
00 02 00 00 | 00 00 00 00 | 0F 00 00 00 | 01 00 00 00     ← category=0x200；cmdId=0x0F(远程运行)；fallback=1
```
- `@0x40` 命令文本 UTF-16 pad 到 572；参数 UTF-16 pad 到 892；`@892` 窗口模式 1B（0 正常/1 最小化/2 最大化，`:105`）；pad 到 906。

#### ④ 发消息（send_message）—— `AttackPatterns/MessageAttack.xaml.cs`
- 954 字节 DMOC 包：头 `DMOC + 0x00010000 + len=0x39E`（`:40-43`）+GUID；payload（`:53-56`）：`0x4E20`、IP `0xC0A88980`、`0x391`×2、category=`0x800`、cmdId=`0x05`；`@0x40` UTF-16 消息。

#### ⑤ 堆溢出攻击教师端（heap_overflow）—— `AttackPatterns/TeacherAttack/HeapOverflowAttack.xaml.cs`
- **目标：教师端，TCP 4806**（`HeapOverflowAttack.xaml.cs:65,74`）。
- 12 字节帧头 + 576 字节 payload 帧：
```
00 00 01 00 | 57 4F 52 42 | 00 00 00 00     ← 帧头: 版本 + "WORB"(0x57524F42) + 0
00 00 01 00 | 49 46 50 55 | 34 02 00 00     ← payload: 前缀 + "IFPU"(0x55504649) + len=564
02 00 00 00 | ... | 20                        ← @12 ID=0x02；@24=0x20
E7 19 D3 AA 19 81 DA 01                       ← @28 未知固定字节
46 00 49 00 4C 00 45 00 ...                   ← @44 UTF-16 "FILESUBMIT|dddddddddddddddd|"
36 37 36 37 ...                               ← @100 起 0x36/0x37 交替填充
```
- 原理：向 TCP 4806 媒体服务发送 CREATE（IFPU）帧，路径字段超长，触发教师端文件提交事务的堆溢出。

#### ⑥ 举手重放（raise_hand）—— `AttackPatterns/TeacherAttack/RaiseHandAttack.xaml.cs`
- 目标端口 5000+频道×512，UDP，72 字节（`:46-54`）：
```
41 4E 4E 4F | 01 00 00 00 | 00...          ← "ANNO"(0x4E4E4F41) + 版本
@18 = 0x10 举手 / 0x00 取消                    ← RaiseHandAttack.xaml.cs:49,59
@20 = 发送者IP(本机IPv4，:57-58)
```
- 两包一组（举手+取消），间隔可调。

### 1.4 伪造源 IP 方法
- **协议层信任包内字段**：MythKit 所有包都把"教师 IP"直接写在报文体里（黑屏包 @12、举手包 @20、Power/Command 包 @32），发送者只需把字段填成目标学生端认可的教师 IP，无需伪造 socket 源地址；学生端对 UDP 命令无身份验证。
- 攻击包可任意指定目标 IP（`AttackPacket.TargetPort` + `AttackManagedTask` 循环），配合 `${ip}` 占位符可对整网段逐台重放。
- MythwareTeacherVuln-2016 仓库提供更硬核的 L2 伪造：`npcap_inject_poc.py`（Npcap 原始注入伪造源 IP）、`udp_relay.py`（教师端绑虚拟网卡时的 UDP→L2 中继）、`mythware_poc.py --source`、`remote_batch_rce.py --send-ip`。

### 1.5 关键文件路径:行号摘录
| 文件 | 行号 | 内容 |
|---|---|---|
| `MythKit\Mythware\MythwareInstance.cs:101-107` | 注册表取学生端路径+按进程名找 StudentMain |
| `MythKit\Pages\Home\HomeIndex.xaml.cs:209-231` | 极域密码读取（见 1.7） |
| `MythKit\Pages\RestrictionsRemoving\RestrictionsRemovingIndex.xaml.cs:757-850` | 增霸卡密码读取（见 1.8） |
| `MythKit\Pages\ReplayAttack\AttackPacket.cs:40-58` | UDP/TCP 发送器 |
| `MythKit\Pages\ReplayAttack\AttackPatterns\BlackScreenAttack.xaml.cs:55-77` | 黑屏 55B/恢复 29B 模板 |
| `MythKit\Pages\ReplayAttack\AttackPatterns\PowerAttack.xaml.cs:82-124` | DMOC 582B 关机/重启模板 |
| `MythKit\Pages\ReplayAttack\AttackPatterns\CommandAttack.xaml.cs:52-112` | DMOC 906B 远程命令模板 |
| `MythKit\Pages\ReplayAttack\AttackPatterns\MessageAttack.xaml.cs:40-69` | DMOC 954B 消息模板 |
| `MythKit\Pages\ReplayAttack\AttackPatterns\TeacherAttack\HeapOverflowAttack.xaml.cs:28-75` | TCP4806 WORB+IFPU 堆溢出帧 |
| `MythKit\Pages\ReplayAttack\AttackPatterns\TeacherAttack\RaiseHandAttack.xaml.cs:46-60` | ANNO 72B 举手模板 |
| `MythKit\App.xaml.cs:104-143` | mythkit:// URI 解析 |
| `MythKit\Pages\Home\Suggestions\MythKitProtocolSuggestion.cs:48-64` | 注册 mythkit:// 协议到注册表 |

### 1.6 杀进程 / 解除控制手法
- **杀极域学生端**：`MythwareInstance.cs` 按进程名 `StudentMain` `Process.Kill()`；或从注册表 `HKLM\SOFTWARE\Wow6432Node\TopDomain\e-Learning Class Standard\1.00\TargetDirectory` 定位 StudentMain.exe 再启动/结束。
- **对抗机房管理助手（jfglzs）**（`RestrictionsRemovingIndex.xaml.cs`）：
  - `:115-140` 用 VB 随机数（种子=月×日）生成每日变化的 5 字符伪装进程名，杀 `jfglzs`/`jfglzsn`/伪装名进程，停服务 `zmserv`；
  - `:641-642` **IFEO 劫持**：写 `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\jfglzsn.exe`、`jfglzs.exe` 的 `Debugger=null`，使进程启动即被"调试器(null)"接管而退出；`:670-671` 恢复时删除；
  - `:251-254` 删除 Run 键自启动（`prozs`/`jfglzsn`）；
  - `:617-623` 删除键盘锁 `Scancode Map`。
- **系统限制恢复清单**（`RecoverySystem_Background`）：恢复 CMD/注册表编辑器/任务管理器/控制面板/运行框/MMC、删 DisallowRun、恢复 AutoEndTasks、HungAppTimeout=3000、WaitToKillAppTimeout=10000、StartupDelayInMSec、USB 存储策略（usbstor Start=3→恢复、WriteProtect=0、Deny_Read/Write=0）、文件扩展名显示、IE/Edge/Chrome/Firefox 下载与 DevTools 策略、IPv6（DisabledComponents=0）、hosts 备份恢复、删除 IFEO 键（taskkill/ntsd/游戏等 19 个）、删 Microsoft Games/.NET 隐藏属性、RemoveWindowsStore、恢复触摸键盘等。
- **重置机房助手密码**：写 `HKCU\Software\n = 92bf4bdc8277b626e73074ea254f02bcabb989ab7b970d00829dc7ff89533e60`，即 `SHA256('114514' + 'bfdshgs')`，把助手密码重置为 `114514`。
- **增霸卡（还原卡）密码读取**：见 1.8。

### 1.7 教师密码存储与读取方式（`HomeIndex.xaml.cs:209-231`）
1. 读 `HKCU\SOFTWARE\Wow6432Node\TopDomain\e-Learning Class Standard\1.00\UninstallPasswd`；
2. 若值 ≠ `"Passwd[123456]"`：**低版本明文**，取字符串 `Passwd<xxxxxx>` 的第 6 位之后的 `<xxxxxx>` 即为密码；
3. 否则 **高版本加密**：读 `HKLM\SOFTWARE\Wow6432Node\TopDomain\e-Learning Class\Student\Knock`（或 `Knock1`）byte[]，**每 4 字节异或 `0x150F0F15`**（= `0x50434C45 ^ 0x454C4350`，即 "PCLE"^"ELCP"），解密后 `buffer[0]` 是宽字符串偏移，从该偏移读 UTF-16LE 直到 `\0\0` 即密码。

### 1.8 增霸卡密码（`RestrictionsRemovingIndex.xaml.cs:757-850`）
- 遍历 `\\.\PhysicalDrive0..19`，发 `IOCTL_ZENGBA_GET_LBA (0x72054)` 取基 LBA（`:779-781`），再 `IOCTL_ZENGBA_READ_SECTOR (0x7201C)` 读 `baseLBA+6410` 扇区 512 字节（`:813-814`）；
- 前 4 字节异或 key1 `{0x47,0x49,0x41,0x48}`（"GIAH"），后 4 字节异或 key2 `{0x47,0x4E,0x41,0x55}`（"GNAU"），得 8 字节 ASCII，截断到 NUL 即密码。

---

## 二、Third-party-JiYu-Teacher-Endpoint（第三方极域教师端模拟器）

### 2.1 语言 / 功能清单
- **语言**：Python（3.8+），单文件 `teacher_sim .py`（3130 行，136KB），另附 Web 演示页（index.html / script.js / styles.css）。
- **依赖**：Pillow、imageio-ffmpeg；可选 OpenCV（H.264 显示回退）、tkinter。
- **本质**：用 IDA Pro 逆向官方教师端 + WireShark 抓包还原的极域 V6.0 教师端协议实现（README.md:28-33）。
- **功能**（README.md:42-88）：教师端核心（学生登录管理/缩略图/状态）、**连续屏幕观看**（TCP 4806 UMSP channel 10，H.264/JPEG 解封装、U/V 色度交换修正、SPUC 远端光标）、**远程控制**（MCMD 键鼠注入）、黑屏/锁屏、远程开关机/重启、学生信息建档（计算机名/IP/MAC/OS/CPU/内存）、进程/应用管理、远程运行命令/打开网址、逐字节还原协议包。

### 2.2 协议细节（端口/组播/心跳/指令）
**组播地址与端口**（`teacher_sim .py:108-112`、README.md:223-225）：
- 主通道：`224.50.50.42:4705`（UDP）——控制、缩略图、COMD 命令；
- 会话通道：`225.2.<频道+1>.1 : 5000+频道×512`（默认频道 1 → `225.2.2.1:5512`）——登录宣告、MESS 命令、状态广播（`teacher_sim .py:410-413` `get_session_endpoint`）；
- 连续屏幕观看：**TCP 4806**（UMSP）；远控 MCMD 让学生端监听**随机高位 UDP 端口（默认 49152-65535）**（`teacher_sim .py:1481-1485`）。

**协议魔数**（`teacher_sim .py:117-133`，小端 dword）：
`OONC` 在线宣告、`NANC`/`CANC` 发现宣告、`WACA`/`KACA` 保活心跳、`SRNT`、`COMD`(wire DMOC) 控制命令、`LPNT`、`TRMC`/`TRNT`/`DENT`/`LANT` 缩略图分片、`ANNO` 举手、`LOGI` 登录、`MESS` 消息/状态。广播类魔数 OONC/NANC/CANC/ANNO 免 hexdump（`:136`）。

**宣告机制**（`teacher_sim .py:421-451`）：向组播 + 本网段广播 + 网段首地址(VMware 宿主虚拟网卡) + 可选 `TEACHER_PEER_IP` 定向单播同时发宣告；组播 TTL=32，`IP_MULTICAST_IF` 绑定所选网卡。OONC 包形如 `struct.pack('<II', 0x434E4F4F, 0x10000)`+序号（`:502-504`）。

**MESS 黑屏包 39 字节基础**（README.md:106-121）：
```
@0x00 total_len=0x27   @0x04 type=0x20(黑屏)
@0x08 flags: 0x80000000=启动 / 0x90000000=取消
@0x0C lock_input  @0x10 field_1=0x01  @0x14 timeout
@0x18 has_text  @0x1C text_color COLORREF(默认黄 0x0000FFFF)
@0x20 field_5  @0x24 填充 0xA00520 或 UTF-16LE 文本
```
黑屏双路径（README.md:93）：COMD case 6（入口 sub_44BD50→sub_44A490，黑屏+锁键鼠，不置 bit0x20）；MESS type=0x20（sub_44CA70，置 bit0x20=CStudentDlg+0x23C8，不锁键鼠）。解锁需带 bit0x20，否则 COMD case 0x0E 会误杀前台进程。

**COMD/LCMD 命令包**（README.md:123-163）：
- 公共头 0x1C 字节：magic、version `0x00010000`、bodyLen=`0x0D`+payloadLen、GUID(16B，不校验)。
- COMD body：`0x4E20`(超时 20000ms)、事务 id、payloadLen、payload。
- 应用命令 payload：msgId、category（`0x200`=应用命令 / `0x200000`=VR）、flags（高字节须 0）、body[cmdId][参数]。
- **坑**：学生端按包头长度从 body+0xC 复制，会吃掉尾部 4 字节 → 构造需多补 4 字节。
- cmdId 速查（sub_44A490）：`0x13` 重启 / `0x14` 关机（Shutdown.exe -b/-nb/-f）/ `0x02` 关闭所有程序 / `0x15` 退出学生端 / `0x05` 改显示名 / `0x0F` 远程运行 / `0x12` 终止远程进程 / `0x18` 打开网址 / `0x06` 黑屏锁键鼠 / `0x0A`/`0x0B` 锁屏开关与解锁密码；cmdId|`0x10000000`=强制无提示。
- 远程运行 0x0F 体：[cmdId][fallback][路径 512B][参数 320B][showMode 4B]→CreateProcessW（服务态 CreateProcessAsUser）。

**学生信息上报**（README.md:164-189）：学生不主动上报；教师经会话通道 5512 发 MESS 请求 payload=[total_len=16][0x100000][flags=0][reportType：0 全部/1 窗口/2 进程/3 结束应用/4 结束进程]；回复 [total_len][0][0x800000][type]。先判 category(payload[8:12])：0x800000=信息上报、0x03=周期状态。type5 系统信息：+0x04 计算机名[32]、+0x44 学生 ID、+0x48 MAC[6]、+0x4E 登录用户[32]、+0x8E OS 名[32]、+0xCE OS 版本、+0x20E CPU 厂商[32]、+0x24E CPU 型号[64]、+0x2CE 内存"xxxx MB"(UTF-16LE)。

### 2.3 屏幕传输（UMSP）
- 握手（`teacher_sim .py:699-719`）：TCP 连接后发 `struct.pack('<IIIII', 0x10000, 0x4F434853/*SHCO*/, 8, 1, 10)` 选择 UMSP channel 10（桌面），立即订阅以不丢 H.264 的 SPS/PPS/IDR。
- 解封装（`:862-872`、README.md:52-56）：外层 `TKPC`(wire "TKPC", 常量 0x43504B54) → 12 字节桌面分片 → `HHRF`(0x46524848)=H.264 Annex-B / `HJRF`=JPEG，支持乱序与重复分片；U/V 色度交换修正。
- 远控（README.md:56、`teacher_sim .py:1470-1526`）：COMD 事务承载 **MCMD**，payload 53 字节：`<III total=53, type=8, 0>` + 'MCMD' + `mode@16`（0=Share 双方可操作 / 1=Monitor / 2=Control Student 锁学生输入，默认 2）+ `学生IP@20` + `端口@24`(H)。发到学生 `:4705`，之后向学生的高位 UDP 端口发严格 28 字节输入包（鼠标/键盘事件）。窗口内映射坐标，`SPUC` 记录校准远端光标。
- 观看流程：先 `view_probe` 探测 4806 是否监听（只发探测，不发 feature 8/SHCO），再 `MESS feature type=8` + 单次连接 4806。

### 2.4 伪造源 IP / 身份
- 绑定所选网卡 IP 发送，`IP_MULTICAST_IF` 指定出接口（`:457-470`）；宣告同时走组播+广播+定向单播以绕过虚拟交换机过滤（`:433-447`）。
- 协议无鉴权：学生端接受任何构造合法的教师命令包（README 免责声明注明仅限授权环境）。

---

## 三、MythwareTeacherVuln-2016（极域 2016 教师端漏洞利用集）

### 3.1 语言 / 构建方式
- **Python 3**，`requirements.txt`（53B，Scapy/Npcap 相关）；工具 `tools/make_payload.py` 包装 msfvenom 生成 EXE。
- 纯脚本工程，无编译；Windows 环境（Npcap、管理员）运行。

### 3.2 CVE 编号与受影响版本/端口
- **仓库内未引用任何 CVE 编号**——这是 2026-10 的原创逆向成果（自述为"2016 块溢出和 4806 上传链"），未分配 CVE。公开渠道中，极域 4705/4806 相关利用（如 GitHub Tianqi-Yue/Jiyu_udp_attack、看雪"极域 V6.0 连续投屏与远程操控协议逆向"）同样没有官方 CVE。结论：**截至分析时点，NVD 无对应极域该批漏洞的正式 CVE 条目**，如需对外披露建议按 CNA 流程申请编号。
- **受影响版本**：极域电子教室 2016 豪华版教师端 `TeacherMain.exe` 2.07.0.13488（Mythware e-Learning Class V6.0 2016 豪华版，x86，无 ASLR/DEP：DllCharacteristics=0，基址固定 0x400000）；组件 `LibBaseTrans.dll` / `LibComLayer.dll` / `LibNET30.dll` 1.07.0.3532。
- **受影响端口**：UDP **4705**（块协议+命令通道，`0x1261`）、TCP **4806**（媒体服务）。2021 版对应为 UDP **4988**、vtable 固定值 `0x6b8344`，结构类似但 IAT/偏移不同（`docs/protocol.md:77`）。

### 3.3 漏洞原理

#### ① UDP 4705 块包堆溢出（核心，`docs/protocol.md:7-27`、`docs/vulnerability.md:9-55`）
1440 字节块包（头 0x3c，小端）：
| 偏移 | 长度 | 字段 |
|---|---|---|
| 0x00 | 4 | magic `0x424C434B`（线上字节 `4B 43 4C 42`） |
| 0x04 | 4 | 版本 `0x00010000` |
| 0x08 | 4 | 长度 1412 |
| 0x0c | 16 | GUID（事务键） |
| 0x1c | 4 | type（1=数据块 / 3=只创建事务） |
| 0x24 | 4 | 教师本机 IP（须等于教师 IP 才进处理器） |
| 0x2c | 4 | total_size |
| 0x30 | 4 | 块索引 → 写 `buf + index*0x400` |
| 0x34 | 4 | 序号 |
| 0x38 | 4 | data_len |
| 0x3c | … | 数据 |

**根因**（`docs/analysis.md:113-123`）：`CBlockRecverTransaction::ProcessBlock`（LibBaseTrans.dll RVA 0xdcf0）/`OnReceiveComplete`（RVA 0xde90）按 `total_size` `malloc`，却用独立 `data_len` 做 `memcpy(buf + index*0x400, packet+0x3c, data_len)`，**只查 `index < blocks`，不查 `data_len <= 0x400` 与 `index*0x400+data_len <= total_size`**。故 `total_size=1, index=0, data_len=1379` 即在 1 字节堆块上越界写 1378 字节（`docs/protocol.md:27`）。
- 分发器 `LibComLayer.dll FUN_10002180` 先按 GUID 找事务，命中即 `call [H->vtable+0xc](packet, len)`——**触发包不需要块 magic**（`docs/vulnerability.md:81`）。
- 触发包格式（0x1c 字节）：`0x00` 命令 ASCII(≤4 字节，+4 版本字段的 NUL 截断)、`0x04`=`0x00010000`、`0x08`=0、`0x0c`=目标 GUID（`docs/protocol.md:40`）。

#### ② 固定 vtable → WinExec 纯远程盲打链（`docs/vulnerability.md:86-105`）
- 固定 vtable `V = 0x667310` = TeacherMain.exe 的 `WinExec` IAT 项（0x66731c）减 0xc；`[V+0xc]=WinExec`、`[V]=lstrlenA`（析构槽无害）；基址固定 0x400000，无需泄漏。
- 批量盲打：发 N 个 type-3 事务（total=0x50，随机 GUID）→ 每个 GUID 发 type-1 块（total=0x50, index=0, data_len=0x78，全填 V）→ 对所有 GUID 发触发包 `calc`。实测 N=80 出 32 个 calc.exe，N=100 出 14 个（`docs/analysis.md:641-676`）。**限 4 字符命令**（如 calc/cmd/note）。
- 精确定位版（自溢出链，`docs/analysis.md:393-497`）：真实堆布局 `H_B - B_B = 0x58`；对 GUID B 发 type=1、total=0x50、index=0、data_len=0x5c 的包，`OnReceiveComplete` 直接 memcpy 覆盖 H_B 虚表；fake vtable 放 B+0x00..0x0f，slot+0xc 指向 B+0x10 的 41 字节 inline shellcode（恢复原 vtable `LibBaseTrans+0x265a8` 与 total 后 `call [0x0066731c] WinExec("notepad.exe",1)`，`jmp esi` 跳板 0x0043d21d）。需本机 ReadProcessMemory 自校准（`mythware_auto_rce.py`）。

#### ③ TCP 4806 预认证任意文件上传/读取（`docs/vulnerability.md:110-129`）
12 字节帧头（flags=0、magic、payload_len）：
- `BROW`(0x42524F57) 浏览；`CREATE`(0x55504649，"IFPU" wire) payload：+0x00 ID、+0x18/+0x1c 64 位偏移、+0x20 UTF-16LE 路径；`WRITE`(0x55504642，"BFU..." wire) payload：+0x00 ID、+0x08 数据；`OPEN`(0x4F50454E) +0x14 UTF-16LE 路径——**预认证读任意文件**。
- OPEN 响应：0x18B `RTER` 头（+0x04 magic RTER、+0x0c status、+0x10 64 位大小）+ `DATA` 块（0x14B 头，+0x04 magic ATAD、+0x08 长度、+0x10 偏移）。
- 细节：写完 ~5ms 后发 RST（SO_LINGER(1,0)）防教师端崩溃；同名文件不截断；上传延迟 ≥250ms 否则只写壳；路径相对教师进程 CWD 解析，EXE 需落在 WinExec 搜索路径（README.md:8 推荐 `C:\Users\<用户名>\AppData\Local\Microsoft\WindowsApps`，在用户 PATH 内且低权限可写）。

#### ④ 完整利用链（`docs/vulnerability.md:127-129`、`docs/analysis.md:944-948`）
TCP 4806 上传 4 字符名 EXE（如 rce.exe）→ UDP 4705 B 事务+V 填充铺堆 → 触发 `WinExec("rce",0x1c)`。实测 2026-10-21：上传 stg.exe 为 rce.exe，UDP 触发后 rce.exe PID 15092，写入 `proof_udp.txt` 内容 `RCE_UDP_PROOF_2026`，TeacherMain 存活。

#### ⑤ 其他已定位漏洞（`docs/analysis.md`）
- 学生改名堆溢出：`CNameTransaction::OnReceiveComplete`（RVA 0x7bb0，magic 0x524E5251，+0x22 名称长度 +0x26 起 UTF-16 名称，malloc(0x50) 只有 0x40 字节）；
- 文件提交文件名堆溢出：`CSubmitFileTransaction::ProcessRequest`（RVA 0x1e60）；
- `LibFileRecv.dll` 栈溢出（FUN_1000e4d0，0x208B 栈缓冲，有 GS）；
- 预认证命令通道：`CCommandPacketHandler::ProcessPacket`（RVA 0x1240，magic 0x434F4D44），无 IP/GUID 校验，事件 0x80000010，TeacherMain FUN_0055ec50 分发；命令码 0x16→FUN_0057c8e0 **栈溢出**（0x400B wchar 缓冲，长度可达 0xffff，有 GS+SEH）；0x14→FUN_00462560 堆溢出（malloc(0x410)）；命令码 0x200/0x200000/0x20000000/0x800000/0x1 已定位（`:578-592`）。
- 修复建议（`:277-280`）：校验 `total_size ≤ 16MB`、`data_len ≤ 0x400`、`index*0x400+data_len ≤ total_size`（无符号安全运算）；网络层把 4705/4806 限制在教学网段。

### 3.4 伪造源 IP / 传输适配（`docs/analysis.md:687-781`）
- 教师端绑 Hyper-V 虚拟网卡（172.27.144.1）时普通 UDP 不进入 L2 接收路径 → 用 **Npcap L2 注入**伪造源 IP（如 172.27.144.200）直发，或教师主机上跑 `udp_relay.py`（在 LAN 地址 10.16.74.105:4705 收普通 UDP 再 L2 注入到 172.27.144.1:4705）。
- `remote_batch_rce.py` 支持 `--send-ip`（指定发送源 IP）；`mythware_poc.py` 支持 `--source` 绑定源地址。

### 3.5 文件清单（功能定位）
| 文件 | 说明 |
|---|---|
| `docs/protocol.md`(2824B) | 块包/TCP4806 协议速查 |
| `docs/vulnerability.md`(6929B) | 漏洞原理+盲打链+修复建议 |
| `docs/analysis.md`(53692B) | 完整逆向分析（955 行，IDA/Ghidra 证据、堆布局、PoC 迭代、复测记录） |
| `exploit/mythware_poc.py`(6395B) | 单包溢出崩溃 PoC + 三包 A→B 链（vtable 可指定） |
| `exploit/npcap_inject_poc.py`(14058B) | Npcap L2 注入 + inline shellcode 自溢出 RCE PoC |
| `exploit/remote_batch_rce.py`(10098B) | 纯远程 N 事务盲打批量 RCE（V=0x667310） |
| `exploit/udp_relay.py`(7001B) | UDP→L2 中继（虚拟网卡场景） |
| `exploit/media_upload.py` / `media_read.py` | TCP 4806 预认证上传/任意文件读取 |
| `exploit/cmd_relay.py` / `send_cmd.py` | stg.exe（WinExec stager，监听 127.0.0.1:4706，"STG:" 前缀）中继任意命令 |
| `tools/make_payload.py`(3166B) | msfvenom 包装生成 1-4 字符名 EXE |
| `tests/test_packets.py`(2597B) | 包构建断言测试 |

---

## 四、Mythland_Release_V1.5 套件

### 4.1 README.md 精读转述（204 行，5403B）

**项目简介**（README.md:1-13）：Mythland 是一款局域网反控（反向控制）软件，作者 bilibili **SYSTEM-BSOD-ZYQ**。起源：作者在写极域重放攻击工具时想到"给被控端注入后门"的点子，从而开发了反控被控端的软件。控制端可以监控、遥控被控端；被控端为机房学生机。

**主要功能**（README.md:16-33）：
- 控制端功能（:18-28）：设备管理（重命名设备）、**屏幕监控**（缩略图界面，双击详情、Ctrl 多选批量操作）、**远程控制**（键盘鼠标操作）、**文件管理**（上传/下载）、**进程管理**、**命令执行**、**消息弹窗**、批量操作、**一键部署**（自动向局域网内设备部署被控端 agent）、设置管理。

**系统要求**（:35-45）：控制端 Windows 10/11 + 管理员权限；被控端 Windows 7 需安装 vxkex 兼容层。

**安装与部署**（:47-68）：
- 控制端安装：解压即用，运行 `Mythland.Control.exe`。
- 被控端部署方法一（一键部署，:57-62）：控制端点"一键部署"→ 选择网段（如 192.168.1.0/24）→ 点"开始部署"，系统自动向目标网段内设备发送部署命令。
- 方法二（手动部署，:64-67）：复制 `agent.exe` 到目标设备运行即可。

**使用方法**（:70-117）：
- 启动控制端：运行 Mythland.Control.exe，在端口输入框设置**服务器端口（默认 9000）**（:75）。
- 管理设备：设备上线后缩略图显示；右键重命名、双击详情、Ctrl 多选批量发命令（:78-84）。
- 发送命令：选中设备 → 发命令 → 输入要执行的命令（:86-91）。
- 发送消息：选中设备 → 发消息 → 输入文本弹窗显示（:93-98）。
- 发送文件：选设备 → 发文件 → 选文件或文件夹，可选目标路径，传完即用（:100-107）。
- 修改控制端名称（:109-113）。
- 被控端调用说明（:115-117）：**`agent.exe -server ip:端口 -hide`** 隐藏运行（不加 -hide 则不隐藏窗口）。

**配置文件**（:119-130）：
- 控制端设置 `file/settings.ini`，格式 `control 控制端名称;`；
- 设备名称 `file/name.ini`，格式 `IP地址 设备名称;`。

**注意事项/FAQ**（:131-155）：防火墙放行端口；被控端无法连接检查 IP/端口/防火墙；部署失败检查网段与目标开机状态；**屏幕卡顿时降低帧率**。

**版本历史**（:157-167）：v1.0 初始版本，支持一键部署和批量操作。

**未来计划**（:166-193）：
- v1.5 计划：实现稳定快速部署、防杀/隐藏进程、powershell 命令、Lite 版、快速隐藏快捷键；
- **2.0（超强进化 PRO）计划**：分析极域（电子教室）、Ring3 注入强杀杀软（Windows Defender/火绒/360）、拖选框、MOD 包、云储存/主题商店、提交文件等。

**联系方式**（:194-204）：B 站 SYSTEM-BSOD-ZYQ。

**协议/传输说明**：README 未披露协议报文编码；可确证的技术面仅为：控制端监听 **TCP/UDP 端口默认 9000**、agent 通过 `-server ip:端口` 回连、屏幕以缩略图帧传输（帧率可调）、命令/消息/文件三类交互。指令编码、心跳、加密等需对 `Mythland.Control.exe`(88MB)/`agent.exe`(7MB) 二进制作进一步逆向（本次为文档任务，未做）。

### 4.2 JiYuTrainer.ini 全部配置项（117B，7 行）
```ini
[JTArgeement]
FirstUse=FALSE
Argeed=TRUE

[JTSettings]
TopMost=FALSE
AllowGbTop=FALSE
LastCheckUpdateTime=3/29
```
解读：`[JTArgeement]` 首次使用协议确认状态（已同意）；`[JTSettings]` 窗口置顶=FALSE、允许"Gb"置顶=FALSE、最后检查更新时间=3/29。JiYuTrainer.exe 为配套的极域训练/密码工具（MythKit README 提及其为极域加密密码解密来源），ini 仅存 UI 状态，不含密码等敏感数据。

### 4.3 目录文件清单（含大小）
| 文件 | 大小(字节) | 约 |
|---|---|---|
| `Mythland.Control.exe` | 88,270,739 | 84.2 MB（控制端主程序） |
| `agent.exe` | 7,009,792 | 6.7 MB（被控端 agent） |
| `JCC.exe` | 5,805,150 | 5.5 MB |
| `JiYuTrainer.exe` | 4,729,856 | 4.5 MB |
| `config.exe` | 1,863,762 | 1.8 MB |
| `Mythland.Control.pdb` | 42,008 | 41 KB（控制端调试符号） |
| `tool\ntsd.exe` | 31,744 | 31 KB（微软用户态调试器，常用于 IFEO 杀进程） |
| `README.md` | 5,403 | 5.3 KB |
| `JiYuTrainer.ini` | 117 | 117 B |

---

## 五、结论要点

1. **MythKit**：C# WPF 工具包，内置极域 MESS 黑屏、DMOC 关机/命令/消息、ANNO 举手、TCP4806 IFPU 堆溢出共 7 类重放攻击；可读教师密码（UninstallPasswd 明文 / Knock 异或 0x150F0F15 解密）、增霸卡密码（IOCTL 0x72054/0x7201C+GIAH/GNAU 异或），可杀 StudentMain、jfglzs（IFEO+伪装进程名）、重置助手密码。
2. **第三方教师端模拟器**：Python 完整还原极域 V6.0 协议——组播 224.50.50.42:4705 主通道、225.2.x.1:5000+频道×512 会话通道、TCP 4806 UMSP(SHCO/TKPC/HHRF H.264) 屏幕观看、MCMD 键鼠远控、COMD/LCMD 应用命令、MESS 黑屏与学生信息上报。
3. **MythwareTeacherVuln-2016**：无官方 CVE 编号的 2026 原创研究；极域 2016 豪华版 TeacherMain 2.07.0.13488（无 ASLR/DEP）UDP 4705 块包堆溢出（缺 data_len/边界校验）+ 固定 vtable 0x667310 → WinExec 纯远程批量 RCE（4 字符命令）+ TCP 4806 预认证任意文件读写上传，链路完整可用；2021 版为 UDP 4988/V=0x6b8344。
4. **Mythland V1.5**：局域网反控套件，控制端默认端口 9000，agent.exe `-server ip:端口 -hide` 回连，屏幕监控/键鼠远控/文件/命令/消息/一键部署；README 未披露协议编码，需逆向二进制。
