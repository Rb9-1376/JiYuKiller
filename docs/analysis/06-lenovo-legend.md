# 06 联想集控工具（联想 EDU 云机房 / 智慧云课堂）与传奇电子教室 分析报告

> 生成日期：2026-12-06　分析者：re-lenovo（子代理）　
> 源码位置：`_src\repos_extra\`、`_analysis\work-re\SCLTK`　
> 网络约束：仅 git clone github.com + GitHub API（python requests）；无 web/raw、无 pip。

---

## 0. TL;DR

1. **联想智能云教室（联想 EDU 云机房）**：学生端为"联想智能云教室客户端"（安装于 `C:\Program Files (x86)\Lenovo\联想智能云教室客户端\`），内嵌 **TightVNC**（tvnserver32.exe/vncviewer.exe），服务 `BSAgentSvr / tvnserver / WFBSMlogon / STUDSRV` 等；**控制台管理员密码用 RSA-2048-OAEP-SHA1 加密存放于 `wfpwd.bin`（hex 大写文本）**，公钥 `wfbspubkey.bin` 随每台学生机分发 → **密码可离线解密/重置**，已有开源 C++ 工具（LenovoEduCloudPWSet），本次已移植为纯 Python（`_analysis\work-re\port-lenovo-pwd.py`，实测 round-trip 通过）。
2. **传奇电子教室**：全网公开代码库（GitHub API 全量搜索）**无任何逆向仓库**。唯一可靠线索来自开源工具箱 SCLTK 内建规则：进程 `Student.exe / PsGhost.exe / secprocess.exe / SECService.exe / MirrorProInfo.exe / ClickShow.exe / GtSRun.exe` + 服务 `SECService`。协议、密码存储、自启动路径均未知。
3. **防御/控制能力现状**：联想云教室已具备"读/重置控制台密码"能力；两个目标软件均可用"进程名枚举 + 终止 + 服务禁用 + IFEO 劫持"模式处置（SCLTK 已验证的通用方法）。传奇电子教室的局域网控制协议仍缺样本。

---

## 1. 仓库一：cjhdevact / LenovoEduCloudPWSet（重点）

源码：`_src\repos_extra\cjhdevact-LenovoEduCloudPWSet\`（MIT，7 个源文件 + appicon.ico + License + ReadMe.md）

### 【功能】
联想智能云教室**控制台管理员密码的读取与重置工具**。GUI（main_gui.cpp）选择控制台安装目录后一键重置密码；CLI（main_cli.cpp）提供加密/解密/读用户名。本质是重写了联想服务端（BSServer）的密码文件读写逻辑：用客户端分发的 RSA 公钥加密新密码写回 `wfpwd.bin`，服务端读私钥解密接受新密码。

### 【算法/协议细节】（全部行号引用 `cjhdevact-LenovoEduCloudPWSet\` 下文件）

**密码加密公式（精确）**：
```
wfpwd.bin = HEX_UPPER( RSA-OAEP-SHA1( wfbspubkey.bin, UTF8(密码明文) ) )
```
- 加密函数 `cng_encrypt`（common.cpp:313-349）：BCrypt 导入 SPKI 公钥（`parse_spki_public` common.cpp:193-214 → `build_rsa_public_blob` common.cpp:263-278），
  `BCRYPT_OAEP_PADDING_INFO`，`oaep.pszAlgId = BCRYPT_SHA1_ALGORITHM`（common.cpp:327-329）→ 即 **RFC 3447 OAEP，Hash=SHA-1，MGF1=SHA-1，label 为空**。
- 解密函数 `cng_decrypt`（common.cpp:351-387）：私钥文件是 **PKCS#8 DER**，先 `extract_pkcs1_from_pkcs8`（common.cpp:217）取出内嵌 PKCS#1，再 `parse_pkcs1_private`（common.cpp:242-243）→ `build_rsa_private_blob`（common.cpp:280-299），同样 OAEP-SHA1（common.cpp:365-367）。
- 密文格式：`bytes_to_hex`（common.cpp:119）输出**大写 hex ASCII 文本**；读取时 `hex_to_bytes`（common.cpp:101）还原。
- 明文编码：**UTF-8**（`wstring_to_utf8` common.cpp:14，GUI 输入为宽字符）。
- 默认密钥长度 2048 位（真实部署），OAEP-SHA1 密文固定 = 256 字节 → **wfpwd.bin 固定 512 个 hex 字符**。
- 管理员用户名：`BSSvrCfg.ini` 的 `MagUserName=` 键（`read_mag_username` common.cpp:391-412），值可带双引号（common.cpp:398-407 去引号逻辑），支持 ANSI 编码。

**关键文件清单（控制台/服务端安装目录内）**：
| 文件 | 内容 | 引用 |
|---|---|---|
| `wfbspubkey.bin` | RSA 公钥，SPKI DER | main_gui.cpp:230 |
| `wfbsprikey.bin` | RSA 私钥，PKCS#8 DER（**仅服务端**） | main_gui.cpp:276 |
| `wfpwd.bin` | 密码密文（hex 大写，512 字符） | main_gui.cpp:231 |
| `wfpwdcpy.bin` | 密码密文副本（若存在则同步覆盖） | main_gui.cpp:232, main_cli.cpp:83-90 |
| `BSSvrCfg.ini` | 控制台配置，`MagUserName`=管理员用户名 | main_gui.cpp:309 |

**CLI 用法**（main_cli.cpp:26-129）：
```
-e -p <新密码> [-k 公钥] [-o 输出]    加密重置（默认读 ./wfbspubkey.bin，写 ./wfpwd.bin）
-d [-i wfpwd.bin] [-k 私钥] [-o]     解密查看密码
-u [-c BSSvrCfg.ini]                 读管理员用户名
```
GUI 流程：选目录 → 检查 `wfbspubkey.bin` 存在（main_gui.cpp:236）→ 读公钥（main_gui.cpp:246）→ 加密写 `wfpwd.bin`，若存在 `wfpwdcpy.bin` 也覆盖（main_gui.cpp:261-263）。

### 【进程/注册表/路径】
- 安装目录（GUI 用户自选，真实部署）：`...\联想云教室控制台\`（与客户端目录同级或独立）；密码/密钥文件均在**控制台程序所在目录**（非注册表）。
- 本工具无注册表写入；仅文件操作。

### 【可移植到我们工具的代码思路】★已实现
`_analysis\work-re\port-lenovo-pwd.py`（约 90 行，依赖 `cryptography` 库，本机 D:\miniconda3 已装 45.0.5）：
- `encrypt`：`cryptography.hazmat.primitives.asymmetric.padding.OAEP(mgf=MGF1(SHA1), algorithm=SHA1)` → `.hex().upper()`，与 CNG 输出**字节级兼容**（RFC 3447 标准实现互操作）。
- `decrypt`：读 hex 文本 → `bytes.fromhex` → OAEP-SHA1 解密 → UTF-8。
- **自检（已实测）**：`python port-lenovo-pwd.py selftest` 生成 2048 位密钥对写入 `test-fixture\{wfbspubkey.bin(294B SPKI), wfbsprikey.bin(1217B PKCS#8), wfpwd.bin(512 hex)}`，明文 `JiYuTest@2026` 加密→解密 round-trip 通过。OAEP 随机化导致每次密文不同，512 字符为固定长度；一次实测输出示例（前 32 字符）：`6AA331ECFA6FA96B597723DBE64938DC...`。
- **实战用法**：拿到学生机上的 `wfbspubkey.bin` → `encrypt` 生成新密码写 `wfpwd.bin` → 覆盖回控制台目录 → 服务端用私钥可解密 = 重置管理员密码成功。学生机公钥与服务器一致（同一产品密钥体系），这是设计缺陷（公钥加密密码可被任何人重写）。

---

## 2. 仓库二：intmain2022 / lenovo-cloud-room

源码：`_src\repos_extra\intmain2022-lenovo-cloud-room\联想云教室进程管理工具.c`（单文件 C，GBK 编码，无行号级结构，按函数引用）

### 【功能】
"联想云教室进程管理工具"：一键**结束联想智能云教室学生端所有进程、禁用全部相关服务**，并附带清理课堂噪音（Autodesk、Wacom、Stardock）与疑似挖矿残留。是我们"杀进程/清自启动"防御思路的直接同款。

### 【算法/协议细节】
无协议实现。纯 `taskkill /f /im`、`sc stop` + `sc config <svc> start= disabled`、`DeleteFile` 清单。进程/服务/文件全为硬编码清单。

### 【文件/进程/服务/路径清单】（全部硬编码于该 C 文件）
- **安装路径**：`C:\Program Files (x86)\Lenovo\联想智能云教室客户端\`，含 `DeploymentAgent.exe`、`DesktopCheck.exe`、`tvnserver32.exe`、`WFDeskShow.exe`、`vncviewer.exe`、`WFBSMlogon.exe`、`XYNTService.exe`（TightVNC 组件为 tvnserver32/vncviewer）。
- **学生端核心进程**：`StudentMain.exe`（杀列表首位）。
- **服务清单**（停用+禁用）：`STUDSRV`、`UFNet`、`U8DispatchService`、`U8KeyManagePool`、`U8MPool`、`U8SCMPool`、`U8TaskService`、`U8WebPool`（UFIDA 用友 U8 系列，机房混装软件）、`TightVNC Server`、`Autodesk Desktop App Service`。
- **清理文件**：SysWOW64 下 `msbstpm.exe`、`ntzd.exe`、`fandn.exe`（疑似矿马残留）及 Wacom/Stardock 组件。

### 【可移植到我们工具的代码思路】
清单直接并入我们的"机房软件指纹库"：进程名匹配（StudentMain.exe / WFBSMlogon.exe / XYNTService.exe / DeploymentAgent.exe ...）+ 服务禁用（STUDSRV 等 8 个）。注意 `UFNet/U8*` 系用友 U8，机房无 U8 时跳过。其"删 SysWOW64 残留"部分不采纳（误伤风险）。

---

## 3. 仓库三：TNTXZ / LenovoSmartCloudClassroom

源码：`_src\repos_extra\TNTXZ-LenovoSmartCloudClassroom\`（**仅 README.md**）

### 【功能】
README 原文：**"联想智能云教室win和linux版，文件下载在release里"**。仓库只 1 个 commit，无任何源码，二进制在 GitHub Release（本会话无 web/raw 下载能力，无法获取）。确认联想智能云教室存在 **Windows 与 Linux 双版本**学生端。

### 【可移植到我们工具的代码思路】
无代码可移植。价值仅两点：① Linux 机房（若存在）也需防御面；② 该仓库 release 若后续能下载（解禁 web 后），应作为学生端二进制逆向样本（PE 提取字符串/资源/服务名）。

---

## 4. 新线索源：MaxLHy0424 / SCLTK（Student Computer Lab Toolkit）

克隆位置：`_analysis\work-re\SCLTK`（GitHub API 搜索"机房 破解 电子教室"发现，30★，Modern C++，MIT）。**这是目前唯一同时覆盖"联想智能云教室"和"传奇电子教室"的开源代码库**，其 `src/main.cpp:620-690` 内建 12 款机房/电子教室软件规则表（`builtin_rules`）。

### 【传奇电子教室内建规则】★核心线索（src/main.cpp:661-666）
```
compile_time_rule_node< "传奇电子教室",
  进程: Student.exe, PsGhost.exe, secprocess.exe, SECService.exe,
        MirrorProInfo.exe, ClickShow.exe, GtSRun.exe,
  服务: SECService >
```
说明：传奇电子教室学生端含屏幕广播（MirrorProInfo.exe = 镜像信息）、锁屏/演示（ClickShow.exe）、进程保护（PsGhost.exe = 幽灵进程？）、安全进程（secprocess.exe）、核心服务（SECService.exe / SECService 服务，疑为 S**E**cure **C**lassroom 缩写）、GtSRun.exe。**PsGhost/ClickShow/GtSRun 命名风格与该厂商"守护进程+防杀"设计一致，杀进程前应先禁服务**。

### 【联想智能云教室内建规则】（src/main.cpp:640-646）
```
进程: WfbsPnpInstall.exe, WFBSMon.exe, WFBSMlogon.exe, WFBSSvrLogShow.exe,
      ResetIp.exe, FuncForWIN64.exe, Fireware.exe, BCDBootCopy.exe,
      refreship.exe, WFDeskShow.exe, lenovoLockScreen.exe, PortControl64.exe,
      DesktopCheck.exe, DeploymentManager.exe, DeploymentAgent.exe, XYNTService.exe
服务: BSAgentSvr, tvnserver, WFBSMlogon
```
与仓库二交叉验证：`WFBS*` = 联想云教室系列组件（WFBSMlogon 登录监控、WFBSMon 监控、WFBSSvrLogShow 服务日志展示），`lenovoLockScreen.exe` 锁屏，`PortControl64.exe` 端口/USB 管控，`XYNTService.exe` 常驻服务宿主。**服务名 `tvnserver` = TightVNC 服务**（与仓库二的 TightVNC Server 对应）。

### 【SCLTK 处置机制】（可移植模式）
- **破解（crack）模式**（rule_executor::crack，src/main.cpp:1747-1819）：进程快照 → OpenProcess(`PROCESS_TERMINATE`，配置 `suspend_process` 时加 `PROCESS_SUSPEND_RESUME`，src/main.cpp:1773）→ 可选 NtSuspendProcess 挂起（src/main.cpp:1802-1807）→ `TerminateProcess` 终止（src/main.cpp:1808-1811）→ `sc config <svc> start= disabled` + `sc stop`（src/main.cpp:1812-1819，实现 disable_and_stop_servs）。
- **恢复（restore）模式**：服务改回 `auto_start` 并启动（enable_and_start_servs，src/main.cpp:2049-2056）。
- **工具箱-恢复操作系统设置**（restore_os_settings，src/main.cpp:1447-1495）：清 IFEO 映像劫持（遍历 `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options` 与 WOW6432Node 同名路径下所有子键删除 `Debugger` 值，process_ifeo_path src/main.cpp:1411-1446）；删策略键（Software\Policies\Microsoft\Windows System / Internet Explorer / MMC、CurrentVersion\Policies\System / Explorer，src/main.cpp:1450-1452）；恢复 `DisableSR/ShowTaskViewButton/CheckedValue` 等（src/main.cpp:1454-1462）；删 `Scancode Map`、`DisabledHotkeys`（src/main.cpp:1485-1489）；恢复 U 盘：`USBSTOR Start=3`（src/main.cpp:1492-1493）。
- 其他内建规则（供指纹库参考）：海米(621-626)、学生机房管理助手(627-632，含 `reset_jfglzs_config` src/main.cpp:1652-1664：删 `HKCU\Software\n`、`HKCU\Software\jfglzs`、Run 键 jfglzs/jfglzsn/jfglzsp/prozs/przs/jcctzxl/jcctzx/udwchk）、极域(633-639，服务 `STUDSRV/TDKeybd/TDNetFilter/TDFileFilter/CMSGateSVC`)、红蜘蛛(647-649)、伽卡他卡(650-651)、锐捷云教室(652-657)、凌波(658-660)、管鲍(667-672)、WeeBack(673-680)、Veyon(681-686)、WorkWin(687-690，按数字签名 "Nanjing Wangya Computer" 匹配，src/main.cpp:591)。

---

## 5. 传奇电子教室线索汇总

1. **开源逆向：零**。GitHub API `search/repositories` 实测：`q=传奇电子教室` total=0；`LegendEDU/LegendClassroom/chuangqi/电子教室破解` 等 15+ 查询均无命中；3 个猜测 clone（lyc8503/LegendEDU、FuckLegend/FuckLegend、LegendClassroom/LegendClassroomCrack）全部 404/401（不存在）。
2. **进程/服务指纹**（唯一可靠数据，SCLTK main.cpp:661-666）：进程 7 个 + 服务 SECService（见上）。
3. 兄弟报告 `_analysis\01-repos-a.md:272` 表格有"联想传奇电子教室"字样，但无技术数据；02/03 无命中。"联想传奇"可能是该软件商品全名（联想代理销售品牌）。
4. 本仓库全树 grep（传奇/Legend/chuangqi/LangChao/浪潮等）：无任何命中。

---

## 6. 结论：我们还缺什么

**已有（可立即落地）**：
- 联想云教室控制台密码读取/重置：纯 Python 实现已实测（`_analysis\work-re\port-lenovo-pwd.py` + `test-fixture\`）。
- 联想云教室防御清单：16 进程 + 3 服务（SCLTK）+ 8 服务（仓库二）+ TightVNC 组件，交叉验证一致。
- 传奇电子教室防御清单：7 进程 + 1 服务（可先按名杀/禁，防其抢控制）。

**还缺（按优先级）**：
1. **传奇电子教室学生端/教师端二进制样本**——协议、密码存储、自启动、注册表路径全部空白。获取途径：① 机房机器直接拷贝安装目录；② 解禁 web 后搜"联想传奇电子教室 下载"；③ TNTXZ 仓库 release（若含教师端）。
2. **联想云教室服务端私钥验证**——确认真实 `wfpwd.bin` 可被 512-hex 覆盖（在机房实测一次）。
3. **局域网控制协议**：联想云教室内嵌 TightVNC（可先打通 VNC 通道）；传奇需抓包教师端广播/命令（Wireshark 过滤目标 7 进程端口）。
4. **自启动/守护对抗细节**：两软件的自我保护（PsGhost.exe 疑为守护）、服务恢复机制（`WFBSMlogon`/`SECService` 可能互保）需实测：杀进程→观察复活→再禁服务。
