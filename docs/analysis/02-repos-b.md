# 极域电子教室反制仓库逆向分析报告（02-repos-b）

分析对象（4 个已克隆仓库）：
1. Hack-StudentMain（ZsgsDesign，VB6）
2. TopDomain-Password-Reader（VB6）
3. FuckMythware（whatk233，AutoIt3）
4. JiYuKiller（717021，C++/Win32）

分析工具：PowerShell（GBK 解码读取源码）、python（binwalk/strings 扫描 Release 二进制）。所有行号基于本仓库检出源码实测。

**总体结论**：这 4 个仓库均为「本地杀进程/改窗口/删文件」型反制工具，不含任何极域 UDP/TCP 网络协议实现（对 Release exe/dll/sys 做端口字符串扫描无 7000/4700 等命中；`JiYuKiller.exe` 命中的 9999/8091 等均为 HTMLayout 与编译器残留，无 socket API 引用）。极域协议细节（端口、心跳、指令包）需在 JiYuTrainer / Jiyu_udp_attack / Third-party-JiYu-Teacher-Endpoint 等仓库提取（不在本报告范围）。

---

## 1. Hack-StudentMain（电子教室学生端攻击系统）

### 1.1 语言/框架与构建
| 项 | 值 |
|---|---|
| 语言 | VB6（工程文件 `Code\工程1.vbp`） |
| UI 皮肤 | SkinH.dll（`Code\SkinH.dll`，声明于 `Code\ModSkin.bas`） |
| 富文本控件 | richtx32.ocx（`Code\RICHED32.DLL`） |
| 自带工具 | `Code\ntsd.exe`（微软 NT 调试器，用于杀进程） |
| 版本 | 5.1（README badge），vbp 中 MajorVer=5 MinorVer=1 |
| 输出名 | 电子教室学生端攻击系统.exe（`Code\工程1.vbp:15`） |
| 构建方式 | VB6 打开 `Code\工程1.vbp` 直接编译；Startup 窗体为 Dialog |

源码文件：`Code\Form1.frm`（主攻击面板）、`Code\Form2.frm`（帮助，读 TIPOFDAY.TXT）、`Code\Form3.frm`（关于，读注册表）、`Code\Form999.frm`（窗口劫持）、`Code\Dialog.frm`（启动皮肤加载）、`Code\MDIForm1.frm`（MDI 主框架）。

### 1.2 功能清单
| 功能 | 入口 | 行为 |
|---|---|---|
| 攻击并卸载（不推荐） | `Code\Form1.frm:231-261` | ntsd 杀 StudentMain.exe 后删除极域整个安装目录文件 |
| 只关闭程序 | `Code\Form1.frm:269-280` | `ntsd -c q -pn StudentMain.exe` |
| 关闭程序-2 | `Code\Form1.frm:281-294` | ntsd 杀进程后改名 StudentMain.exe→StudentMain1.exe（可逆） |
| 劫持程序（脱离屏幕控制） | `Code\Form1.frm:295-313` → `Code\Form999.frm` | SetParent 把极域窗口挂进自己窗体 |
| 重开客户端 | `Code\Form1.frm:156-196` | 按已记录方式改名回 + Shell 重启 |

### 1.3 关键源码摘录（路径:行号）
```vb
' Code\Form1.frm:231-261 攻击并卸载
Shell "ntsd -c q -pn StudentMain.exe", vbHide
Kill "C:\Program Files\Mythware\e-Learning Class\*.dll"
Kill "C:\Program Files\Mythware\e-Learning Class\TDChalk.exe"     ' 白板
Kill "C:\Program Files\Mythware\e-Learning Class\TDOvrSet.exe"   ' 覆盖设置
Kill "C:\Program Files\Mythware\e-Learning Class\*.dat"
Kill "C:\Program Files\Mythware\e-Learning Class\*.manifest"
Kill "C:\Program Files\Mythware\e-Learning Class\StudentMain.exe"
Kill "C:\Program Files\Mythware\e-Learning Class\Shutdown.exe"    ' 学生端关机程序
Kill "C:\Program Files\Mythware\e-Learning Class\MediaPlayer.exe"
Kill "C:\Program Files\Mythware\e-Learning Class\MasterHelper.exe" ' 机房小助手！
Kill "C:\Program Files\Mythware\e-Learning Class\*.wav"
Kill "C:\Program Files\Mythware\e-Learning Class\InstHelpApp.exe"
Kill "C:\Program Files\Mythware\e-Learning Class\Error.exe"
Kill "C:\Program Files\Mythware\e-Learning Class\cad.exe"
Kill "C:\Program Files\Mythware\e-Learning Class\Language\2052\*.*"
Kill "C:\Program Files\Mythware\e-Learning Class\Real\*.*"
Kill "C:\Program Files\Mythware\e-Learning Class\uninst\*.*"
```

```vb
' Code\Form999.frm:73-180 窗口劫持（脱离屏幕控制，TIPOFDAY 标注"未测试"）
CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS&, 0&)   ' 遍历进程
Process32First / Process32Next                        ' 找 StudentMain.exe 的 PID
FindWindow / GetWindow(GW_HWNDNEXT)                   ' 找该 PID 的顶层窗口
SetParent(child_hwnd, MDIForm1.hwnd)                  ' 挂入自己的 MDI 窗体
' 恢复：cmdFree → SetParent 回原父窗口
' 配合 API：GetWindowThreadProcessId / GetParent / OpenProcess / TerminateProcess
```

```vb
' Code\Form1.frm:184
GetSetting("HackingSystem", "User", "Way")   ' 注册表记录攻击方式，供"重开客户端"分派
```

### 1.4 杀进程/解除控制手法
- **进程名**：StudentMain.exe（主学生端）、Shutdown.exe（被控关机）、MediaPlayer.exe、TDChalk.exe、TDOvrSet.exe、MasterHelper.exe、InstHelpApp.exe、cad.exe。
- **杀进程方式**：`ntsd -c q -pn <进程名>`（调试器附加强杀，WinXP~Win7 时代经典手法），一次 `ntsd -c q -p <PID>`。
- **注册表**：`HKEY_CURRENT_USER\Software\VB and VBA Program Settings\HackingSystem\User\Way`（VB GetSetting/SaveSetting 自动落盘），另 `Code\Form3.frm` 用 RegOpenKeyEx/RegQueryValueEx 读 `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall` 类 MSINFO 信息。
- **脱离屏幕控制**：SetParent 窗口劫持（教师端广播时学生端窗口被拖入攻击者 MDI 窗体，屏幕监视看到的是攻击程序画面）。

### 1.5 协议与密码
无网络协议、无密码读取。README.md 为 GBK（GitHub 上显示乱码）："针对极域的StudentMain.exe进行破坏"。

---

## 2. TopDomain-Password-Reader

### 2.1 语言/构建
VB6 单窗体（`工程1.vbp` Type=Exe，Startup=Form1，v1.0），零依赖。VB6 打开工程直接编译；Release 已编译 `工程1.exe`（20 KB）。

### 2.2 功能清单
唯一功能：读取极域教师端设置的卸载密码并显示。

### 2.3 密码存储位置与实现（核心）
- **存储位置**：注册表 `HKEY_LOCAL_MACHINE\SOFTWARE\TopDomain\e-learning Class Standard\1.00\UninstallPasswd`。
- **编码方式**：明文，值格式为固定前缀 `"Passwd"` + 密码原文（如 README.md:7 所述 "Passwdaaaaa" 中 aaaaa 即密码）。
- **读取代码**（`Form1.frm:36-46`）：

```vb
Private Sub Command1_Click()
    Dim w
    On Error GoTo er
    Set w = CreateObject("wscript.shell")
    Text1.Text = w.regread("HKEY_LOCAL_MACHINE\SOFTWARE\TopDomain\e-learning Class Standard\1.00\UninstallPasswd")
    ' 失败则 MsgBox "找不到这个值"
End Sub
```

### 2.4 附带资料
`极域2016.reg`：极域 Student 键备份，含加密口令资料值 `Knock1`（hex:3d,23,64,63,cd,47,dc,76,...，见 `极域2016.reg:4`，与卸载密码无关，是学生端与教师端通信的密钥材料）。

### 2.5 协议
无。

---

## 3. FuckMythware

### 3.1 语言/构建
AutoIt3 脚本（`FuckMythware.au3` 全 315 行），#RequireAdmin。构建：AutoIt3 (x86) 编译 au3；运行依赖自带 `ntsd.exe`（FileInstall 释放到 %TEMP%）。版本 v1.0.2(181031)，MIT。x64 下调用 Wow64DisableWow64FsRedirection。

### 3.2 功能清单
| 功能 | 行号 | 行为 |
|---|---|---|
| 冻结学生端 | `FuckMythware.au3:116-123` | 暂停 StudentMain/GATESRV/MasterHelper/ProcHelper |
| 解冻 | `:127-136` | 恢复以上进程 |
| 强杀 | `:271-299` | Win10 用 ProcessClose，其余 `ntsd -c q -pn <名>` |
| 读取卸载密码 | `:93-111` | 读注册表（双视图） |
| 替换讲述人后门 | `:139-269` | takeown/icacls + 自身复制为 narrator.exe |
| 恢复 | `:139-269` | 依据 %TEMP%\FuckMythware.Recovery 标志恢复 |

### 3.3 密码读取实现（核心）
```autoit
; FuckMythware.au3:93-111
Local $Pwd = RegRead("HKEY_LOCAL_MACHINE\SOFTWARE\TopDomain\e-learning Class Standard\1.00", "UninstallPasswd")
If @error Then $Pwd = RegRead("HKEY_LOCAL_MACHINE\SOFTWARE\Wow6432Node\TopDomain\e-Learning Class Standard\1.00", "UninstallPasswd")
$Pwd = StringTrimLeft($Pwd, 6)   ; 去掉 "Passwd" 前缀得明文
```
> 注意：与 TopDomain-Password-Reader 同源同结论 —— 极域卸载密码 = 注册表明文 + "Passwd" 前缀，**无任何加密**。另 FuckMythware 兼顾 64 位注册表重定向路径 Wow6432Node。

### 3.4 杀进程/解除控制手法
- **进程名清单**：`StudentMain.exe,GATESRV.exe,MasterHelper.exe,ProcHelper.exe`（`FuckMythware.au3:116`）。
- **冻结/解冻**：`_ProcessPauseSwitch`（`:303-315`）→ OpenProcess(0x1f0fff) + ntdll!NtSuspendProcess / NtResumeProcess（全部线程挂起，比杀进程更隐蔽）。
- **强杀**：`:297-299` `ntsd.exe -c q -pn <进程名>`（Win10 判断 `$SysVer<>"10.0"`，ntsd 在 Win10 失效则 ProcessClose）。
- **后门**：`takeown /f narrator.exe` + `icacls narrator.exe /grant <user>:F`，改名备份 `narrator.FuckMythware`，把自身复制为 `C:\Windows\System32\narrator.exe`（及 SysWOW64）—— 粘滞键（讲述人）类提权后门。
- 无注册表自启动、无服务、无计划任务。

### 3.5 协议
无网络协议代码。README 建议用户改用 JiYuTrainer（说明作者重心转移）。

---

## 4. JiYuKiller（717021）

### 4.1 语言/框架与构建
| 项 | 值 |
|---|---|
| 语言 | C++（VS2017 / v141，`JiYuKiller\JiYuKiller.vcxproj`） |
| UI | HTMLayout（`Release\htmlayout.dll`，界面 `JiYuKiller\MainWindow.html` + CSS） |
| 组件 | 主控 JiYuKiller.exe、注入 DLL JiYuKillerVirus.dll（mhook）、内核驱动 JiYuKillerDriver.sys、JiYuKillerLoader |
| 构建 | VS2017 打开 `JiYuKiller.sln` 编译 4 项目；产物已在 `Release\` |
| 运行 | 需管理员；JiYuKiller.exe 与 Driver.sys、Virus.dll 同目录 |

**架构**：主程序（HTMLayout 窗口，类名 `XObserver`，标题 `JY Killer`）→ 追踪 StudentMain.exe → 远程线程注入 JiYuKillerVirus.dll（或替换 `LibTDAjust.dll`）→ DLL 内 hook 极域窗口/键鼠 → 需要时加载 JiYuKillerDriver.sys 强杀。主程序与注入 DLL 通过 **WM_COPYDATA** 通信。

### 4.2 功能清单
| 功能 | 位置 |
|---|---|
| 自动查杀/强制杀 StudentMain.exe | `JiYuKiller\Tracker.cpp:268-306`（TForceKill），`JiYuKiller\KernelUtils.cpp:31-49`（驱动杀） |
| 注入极域（远程线程 / DLL 替换双通道） | `JiYuKiller\Tracker.cpp:140-266` |
| 屏幕广播全屏 → 窗口化 | `JiYuKiller\WindowResolver.cpp:39-129` + `JiYuKillerVirus\JiYuKillerVirus.cpp:168-235` |
| 废掉教师远程键鼠控制 | hook SendInput/mouse_event（`JiYuKillerVirus.cpp:286-355,476-490`） |
| 废掉极域键盘/进程保护驱动 | 拦截 CreateFile "\\\\.\\TDKeybd"/"\\\\.\\TDProcHook"（`:448-475`） |
| 反窗口 HOOK（反截屏/窗口钩子） | 拦 SetWindowsHookExA WH_CBT/WH_MOUSE_LL/WH_MOUSE（`:476-486`） |
| 驱动强杀/关机/重启 | `JiYuKillerDriver\Driver.c` + `JiYuKiller\KernelUtils.cpp` |
| 定时自保 | 看门狗 wcd 每 10s；目标 PID 每 5s 重置；退出时自杀重启（`JiYuKiller\MainWindow.cpp:275-281`） |

### 4.3 进程间协议（WM_COPYDATA 文本协议）
主程序 `JiYuKiller\MsgCenter.cpp:11-24`：FindWindow("JY Killer Virus") 后 SendMessage(WM_COPYDATA, SMTO_ABORTIFHUNG|SMTO_NORMAL, 500ms)。

| 方向 | 命令 | 含义 | 来源 |
|---|---|---|---|
| 主→DLL | `hw:<HWND十进制>` | 传递被 hook 窗口句柄 | `JiYuKiller\MainWindow.cpp:314-347` |
| 主→DLL | `hwf:` | 钩取窗口 | 同上 |
| 主→DLL | `ss:0` | 自杀（让极域崩溃） | 同上 |
| 主→DLL | `hk:ckstat` / `hk:ckend` | 查询/结束 | 同上 |
| DLL→主 | `hkb:succ` / `hkb:immck` | hook 结果回执 | `JiYuKillerVirus\JiYuKillerVirus.cpp` |
| DLL→主 | `wcd:<计数>` | 10s 看门狗心跳 | `JiYuKillerVirus.cpp:555-627` |

### 4.4 内核驱动协议（IOCTL）
设备：`\Device\JKRK`，符号链接：`\??\JKRK`（`JiYuKillerDriver\Driver.c:5-6`），打开名 `\\\\.\\JKRK`（`JiYuKiller\DriverLoader.cpp:188`）。

| IOCTL 宏 | 功能码 | 输入 | 行为（`JiYuKillerDriver\Driver.c`） |
|---|---|---|---|
| CTL_OPEN_PROCESS | 0x89F | ULONG_PTR PID | ObOpenObjectByPointer 取全权句柄 | `:109-127` |
| CTL_KILL_PROCESS | 0x900 | PID | ZwTerminateProcess，失败转线程屠杀 | `:145-166` |
| CTL_OPEN_THREAD | 0x901 | TID | 打开线程句柄 | `:128-144` |
| CTL_KILL_THREAD | 0x902 | TID | PspTerminateThreadByPointer 杀线程 | `:172-185` |
| CTL_KILL_PROCESS_SPARE_NO_EFFORT | 0x903 | PID | ZeroKill：按页 memset 0xCC 破坏内存后终止 | `:167-171,288-325` |
| CTL_TREMINATE_PROCESS | 0x906 | — | （声明未实现分发） | `IoCtl.h:9` |
| CTL_TREMINATE_THREAD | 0x907 | — | 同上 | `IoCtl.h:10` |
| CTL_SUSPEND_PROCESS | 0x908 | PID | PsSuspendProcess 挂起 | `:186-198` |
| CTL_RESUME_PROCESS | 0x909 | PID | PsResumeProcess 恢复 | `:199-211` |
| CTL_SHUTDOWN | 0x90A | — | 端口级关机 shellcode | `:212-217,353-369` |
| CTL_REBOOT | 0x90B | — | 端口级重启 shellcode | `:218-223,370-387` |

全部为 `CTL_CODE(FILE_DEVICE_UNKNOWN, n, METHOD_BUFFERED, FILE_ANY_ACCESS)`（`JiYuKillerDriver\IoCtl.h:3-14`）。

### 4.5 关键 hex payload 模板
**端口级关机 shellcode**（`JiYuKillerDriver\Driver.c:365`）：
```
66 B8 01 20   ; mov ax, 0x2001（APM 关机命令）
66 BA 04 10   ; mov dx, 0x1004
66 EF         ; out dx, ax
C3            ; ret
```
**端口级重启 shellcode**（`JiYuKillerDriver\Driver.c:381`）：
```
B0 FE   ; mov al, 0xFE（键盘控制器复位）
E6 64   ; out 0x64, al
C3      ; ret
```
**特征码扫描**（`JiYuKillerDriver\UnExp.c:48-76`）：以 `PsTerminateSystemThread` 为锚点，在 0x27 字节内搜索 `0x50,0xE8`（x86）/ `0xA0,0xE8`（x64，0x50 由参数传入）定位 call，取 E8 后 4 字节相对偏移重定位得 `PspTerminateThreadByPointer` 地址；`KxGetPspExitThread_32_64`（`:79-109`）在前者附近 0x60 字节内搜 `E8 xx xx xx xx CC`（call 后跟 int3）得 `PspExitThread`。

### 4.6 关键源码摘录（路径:行号）
```cpp
// JiYuKiller\Tracker.cpp:32-60 找极域进程
CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) → 匹配 "StudentMain.exe" 取 PID
// JiYuKiller\Tracker.cpp:117-138 找极域安装路径
NtQueryInformationProcess(ProcessImageFileNameWin32)
默认 "C:\Program Files\Mythware\e-Learning Class\StudentMain.exe"
v6.0 "C:\Program Files\Mythware\极域课堂管理系统软件V6.0 2016 豪华版\StudentMain.exe"
// JiYuKiller\Tracker.cpp:155-204 注入法
VirtualAllocEx + WriteProcessMemory + CreateRemoteThread(LoadLibraryW)
// JiYuKiller\Tracker.cpp:205-266 替换法
备份 <极域>\LibTDAjust.dll → LibTDAjust.dll.bak.dll，用 JiYuKillerVirus.dll 覆盖
```

```cpp
// JiYuKillerVirus\JiYuKillerVirus.cpp:448-475 废掉极域保护驱动
Hook CreateFileA/W：lpFileName 为 "\\\\.\\TDKeybd" / "\\\\.\\TDProcHook"
    → 返回 INVALID_HANDLE_VALUE + ERROR_ACCESS_DENIED
// :433-447 DeviceIoControl：对上述设备句柄直接返回 FALSE
// :476-490 反教师端键鼠控制
SendInput → 直接返回 cInputs（吞掉输入）；mouse_event → 空实现
SetWindowsHookExA(WH_CBT/WH_MOUSE_LL/WH_MOUSE) → FALSE
// :628-701 广播窗口窗口化
JiYuWndProc 处理 "屏幕广播"/"屏幕演播室窗口"：WM_GETMINMAXINFO 最小化为 0×0，
WM_SHOWWINDOW 置为屏幕 3/4 宽 × 4/5 高并居中；"TDDesk Render Window" 铺满客户区
// :231-235 VBoom
FreeLibrary(ntdll.dll) 后解引用空指针 → 让极域崩溃退出
```

```cpp
// JiYuKiller\MainWindow.cpp:191 单实例
CreateMutex(NULL, TRUE, "JYKiller")
// JiYuKiller\DriverLoader.cpp:51-133 驱动加载
CreateService(SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, "JiYuKillerDriver") + StartService
// JiYuKiller\DriverLoader.cpp:23-46 服务痕迹清除
删 HKLM\SYSTEM\CurrentControlSet\services\JiYuKillerDriver 和 Enum\Root\LEGACY_JIYUKILLERDRIVER
```

### 4.7 杀进程/解除控制手法汇总
- **目标进程**：StudentMain.exe。
- **极域自身保护驱动**：`\\.\TDKeybd`（键盘控制）、`\\.\TDProcHook`（进程保护）—— 通过 hook CreateFile/DeviceIoControl 使极域打不开或失效，或主动打开占位（`JiYuKillerVirus.cpp:361-364`）。
- **用户态杀**：NtOpenProcess(PROCESS_ALL_ACCESS)+NtTerminateProcess（`JiYuKiller\NtHlp.cpp:163-220`）。
- **内核杀**：IOCTL 0x900（ZwTerminateProcess→PspTerminateThreadByPointer 屠线程）；0x903 ZeroKill 按页写 0xCC 破坏进程内存。
- **内核级挂起/恢复**：PsSuspendProcess / PsResumeProcess（IOCTL 0x908/0x909）。
- **驱动服务名**：`JiYuKillerDriver`；**设备名**：`\Device\JKRK`；**用户态单实例互斥体**：`JYKiller`；注入 DLL 窗口标题 `JY Killer Virus`。
- **关机/重启**：CTL_SHUTDOWN/CTL_REBOOT 端口 shellcode（不依赖 NtShutdownSystem）。
- 未发现计划任务、未发现除 JiYuKillerDriver 外的服务、未发现自启动注册表项（本仓库）。

### 4.8 协议（极域网络层）
未实现。README 声明支持极域 4.0~6.0 / Win7；全部动作均在本机完成。**极域 UDP/TCP 端口、心跳包、指令包格式不在此仓库**。

---

## 5. 机房小助手 / 传奇 / 联想 相关结论

| 关键字 | 命中情况 |
|---|---|
| 机房小助手 | 间接命中：Hack-StudentMain 删除清单含 `MasterHelper.exe`（`Code\Form1.frm:184` 附近删除列表）；FuckMythware 冻结清单含 `MasterHelper.exe`（`FuckMythware.au3:116`）。两仓库均只把它当作"极域附属进程"处理，无专门分析。 |
| 传奇（传奇电子教室/LanStar 类） | 4 仓库均无命中。 |
| 联想（联想硬盘保护/联想传奇） | 4 仓库均无命中。 |
| 红蜘蛛/其他电子教室 | 无命中，仅针对极域（Mythware/TopDomain）。 |

---

## 6. 关键结论速查

1. **四仓库均为本地反制工具，无网络协议**：杀进程/删文件/改窗口，不碰极域 UDP/TCP 协议。
2. **极域卸载密码 = 注册表明文**：`HKLM\SOFTWARE\TopDomain\e-learning Class Standard\1.00\UninstallPasswd`，值为 `"Passwd"+密码` 明文前缀，无加密；x64 需查 Wow6432Node 分支（TopDomain-Password-Reader `Form1.frm:36-46`、FuckMythware `FuckMythware.au3:93-111`）。
3. **极域安装目录**：`C:\Program Files\Mythware\e-Learning Class\`（v6.0 豪华版为"极域课堂管理系统软件V6.0 2016 豪华版"）。
4. **极域关键进程**：StudentMain.exe（学生端）、GATESRV.exe（服务）、MasterHelper.exe（机房小助手）、ProcHelper.exe、Shutdown.exe、TDChalk.exe、TDOvrSet.exe；保护驱动 `\\.\TDKeybd`、`\\.\TDProcHook`。
5. **杀进程经典手法**：`ntsd -c q -pn <名>`（Hack-StudentMain/FuckMythware，Win10 失效）；JiYuKiller 升级为注入 hook + 内核驱动强杀（IOCTL 0x900/0x903，设备 `\??\JKRK`，服务 `JiYuKillerDriver`）。
6. **脱离控制关键点**：SetParent 窗口劫持（Hack-StudentMain）、广播窗 hook 窗口化 + 吞掉 SendInput/mouse_event + 拦 CreateFile TDKeybd/TDProcHook（JiYuKiller 最完备）。
7. 机房小助手仅作为附属进程被处理；传奇/联想内容 4 仓库均无。
