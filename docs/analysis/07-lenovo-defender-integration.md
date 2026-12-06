# 07 联想/传奇/机房助手：密码与防御能力集成报告

> 生成日期：2026-12-06　实现者：impl-lenovo（子代理）
> 上游依据：`_analysis\06-lenovo-legend.md`、`_analysis\work-re\port-lenovo-pwd.py`、`_analysis\work-re\SCLTK\src\main.cpp`（restore_os_settings 1447-1495 / reset_jfglzs_config 1652-1668 / 内建规则 620-666）
> 落地位置：`src\JiYuKiller.Core\`（新 3 文件 + `Defense\ProcessDefender.cs` 内 TargetCatalog 清单增改）

---

## 1. 新增/变更文件总览

| 文件 | 类型 | 内容 |
|---|---|---|
| `src\JiYuKiller.Core\Crypto\LenovoPwd.cs` | 新建 | 联想云教室控制台密码加密/重置（OAEP-SHA1，2048） |
| `src\JiYuKiller.Core\Defense\AssistantPwdReset.cs` | 新建 | 机房小助手密码重置哈希 + 注册表清理 |
| `src\JiYuKiller.Core\Defense\OsSettingsRepair.cs` | 新建 | SCLTK restore_os_settings 同款系统设置修复 |
| `src\JiYuKiller.Core\Defense\ProcessDefender.cs` | 编辑（仅 TargetCatalog 类内清单） | Lenovo/Legend 进程清单、Services 服务清单、AssistantRegPaths |
| `_analysis\07-lenovo-defender-integration.md` | 新建 | 本报告 |

未触碰：`JiYuPacket.cs`、`FakeTeacherServer.cs`、Tests/Host/App 全部文件。

---

## 2. LenovoPwd（`Crypto\LenovoPwd.cs`）

### 2.1 API 签名

```csharp
public static class LenovoPwd
{
    public static string EncryptToHex(byte[] spkiPublicKey, string plainUtf8);   // 大写 hex，512 字符
    public static string ReadCurrent(string consoleDir);                          // 读 wfpwd.bin，不存在返回 ""
    public static bool ResetPassword(string consoleDir, string newPassword);      // 找 wfbspubkey.bin→加密→写 wfpwd.bin(+wfpwdcpy.bin)，无公钥返回 false
    public static byte[] ReadSpkiKey(string path);                                // 读公钥文件原始字节
    private static RSAParameters ParseSpkiPublicKey(byte[] der);                  // 手写 SPKI DER 解析
    private static (byte Tag, int ContentStart, int Length) ReadElement(byte[] der, ref int pos);
    private static byte[] ToUnsignedBigEndian(byte[] der, int start, int length, bool padToByteMultiple);
}
```

### 2.2 与 Python 参考实现的对应关系（`port-lenovo-pwd.py`）

| 环节 | Python（cryptography） | C#（本类） | 一致性 |
|---|---|---|---|
| 公钥格式 | `load_der_public_key`（SPKI DER） | `ParseSpkiPublicKey` 手写 DER 解析 | 字节级一致 |
| 加密填充 | `padding.OAEP(MGF1(SHA1), SHA1, label=None)` | `RSAEncryptionPadding.OaepSHA1` | 均为 RFC 3447 OAEP，Hash=SHA-1，MGF1=SHA-1，label 空 |
| 明文编码 | `plain.encode('utf-8')` | `Encoding.UTF8.GetBytes` | 一致 |
| 密文格式 | `ct.hex().upper()` | `Convert.ToHexString`（大写） | 一致，固定 512 字符 |
| 写文件 | `wfpwd.bin` + 同步覆盖 `wfpwdcpy.bin` | 同 | 一致 |

**DER 解析细节**（与 `cjhdevact` C++ `parse_spki_public` 等价）：SPKI `SEQUENCE{ SEQUENCE{OID rsaEncryption, NULL}, BIT STRING{ RSAPublicKey SEQUENCE{ INTEGER n, INTEGER e } } }`。
- 模数 n：BigInteger 无符号大端转换（自动去 INTEGER 符号位前导零）后**向上取整到 8 字节倍数**（左补零），保证 `ImportParameters` 后密钥位长 = len×8（真实部署 2048 位 → 256 字节）。
- 指数 e：去前导零后原样返回（65537 → 3 字节，CNG 接受 ≤4 字节）。
- 全部元素做 tag/length/越界校验，畸形 DER 抛 `FormatException`。
- `RSA.Create()`（net10.0-windows 下为 RSACng）+ `ImportParameters` 后 `Encrypt(..., OaepSHA1)`。

### 2.3 自检方法与实测结论

自检夹具已存在于 `_analysis\work-re\test-fixture\`（port-lenovo-pwd.py selftest 生成）：
`wfbspubkey.bin`（294B SPKI）、`wfbsprikey.bin`（1217B PKCS#8）、`wfpwd.bin`（512 hex）。

**C# 侧标准自检流程**（接入测试工程后即可跑）：
1. `var pub = LenovoPwd.ReadSpkiKey(@"…\test-fixture\wfbspubkey.bin");`
2. `var hex = LenovoPwd.EncryptToHex(pub, "JiYuTest@2026");` → 断言长度 = 512、全部 `[0-9A-F]`。
3. 把 hex 交给 `python port-lenovo-pwd.py decrypt wfbsprikey.bin <hex文件>`（或内存内 cryptography 解密）→ 断言明文 = `JiYuTest@2026`。
4. 反向：`ReadCurrent(test-fixture)` 内容用 fixture 私钥解密 → 断言 = `JiYuTest@2026`。

**本会话实测（等价验证，逻辑与 C# 代码逐行同构）**：
- 用 pwsh 逐行移植 `ParseSpkiPublicKey` 解析 fixture 公钥 → 模数 256 字节，指数 `010001`，n 前 32 字节 `A2FCA6CCC8F12C71F8DE7AA7D7E68FBE6DD26AB2A3950F76ACAC78D0DE8C460A`，与 Python `load_der_public_key` 解析同一密钥得到的 n **完全一致**。
- 用 .NET 内建 RSA（OAEP-SHA1，等价于本类 `Encrypt` 路径）加密 `JiYuTest@2026` 得 256 字节密文，Python cryptography（OAEP-SHA1）用 fixture 私钥解密 → **明文 `JiYuTest@2026`，round-trip 通过**。
- fixture 自带 `wfpwd.bin` 解密明文同样为 `JiYuTest@2026`，512 字符。
- 结论：**两者均为 RFC 3447 OAEP-SHA1，字节级互操作**；C# 侧实现与 Python 参考等价，可离线重置控制台管理员密码（学生机公钥与服务端同密钥体系，设计缺陷利用方式见 06 报告 §1）。

---

## 3. TargetCatalog 变更（`Defense\ProcessDefender.cs`，仅类内清单）

### 3.1 LenovoProcesses（改为 SCLTK 16 进程 + 仓库二交叉验证 3 个，共 19）

```
WfbsPnpInstall.exe, WFBSMon.exe, WFBSMlogon.exe, WFBSSvrLogShow.exe, ResetIp.exe,
FuncForWIN64.exe, Fireware.exe, BCDBootCopy.exe, refreship.exe, WFDeskShow.exe,
lenovoLockScreen.exe, PortControl64.exe, DesktopCheck.exe, DeploymentManager.exe,
DeploymentAgent.exe, XYNTService.exe, StudentMain.exe, tvnserver32.exe, vncviewer.exe
```
（原 7 个猜测名 LenovoControl.exe/LenovoCloud.exe/LCStudent.exe/LCTeacher.exe/联想集控.exe/SmartClassroom.exe/EduCtrl.exe 移除。）

### 3.2 LegendProcesses（改为 SCLTK 传奇清单 7 个）

```
Student.exe, PsGhost.exe, secprocess.exe, SECService.exe, MirrorProInfo.exe, ClickShow.exe, GtSRun.exe
```

### 3.3 新增嵌套静态类 `TargetCatalog.Services`（服务名清单）

```csharp
public static class Services
{
    JiYu      = { "STUDSRV", "TDKeybd", "TDNetFilter", "TDFileFilter", "CMSGateSVC" }   // 极域
    Lenovo    = { "BSAgentSvr", "tvnserver", "WFBSMlogon", "STUDSRV" }                  // 联想
    Legend    = { "SECService" }                                                        // 传奇
    Assistant = { "zmserv" }                                                            // 机房助手（zmserv 此前不在类中，本次新加入）
    All       = 四组去重合并
}
```
（原 `JiYuServices` 字段未动；类结构/签名未动，`Classify`/`AllProcesses` 逻辑不变。）

### 3.4 新增 `TargetCatalog.AssistantRegPaths`（机房助手 HKCU 清理清单）

```
Software\Microsoft\Windows\CurrentVersion\Run\jfglzs   (Run 值名：jfglzs)
Software\Microsoft\Windows\CurrentVersion\Run\jfglzsn  (Run 值名：jfglzsn)
Software\Microsoft\Windows\CurrentVersion\Run\jfglzsp  (Run 值名：jfglzsp)
Software\Microsoft\Windows\CurrentVersion\Run\prozs    (Run 值名：prozs)
Software\Microsoft\Windows\CurrentVersion\Run\przs     (Run 值名：przs)
Software\Microsoft\Windows\CurrentVersion\Run\jcctzxl  (Run 值名：jcctzxl)
Software\Microsoft\Windows\CurrentVersion\Run\jcctzx   (Run 值名：jcctzx)
Software\Microsoft\Windows\CurrentVersion\Run\udwchk   (Run 值名：udwchk)
Software\n                                              (Software 键下值 n = 密码)
Software\jfglzs                                         (子键树 = 配置)
```
来源：SCLTK `reset_jfglzs_config`（main.cpp:1652-1668）。格式约定：`…\Run\<值名>` = Run 键值名；其余 = 键/子键。

---

## 4. AssistantPwdReset（`Defense\AssistantPwdReset.cs`）

```csharp
public static class AssistantPwdReset
{
    public const string ExpectedResetHash;                    // "92bf4bdc…33e60"
    public static string ComputeResetHash();                  // SHA256(UTF8("114514"+"bfdshgs")) hex 小写
    public static void ResetRegistry();                       // HKCU\Software 值 "n" = 哈希（64/32 视图）
    public static void ClearAssistantRegistry();              // 删 HKCU\Software\n、\jfglzs、Run 值名（64/32 视图）
}
```

- **常数校验（已实测）**：pwsh `SHA256(UTF8("114514bfdshgs"))` = `92bf4bdc8277b626e73074ea254f02bcabb989ab7b970d00829dc7ff89533e60`，与任务给定常数一致，无需重算；代码内 `ComputeResetHash()` 每次运行时现算（不硬编码结果），`ExpectedResetHash` 作为文档/断言锚点。
- `ResetRegistry()` 写 `HKCU\Software` 值 `"n"`（REG_SZ）= 哈希 → 即把机房小助手密码重置为"已知口令"状态。
- `ClearAssistantRegistry()` 删 `HKCU\Software` 值 `n`、子键 `Software\jfglzs`、`TargetCatalog.AssistantRegPaths` 中 8 个 Run 值名；HKCU 64/32 视图都处理，全 try/catch（缺失键静默跳过）。

---

## 5. OsSettingsRepair（`Defense\OsSettingsRepair.cs`）

SCLTK `restore_os_settings`（main.cpp:1447-1495）同款，全部操作 try/catch，统一返回 `(int Changed, string Log)`：

```csharp
public static class OsSettingsRepair
{
    public static (int Changed, string Log) ClearAllIFEO();      // 清 IFEO 映像劫持
    public static (int Changed, string Log) RestoreOsPolicies(); // 恢复策略/任务栏/文件夹选项/按键
    public static (int Changed, string Log) EnableUsbStorage();  // USBSTOR Start=3
}
```

- **ClearAllIFEO**：遍历 HKLM（Registry64 视图，等价 SCLTK KEY_WOW64_64KEY）下两条路径
  `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options` 与 `SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options`
  的所有子键，删除 `Debugger` 值，返回清除子键数。
- **RestoreOsPolicies**（HKLM + HKCU 双视图）：
  - 删键：`Software\Policies\Microsoft\Windows\System`、`Software\Policies\Microsoft\Internet Explorer`、`Software\Policies\Microsoft\MMC`、`Software\Microsoft\Windows\CurrentVersion\Policies\System`、`Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`（main.cpp:1449-1452）。
  - 删值：`Control Panel\Desktop` 的 AutoEndTasks/HungAppTimeout/WaitToKillAppTimeout/WaitToKillServiceTimeout（main.cpp:1453-1459）。
  - 恢复：`SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore : DisableSR = 0`、`SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced : ShowTaskViewButton = 1`、`…\Advanced\Folder\Hidden\SHOWALL : CheckedValue = 1`（main.cpp:1460-1463）。
  - 删 `SYSTEM\CurrentControlSet\Control\Keyboard Layout : Scancode Map`（仅 HKLM）与 `Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced : DisabledHotkeys`（HKLM+HKCU）（main.cpp:1485-1489）。
- **EnableUsbStorage**：`HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR : Start = 3`（DWORD，手动启动，恢复 U 盘；main.cpp:1490-1494）。已是 3 时不重复计数。

---

## 6. 构建验证

命令（`D:\MyGitProjects\JiYuKiller\src` 下，每条命令前置
`$env:DOTNET_CLI_HOME="D:\MyGitProjects\JiYuKiller\.dotnet"`、
`DOTNET_CLI_TELEMETRY_OPTOUT=1`、`NUGET_PACKAGES="D:\MyGitProjects\JiYuKiller\.nuget"`、
`TMP/TEMP="D:\MyGitProjects\JiYuKiller\.tmp"`）：

```
dotnet build JiYuKiller.Core\JiYuKiller.Core.csproj -v q
已成功生成。 0 个警告 0 个错误
```

（按约束未 build sln，只 build Core。）

---

## 7. 遗留（转 06 报告结论，非本次范围）

- 传奇电子教室二进制样本仍缺 → 协议/密码存储/自启动未知（进程+服务清单已入指纹库，可先按名杀/禁）。
- 联想真实 `wfpwd.bin` 512-hex 覆盖需机房实测一次（算法路径已由 fixture round-trip 证明）。
- `Student.exe` 同时出现在极域与传奇清单中，`Classify` 按现有顺序归"极域电子教室"（既有行为，未改）。
