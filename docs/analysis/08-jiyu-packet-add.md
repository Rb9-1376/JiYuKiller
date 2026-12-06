# 08 报告：JiYuPacket 包构造/解析能力扩展（MESS 窗口·进程列表 + 终止进程 + 改显示名）

> 变更文件：`src\JiYuKiller.Core\Protocol\JiYuPacket.cs`、`src\JiYuKiller.Core\JiYu\FakeTeacherServer.cs`（仅新增成员，未改既有签名）。
> 参考：`_analysis\03-repos-c-mythland-doc.md`；`_src\repos\Third-party-JiYu-Teacher-Endpoint\teacher_sim .py`。

---

## 1. 新增 API 签名表

### JiYuPacket.cs（协议静态类）

| 签名 | 行为 |
|---|---|
| `public static List<(uint id, string name)> ParseIdNamePairs(byte[] data)` | 解析 `{u32 id, wchar name\0}` 条目序列；名称读至 `\0\0`，条目间对齐 4 字节边界（wchar 名后可能有 0 填充）；遇截断名称/尾部全 0 填充安全结束 |
| `public static (bool firstChunk, List<(uint id, string name)> entries) ParseWindowList(byte[] messReply)` | MESS type 6 窗口/应用程序列表（hwnd+标题，分片）：走 MESS 头（rcpt_count 0..64 校验）→ payload 校验 `category==0x800000` 且 `subtype==6` → `payload+0x10` chunk_flag（1=首片）→ `payload+0x14` 起条目序列。异常/不匹配返回 `(false, 空列表)` |
| `public static (bool firstChunk, List<(uint id, string name)> entries) ParseProcessList(byte[] messReply)` | 同上，subtype=7 进程列表（pid+exe 名） |
| `public static byte[] BuildTerminateProc(string teacherIp, string procName)` | DMOC 906B（body 878B=0x36E）布局，cmdId=`0x12|0x10000000`（强制终止进程无提示），`@60(0x3C)` 起 UTF-16LE 进程名 pad 572 |
| `public static byte[] BuildSetStudentName(string teacherIp, string newName)` | 同上布局，cmdId=`0x05`（category 0x200 下为改显示名），`@60` 起 UTF-16LE 新名称 pad 572 |

私有辅助：`ParseMessList(byte[], uint subtype)`（ParseWindowList/ParseProcessList 公共体）。

**未新增 `BuildOpenUrl`**：`BuildAppCmdOpenUrl(string url, bool force = true)` 已存在（`JiYuPacket.cs:330-335`，COMD cmdId 0x18，body=UTF-16LE URL+4 字节尾坑），按任务要求不重复。

### FakeTeacherServer.cs

| 成员 | 说明 |
|---|---|
| `StudentRecord.Windows` / `StudentRecord.Processes`：`public List<(uint Id, string Name)> = new()` | MESS 6/7 分片累计存储 |
| `private void HandleListChunk((bool firstChunk, List<(uint Id, string Name)> entries) chunk, string fromIp, string kind, Func<StudentRecord, List<(uint Id, string Name)>> store)` | 首片（chunk_flag==1）清空重填；续片按 `Id` 去重追加；日志 `[ip] 窗口列表首片/续片 +N，累计 M` |
| `Handle` MESS 分支重构 | `category==0x800000` 时按 `subtype`（payload+12）分派：5→ParseStudentInfo（原有逻辑不变）；6→ParseWindowList→`rec.Windows`；7→ParseProcessList→`rec.Processes`；其他→`Register("MESS 回复")`。长度检查由 `hdr+12` 收紧为 `hdr+16`（需读到 subtype） |

## 2. 与 teacher_sim .py 的映射

| 本实现 | teacher_sim .py | 行号 | 差异说明 |
|---|---|---|---|
| `ParseIdNamePairs` | `_parse_id_name_pairs` | :1745-1763 | **差异**：模拟器读 `\0\0` 后直接从 `p+2` 继续（不对齐）；本实现按任务要求对齐 4 字节边界（`pos = (p+2+3) & ~3`），兼容条目间 0 填充。另加了 `id==0 && name==""` 尾部填充提前终止与名称截断保护 |
| `ParseWindowList`/`ParseProcessList`（含 `ParseMessList`） | `handle_mess` type 6/7 分支 | :2232-2256 | 同样先解 MESS 头（12+4×rcpt_count），读 `payload[16:20]` chunk_flag、`payload[20:]` 条目；模拟器按 `(id,name)` 元组去重，本实现按任务要求只按 `Id` 去重 |
| `ParseStudentInfo`（既有，未改） | `_parse_student_info` | :1766-1792 | 已有实现一致（type 5 布局） |
| MESS 杀进程（对照参考） | `send_kill` | :1664-1691 | 模拟器杀进程走 **MESS type 4/3**（0x100000 通道，payload=[total_len=24][0x100000][0][rtype][hwnd][pid][force]），**非** COMD 0x12 —— 本任务选择 COMD 0x12 是另一条命令路径（sub_44A490 case 0x12），两者不冲突 |
| `BuildTerminateProc` / `BuildSetStudentName` | 无直接对应（模拟器无 0x12/0x05 COMD 发送函数） | — | 布局沿用既有 `BuildRemoteRun`（MythKit CommandAttack 0x36E DMOC）改 cmdId |
| `BuildAppCmdOpenUrl`（既有，未动） | `send_open_url` | :1694-1715 | 均走 COMD 0x18 + UTF-16LE URL + `\0\0` + 4 字节尾坑 |

## 3. 未决疑点

1. **BuildTerminateProc 布局为推断**：03 报告只有 cmdId 速查表（`0x12` 终止远程进程，03 报告 :167），**没有** 0x12 专属 payload 布局，也无抓包样本。按任务兜底方案沿用 878B(0x36E) 布局：`@60` 起进程名 UTF-16 pad 572、`@28` fallback=1、端口 0x361×2、category 0x200。真实学生端 case 0x12 是否解析该文本区、是否需要 pid 而非进程名、是否走 0x361 端口均未验证——**需抓真教师端"结束进程"包核对**。
2. **对齐 vs 不对齐**：`_parse_id_name_pairs` 不对齐也能工作，说明要么真实数据无填充（则本实现对奇偶名长度敏感），要么模拟器在偶长度名称条目上会静默错位。以真实抓包（MESS type 6/7 分片 payload hex）验证后二选一；当前按任务规格实现对齐版。
3. **cmdId 0x05 语义冲突**：category 0x800（消息）下 0x05 是发消息（MythKit MessageAttack），category 0x200（应用命令）下 0x05 才是改显示名（03 报告 :167）。`BuildSetStudentName` 按 0x200 构造；若真实改名包走别的 category/端口（如 0x21D 管理通道），需抓包确认。
4. **chunk_flag 语义**：按 teacher_sim 实现 `1=首片`；若实际协议用别的值（如递增片号）表示首片，需抓包核对。
5. **去重粒度**：任务要求按 `Id` 去重；teacher_sim 按 `(id,name)` 元组去重。同一 hwnd/pid 改名场景下两者行为不同（本实现保留首见名称）。