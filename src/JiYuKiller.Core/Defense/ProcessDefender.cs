using System.Diagnostics;
using Microsoft.Win32;

namespace JiYuKiller.Core.Defense;

/// <summary>四款机房软件的目标进程/服务/自启项清单与查杀逻辑。</summary>
public static class TargetCatalog
{
    /// <summary>极域电子教室（Mythware / JiYu）</summary>
    /// <summary>
    /// 进程名清单。前两行为通用猜测；第三、四、五行为官方二进制实证：
    /// 来源 `极域安装包\直接运行教师端\ProcCheck.ini`（教师端会保护这些进程不被结束）
    /// + `TeacherResEx.dll` 资源文本，见 _analysis\15-真实极域教师端逆向.md §6。
    /// </summary>
    public static readonly string[] JiYuProcesses =
    {
        "StudentMain.exe", "Student.exe", "Students.exe", "StudentMain64.exe", "Student64.exe",
        "RedStone.exe", "TeacherMain.exe", "Teacher.exe", "TeacherMain64.exe",
        "EcnSvc.exe", "StuSvc.exe", "RemoteCtrl.exe", "CmCtrl.exe",
        // ProcCheck.ini 实证：极域自保护的组件（杀 StudentMain 后"复活"就是它们在拉活）
        "GATESRV.exe", "Shutdown.exe", "TDOvrSet.exe", "MediaPlayer.exe", "TDChalk.exe",
        "Error.exe", "VRecordClt_Personal.exe", "LoopbackHelper.exe", "LoopbackMon.exe",
        "MasterHelper.exe", "ProcHelper.exe", "ProcHelper64.exe", "VRCwPlayer.exe",
        "selftester.exe", "cad.exe", "EditCenter.exe", "StudentNameMgr.exe",
    };

    /// <summary>极域的「叠加显示」工具：TDOvrSet.exe EnableOverlay|DisableOverlay（RemoteCmd.ini 实证）。</summary>
    public const string OverlayTool = "TDOvrSet.exe";

    public static readonly string[] JiYuServices = { "ECNSSVC", "STUSVC", "CMCTRL", "RELAY" };

    /// <summary>机房小助手 / 机房管理助手 / 课堂小助手</summary>
    public static readonly string[] AssistantProcesses =
    {
        "机房管理助手.exe", "机房小助手.exe", "课堂小助手.exe", "jfglzs.exe",
        "Assistant.exe", "JFAssistant.exe", "机房助手.exe",
    };

    /// <summary>
    /// v10.2 的桌面助手进程名是通用名 about.exe，不能把它加入 AssistantProcesses 按名查杀。
    /// 仅当窗口标题或同目录的官方组件能够证明身份时，才把它识别为正在运行的机房小助手。
    /// </summary>
    public static bool IsAssistantGuiExecutable(string? fileName, string? windowTitle, Func<string, bool>? fileExists = null)
    {
        if (string.IsNullOrWhiteSpace(fileName) ||
            !string.Equals(Path.GetFileName(fileName), "about.exe", StringComparison.OrdinalIgnoreCase))
            return false;
        if (!string.IsNullOrWhiteSpace(windowTitle) &&
            System.Text.RegularExpressions.Regex.IsMatch(windowTitle, @"(机房|课堂).{0,12}助手"))
            return true;
        try
        {
            string? dir = Path.GetDirectoryName(fileName);
            if (string.IsNullOrEmpty(dir)) return false;
            fileExists ??= File.Exists;
            // 生产机实测：about.exe、set.exe、jfglzs.exe 同目录。两项同时在，降低同名误认。
            return fileExists(Path.Combine(dir, "set.exe")) && fileExists(Path.Combine(dir, "jfglzs.exe"));
        }
        catch { return false; }
    }

    public static bool IsAssistantGuiRunning()
    {
        foreach (var p in Process.GetProcessesByName("about"))
        {
            using (p)
            {
                try
                {
                    string path = p.MainModule?.FileName ?? "";
                    if (IsAssistantGuiExecutable(path, p.MainWindowTitle)) return true;
                }
                catch { /* 同名进程无权限读路径不应让状态刷新崩溃。 */ }
            }
        }
        return false;
    }

    /// <summary>
    /// 机房小助手注册表清理清单（SCLTK reset_jfglzs_config，main.cpp:1652-1668；HKCU 相对路径）。
    /// 格式："…\Run\&lt;值名&gt;" = CurrentVersion\Run 键下要删的值名（自启动）；
    /// "Software\n" = Software 键下值 n（密码）；"Software\jfglzs" = 要删的子键树（配置）。
    /// </summary>
    public static readonly string[] AssistantRegPaths =
    {
        @"Software\Microsoft\Windows\CurrentVersion\Run\jfglzs",
        @"Software\Microsoft\Windows\CurrentVersion\Run\jfglzsn",
        @"Software\Microsoft\Windows\CurrentVersion\Run\jfglzsp",
        @"Software\Microsoft\Windows\CurrentVersion\Run\prozs",
        @"Software\Microsoft\Windows\CurrentVersion\Run\przs",
        @"Software\Microsoft\Windows\CurrentVersion\Run\jcctzxl",
        @"Software\Microsoft\Windows\CurrentVersion\Run\jcctzx",
        @"Software\Microsoft\Windows\CurrentVersion\Run\udwchk",
        @"Software\n",
        @"Software\jfglzs",
    };

    /// <summary>传奇电子教室（SCLTK 内建规则，06 报告 §4）</summary>
    public static readonly string[] LegendProcesses =
    {
        "Student.exe", "PsGhost.exe", "secprocess.exe", "SECService.exe",
        "MirrorProInfo.exe", "ClickShow.exe", "GtSRun.exe",
    };

    /// <summary>联想集控工具（联想智能云教室，SCLTK 16 进程 + 仓库二交叉验证 3 进程）</summary>
    public static readonly string[] LenovoProcesses =
    {
        "WfbsPnpInstall.exe", "WFBSMon.exe", "WFBSMlogon.exe", "WFBSSvrLogShow.exe",
        "ResetIp.exe", "FuncForWIN64.exe", "Fireware.exe", "BCDBootCopy.exe",
        "refreship.exe", "WFDeskShow.exe", "lenovoLockScreen.exe", "PortControl64.exe",
        "DesktopCheck.exe", "DeploymentManager.exe", "DeploymentAgent.exe", "XYNTService.exe",
        "StudentMain.exe", "tvnserver32.exe", "vncviewer.exe",
    };

    /// <summary>服务名清单（SCLTK 内建规则，sc config start= disabled 用）。</summary>
    public static class Services
    {
        /// <summary>极域电子教室</summary>
        public static readonly string[] JiYu = { "STUDSRV", "TDKeybd", "TDNetFilter", "TDFileFilter", "CMSGateSVC" };
        /// <summary>联想智能云教室</summary>
        public static readonly string[] Lenovo = { "BSAgentSvr", "tvnserver", "WFBSMlogon", "STUDSRV" };
        /// <summary>传奇电子教室</summary>
        public static readonly string[] Legend = { "SECService" };
        /// <summary>机房小助手</summary>
        public static readonly string[] Assistant = { "zmserv" };
        /// <summary>全部服务名（去重）。</summary>
        public static readonly string[] All = JiYu.Concat(Lenovo).Concat(Legend).Concat(Assistant).Distinct().ToArray();
    }

    public static readonly string[] AllProcesses =
        JiYuProcesses.Concat(AssistantProcesses).Concat(LegendProcesses).Concat(LenovoProcesses).Distinct().ToArray();

    /// <summary>进程名 → 所属软件。</summary>
    public static string Classify(string processName)
    {
        var p = processName.ToLowerInvariant();
        if (JiYuProcesses.Any(n => n.ToLowerInvariant() == p)) return "极域电子教室";
        if (AssistantProcesses.Any(n => n.ToLowerInvariant() == p)) return "机房小助手";
        if (LegendProcesses.Any(n => n.ToLowerInvariant() == p)) return "传奇电子教室";
        if (LenovoProcesses.Any(n => n.ToLowerInvariant() == p)) return "联想集控";
        return "未知";
    }

    /// <summary>常见安装目录（按软件分类）。</summary>
    public static readonly string[] KnownInstallPaths =
    {
        @"C:\Program Files\Mythware",
        @"C:\Program Files (x86)\Mythware",
        @"C:\Program Files\机房管理助手",
        @"C:\Program Files (x86)\机房管理助手",
        @"C:\Program Files\传奇电子教室",
        @"C:\Program Files (x86)\传奇电子教室",
        @"C:\Program Files\Lenovo",
        @"C:\Program Files (x86)\Lenovo",
    };

    /// <summary>自启位置（Run 键 + 开始菜单启动目录）。</summary>
    public static IEnumerable<string> GetAutostartEntries()
    {
        foreach (var (path, name, cmd) in GetAutostartItems())
            yield return $"{path} : {name} = {cmd}";
    }

    /// <summary>结构化自启项：(注册表键路径, 值名, 命令)。含 64/32 位视图与启动目录快捷方式。</summary>
    public static IEnumerable<(string KeyPath, string ValueName, string Command)> GetAutostartItems()
    {
        foreach (var (hive, view) in new[] { (RegistryHive.CurrentUser, RegistryView.Registry64), (RegistryHive.LocalMachine, RegistryView.Registry64), (RegistryHive.CurrentUser, RegistryView.Registry32), (RegistryHive.LocalMachine, RegistryView.Registry32) })
        {
            using var key = RegistryKey.OpenBaseKey(hive, view)
                .OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run");
            if (key == null) continue;
            foreach (var name in key.GetValueNames())
            {
                var v = key.GetValue(name)?.ToString() ?? "";
                if (IsTargetPath(v)) yield return ($"{HiveName(hive)}|{view}|Software\\Microsoft\\Windows\\CurrentVersion\\Run", name, v);
            }
        }
        // 启动目录快捷方式
        var startup = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
        if (Directory.Exists(startup))
            foreach (var lnk in Directory.GetFiles(startup, "*.lnk"))
            {
                var name = Path.GetFileNameWithoutExtension(lnk);
                if (IsTargetPath(name)) yield return ($"startup|{startup}", name, lnk);
            }
    }

    private static string HiveName(RegistryHive hive) => hive switch
    {
        RegistryHive.CurrentUser => "HKCU",
        RegistryHive.LocalMachine => "HKLM",
        _ => hive.ToString()
    };

    public static bool IsTargetPath(string path)
    {
        var p = path.ToLowerInvariant();
        return AllProcesses.Any(n => p.Contains(n.ToLowerInvariant())) ||
               KnownInstallPaths.Any(d => p.Contains(d.ToLowerInvariant()));
    }
}

/// <summary>进程查杀与看门狗。</summary>
public static class ProcessDefender
{
    /// <summary>扫描并杀掉全部目标进程，返回杀掉列表。</summary>
    public static List<string> KillAllTargets()
    {
        var killed = new List<string>();
        foreach (var p in Process.GetProcesses())
        {
            string name = SafeName(p);
            if (TargetCatalog.AllProcesses.Any(n => n.Equals(name, StringComparison.OrdinalIgnoreCase)))
            {
                TryKillTree(p);
                killed.Add($"{name} (PID {p.Id})");
            }
        }
        return killed;
    }

    private static string SafeName(Process p)
    {
        try { return p.ProcessName + ".exe"; }
        catch { return "?.exe"; }
    }

    public static void TryKillTree(Process p)
    {
        try { p.Kill(entireProcessTree: true); }
        catch { try { p.Kill(); } catch { /* 已退出或权限不足 */ } }
    }

    /// <summary>看门狗循环：每 intervalMs 扫一次，出现即杀。返回实际击杀数。</summary>
    public static async Task<int> WatchdogAsync(int intervalMs, CancellationToken ct, Action<string>? onKill = null)
    {
        int total = 0;
        while (!ct.IsCancellationRequested)
        {
            var killed = KillAllTargets();
            foreach (var k in killed) onKill?.Invoke(k);
            total += killed.Count;
            await Task.Delay(intervalMs, ct).ConfigureAwait(false);
        }
        return total;
    }

    /// <summary>结束同名进程（不区分大小写，用于手动点名）。返回击杀数。</summary>
    public static int KillByName(string processName)
    {
        int n = 0;
        foreach (var p in Process.GetProcessesByName(processName)) { TryKillTree(p); n++; }
        return n;
    }

    /// <summary>按进程名清单批量终止（用于挂起模式只杀极域一族）。返回成功处理数。</summary>
    public static int KillByNames(IEnumerable<string> processNames)
    {
        int n = 0;
        foreach (var raw in processNames)
        {
            var name = raw.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? raw[..^4] : raw;
            try
            {
                foreach (var p in Process.GetProcessesByName(name)) { TryKillTree(p); n++; }
            }
            catch { }
        }
        return n;
    }

    /// <summary>列出当前正在运行的目标进程（名称+类别）。</summary>
    public static IEnumerable<(string Name, string Kind)> ListRunningTargets()
    {
        foreach (var p in Process.GetProcesses())
        {
            string name;
            try { name = p.ProcessName + ".exe"; } catch { continue; }
            if (TargetCatalog.AllProcesses.Any(n => n.Equals(name, StringComparison.OrdinalIgnoreCase)))
                yield return (name, TargetCatalog.Classify(name));
        }
    }

    private static string BackupFile
        => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "JiYuKiller", "autostart-backup.txt");

    /// <summary>删除目标软件的自启动项（先备份，可 RestoreAutostarts 还原）。返回删除条数。</summary>
    public static int RemoveAutostarts()
    {
        var items = TargetCatalog.GetAutostartItems().ToList();
        if (items.Count == 0) return 0;
        Directory.CreateDirectory(Path.GetDirectoryName(BackupFile)!);
        File.WriteAllLines(BackupFile, items.Select(i => $"{i.KeyPath}\t{i.ValueName}\t{i.Command}"));
        int n = 0;
        foreach (var (keyPath, valueName, command) in items)
        {
            try
            {
                if (keyPath.StartsWith("startup|"))
                {
                    var bak = command + ".jyk.bak";
                    if (File.Exists(command)) { File.Move(command, bak, true); n++; }
                }
                else
                {
                    var parts = keyPath.Split('|');
                    var hive = parts[0] == "HKLM" ? RegistryHive.LocalMachine : RegistryHive.CurrentUser;
                    var view = parts[1] == "Registry32" ? RegistryView.Registry32 : RegistryView.Registry64;
                    var sub = parts[2];
                    using var key = RegistryKey.OpenBaseKey(hive, view).OpenSubKey(sub, true);
                    key?.DeleteValue(valueName, false);
                    n++;
                }
            }
            catch { }
        }
        return n;
    }

    /// <summary>从备份还原自启动项。返回还原的项描述。</summary>
    public static List<string> RestoreAutostarts()
    {
        var restored = new List<string>();
        if (!File.Exists(BackupFile)) return restored;
        foreach (var line in File.ReadAllLines(BackupFile))
        {
            var parts = line.Split('\t');
            if (parts.Length < 3) continue;
            var keyPath = parts[0]; var name = parts[1]; var cmd = parts[2];
            try
            {
                if (keyPath.StartsWith("startup|"))
                {
                    if (File.Exists(cmd + ".jyk.bak") && !File.Exists(cmd))
                    { File.Move(cmd + ".jyk.bak", cmd); restored.Add(name); }
                }
                else
                {
                    var p = keyPath.Split('|');
                    var hive = p[0] == "HKLM" ? RegistryHive.LocalMachine : RegistryHive.CurrentUser;
                    var view = p[1] == "Registry32" ? RegistryView.Registry32 : RegistryView.Registry64;
                    using var key = RegistryKey.OpenBaseKey(hive, view).OpenSubKey(p[2], true);
                    key?.SetValue(name, cmd);
                    restored.Add(name);
                }
            }
            catch { }
        }
        return restored;
    }
}
