using System.Diagnostics;
using Microsoft.Win32;

namespace JiYuKiller.Core.Defense;

/// <summary>
/// 「学生机房管理助手」（ZM软件工作室）的随机进程名复算与查杀。
/// 该助手每次启动把进程名随机化，算法用日期算术（极域工具箱 main.cpp:392-484 源码还原，
/// 见 _analysis\14-极域工具箱与硬盘保护卡.md §2.8）。
/// </summary>
public static class AssistantRandomName
{
    private const string VersionKey = @"SOFTWARE\WOW6432Node\ZM软件工作室\学生机房管理助手";

    /// <summary>读助手版本（如 "7.8.0"）。读不到返回 null。</summary>
    public static string? ReadVersion()
    {
        foreach (var view in new[] { RegistryView.Registry32, RegistryView.Registry64 })
        {
            try
            {
                using var bk = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
                using var k = bk.OpenSubKey(VersionKey);
                if (k?.GetValue("Version") is string v && v.Trim().Length > 0) return v.Trim();
            }
            catch { }
        }
        return null;
    }

    /// <summary>
    /// 按版本区间 + 日期复算出当天的随机进程名候选（不含 .exe）。
    /// 返回值可能为空（版本不在已知区间）。
    /// </summary>
    public static List<string> Predict(string version, DateTime date)
    {
        var list = new List<string>();
        if (!Version.TryParse(version, out var ver)) return list;
        int major = ver.Major, minor = ver.Minor;
        int n3 = date.Month * date.Day;
        bool odd = (date.Day % 2) == 1;

        if (major == 7 && minor >= 5) return list; // 7.5/7.8 用长度+字符集匹配，见 MatchByHeuristic

        if (major == 7 && minor == 4)
        {
            int n4 = n3 % 7, n5 = n3 % 5, n6 = n3 % 3, n = n3 % 9;
            string s = odd
                ? new string(new[] { (char)(98 + n), (char)(65 + n4), (char)(108 + n5), (char)(75 + n6) })
                : new string(new[] { (char)(108 + n4), (char)(75 + n), (char)(98 + n5), (char)(65 + n6) });
            list.Add(s);
            return list;
        }

        if (major == 7 && minor == 2)
        {
            int n4 = n3 % 7, n5 = n3 % 9, n6 = n3 % 5;
            string s = odd
                ? new string(new[] { (char)(103 + n5), (char)(111 + n4), (char)(107 + n6), (char)(48 + n4) })
                : new string(new[] { (char)(97 + n4), (char)(109 + n5), (char)(101 + n6), (char)(48 + n5) });
            list.Add(s);
            return list;
        }

        if (major < 7 || (major == 7 && minor < 2))
        {
            int n4 = n3 % 3 + 3, n5 = n3 % 4 + 4;
            string s = odd
                ? new string(new[] { 'p', (char)(n5 + 102), (char)(n4 + 98) })
                : new string(new[] { 'p', (char)(n4 + 99), (char)(n5 + 106) });
            list.Add(s);
            return list;
        }
        return list;
    }

    /// <summary>
    /// 7.5 / 7.8 无法精确复算（源码用长度 + 字符集启发式匹配），这里按同样规则筛出可疑进程。
    /// </summary>
    public static List<Process> MatchByHeuristic(string version)
    {
        var result = new List<Process>();
        int minLen = version.StartsWith("7.8") ? 8 : 14; // 含 .exe
        foreach (var p in Process.GetProcesses())
        {
            string name;
            try { name = p.ProcessName + ".exe"; } catch { p.Dispose(); continue; }
            if (name.Length < minLen) { p.Dispose(); continue; }
            char c0 = char.ToLowerInvariant(name[0]);
            if (c0 < 'd' || c0 > 'm') { p.Dispose(); continue; }
            // 排除已知的系统/常见进程，降低误杀
            if (name.Equals("dllhost.exe", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("dwm.exe", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("fontdrvhost.exe", StringComparison.OrdinalIgnoreCase)) { p.Dispose(); continue; }
            result.Add(p);
        }
        return result;
    }

    /// <summary>
    /// 一键查杀：复算候选名 → 杀同名进程；再杀 jfglzs.exe；最后停掉防关机服务 zmserv。
    /// </summary>
    public static (int Killed, string Log) KillAll(DateTime? date = null, Action<string>? log = null)
    {
        var when = date ?? DateTime.Now;
        var version = ReadVersion();
        var sb = new System.Text.StringBuilder();
        int killed = 0;

        if (version is null)
        {
            sb.Append("未读到助手版本（可能未安装学生机房管理助手）");
        }
        else
        {
            sb.Append($"版本 {version}，按 {when:MM-dd} 复算：");
            var names = Predict(version, when);
            if (names.Count > 0)
            {
                sb.Append(string.Join(",", names) + " ");
                foreach (var n in names)
                {
                    var (ok, bad, detail) = ProcessOps.KillByThreads(n);
                    killed += ok;
                    if (ok + bad > 0) sb.Append($"[{n}: 杀 {ok}/{ok + bad}] ");
                }
            }
            else
            {
                // 7.5 / 7.8 或未知版本：启发式
                var suspects = MatchByHeuristic(version);
                sb.Append($"启发式命中 {suspects.Count} 个：");
                foreach (var p in suspects)
                {
                    try
                    {
                        var (good, _, detail) = ProcessOps.KillByThreads(p.Id);
                        if (good) killed++;
                        sb.Append($"{p.ProcessName}:{p.Id}({detail}) ");
                    }
                    catch (Exception ex) { sb.Append($"{p.ProcessName}:{ex.Message} "); }
                    finally { p.Dispose(); }
                }
            }
        }

        var (jk, _, jd) = ProcessOps.KillByThreads("jfglzs");
        killed += jk;
        if (jk > 0) sb.Append($"[jfglzs 杀 {jk}] ");

        var svc = StopService("zmserv");
        if (svc.Length > 0) sb.Append(svc);

        var msg = sb.ToString().Trim();
        log?.Invoke(msg);
        return (killed, msg);
    }

    private static string StopService(string name)
    {
        try
        {
            var psi = new ProcessStartInfo("sc.exe", $"stop {name}")
            {
                UseShellExecute = false, RedirectStandardOutput = true,
                RedirectStandardError = true, CreateNoWindow = true,
            };
            using var p = Process.Start(psi);
            if (p is null) return "";
            string o = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            p.WaitForExit(5000);
            return o.Contains("失败") || o.Contains("FAILED") ? "" : $"[{name} 已停止] ";
        }
        catch { return ""; }
    }
}
