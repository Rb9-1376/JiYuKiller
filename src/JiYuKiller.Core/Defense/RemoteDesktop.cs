using System.Diagnostics;
using Microsoft.Win32;

namespace JiYuKiller.Core.Defense;

/// <summary>
/// 远程桌面（RDP）快速开关。极域把学生机的远程桌面关掉是很常见的管控手段，
/// 反转只需 fDenyTSConnections=0 + 启动 TermService + 放行防火墙规则。
/// 依据：_analysis\11-冷麟脚本逆向.md（冷麟 V3.0 的"开远程桌面"按钮）。
/// </summary>
public static class RemoteDesktop
{
    private const string TsKey = @"SYSTEM\CurrentControlSet\Control\Terminal Server";
    private const string FwKey = @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile";

    /// <summary>当前是否允许远程桌面。</summary>
    public static bool IsEnabled()
    {
        try
        {
            using var k = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(TsKey);
            return k?.GetValue("fDenyTSConnections") is int v && v == 0;
        }
        catch { return false; }
    }

    /// <summary>打开远程桌面。返回 (是否成功, 日志)。</summary>
    public static (bool Ok, string Log) Enable()
    {
        var log = new List<string>();
        bool ok = false;
        try
        {
            using var k = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(TsKey, true);
            if (k == null) { log.Add("打不开 Terminal Server 键"); }
            else
            {
                k.SetValue("fDenyTSConnections", 0, RegistryValueKind.DWord);
                log.Add("fDenyTSConnections = 0");
                ok = true;
            }
        }
        catch (Exception ex) { log.Add("写注册表失败：" + ex.Message); }

        try
        {
            using var k = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(FwKey, true);
            if (k != null && k.GetValue("AllowRemoteDesktop") is int a && a != 1)
            {
                k.SetValue("AllowRemoteDesktop", 1, RegistryValueKind.DWord);
                log.Add("防火墙 AllowRemoteDesktop = 1");
            }
        }
        catch (Exception ex) { log.Add("防火墙键：" + ex.Message); }

        var (svcOk, svcMsg) = StartService("TermService");
        log.Add(svcMsg);
        ok |= svcOk;

        var (fwOk, fwMsg) = RunNetsh("advfirewall firewall set rule group=\"remote desktop\" new enable=Yes");
        if (fwOk) log.Add("防火墙组规则已放行");
        else if (fwMsg.Length > 0) log.Add("防火墙规则：" + fwMsg);

        return (ok, string.Join("；", log));
    }

    /// <summary>关闭远程桌面。</summary>
    public static (bool Ok, string Log) Disable()
    {
        try
        {
            using var k = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(TsKey, true);
            if (k == null) return (false, "打不开 Terminal Server 键");
            k.SetValue("fDenyTSConnections", 1, RegistryValueKind.DWord);
            return (true, "fDenyTSConnections = 1（远程桌面已关闭）");
        }
        catch (Exception ex) { return (false, "失败：" + ex.Message); }
    }

    private static (bool Ok, string Msg) StartService(string name)
    {
        try
        {
            var psi = new ProcessStartInfo("sc.exe", $"start {name}")
            {
                UseShellExecute = false, RedirectStandardOutput = true,
                RedirectStandardError = true, CreateNoWindow = true,
            };
            using var p = Process.Start(psi);
            if (p is null) return (false, "sc.exe 启动失败");
            string o = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            p.WaitForExit(6000);
            bool fail = o.Contains("失败") || o.Contains("FAILED") || o.Contains("1056"); // 1056 = 已在运行
            return (!fail, fail ? $"启动服务 {name}：{(o.Contains("1056") ? "已在运行" : "失败")}" : $"服务 {name} 已启动");
        }
        catch (Exception ex) { return (false, "启动服务异常：" + ex.Message); }
    }

    private static (bool Ok, string Msg) RunNetsh(string args)
    {
        try
        {
            var psi = new ProcessStartInfo("netsh", args)
            {
                UseShellExecute = false, RedirectStandardOutput = true,
                RedirectStandardError = true, CreateNoWindow = true,
            };
            using var p = Process.Start(psi);
            if (p is null) return (false, "");
            string o = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            p.WaitForExit(8000);
            return (!o.Contains("失败") && !o.Contains("No rules match"), o.Trim());
        }
        catch { return (false, ""); }
    }
}
