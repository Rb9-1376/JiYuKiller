using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;

namespace JiYuKiller.Core.Defense;

/// <summary>
/// 机房小助手（jfglzs / 机房管理助手）密码重置与注册表清理。
/// 密码存储（SCLTK reset_jfglzs_config 逆向结论）：HKCU\Software 值 "n" = SHA256("114514" + "bfdshgs")（hex 小写）。
/// 已校验：SHA256(UTF8("114514bfdshgs")) = 92bf4bdc8277b626e73074ea254f02bcabb989ab7b970d00829dc7ff89533e60
/// （与 ExpectedResetHash 一致；ComputeResetHash 每次运行时现算，常数为文档+校验锚点）。
/// </summary>
public static class AssistantPwdReset
{
    /// <summary>重置哈希预期值（hex 小写，64 字符）。ComputeResetHash() 应恒等于此值。</summary>
    public const string ExpectedResetHash = "92bf4bdc8277b626e73074ea254f02bcabb989ab7b970d00829dc7ff89533e60";

    /// <summary>计算重置哈希：SHA256(UTF8("114514" + "bfdshgs")) 的 hex 小写。</summary>
    public static string ComputeResetHash()
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes("114514" + "bfdshgs"));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    /// <summary>写 HKCU\Software 值 "n" = ComputeResetHash()（64/32 视图都写），即完成密码重置。</summary>
    public static void ResetRegistry()
    {
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            try
            {
                using var key = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, view).OpenSubKey("Software", true);
                key?.SetValue("n", ComputeResetHash(), RegistryValueKind.String);
            }
            catch { /* 键不存在或权限不足 */ }
        }
    }

    /// <summary>
    /// 清理机房助手注册表残留：删 HKCU\Software 值 "n"、子键 Software\jfglzs，
    /// 以及 TargetCatalog.AssistantRegPaths 中 CurrentVersion\Run 键下的值名（含 64/32 视图）。
    /// </summary>
    public static void ClearAssistantRegistry()
    {
        const string runKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, view);
            // 1) HKCU\Software 值 "n"（密码）
            try { using (var sw = baseKey.OpenSubKey("Software", true)) sw?.DeleteValue("n", false); }
            catch { }
            // 2) HKCU\Software\jfglzs 子键树（配置）
            try { baseKey.DeleteSubKeyTree(@"Software\jfglzs", false); }
            catch { }
            // 3) Run 键值名（自启动）：jfglzs/jfglzsn/jfglzsp/prozs/przs/jcctzxl/jcctzx/udwchk
            try
            {
                using var run = baseKey.OpenSubKey(runKey, true);
                if (run != null)
                    foreach (var path in TargetCatalog.AssistantRegPaths)
                        if (path.StartsWith(runKey + "\\", StringComparison.OrdinalIgnoreCase))
                            run.DeleteValue(path[(runKey.Length + 1)..], false);
            }
            catch { }
        }
    }
}
