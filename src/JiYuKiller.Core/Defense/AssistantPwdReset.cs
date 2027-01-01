using System.Security.Cryptography;
using System.Text;
using JiYuKiller.Core.Crypto;
using Microsoft.Win32;

namespace JiYuKiller.Core.Defense;

/// <summary>
/// 机房管理助手 10.2.0.0 用户密码：权威值是 HKLM\SOFTWARE（64 位视图）的值 zz，
/// 为 DES 密文 ASCII 的 MD5 小写 hex 的 [10..29]；HKCU\Software\n 是官方 set 不维护的候选缓存。
/// 本类不修改正在运行的助手进程。写入注册表只证明存储回读成功，最终仍应以真实退出框验收。
/// </summary>
public static class AssistantPwdReset
{
    public const string DefaultPassword = "114514";
    public const string AuthorityHive = @"HKEY_LOCAL_MACHINE\SOFTWARE";
    public const string AuthorityValue = "zz";
    public const string CachePath = @"HKEY_CURRENT_USER\Software";
    public const string CacheValue = "n";

    /// <summary>历史误写值，仅作取证/旧测试识别；ResetRegistry 不写它。</summary>
    public const string ExpectedResetHash = "92bf4bdc8277b626e73074ea254f02bcabb989ab7b970d00829dc7ff89533e60";

    private static readonly string[] CommonCandidates =
    {
        "admin123", "114514", "123456", "12345678", "123456789", "1234567890", "111111", "000000",
        "888888", "666666", "123123", "123321", "5201314", "abc123", "abc123456", "a123456", "123456a",
        "password", "Password1", "admin", "admin888", "Admin123", "Admin@123", "admin@123", "admin123456",
        "qwerty", "qwerty123", "qwer1234", "123qwe", "1qaz2wsx", "jfglzs", "jfglzs123", "jiyu123",
    };

    public static string ComputeResetHash()
    {
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(DefaultPassword + "bfdshgs"))).ToLowerInvariant();
    }

    /// <summary>只读权威值 HKLM(64)\SOFTWARE\zz，不写注册表。</summary>
    public static bool TryReadVerifier(out string verifier, out string message)
    {
        verifier = ""; message = "";
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = baseKey.OpenSubKey("SOFTWARE", false);
            if (key?.GetValue(AuthorityValue) is not string value || value.Length == 0)
            { message = @"未找到实际校验值 HKLM\SOFTWARE(64位)\zz。"; return false; }
            if (!AssistantPasswordCipher.IsVerifier(value))
            { message = $"zz 的格式不是本机 10.2 的 20 位小写十六进制摘要（len={value.Length}）：{value}"; return false; }
            verifier = value;
            message = $"已读取权威校验值 HKLM(64)\\SOFTWARE\\zz={value}";
            return true;
        }
        catch (Exception ex) { message = "读取权威校验值 zz 失败：" + ex.Message; return false; }
    }

    private static string ReadCachedCipher()
    {
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            try
            {
                using var key = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, view).OpenSubKey("Software", false);
                if (key?.GetValue(CacheValue) is string value && value.Length > 0) return value;
            }
            catch { }
        }
        return "";
    }

    /// <summary>只读：解 n 得候选，只有 zz 校验相符才确认它是当前有效密码。n 陈旧或缺失时如实失败。</summary>
    public static bool TryReadRegistryPassword(out string stored, out string password, out string message)
    {
        stored = ReadCachedCipher(); password = ""; message = "";
        if (!TryReadVerifier(out var verifier, out var verifierMessage))
        {
            message = verifierMessage + (stored.Length > 0 ? "；缓存 n=" + stored + " 仅能解开为候选，不能确认当前有效。" : "");
            return false;
        }
        if (stored.Length == 0)
        {
            message = $"权威 zz={verifier} 已读取，但 HKCU\\Software\\n 缺失；仅凭摘要不能直接求出明文，可用字典核验候选。";
            return false;
        }
        if (!AssistantPasswordCipher.TryDecryptPassword(stored, out var candidate, out var error))
        {
            message = $"权威 zz={verifier}；缓存 n 不可用作候选：{error}";
            return false;
        }
        if (!string.Equals(AssistantPasswordCipher.ComputeVerifierFromPassword(candidate), verifier, StringComparison.Ordinal))
        {
            message = $"缓存 n 可解出候选“{candidate}”，但其校验不符当前 zz={verifier}；官方 set 可能未同步 n，该候选不是当前有效密码。可用字典对 zz 做候选核验。";
            return false;
        }
        password = candidate;
        message = $"真实用户密码为 {candidate}：n={stored} 解出的候选已通过权威 HKLM(64)\\SOFTWARE\\zz={verifier} 校验。";
        return true;
    }

    /// <summary>候选字典核验：先查内置常用口令，再逐行查 UTF-8 字典文件（原样使用，不裁剪空格）。</summary>
    public static bool TryCrackRegistryPassword(string? dictionaryPath, out string password, out string message)
    {
        password = ""; message = "";
        if (!TryReadVerifier(out var verifier, out var vm)) { message = vm; return false; }
        var candidates = new List<string>(CommonCandidates);
        if (!string.IsNullOrWhiteSpace(dictionaryPath))
        {
            try
            {
                using var reader = new StreamReader(dictionaryPath, new UTF8Encoding(false, true), true);
                string? line;
                while ((line = reader.ReadLine()) != null) candidates.Add(line);
            }
            catch (Exception ex) { message = $"无法读取字典文件“{dictionaryPath}”：{ex.Message}"; return false; }
        }
        bool hit = AssistantPasswordCipher.TryFindPassword(verifier, candidates, out password, out var tested, out var findMessage);
        message = hit
            ? $"已破解当前有效密码：{password}（用权威 zz={verifier} 核验，共测试 {tested} 个候选）。"
            : $"未命中：{findMessage} zz={verifier}";
        return hit;
    }

    private static bool RestoreCache(string? old64, string? old32)
    {
        bool ok = true;
        foreach (var (view, old) in new[] { (RegistryView.Registry64, old64), (RegistryView.Registry32, old32) })
        {
            try
            {
                using var key = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, view).OpenSubKey("Software", true);
                if (key == null) { ok = false; continue; }
                if (old == null) key.DeleteValue(CacheValue, false); else key.SetValue(CacheValue, old, RegistryValueKind.String);
            }
            catch { ok = false; }
        }
        return ok;
    }

    /// <summary>写入新密码的 DES 密文缓存 n，再写权威 zz；回读摘要不符失败时尽量回滚缓存。</summary>
    public static bool TrySetRegistryPassword(string newPassword, out string cipher, out string message)
    {
        cipher = ""; message = "";
        var invalid = AssistantPasswordCipher.ValidateNewPassword(newPassword);
        if (invalid != null) { message = invalid; return false; }
        try
        {
            cipher = AssistantPasswordCipher.EncryptPassword(newPassword);
            if (!AssistantPasswordCipher.TryDecryptPassword(cipher, out var check, out var checkError) || !string.Equals(check, newPassword, StringComparison.Ordinal))
            { message = "内部回解校验失败，已拒绝写入：" + checkError; return false; }
        }
        catch (Exception ex) { message = "生成 10.2 兼容密文失败：" + ex.Message; return false; }
        var verifier = AssistantPasswordCipher.ComputeVerifierFromPassword(newPassword);
        if (!AssistantPasswordCipher.VerifyPassword(newPassword, verifier)) { message = "内部摘要自检失败，已拒绝写入。"; return false; }

        string? old64 = null, old32 = null;
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            try
            {
                using var k = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, view).OpenSubKey("Software", false);
                var old = k?.GetValue(CacheValue) as string;
                if (view == RegistryView.Registry64) old64 = old; else old32 = old;
            }
            catch { }
        }
        var errors = new List<string>();
        int written = 0;
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            try
            {
                using var key = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, view).OpenSubKey("Software", true);
                if (key == null) { errors.Add(view + ": Software 键不可写"); continue; }
                key.SetValue(CacheValue, cipher, RegistryValueKind.String);
                if (string.Equals(key.GetValue(CacheValue) as string, cipher, StringComparison.Ordinal)) written++;
                else errors.Add(view + ": n 回读不一致");
            }
            catch (Exception ex) { errors.Add(view + ": " + ex.Message); }
        }
        if (written == 0)
        {
            RestoreCache(old64, old32);
            message = "写入密码缓存 HKCU\\Software\\n 失败：" + string.Join("；", errors);
            return false;
        }
        try
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = hklm.OpenSubKey("SOFTWARE", true) ?? throw new UnauthorizedAccessException("无法以写权限打开 HKLM\\SOFTWARE");
            key.SetValue(AuthorityValue, verifier, RegistryValueKind.String);
            if (!TryReadVerifier(out var readBack, out var readError) || !string.Equals(readBack, verifier, StringComparison.Ordinal))
            {
                var rolled = RestoreCache(old64, old32);
                message = "写入权威 HKLM(64)\\SOFTWARE\\zz 后回读校验失败：" + readError + "；缓存回滚" + (rolled ? "成功。" : "未完全成功，请核对 n。");
                return false;
            }
        }
        catch (Exception ex)
        {
            var rolled = RestoreCache(old64, old32);
            message = "写入权威 HKLM(64)\\SOFTWARE\\zz 失败（请确认以管理员身份运行且安全软件未拦截）：" + ex.Message + "；缓存回滚" + (rolled ? "成功。" : "未完全成功，请核对 n。");
            return false;
        }
        message = $"已写入密码“{newPassword}”：权威 HKLM(64)\\SOFTWARE\\zz={verifier} 回读一致；候选缓存 n={cipher}（{written} 个 HKCU 视图写入）。请重新打开机房小助手，在“退出程序”密码框实测验收。";
        return true;
    }

    public static bool ResetRegistry(out string cipher, out string message) => TrySetRegistryPassword(DefaultPassword, out cipher, out message);
    public static bool ResetRegistry() => ResetRegistry(out _, out _);

    /// <summary>清理缓存 n、HKCU\Software\jfglzs 和助手 Run 项；保留权威 HKLM\SOFTWARE\zz，不清除用户实际密码。</summary>
    public static void ClearAssistantRegistry()
    {
        const string runKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, view);
            try { using (var sw = baseKey.OpenSubKey("Software", true)) sw?.DeleteValue(CacheValue, false); }
            catch { }
            try { baseKey.DeleteSubKeyTree(@"Software\jfglzs", false); }
            catch { }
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
