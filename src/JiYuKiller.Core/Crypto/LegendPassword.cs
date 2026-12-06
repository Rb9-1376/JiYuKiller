using System.Text;
using Microsoft.Win32;
using JiYuKiller.Core.Defense;

namespace JiYuKiller.Core.Crypto;

/// <summary>一条传奇电子教室口令候选。</summary>
public sealed record LegendPwdCandidate(string Source, string Raw, string Decoded, string Method, int Score);

/// <summary>
/// 传奇电子教室（Legend Electronic Classroom）口令探测。
/// 说明：传奇官方客户端未公开逆向资料，本模块采用"证据优先"策略——
/// 1) 读注册表（HKLM/HKCU Software\Legend*、WOW6432Node、SECService 服务 ImagePath 反推安装目录）；
/// 2) 扫描安装目录下 *.ini/*.cfg/*.xml/*.dat/*.conf 中含 pwd/pass/密码/口令 的行；
/// 3) 对每个候选串按以下顺序尝试解码，按可信度打分：
///    明文 → Base64(UTF8/UTF16LE) → Hex(UTF8/UTF16LE) → Knock 双轮 XOR → 单字节 XOR(0x5A/0xFF/0x55)。
/// 命中结果按 Score 降序返回；无命中返回空列表（不臆造密码）。
/// </summary>
public static class LegendPassword
{
    public static string[] CommonInstallDirs() => new[]
    {
        @"C:\Program Files (x86)\传奇电子教室",
        @"C:\Program Files\传奇电子教室",
        @"C:\Program Files (x86)\Legend",
        @"C:\Program Files\Legend",
        @"C:\Program Files (x86)\GtSoft",
        @"C:\Program Files\GtSoft",
        @"C:\传奇电子教室",
    };

    /// <summary>探测入口：返回全部候选（已去重，按 Score 降序）。</summary>
    public static List<LegendPwdCandidate> Scan(Action<string>? log = null)
    {
        var results = new List<LegendPwdCandidate>();
        var seen = new HashSet<string>();

        // 1) 注册表字符串值
        foreach (var (hive, view) in new[]
        {
            (RegistryHive.LocalMachine, RegistryView.Registry64),
            (RegistryHive.LocalMachine, RegistryView.Registry32),
            (RegistryHive.CurrentUser, RegistryView.Registry64),
            (RegistryHive.CurrentUser, RegistryView.Registry32),
        })
        {
            foreach (var root in new[] { @"SOFTWARE\Legend", @"SOFTWARE\Wow6432Node\Legend", @"SOFTWARE\传奇", @"SOFTWARE\GtSoft", @"SOFTWARE\SECService" })
            {
                try
                {
                    using var key = RegistryKey.OpenBaseKey(hive, view).OpenSubKey(root);
                    if (key == null) continue;
                    ScanKey(key, root, results, seen);
                }
                catch { }
            }
        }

        // 2) SECService 服务 ImagePath 反推安装目录
        var dirs = new List<string>(CommonInstallDirs());
        try
        {
            using var svc = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\SECService");
            if (svc?.GetValue("ImagePath") is string img && img.Length > 0)
            {
                var exe = img.Trim('"').Split(' ')[0];
                if (File.Exists(exe)) dirs.Add(Path.GetDirectoryName(exe)!);
            }
        }
        catch { }
        foreach (var baseDir in new[] { @"C:\Program Files (x86)", @"C:\Program Files" })
        {
            try
            {
                foreach (var d in Directory.GetDirectories(baseDir))
                {
                    var n = Path.GetFileName(d).ToLowerInvariant();
                    if (n.Contains("传奇") || n.Contains("legend") || n.Contains("gtsoft") || n.Contains("sec"))
                        dirs.Add(d);
                }
            }
            catch { }
        }

        // 3) 配置文件扫描
        foreach (var dir in dirs.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (!Directory.Exists(dir)) continue;
            foreach (var file in SafeFiles(dir, "*.ini").Concat(SafeFiles(dir, "*.cfg"))
                         .Concat(SafeFiles(dir, "*.conf")).Concat(SafeFiles(dir, "*.xml")).Concat(SafeFiles(dir, "*.dat")))
            {
                try
                {
                    var lines = File.ReadAllLines(file);
                    foreach (var line in lines)
                    {
                        if (!IsPasswordLine(line)) continue;
                        foreach (var cand in DecodeCandidates(file, line))
                            Add(results, seen, cand);
                    }
                }
                catch { }
            }
        }

        log?.Invoke($"传奇口令探测：扫描注册表键 {results.Count} 条候选");
        results.Sort((a, b) => b.Score.CompareTo(a.Score));
        return results;
    }

    private static void ScanKey(RegistryKey key, string path, List<LegendPwdCandidate> results, HashSet<string> seen)
    {
        foreach (var name in key.GetValueNames())
        {
            if (!IsPasswordName(name)) continue;
            var v = key.GetValue(name);
            string raw = v switch { string s => s, byte[] b => Convert.ToHexString(b), _ => "" };
            if (raw.Length == 0) continue;
            foreach (var cand in DecodeCandidates($@"{path}\{name}", raw)) Add(results, seen, cand);
        }
        foreach (var sub in key.GetSubKeyNames())
        {
            try { using var k = key.OpenSubKey(sub); if (k != null) ScanKey(k, path + "\\" + sub, results, seen); }
            catch { }
        }
    }

    private static IEnumerable<string> SafeFiles(string dir, string pattern)
    {
        try { return Directory.GetFiles(dir, pattern, SearchOption.TopDirectoryOnly); }
        catch { return Array.Empty<string>(); }
    }

    private static bool IsPasswordName(string name)
    {
        var n = name.ToLowerInvariant();
        return n.Contains("pwd") || n.Contains("pass") || n.Contains("password") || n.Contains("密码") || n.Contains("口令") || n.Contains("secret");
    }

    private static bool IsPasswordLine(string line)
    {
        var n = line.ToLowerInvariant();
        return IsPasswordName(n) && (n.Contains('=') || n.Contains(':'));
    }

    /// <summary>对原始候选串尝试所有解码方式。</summary>
    public static List<LegendPwdCandidate> DecodeCandidates(string source, string raw)
    {
        var list = new List<LegendPwdCandidate>();
        raw = raw.Trim();
        if (raw.Length == 0) return list;

        // 提取 key=value / name:value 的值部分
        var value = raw;
        int eq = raw.IndexOfAny(new[] { '=', ':' });
        if (eq > 0 && eq < raw.Length - 1) value = raw[(eq + 1)..].Trim().Trim('"', '\'', ' ');

        // 明文（原样）
        list.Add(new LegendPwdCandidate(source, raw, value, "明文", 40));

        // Base64
        if (value.Length >= 4 && value.Length % 4 == 0 && LooksLikeBase64(value))
        {
            try
            {
                var bytes = Convert.FromBase64String(value);
                var utf8 = Encoding.UTF8.GetString(bytes).TrimEnd('\0');
                if (IsPrintable(utf8)) list.Add(new LegendPwdCandidate(source, raw, utf8, "Base64(UTF-8)", 70));
                var u16 = Encoding.Unicode.GetString(bytes).TrimEnd('\0');
                if (IsPrintable(u16) && u16 != utf8) list.Add(new LegendPwdCandidate(source, raw, u16, "Base64(UTF-16LE)", 70));
            }
            catch { }
        }

        // Hex
        if (value.Length >= 8 && value.Length % 2 == 0 && IsHex(value))
        {
            try
            {
                var bytes = Convert.FromHexString(value);
                var u8 = Encoding.UTF8.GetString(bytes).TrimEnd('\0');
                if (IsPrintable(u8)) list.Add(new LegendPwdCandidate(source, raw, u8, "Hex(UTF-8)", 65));
                var u16 = Encoding.Unicode.GetString(bytes).TrimEnd('\0');
                if (IsPrintable(u16)) list.Add(new LegendPwdCandidate(source, raw, u16, "Hex(UTF-16LE)", 65));
            }
            catch { }
        }

        // Knock 双轮 XOR（若 value 是 hex 长串）
        if (value.Length >= 16 && value.Length % 2 == 0 && IsHex(value))
        {
            try
            {
                var buf = Convert.FromHexString(value);
                foreach (var (pwd, method) in JiYuVersions.DecodeKnockVariants(buf))
                    if (IsPrintable(pwd)) list.Add(new LegendPwdCandidate(source, raw, pwd, method, 80));
            }
            catch { }
        }

        // 单字节 XOR 常见值
        foreach (var k in new byte[] { 0x5A, 0xFF, 0x55, 0x0F })
        {
            var bytes = Encoding.UTF8.GetBytes(value).Select(b => (byte)(b ^ k)).ToArray();
            var s = Encoding.UTF8.GetString(bytes).TrimEnd('\0');
            if (IsPrintable(s) && s != value) list.Add(new LegendPwdCandidate(source, raw, s, $"XOR 0x{k:X2}", 50));
        }
        return list;
    }

    private static bool LooksLikeBase64(string s) => s.All(c => char.IsLetterOrDigit(c) || c is '+' or '/' or '=');
    private static bool IsHex(string s) => s.All(Uri.IsHexDigit);
    private static bool IsPrintable(string s) => s.Length >= 2 && s.All(c => c >= 0x20 && c != 0x7F || c > 0x7F);
    private static string NonNull(string? s) => s ?? "";

    private static void Add(List<LegendPwdCandidate> list, HashSet<string> seen, LegendPwdCandidate c)
    {
        var key = c.Source + "|" + c.Decoded;
        if (seen.Add(key)) list.Add(c);
    }
}
