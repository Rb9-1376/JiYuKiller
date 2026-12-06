using Microsoft.Win32;
using System.Text;

namespace JiYuKiller.Core.Crypto;

/// <summary>极域电子教室版本（密码读取路径按版本区分，对齐 MythwareToolkit/TopDomain-Password-Reader/FuckMythware 的实测结论）。</summary>
public enum JiYuVersion
{
    /// <summary>自动：遍历全部版本路径并合并结果。</summary>
    Auto = 0,
    /// <summary>V5.x / 老版本：HKLM\SOFTWARE\TopDomain\e-Learning Class。</summary>
    V5 = 1,
    /// <summary>V6.0：HKLM\SOFTWARE\TopDomain\e-Learning Class Standard\1.00。</summary>
    V6 = 2,
    /// <summary>V6.0 2016 豪华版：同上，另有 UninstallPasswd 明文（"Passwd"+明文）。</summary>
    V6_2016 = 3,
    /// <summary>2021 / 新版：HKLM\SOFTWARE\Mythware\...。</summary>
    V2021 = 4,
    /// <summary>V4.0（2007）老一代：TopDomain 路径族。</summary>
    V4_2007 = 5,
    /// <summary>2009 版：TopDomain 路径族。</summary>
    V2009 = 6,
    /// <summary>2012 标准版：TopDomain 路径族。</summary>
    V2012 = 7,
    /// <summary>2015 标准版（UDP 明文研究最多的一代）：TopDomain 路径族。</summary>
    V2015 = 8,
    /// <summary>2016 标准版：Standard\1.00 路径族。</summary>
    V2016 = 9,
    /// <summary>2020 版：Mythware 路径族。</summary>
    V2020 = 10,
    /// <summary>2022 标准版：Mythware 路径族。</summary>
    V2022 = 11,
    /// <summary>ClassHub 智慧教室（最新一代）：Mythware\ClassHub 路径族。</summary>
    ClassHub = 12,
}

/// <summary>一条极域密码命中记录。</summary>
public sealed record JiYuPwdHit(string Version, string Password, string Source, string Detail);

/// <summary>
/// 按版本读取极域教师端/学生端密码：
/// - 卸载密码：字符串 "Passwd"+明文，或 REG_BINARY（跳过前 10 字节读 UTF-16LE）；
/// - 学生端口令：Knock/Knock1 二进制，双轮 XOR（0x504C4345/0x454C4350）后 buffer[0]=宽字符偏移；
///   兼容 MythKit 单轮 XOR 0x150F0F15 变体。
/// </summary>
public static class JiYuVersions
{
    public static string Display(JiYuVersion v) => v switch
    {
        JiYuVersion.V4_2007 => "极域 V4.0（2007）",
        JiYuVersion.V2009 => "极域 2009 版",
        JiYuVersion.V2012 => "极域 2012 标准版",
        JiYuVersion.V2015 => "极域 2015 标准版",
        JiYuVersion.V5 => "极域 V5.x / 老版本",
        JiYuVersion.V6 => "极域 V6.0",
        JiYuVersion.V6_2016 => "极域 V6.0 2016 豪华版",
        JiYuVersion.V2016 => "极域 2016 标准版",
        JiYuVersion.V2020 => "极域 2020 版",
        JiYuVersion.V2021 => "极域 2021 / 新版",
        JiYuVersion.V2022 => "极域 2022 标准版",
        JiYuVersion.ClassHub => "极域 ClassHub 智慧教室",
        _ => "自动（全部版本）",
    };

    public static JiYuVersion[] All() => new[]
    {
        JiYuVersion.V4_2007, JiYuVersion.V2009, JiYuVersion.V2012, JiYuVersion.V2015,
        JiYuVersion.V5, JiYuVersion.V6, JiYuVersion.V6_2016, JiYuVersion.V2016,
        JiYuVersion.V2020, JiYuVersion.V2021, JiYuVersion.V2022, JiYuVersion.ClassHub,
    };

    /// <summary>卸载密码注册表路径（按版本）。</summary>
    public static string[] UninstallPaths(JiYuVersion v) => v switch
    {
        JiYuVersion.V4_2007 or JiYuVersion.V2009 or JiYuVersion.V2012 or JiYuVersion.V2015 or JiYuVersion.V5
            => new[] { @"SOFTWARE\TopDomain\e-Learning Class", @"SOFTWARE\Wow6432Node\TopDomain\e-Learning Class" },
        JiYuVersion.V6 or JiYuVersion.V2016
            => new[] { @"SOFTWARE\TopDomain\e-Learning Class Standard\1.00", @"SOFTWARE\Wow6432Node\TopDomain\e-Learning Class Standard\1.00" },
        JiYuVersion.V6_2016 => new[] { @"SOFTWARE\TopDomain\e-Learning Class Standard\1.00", @"SOFTWARE\Wow6432Node\TopDomain\e-Learning Class Standard\1.00", @"SOFTWARE\Mythware\e-Learning Class Standard\1.00" },
        JiYuVersion.V2020 or JiYuVersion.V2021 or JiYuVersion.V2022
            => new[] { @"SOFTWARE\Mythware\e-Learning Class Standard\1.00", @"SOFTWARE\Wow6432Node\Mythware\e-Learning Class Standard\1.00", @"SOFTWARE\Mythware\ClassManager\1.00" },
        JiYuVersion.ClassHub => new[] { @"SOFTWARE\Mythware\ClassHub", @"SOFTWARE\Mythware\e-Learning Class Standard\2.00", @"SOFTWARE\Wow6432Node\Mythware\ClassHub" },
        _ => new[] { @"SOFTWARE\TopDomain\e-Learning Class Standard\1.00", @"SOFTWARE\TopDomain\e-Learning Class", @"SOFTWARE\Mythware\e-Learning Class Standard\1.00", @"SOFTWARE\Mythware\ClassManager\1.00", @"SOFTWARE\Mythware\ClassHub" },
    };

    /// <summary>Knock 注册表路径（按版本）。</summary>
    public static string[] KnockPaths(JiYuVersion v) => v switch
    {
        JiYuVersion.V4_2007 or JiYuVersion.V2009 or JiYuVersion.V2012 or JiYuVersion.V2015 or JiYuVersion.V5
            => new[] { @"SOFTWARE\TopDomain\e-Learning Class\Student", @"SOFTWARE\Wow6432Node\TopDomain\e-Learning Class\Student" },
        JiYuVersion.V6 or JiYuVersion.V6_2016 or JiYuVersion.V2016
            => new[] { @"SOFTWARE\TopDomain\e-Learning Class\Student", @"SOFTWARE\TopDomain\e-Learning Class V6.0\Student", @"SOFTWARE\Wow6432Node\TopDomain\e-Learning Class\Student" },
        JiYuVersion.V2020 or JiYuVersion.V2021 or JiYuVersion.V2022
            => new[] { @"SOFTWARE\Mythware\e-Learning Class\Student", @"SOFTWARE\Mythware\e-Learning Class V6.0\Student", @"SOFTWARE\Wow6432Node\Mythware\e-Learning Class\Student" },
        JiYuVersion.ClassHub => new[] { @"SOFTWARE\Mythware\ClassHub\Student", @"SOFTWARE\Mythware\e-Learning Class\Student" },
        _ => new[] { @"SOFTWARE\TopDomain\e-Learning Class\Student", @"SOFTWARE\TopDomain\e-Learning Class V6.0\Student", @"SOFTWARE\Mythware\e-Learning Class\Student", @"SOFTWARE\Mythware\ClassHub\Student" },
    };

    /// <summary>读取指定版本的密码（卸载密码优先，其次 Knock），返回命中列表。</summary>
    public static IReadOnlyList<JiYuPwdHit> Read(JiYuVersion version)
    {
        var versions = version == JiYuVersion.Auto ? All() : new[] { version };
        var hits = new List<JiYuPwdHit>();
        foreach (var v in versions)
        {
            // 1) 卸载密码（字符串 / 二进制）
            foreach (var path in UninstallPaths(v))
            {
                foreach (var name in new[] { "UninstallPasswd", "uninstallpasswd", "Passwd" })
                {
                    var raw = GetValue(path, name);
                    if (raw == null) continue;
                    if (raw is string s && s.Length > 0 && !s.Equals(JiYuPassword.DefaultPlaceholder, StringComparison.OrdinalIgnoreCase))
                    {
                        string pwd = s.StartsWith("Passwd", StringComparison.OrdinalIgnoreCase) ? s[6..] : s;
                        if (pwd.Length > 0)
                            hits.Add(new JiYuPwdHit(Display(v), pwd, "UninstallPasswd 明文", $"{path}\\{name} = {s}"));
                    }
                    else if (raw is byte[] b && b.Length > 10)
                    {
                        string pwd = Encoding.Unicode.GetString(b, 10, b.Length - 10).TrimEnd('\0');
                        if (pwd.Length > 0)
                            hits.Add(new JiYuPwdHit(Display(v), pwd, "UninstallPasswd 二进制", $"{path}\\{name} ({b.Length} 字节)"));
                    }
                }
            }

            // 2) Knock / Knock1 双轮 XOR
            foreach (var path in KnockPaths(v))
            {
                foreach (var name in new[] { "Knock", "Knock1" })
                {
                    if (GetValue(path, name) is not byte[] buf || buf.Length < 8) continue;
                    foreach (var (pwd, method) in DecodeKnockVariants(buf))
                    {
                        if (pwd.Length > 0 && !hits.Any(h => h.Password == pwd))
                            hits.Add(new JiYuPwdHit(Display(v), pwd, method, $"{path}\\{name} ({buf.Length} 字节)"));
                    }
                }
            }
        }

        // 去重（同密码同来源只留一条）
        return hits
            .GroupBy(h => (h.Version, h.Password, h.Source))
            .Select(g => g.First())
            .ToList();
    }

    /// <summary>Knock 二进制多算法尝试：双轮 XOR（PasswordReader 同款）与 MythKit 单轮 XOR。</summary>
    public static IEnumerable<(string Password, string Method)> DecodeKnockVariants(byte[] buffer)
    {
        // 双轮：0x504C4345 / 0x454C4350
        var copy = (byte[])buffer.Clone();
        for (int i = 0; i + 8 <= copy.Length; i += 8)
        {
            Xor4(copy, i, 0x504C4345);
            Xor4(copy, i + 4, 0x454C4350);
        }
        var p1 = ReadUtf16AtOffset(copy);
        if (p1.Length > 0) yield return (p1, "Knock 双轮 XOR 解密");

        // 单轮：0x150F0F15（MythKit 变体）
        var copy2 = (byte[])buffer.Clone();
        for (int i = 0; i + 4 <= copy2.Length; i += 4)
            Xor4(copy2, i, 0x150F0F15);
        var p2 = ReadUtf16AtOffset(copy2);
        if (p2.Length > 0 && p2 != p1) yield return (p2, "Knock 单轮 XOR 解密");
    }

    private static string ReadUtf16AtOffset(byte[] buffer)
    {
        int off = buffer[0];
        if (off <= 0 || off + 2 > buffer.Length) return "";
        var chars = new List<char>();
        for (int i = off; i + 1 < buffer.Length; i += 2)
        {
            ushort ch = BitConverter.ToUInt16(buffer, i);
            if (ch == 0) break;
            if (ch < 0x20 || ch > 0x7E) return ""; // 非可打印 ASCII → 视为解码失败
            chars.Add((char)ch);
        }
        return new string(chars.ToArray());
    }

    private static void Xor4(byte[] buf, int at, uint key)
    {
        for (int i = 0; i < 4; i++) buf[at + i] ^= (byte)(key >> (8 * i));
    }

    private static object? GetValue(string path, string name)
    {
        foreach (var hive in new[]
        {
            RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64),
            RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry32),
            RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64),
        })
        {
            try
            {
                using var k = hive.OpenSubKey(path);
                var v = k?.GetValue(name);
                if (v != null) return v;
            }
            catch { }
            finally { hive.Dispose(); }
        }
        return null;
    }
}
