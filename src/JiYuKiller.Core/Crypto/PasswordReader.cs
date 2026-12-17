using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;

namespace JiYuKiller.Core.Crypto;

/// <summary>
/// 极域教师端/学生端密码读取（注册表）。
/// - 卸载密码：HKLM\SOFTWARE\TopDomain\e-Learning Class Standard\1.00\UninstallPasswd = "Passwd"+明文
/// - 学生端口令：HKLM\SOFTWARE\TopDomain\e-Learning Class\Student\Knock（老版本 Knock1），
///   每 4 字节双轮 XOR 0x50434C45→0x454C4350（同一双字，等效 0x150F0F15），解密后 buffer[0]=密码偏移（UTF-16LE）。
/// </summary>
public static class PasswordReader
{
    public static string ReadUninstallPassword()
    {
        foreach (var hive in Hives())
        {
            try
            {
                using var key = hive.OpenSubKey(@"SOFTWARE\TopDomain\e-Learning Class Standard\1.00");
                if (key == null) continue;
                var val = key.GetValue("UninstallPasswd");
                if (val is string s && s.StartsWith("Passwd"))
                    return s["Passwd".Length..];
                if (val is byte[] b) return Encoding.Unicode.GetString(b, 10, b.Length - 10);
            }
            catch { }
        }
        return "(未找到)";
    }

    public static string ReadKnockPassword()
    {
        foreach (var hive in Hives())
        {
            foreach (var path in new[] { @"SOFTWARE\TopDomain\e-Learning Class\Student", @"SOFTWARE\TopDomain\e-Learning Class V6.0\Student" })
            {
                foreach (var name in new[] { "Knock", "Knock1" })
                {
                    try
                    {
                        using var key = hive.OpenSubKey(path);
                        if (key == null) continue;
                        var raw = key.GetValue(name);
                        if (raw is byte[] buf && buf.Length >= 64)
                        {
                            var pwd = DecodeKnock(buf);
                            if (!string.IsNullOrEmpty(pwd)) return pwd;
                        }
                    }
                    catch { }
                }
            }
        }
        return "(未找到)";
    }

    /// <summary>Knock 双轮 XOR 解密，返回口令字符串。</summary>
    public static string DecodeKnock(byte[] buffer)
    {
        if (buffer.Length < 8) return "";
        var copy = (byte[])buffer.Clone();
        // 两个密钥作用在**同一个 4 字节双字**上（0x50434C45 ^ 0x454C4350 = 0x150F0F15）。
        // 学生机 2026-12-17 实测两处旧缺陷：① 第二个密钥被异或到了下一个双字；② 第一个密钥写成了 0x504C4345（应为 0x50434C45）。
        // 两者叠加使 Knock 学生端口令解出乱码（界面/命令行显示为 ???）。正确实现与自检里手算的 0x150F0F15 等价。
        for (int i = 0; i + 4 <= copy.Length; i += 4)
        {
            Xor4(copy, i, 0x50434C45);
            Xor4(copy, i, 0x454C4350);
        }
        int off = copy[0];
        if (off <= 0 || off + 2 > copy.Length) return "";
        var sb = new StringBuilder();
        for (int i = off; i + 1 < copy.Length; i += 2)
        {
            char c = (char)(copy[i] | (copy[i + 1] << 8));
            if (c == 0) break;
            sb.Append(c);
        }
        return sb.ToString();
    }

    private static void Xor4(byte[] buf, int at, uint key)
    {
        for (int i = 0; i < 4; i++)
            buf[at + i] ^= (byte)(key >> (8 * i));
    }

    /// <summary>
    /// 极域学生端安装路径（JiYuTrainer §4.1 密码链同款位置）：
    /// HKLM\...\Uninstall\e-Learning Class V6.0 值 StudentMainPath / DisplayIcon，
    /// 找不到再回落默认三路径。
    /// </summary>
    public static string ReadStudentMainPath()
    {
        foreach (var hive in Hives())
        {
            foreach (var path in new[]
            {
                @"SOFTWARE\TopDomain\e-Learning Class\Uninstall\e-Learning Class V6.0",
                @"SOFTWARE\TopDomain\e-Learning Class V6.0\Uninstall\e-Learning Class V6.0",
                @"SOFTWARE\Mythware\e-Learning Class\Uninstall\e-Learning Class V6.0",
            })
            {
                try
                {
                    using var key = hive.OpenSubKey(path);
                    if (key == null) continue;
                    foreach (var name in new[] { "StudentMainPath", "DisplayIcon" })
                    {
                        if (key.GetValue(name) is string s && s.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && File.Exists(s))
                            return s;
                    }
                }
                catch { }
            }
        }
        foreach (var p in new[]
        {
            @"C:\Program Files\Mythware\e-Learning Class\StudentMain.exe",
            @"C:\Program Files (x86)\Mythware\e - Learning Class\StudentMain.exe",
            @"C:\e-Learning Class\StudentMain.exe",
            @"C:\Program Files\Mythware\极域课堂管理系统软件V6.0 2016 豪华版\StudentMain.exe",
        })
        {
            if (File.Exists(p)) return p;
        }
        return "";
    }

    /// <summary>读到的路径列表（含注册表所有命中 + 磁盘探测），用于防火墙规则/文件定位。</summary>
    public static string[] ReadJiYuPaths()
    {
        var set = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var hive in Hives())
        {
            foreach (var path in new[]
            {
                @"SOFTWARE\TopDomain\e-Learning Class\Uninstall\e-Learning Class V6.0",
                @"SOFTWARE\TopDomain\e-Learning Class V6.0\Uninstall\e-Learning Class V6.0",
                @"SOFTWARE\Mythware\e-Learning Class\Uninstall\e-Learning Class V6.0",
            })
            {
                try
                {
                    using var key = hive.OpenSubKey(path);
                    if (key == null) continue;
                    foreach (var name in key.GetValueNames())
                    {
                        if (key.GetValue(name) is string s && s.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                            set.Add(s);
                    }
                }
                catch { }
            }
        }
        foreach (var p in new[]
        {
            @"C:\Program Files\Mythware\e-Learning Class\StudentMain.exe",
            @"C:\Program Files (x86)\Mythware\e - Learning Class\StudentMain.exe",
            @"C:\e-Learning Class\StudentMain.exe",
            @"C:\Program Files\Mythware\极域课堂管理系统软件V6.0 2016 豪华版\StudentMain.exe",
        })
        {
            if (File.Exists(p)) set.Add(p);
        }
        return set.ToArray();
    }

    private static RegistryKey[] Hives()
    {
        var list = new List<RegistryKey>();
        var lm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        var lm32 = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry32);
        list.Add(lm); list.Add(lm32);
        return list.ToArray();
    }
}
