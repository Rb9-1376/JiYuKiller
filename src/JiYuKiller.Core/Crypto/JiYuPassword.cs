using Microsoft.Win32;

namespace JiYuKiller.Core.Crypto;

/// <summary>
/// 极域电子教室教师密码读取（逆向自 MythKit HomeIndex.xaml.cs:209-231、
/// TopDomain-Password-Reader、FuckMythware 三处一致结论）。
/// 1) 低版本：UninstallPasswd 值 = "Passwd"+明文；
/// 2) 高版本：值 = "Passwd[123456]" 占位，真实密码存 HKLM\SOFTWARE\TopDomain\e-Learning Class\Student\Knock(/Knock1)，
///    全量按 4 字节循环 XOR 0x150F0F15（"PCLE"^"ELCP"），解密后 buffer[0](uint32)=宽字符串偏移，
///    从该偏移读 UTF-16LE 至 00 00 即密码。
/// 实测向量（TopDomain-Password-Reader/极域2016.reg）：解密后 offset=40，字节 40..="32 00 33 00 33 00 00 00"→"233"。
/// </summary>
public static class JiYuPassword
{
    public const string UninstallPath64 = @"SOFTWARE\TopDomain\e-Learning Class Standard\1.00";
    public const string UninstallPath32 = @"SOFTWARE\Wow6432Node\TopDomain\e-Learning Class Standard\1.00";
    public const string KnockPath64 = @"SOFTWARE\TopDomain\e-Learning Class\Student";
    public const string KnockPath32 = @"SOFTWARE\Wow6432Node\TopDomain\e-Learning Class\Student";
    public const string DefaultPlaceholder = "Passwd[123456]";
    private static readonly uint[] XorKey = { 0x150F0F15 };

    public sealed record TeacherPasswordResult(string Password, string Source, string Detail);

    /// <summary>读取教师端卸载密码（明文法 + Knock 异或法）。</summary>
    public static TeacherPasswordResult? ReadTeacherPassword()
    {
        string? raw = ReadValue(UninstallPath64, "UninstallPasswd")
                      ?? ReadValue(UninstallPath32, "UninstallPasswd");
        if (raw != null && !raw.Equals(DefaultPlaceholder, StringComparison.OrdinalIgnoreCase))
        {
            string pwd = raw.StartsWith("Passwd", StringComparison.OrdinalIgnoreCase)
                ? raw[6..] : raw;
            return new TeacherPasswordResult(pwd, "UninstallPasswd 明文", $"注册表值 = {raw}");
        }

        foreach ((string path, string name) in new[] { (KnockPath64, "Knock"), (KnockPath64, "Knock1"), (KnockPath32, "Knock"), (KnockPath32, "Knock1") })
        {
            byte[]? blob = ReadBytes(path, name);
            if (blob is not { Length: >= 8 }) continue;
            var plain = new byte[blob.Length];
            for (int i = 0; i < blob.Length; i++)
                plain[i] = (byte)(blob[i] ^ (XorKey[0] >> (8 * (i % 4)) & 0xFF));
            // buffer[0]（单字节）即宽字符串偏移；实测 0x28=40 → UTF-16LE "233"
            int offset = plain[0];
            if (offset <= 0 || offset >= plain.Length) continue;
            var chars = new List<char>();
            for (int i = offset; i + 1 < plain.Length; i += 2)
            {
                ushort ch = BitConverter.ToUInt16(plain, i);
                if (ch == 0) break;
                chars.Add((char)ch);
            }
            string pwd = new(chars.ToArray());
            if (pwd.Length > 0)
                return new TeacherPasswordResult(pwd, "Knock 异或解密", $"{path}\\{name} offset=0x{offset:X2}");
        }

        return raw != null ? new TeacherPasswordResult(raw, "UninstallPasswd 占位", "高版本 Knock 未找到，返回原始值") : null;
    }

    private static string? ReadValue(string path, string name)
    {
        try { return Registry.LocalMachine.OpenSubKey(path)?.GetValue(name) as string; }
        catch { return null; }
    }

    private static byte[]? ReadBytes(string path, string name)
    {
        try { return Registry.LocalMachine.OpenSubKey(path)?.GetValue(name) as byte[]; }
        catch { return null; }
    }
}
