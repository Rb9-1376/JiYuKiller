namespace JiYuKiller.Core.Crypto;

/// <summary>
/// 机房管理助手（课堂小助手 / 机房小助手）临时密码算法。
/// 逆向自 https://dzjszjz.nkxingxh.top/jfglzs 的 POST /api/jfglzs，
/// 覆盖 7.x ~ 12.x 全部版本（version 0~4）。与 MythwareToolkit 公开算法互相印证。
/// 公式：
///   v0: '8' + str(16 * (y*91 + m*13 + d*57))              十进制
///   v1: '8' + str(16 * (y*91 + m*13 + d*57) + 11)         十进制
///   v2: str(y*789 + m*123 + d*456 + 111)                  十进制
///   v3: str_oct(y*789 + m*123 + d*456 + 111)              八进制
///   v4: str_b7(m*159 + d*357 + A*258)                     七进制（A=计算机名末位ASCII，32..126）
/// </summary>
public static class Jfglzs
{
    public const int MinAscii = 32;
    public const int MaxAscii = 126;

    public static long V0Raw(int y, int m, int d) => 16L * (y * 91L + m * 13L + d * 57L);
    public static long V23Raw(int y, int m, int d) => y * 789L + m * 123L + d * 456L + 111L;
    public static long V4Raw(int m, int d, int ascii) => m * 159L + d * 357L + ascii * 258L;

    /// <summary>生成指定版本临时密码。version=4 必须带特征值 ascii（计算机名末位字符 ASCII 码）。</summary>
    public static string Generate(int version, DateOnly date, int? ascii = null)
    {
        int y = date.Year, m = date.Month, d = date.Day;
        switch (version)
        {
            case 0: return "8" + V0Raw(y, m, d);
            case 1: return "8" + (V0Raw(y, m, d) + 11);
            case 2: return V23Raw(y, m, d).ToString();
            case 3: return Convert.ToString(V23Raw(y, m, d), 8);
            case 4:
                if (ascii is null || ascii < MinAscii || ascii > MaxAscii)
                    throw new ArgumentOutOfRangeException(nameof(ascii), "特征值必须是 32..126 的整数 ASCII 码");
                return ToBase7(V4Raw(m, d, ascii.Value));
            default:
                throw new ArgumentOutOfRangeException(nameof(version), "未知版本号: " + version);
        }
    }

    /// <summary>某天全部 5 个版本一次给全（v4 需要 ascii）。</summary>
    public static Dictionary<int, string?> GenerateAll(DateOnly date, int? ascii = null)
    {
        var r = new Dictionary<int, string?>();
        for (int i = 0; i <= 4; i++)
            r[i] = i == 4 ? (ascii == null ? null : Generate(4, date, ascii)) : Generate(i, date);
        return r;
    }

    /// <summary>
    /// 公式代号 → 机房管理助手客户端版本区间（取自原版页面 &lt;select&gt; 的界面文案，
    /// 即"这条公式在哪个版本区间的客户端上有效"）。
    /// </summary>
    public static string VersionRange(int formula) => formula switch
    {
        0 => "7.x ~ 10.1",
        1 => "10.1 ~ 11.0",
        2 => "11.0 ~ 11.06",
        3 => "11.06 (250921)",
        4 => "11.06 (250926) 及 12.x",
        _ => "未知版本",
    };

    /// <summary>全部 5 条公式连同版本区间一次性给出（界面直接展示用）。</summary>
    public static List<(int Formula, string Range, string Password)> GenerateLabeled(DateOnly date, int ascii = 65)
    {
        var list = new List<(int, string, string)>();
        for (int i = 0; i <= 4; i++)
            list.Add((i, VersionRange(i), Generate(i, date, i == 4 ? ascii : null)));
        return list;
    }

    /// <summary>由 v4 口令反解特征值（ASCII 码）。失败返回 null。</summary>
    public static int? ReverseV4Ascii(string pwd, DateOnly date)
    {
        if (!TryParseBase7(pwd, out long val)) return null;
        long remain = val - date.Month * 159L - date.Day * 357L;
        if (remain % 258 != 0) return null;
        long a = remain / 258;
        if (a < MinAscii || a > MaxAscii) return null;
        return (int)a;
    }

    /// <summary>按天批量出号（线性差分友好，效率无所谓，直接算）。</summary>
    public static Dictionary<DateOnly, string> GenerateWeek(int version, DateOnly start, int days, int? ascii = null)
    {
        var r = new Dictionary<DateOnly, string>();
        for (int i = 0; i < days; i++)
        {
            var d = start.AddDays(i);
            r[d] = Generate(version, d, ascii);
        }
        return r;
    }

    /// <summary>计算机特征值：计算机名末位字符的 ASCII 码。末位不是可打印 ASCII 时返回 null。</summary>
    public static int? GetMachineAscii()
    {
        string name = Environment.MachineName;
        if (name.Length == 0) return null;
        char c = name[^1];
        int a = (int)c;
        return a is >= MinAscii and <= MaxAscii ? a : null;
    }

    public static string ToBase7(long v)
    {
        if (v == 0) return "0";
        var sb = new System.Text.StringBuilder();
        while (v > 0) { sb.Insert(0, (char)('0' + v % 7)); v /= 7; }
        return sb.ToString();
    }

    public static bool TryParseBase7(string s, out long val)
    {
        val = 0;
        foreach (char c in s)
        {
            if (c < '0' || c > '6') return false;
            val = val * 7 + (c - '0');
        }
        return s.Length > 0;
    }
}
