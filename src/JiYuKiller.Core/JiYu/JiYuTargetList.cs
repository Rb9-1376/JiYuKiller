using System.Net;
using System.Net.Sockets;

namespace JiYuKiller.Core.JiYu;

/// <summary>
/// 假教师端的显式目标解析：支持逗号/分号/空白分隔的 IPv4，以及同一 /24 的末段范围
/// （例如 192.168.110.150-160）。只做语法与去重，不探测主机，也不依赖学生已上线。
/// </summary>
public static class JiYuTargetList
{
    public const int MaxExplicitTargets = 1024;

    public static bool IsAllAlias(string? text)
    {
        var t = (text ?? "").Trim();
        return t.Equals("all", StringComparison.OrdinalIgnoreCase) || t == "*" || t == "全部" || t == "全班";
    }

    public static bool TryParse(string? text, string? excludeIp, out List<string> addresses, out string error)
    {
        addresses = new List<string>();
        error = "";
        if (string.IsNullOrWhiteSpace(text)) { error = "目标为空"; return false; }

        var found = new List<string>();
        string problem = "";
        var seen = new HashSet<string>(StringComparer.Ordinal);
        string excluded = "";
        if (!string.IsNullOrWhiteSpace(excludeIp) && TryIPv4(excludeIp!.Trim(), out var ex)) excluded = ex;

        foreach (var token in text!.Split(new[] { ',', '，', ';', '；', ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
        {
            var t = token.Trim();
            int dash = t.IndexOf('-');
            if (dash > 0)
            {
                var left = t[..dash].Trim();
                var right = t[(dash + 1)..].Trim();
                if (!TryIPv4(left, out var start)) { error = $"范围起点无效：{t}"; return false; }
                if (!int.TryParse(right, out int end) || end < 0 || end > 255) { error = $"范围终点必须是 0–255 的末段数字：{t}"; return false; }
                var parts = start.Split('.');
                int from = int.Parse(parts[3]);
                if (from > end) { error = $"范围起点大于终点：{t}"; return false; }
                for (int i = from; i <= end; i++)
                {
                    if (!Add($"{parts[0]}.{parts[1]}.{parts[2]}.{i}")) { error = problem; return false; }
                }
            }
            else
            {
                if (!TryIPv4(t, out var one)) { error = $"不是有效的 IPv4 地址：{t}"; return false; }
                if (!Add(one)) { error = problem; return false; }
            }
        }

        if (found.Count == 0) { error = excluded.Length > 0 ? $"目标只有伪装教师 IP {excluded}，已排除" : "没有可发送的目标"; return false; }
        addresses = found;
        return true;

        bool Add(string ip)
        {
            if (ip == excluded) return true;                 // 不向伪装教师自身发包
            if (ip == "0.0.0.0" || ip == "255.255.255.255") return true;
            if (found.Count >= MaxExplicitTargets)
            {
                problem = $"显式目标超过 {MaxExplicitTargets} 个，请缩小范围";
                return false;
            }
            if (seen.Add(ip)) found.Add(ip);
            return true;
        }
    }

    public static bool TryIPv4(string? text, out string normalized)
    {
        normalized = "";
        if (string.IsNullOrWhiteSpace(text)) return false;
        var t = text!.Trim();
        // IPAddress.TryParse 接受 "1" 或 "0x…" 等历史写法；这里要求四段十进制。
        var seg = t.Split('.');
        if (seg.Length != 4) return false;
        foreach (var s in seg)
            if (s.Length == 0 || s.Length > 3 || !s.All(char.IsDigit) || int.Parse(s) > 255) return false;
        if (!IPAddress.TryParse(t, out var a) || a.AddressFamily != AddressFamily.InterNetwork) return false;
        normalized = a.ToString();
        return true;
    }
}
