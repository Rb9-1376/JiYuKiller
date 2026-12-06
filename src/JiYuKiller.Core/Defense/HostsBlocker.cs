using System.Text;

namespace JiYuKiller.Core.Defense;

/// <summary>
/// hosts 屏蔽：把极域/机房助手/传奇/联想上报域名与 IP 指向 127.0.0.1。
/// 域名列表基于公开的反向工程资料推断，可能不全；写前自动备份原 hosts。
/// </summary>
public static class HostsBlocker
{
    private static string HostsPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts");
    private static string BackupPath => Path.Combine(Path.GetDirectoryName(HostsPath)!, "hosts.jyk.bak");

    public static readonly string[] Domains =
    {
        // 极域（TopDomain/Mythware）
        "www.mythware.com", "mythware.com", "update.mythware.com",
        "www.topdomain.com", "topdomain.com",
        // 机房小助手（jfglzs，常见上报域名）
        "www.jfglzs.com", "jfglzs.com", "update.jfglzs.com", "api.jfglzs.com",
        // 传奇电子教室
        "www.chuanqi.com", "chuanqi.com", "update.chuanqi.com",
        // 联想集控
        "www.lenovo.com.cn", "cloud.lenovo.com", "update.lenovo.com",
    };

    public static string WriteBlock()
    {
        try
        {
            if (!File.Exists(BackupPath)) File.Copy(HostsPath, BackupPath, overwrite: false);
            var existing = File.ReadAllLines(HostsPath, Encoding.UTF8).ToList();
            int added = 0;
            foreach (var d in Domains)
            {
                if (existing.Any(l => l.Contains(d, StringComparison.OrdinalIgnoreCase))) continue;
                existing.Add($"127.0.0.1 {d}");
                existing.Add($"127.0.0.1 www.{d}");
                added++;
            }
            File.WriteAllLines(HostsPath, existing, Encoding.UTF8);
            return $"hosts 屏蔽完成：新增 {added} 个域名（备份 {BackupPath}）";
        }
        catch (Exception ex) { return $"hosts 写入失败（需管理员权限）：{ex.Message}"; }
    }

    public static string Restore()
    {
        try
        {
            if (!File.Exists(BackupPath)) return "没有找到 hosts 备份";
            File.Copy(BackupPath, HostsPath, overwrite: true);
            return $"已从备份还原 hosts（{BackupPath}）";
        }
        catch (Exception ex) { return $"hosts 还原失败（需管理员权限）：{ex.Message}"; }
    }
}
