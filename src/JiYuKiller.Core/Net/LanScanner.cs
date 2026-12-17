using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace JiYuKiller.Core.Net;

public record HostInfo(IPAddress Ip, string? Mac, string? HostName, HostKind Kind);

public enum HostKind { Unknown, Teacher, Student }

/// <summary>局域网扫描：ARP + ICMP Ping + UDP 心跳探测（极域 4705/7000 等端口）。</summary>
public static class LanScanner
{
    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern int SendARP(uint destIp, uint srcIp, byte[] macAddr, ref int macLen);

    public static string? ResolveMac(IPAddress ip)
    {
        var mac = new byte[6];
        int len = mac.Length;
        int rc = SendARP(BitConverter.ToUInt32(ip.GetAddressBytes().Reverse().ToArray(), 0), 0, mac, ref len);
        if (rc != 0) return null;
        var s = string.Join("-", mac.Take(Math.Min(len, 6)).Select(b => b.ToString("X2")));
        // SendARP 对部分「不存在」的地址会返回网卡组播过滤表里的 01-00-5E-xx 组播 MAC（实测 192.168.110.224-239 全部中招），
        // 它不是任何主机的单播地址，不能当作存活证据。
        return IsUsableMac(s) ? s : null;
    }

    /// <summary>是否是可用的主机单播 MAC：排除组播（首字节最低位为 1）、全 0、全 F。</summary>
    public static bool IsUsableMac(string? mac)
    {
        if (string.IsNullOrWhiteSpace(mac)) return false;
        var parts = mac.Split('-', ':');
        if (parts.Length != 6) return false;
        try
        {
            var b = parts.Select(p => Convert.ToByte(p, 16)).ToArray();
            if ((b[0] & 0x01) != 0) return false;                 // 组播/广播位
            if (b.All(x => x == 0) || b.All(x => x == 0xFF)) return false;
            return true;
        }
        catch { return false; }
    }

    public static async Task<bool> PingAsync(IPAddress ip, int timeoutMs = 300)
    {
        try
        {
            using var ping = new Ping();
            var reply = await ping.SendPingAsync(ip, timeoutMs);
            return reply.Status == IPStatus.Success;
        }
        catch { return false; }
    }

    /// <summary>向目标发一个 UDP 探测包（极域心跳格式由调用方提供）。目标端口未监听会回 ICMP 不可达。</summary>
    public static void UdpProbe(IPAddress ip, int port, byte[] payload, int timeoutMs = 200)
    {
        try
        {
            using var c = new UdpClient();
            c.Client.SendTimeout = timeoutMs;
            c.Send(payload, payload.Length, new IPEndPoint(ip, port));
        }
        catch { /* 忽略 */ }
    }

    /// <summary>扫描一个网段。probePayloads 为 UDP 心跳模板（端口→字节）。onFound 每发现一台就回调（用于界面实时刷新），ct 可随时取消。</summary>
    public static async Task<List<HostInfo>> ScanSubnetAsync(
        string subnet, int start = 1, int end = 254, int concurrency = 128,
        Dictionary<int, byte[]>? probePayloads = null, Action<string>? progress = null,
        CancellationToken ct = default, Action<HostInfo>? onFound = null)
    {
        // subnet 形如 "192.168.1."
        var result = new List<HostInfo>();
        var gate = new SemaphoreSlim(concurrency);
        var tasks = new List<Task>();
        var localIps = GetLocalIPv4s();

        for (int i = start; i <= end; i++)
        {
            if (ct.IsCancellationRequested) break;
            var ip = IPAddress.Parse(subnet + i);
            tasks.Add(Task.Run(async () =>
            {
                await gate.WaitAsync(ct);
                try
                {
                    if (ct.IsCancellationRequested) return;
                    if (localIps.Contains(ip))
                    {
                        // 本机必须出现在结果里（旧版直接 return，扫描列表里看不到自己）
                        var self = new HostInfo(ip, GetLocalMac(ip), Environment.MachineName, HostKind.Unknown);
                        lock (result) result.Add(self);
                        progress?.Invoke($"在线 {ip}  {self.Mac ?? ""}  {self.HostName}（本机）");
                        onFound?.Invoke(self);
                        return;
                    }
                    bool alive = await PingAsync(ip, 250);
                    if (!alive && probePayloads != null)
                    {
                        // ping 不通再试 UDP 探测（禁 ping 的机器）
                        foreach (var (port, payload) in probePayloads)
                        {
                            if (ct.IsCancellationRequested) return;
                            UdpProbe(ip, port, payload, 150);
                        }
                        alive = await PingAsync(ip, 150);
                    }
                    if (!alive) alive = ResolveMac(ip) != null; // ARP 兜底
                    if (alive)
                    {
                        string? mac = ResolveMac(ip);
                        string? host = null;
                        try { host = (await Dns.GetHostEntryAsync(ip)).HostName; } catch { }
                        if (!string.IsNullOrEmpty(host)) host = host.Split('.')[0];   // 去掉 .localdomain 等后缀
                        var hi = new HostInfo(ip, mac, host, HostKind.Unknown);
                        lock (result) result.Add(hi);
                        progress?.Invoke($"在线 {ip}  {mac ?? ""}  {host ?? ""}");
                        onFound?.Invoke(hi);
                    }
                }
                catch (OperationCanceledException) { }
                finally { try { gate.Release(); } catch { } }
            }, ct));
        }
        try { await Task.WhenAll(tasks); }
        catch (OperationCanceledException) { }
        ct.ThrowIfCancellationRequested();
        return result;
    }

    public static List<IPAddress> GetLocalIPv4s()
    {
        var list = new List<IPAddress>();
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.OperationalStatus != OperationalStatus.Up) continue;
            foreach (var ua in ni.GetIPProperties().UnicastAddresses)
            {
                if (ua.Address.AddressFamily == AddressFamily.InterNetwork)
                    list.Add(ua.Address);
            }
        }
        return list;
    }

    public static List<NetworkInterface> GetUpInterfaces()
        => NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up &&
                        n.GetIPProperties().UnicastAddresses.Any(a => a.Address.AddressFamily == AddressFamily.InterNetwork))
            .ToList();

    /// <summary>本机指定 IP 所在网卡的 MAC 地址（AA-BB-CC-DD-EE-FF 形式）。</summary>
    public static string? GetLocalMac(IPAddress ip)
    {
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.OperationalStatus != OperationalStatus.Up) continue;
            var addrs = ni.GetIPProperties().UnicastAddresses;
            if (!addrs.Any(a => a.Address.Equals(ip))) continue;
            var hex = ni.GetPhysicalAddress().ToString();
            if (hex.Length != 12 || hex == "000000000000") continue;
            var mac = string.Join("-", Enumerable.Range(0, 6).Select(i => hex.Substring(i * 2, 2)));
            if (IsUsableMac(mac)) return mac;
        }
        return null;
    }
}
