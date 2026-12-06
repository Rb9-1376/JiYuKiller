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
        return rc == 0 ? string.Join("-", mac.Take(len).Select(b => b.ToString("X2"))) : null;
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
                    if (localIps.Contains(ip)) return;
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

    /// <summary>本机 MAC 地址。</summary>
    public static string? GetLocalMac(IPAddress ip)
        => NetworkInterface.GetAllNetworkInterfaces()
            .Select(n => n.GetPhysicalAddress().ToString())
            .FirstOrDefault(m => m.Length == 12 && m != "000000000000");
}
