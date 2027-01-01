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

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern int GetIpNetTable(IntPtr pIpNetTable, ref int pdwSize, bool bOrder);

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

    /// <summary>非阻塞 UDP 探测。不能用同步 Socket.Send：对离线地址内核会因等待 ARP 而阻塞线程；
    /// ThreadPool 被几十个探测占满后，连异步 Ping 的续体都无法调度，界面就表现为永远“扫描中”。</summary>
    public static async Task UdpProbeAsync(IPAddress ip, int port, byte[] payload, int timeoutMs = 200)
    {
        try
        {
            using var c = new UdpClient();
            using var cts = new CancellationTokenSource(timeoutMs);
            await c.SendAsync(payload, new IPEndPoint(ip, port), cts.Token).ConfigureAwait(false);
        }
        catch { /* 超时/不可达/取消都只说明该探测没有帮助，不影响扫描 */ }
    }

    // v3.5.1：可诊断的扫描引擎标识（界面启动扫描时记录，便于确认真机加载的是哪一版）。
    public static string EngineVersion => "bounded-async-32/v3.5.1";

    /// <summary>
    /// 扫描一个网段。probePayloads 为 UDP 心跳模板（端口→字节），onFound 每发现一台就回调（用于界面实时刷新），ct 可随时取消。
    ///
    /// v3.5.1 修复：旧实现为整个 /24 一次性创建 254 个 Task.Run(async …) + SemaphoreSlim(128)，真机（.NET 10 / Windows）
    /// 上整轮停在等待阶段：两分多钟仍“已发现 0”，连本机都没回调，点击停止也不返回。
    /// 现在只启动固定 32 个异步 worker 从共享游标领取地址；每个地址的 ICMP 等待都有 WaitAsync 硬上限（不信任平台自带超时），
    /// 超时/异常只影响该地址。先上报本机，ARP/UDP 兜底，反向 DNS 同样限时；进度回调异常隔离，绝不拖住整轮或界面消息循环。
    /// </summary>
    public static async Task<List<HostInfo>> ScanSubnetAsync(
        string subnet, int start = 1, int end = 254, int concurrency = 128,
        Dictionary<int, byte[]>? probePayloads = null, Action<string>? progress = null,
        CancellationToken ct = default, Action<HostInfo>? onFound = null)
    {
        // subnet 形如 "192.168.1."
        if (start > end) return new List<HostInfo>();
        var result = new List<HostInfo>();
        var reported = new HashSet<string>();
        var localIps = new HashSet<IPAddress>(GetLocalIPv4s());
        int next = start - 1;                         // Interlocked 领取；每个地址只由一名 worker 处理
        int count = end - start + 1;
        int workerCount = Math.Max(1, Math.Min(Math.Min(concurrency, 32), count));
        var workers = new List<Task>(workerCount);

        void Report(HostInfo hi, bool self)
        {
            lock (result)
            {
                if (!reported.Add(hi.Ip.ToString())) return;
                result.Add(hi);
            }
            var line = self
                ? $"在线 {hi.Ip}  {hi.Mac ?? ""}  {hi.HostName}（本机）"
                : $"在线 {hi.Ip}  {hi.Mac ?? ""}  {hi.HostName ?? ""}";
            // 进度/界面回调运行在扫描线程；它们自身的异常不能把整轮扫描变成 Faulted。
            try { progress?.Invoke(line); } catch { }
            try { onFound?.Invoke(hi); } catch { }
        }

        async Task Worker()
        {
            while (true)
            {
                ct.ThrowIfCancellationRequested();
                int i = Interlocked.Increment(ref next);
                if (i > end) break;
                var ip = IPAddress.Parse(subnet + i);
                if (localIps.Contains(ip))
                {
                    // 本机必须出现在结果里（旧版直接 return，扫描列表里看不到自己）
                    Report(new HostInfo(ip, GetLocalMac(ip), Environment.MachineName, HostKind.Unknown), self: true);
                    continue;
                }

                // 不用同步 Ping.Send（实测离线地址会被 ARP 重试拖到数秒，且占住整名线程）。
                // 只保留 32 个并发任务；即使平台的 ICMP 任务不守时，900ms 后本 worker 也继续处理下一个地址。
                bool alive = await PingBoundedAsync(ip, 250, 900).ConfigureAwait(false);
                if (!alive && probePayloads != null)
                {
                    // ping 不通再试 UDP 探测（禁 ping 的机器）；心跳可能诱发 ARP/ICMP 回复，再补一次短 ping。
                    foreach (var (port, payload) in probePayloads)
                    {
                        ct.ThrowIfCancellationRequested();
                        await UdpProbeAsync(ip, port, payload, 200).ConfigureAwait(false);
                    }
                    alive = await PingBoundedAsync(ip, 150, 500).ConfigureAwait(false);
                }
                ct.ThrowIfCancellationRequested();
                if (alive)
                {
                    string? mac = ResolveMac(ip);
                    string? host = await ReverseLookupAsync(ip, 800).ConfigureAwait(false); // 硬超时：反查失败只留空主机名
                    Report(new HostInfo(ip, mac, host, HostKind.Unknown), self: false);
                }
            }
        }

        for (int w = 0; w < workerCount; w++)
        {
            // 异步 worker：等待 ICMP/DNS 时不占用线程，32 名并发足以在数秒内覆盖 /24。
            workers.Add(Task.Run(Worker));
        }
        try { await Task.WhenAll(workers).ConfigureAwait(false); }
        catch (OperationCanceledException) { }
        ct.ThrowIfCancellationRequested();

        // 不逐个对离线地址调用同步 SendARP：Win32 的 ARP 重试可把单次调用拖到数秒，32 名 worker × 8 批就是几十秒。
        // UDP 探测已让内核为每个同网段地址做过邻居解析；稍等片刻后一次性读取 ARP 表，即可找出禁 ping 但仍在线的机器。
        await Task.Delay(550, ct).ConfigureAwait(false);
        var arp = ReadArpTable();
        // Ping 已在线但 SendARP 偶发失败的主机，用同一张内核邻居表补齐 MAC（WOL/资产识别需要）。
        lock (result)
        {
            for (int i = 0; i < result.Count; i++)
            {
                if (result[i].Mac == null && arp.TryGetValue(result[i].Ip, out var learned))
                    result[i] = result[i] with { Mac = learned };
            }
        }
        var arpOnly = new List<(IPAddress Ip, string Mac)>();
        foreach (var (ip, mac) in arp)
        {
            var b = ip.GetAddressBytes();
            if (b[3] < start || b[3] > end || !ip.ToString().StartsWith(subnet, StringComparison.Ordinal)) continue;
            lock (result) if (reported.Contains(ip.ToString())) continue;
            arpOnly.Add((ip, mac));
        }
        var names = await Task.WhenAll(arpOnly.Select(async p =>
        {
            var host = await ReverseLookupAsync(p.Ip, 800).ConfigureAwait(false);
            return new HostInfo(p.Ip, p.Mac, host, HostKind.Unknown);
        })).ConfigureAwait(false);
        foreach (var hi in names) Report(hi, self: false);
        return result;
    }

    /// <summary>读取内核 IPv4 邻居表（仅动态/静态的有效单播 MAC）。用于在不阻塞 ARP 的情况下补齐禁 ping 主机。</summary>
    private static Dictionary<IPAddress, string> ReadArpTable()
    {
        var map = new Dictionary<IPAddress, string>();
        int size = 0;
        int rc = GetIpNetTable(IntPtr.Zero, ref size, false);
        if ((rc != 122 && rc != 0) || size <= 0) return map;
        IntPtr buf = Marshal.AllocHGlobal(size);
        try
        {
            rc = GetIpNetTable(buf, ref size, false);
            if (rc != 0) return map;
            int n = Marshal.ReadInt32(buf, 0);
            for (int i = 0; i < n; i++)
            {
                int row = 4 + i * 24; // MIB_IPNETROW: index, len, phys[8], addr, type
                if (row + 24 > size) break;
                int len = Marshal.ReadInt32(buf, row + 4);
                int type = Marshal.ReadInt32(buf, row + 20);
                if (len != 6 || type < 3 || type > 4) continue; // 3=dynamic 4=static（排除 invalid/other/multicast）
                var phys = new byte[6];
                Marshal.Copy(buf + row + 8, phys, 0, 6);
                var mac = string.Join("-", phys.Select(x => x.ToString("X2")));
                if (!IsUsableMac(mac)) continue;
                uint addr = (uint)Marshal.ReadInt32(buf, row + 16);
                var ip = new IPAddress(BitConverter.GetBytes(addr));
                map[ip] = mac;
            }
        }
        catch { }
        finally { Marshal.FreeHGlobal(buf); }
        return map;
    }

    private static async Task<bool> PingBoundedAsync(IPAddress ip, int timeoutMs, int hardLimitMs)
    {
        using var ping = new Ping();
        try
        {
            var reply = await ping.SendPingAsync(ip, timeoutMs).WaitAsync(TimeSpan.FromMilliseconds(hardLimitMs)).ConfigureAwait(false);
            return reply != null && reply.Status == IPStatus.Success;
        }
        catch { return false; }
    }

    /// <summary>PTR 反查。等待最多 timeoutMs，超时直接放弃；绝不让 DNS 拖延主机上屏。</summary>
    private static async Task<string?> ReverseLookupAsync(IPAddress ip, int timeoutMs)
    {
        try
        {
            var task = Dns.GetHostEntryAsync(ip);
            var entry = await task.WaitAsync(TimeSpan.FromMilliseconds(timeoutMs)).ConfigureAwait(false);
            var host = entry.HostName;
            if (string.IsNullOrEmpty(host)) return null;
            return host.Split('.')[0];   // 去掉 .localdomain 等后缀
        }
        catch { return null; }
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
