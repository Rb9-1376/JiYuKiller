using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using JiYuKiller.Core.Protocol;

namespace JiYuKiller.Core.JiYu;

/// <summary>
/// 极域 V6 UMSP 屏幕流客户端（真实协议，对照第三方教师端模拟器 RemoteViewSession 逐行核对）：
///  0) UDP 向学生机会话端口（默认 5512 = 5000 + 频道 1×0x200）发 MESS(feature 8，617 字节) 触发学生端桌面编码器；
///  1) TCP 连学生 4806，发 20 字节 SHCO hello 订阅 channel 10（桌面）；
///  2) 流为 12 字节外层头 [version=0x10000][magic][len]；magic=TKPC(0x43504B54) 时
///     payload = [channel u32][frame_seq, offset, total 三个 u32][分片字节]；
///  3) 按 frame_seq 以「字节偏移 + 总字节数」重组记录（可乱序、可重复）：
///     - 记录 &lt; 64 字节 = 控制记录，"SPUC" 开头为远端光标；
///     - 记录 ≥ 64 字节 = 桌面帧记录：[0]magic  "HHRF"=H.264 Annex-B / "HJRF"=JPEG / "HMRF"=legacy
///       [4]declared_size [8]timestamp [12]encoded_rect(4×i32) [28]visible_rect(4×i32) [44]frame_type，[64..] 为载荷。
/// v3.3 修复：旧实现把 TKPC 当作 [frameId,total,index,codec] 按片序号重组，且缺少 feature 8 触发帧，
/// 与真实 StudentMain 完全不兼容（真机点击监视 → 无任何画面/无记录）。
/// </summary>
public class JiYuScreenStream : IDisposable
{
    public const uint UmspVersion = 0x00010000;
    public const uint MagicShco = 0x4F434853;   // wire "SHCO"
    public const uint MagicTkpc = 0x43504B54;   // wire "TKPC"
    public const uint MagicMess = 0x5353454D;   // wire "MESS"
    public const uint MagicHhrf = 0x46524848;   // wire "HHRF" H.264 Annex-B
    public const uint MagicHjrf = 0x46524A48;   // wire "HJRF" JPEG
    public const uint MagicHmrf = 0x46524D48;   // wire "HMRF" legacy
    public const int DeskChannel = 10;
    public const int MaxFrameSize = 0x241800;
    public const int SessionBasePort = 5000;
    public const int SessionPortStride = 0x200;

    private TcpClient? _client;
    private NetworkStream? _stream;
    private UdpClient? _udp;
    private int _udpPort;
    private bool _disposed;
    private readonly CancellationTokenSource _cts = new();
    private readonly object _gate = new();

    private sealed class FragState
    {
        public int Total;
        public byte[] Data = Array.Empty<byte>();
        public byte[] Seen = Array.Empty<byte>();
        public int Received;
    }
    private readonly Dictionary<uint, FragState> _fragments = new();

    private long _outerPackets, _tkpcPackets, _otherChannel, _badFragments, _cursorUpdates, _hmrfFrames;
    private long _lastStatTicks;

    public string Host { get; }
    public int Port { get; }
    /// <summary>班级频道号（默认 1）：会话端口 = 5000 + 频道 × 0x200。</summary>
    public int ChannelId { get; set; } = 1;
    public int SessionPort => SessionBasePort + ChannelId * SessionPortStride;
    /// <summary>feature 8 负载里填的本机 IP；留空则按到目标的路由自动选源地址。</summary>
    public string LocalIp { get; set; } = "";
    /// <summary>连接前是否先发 feature 8 MESS 触发学生端编码器（对真实学生端必须 true；本机自测假服务时可关）。</summary>
    public bool TriggerEncoder { get; set; } = true;

    public bool Connected => _client?.Connected == true;
    /// <summary>重组完成的桌面记录数（≥64B）。</summary>
    public int Records { get; private set; }
    /// <summary>控制记录数（&lt;64B，含 SPUC 光标）。</summary>
    public int ControlRecords { get; private set; }
    public int JpegFrames { get; private set; }
    public int H264Frames { get; private set; }
    public long OuterPackets => _outerPackets;
    public long TkpcPackets => _tkpcPackets;
    public long BadFragments => _badFragments;

    /// <summary>事件：JPEG 完整帧（可直接 Bitmap）。</summary>
    public event Action<byte[]>? OnJpegFrame;
    /// <summary>事件：H.264 Annex-B 完整帧数据。</summary>
    public event Action<byte[]>? OnH264Frame;
    /// <summary>事件：日志。</summary>
    public event Action<string>? OnLog;

    public JiYuScreenStream(string host, int port = JiYuPacket.PortMedia)
    {
        Host = host; Port = port;
    }

    // ------------------------------------------------------------------ 静态构造（供自测/协议复用）

    /// <summary>MESS 单播包：&lt;III&gt;(0x5353454D,1,1) + 接收者 IP（原始 4 字节）+ 内部负载。</summary>
    public static byte[] BuildMessPacket(string recipientIp, byte[] payload)
    {
        var b = new byte[16 + payload.Length];
        PutU32(b, 0, MagicMess); PutU32(b, 4, 1); PutU32(b, 8, 1);
        PutIp(b, 12, recipientIp);
        Buffer.BlockCopy(payload, 0, b, 16, payload.Length);
        return b;
    }

    /// <summary>feature 8「远程观看开始」内部负载，固定 617 字节（对照模拟器 build_remote_view_payload）。</summary>
    public static byte[] BuildFeatureViewPayload(string studentIp, string localIp, int localPort, int peerPort)
    {
        var prm = new byte[604];
        PutU32(prm, 0, 0);                                  // RemoteWithVoice
        PutIp(prm, 4, localIp);
        PutU16(prm, 8, (ushort)localPort);                  // VIEW_LOCAL_PORT
        PutIp(prm, 10, localIp);
        PutU16(prm, 14, (ushort)peerPort);                  // VIEW_PEER_PORT
        PutU32(prm, 36, 1);       // NetworkType
        PutU32(prm, 40, 1);       // ShowMonitorControlMessage
        PutU32(prm, 44, 20480);   // MaxSendSpeed
        PutU32(prm, 48, 1);       // RepairMode
        PutU32(prm, 52, 1440);    // MaxPacketSize
        PutU32(prm, 56, 25);      // FrameLimit
        PutU32(prm, 60, 75);      // CaptureQuality
        PutU32(prm, 64, 1);       // TcpCommMode
        PutIp(prm, 68, studentIp);
        PutU32(prm, 72, 5); PutU32(prm, 76, 12); PutU32(prm, 80, 16);
        var p = new byte[617];
        PutU32(p, 0, 617); PutU32(p, 4, 8); PutU32(p, 8, 0x80000000);
        Buffer.BlockCopy(prm, 0, p, 12, prm.Length);        // p[616] = 0
        return p;
    }

    /// <summary>feature 13「停止观看」内部负载，13 字节。</summary>
    public static byte[] BuildFeatureStopPayload()
    {
        var p = new byte[13];
        PutU32(p, 0, 13);
        return p;
    }

    /// <summary>按到目标的路由选本机源 IP（UDP connect 不发包）。</summary>
    public static string PickLocalIp(string target)
    {
        try
        {
            using var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            s.Connect(target, 9);
            return ((IPEndPoint)s.LocalEndPoint!).Address.ToString();
        }
        catch { return "127.0.0.1"; }
    }

    /// <summary>
    /// 判断 IP 是否属于本机网卡（或回环）。真机实测：StudentMain 会忽略「源 IP == 目标自身 IP」的 feature 8 观看请求，
    /// 因此在本机观看本机时必须改走其它取景方式（本机桌面采集），跨机器观看才走 UMSP。
    /// </summary>
    public static bool IsLocalAddress(string ip)
    {
        if (!IPAddress.TryParse(ip, out var addr) || addr.AddressFamily != AddressFamily.InterNetwork) return false;
        if (IPAddress.IsLoopback(addr)) return true;
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                {
                    if (ua.Address.AddressFamily == AddressFamily.InterNetwork && ua.Address.Equals(addr)) return true;
                }
            }
        }
        catch { }
        return false;
    }

    // ------------------------------------------------------------------ 连接 / 触发

    /// <summary>发送 feature 8 触发帧（enable=true）或 feature 13 停止帧（enable=false）。</summary>
    public void SendFeature(bool enable)
    {
        if (_udp == null)
        {
            if (string.IsNullOrEmpty(LocalIp)) LocalIp = PickLocalIp(Host);
            _udp = CreateUdp(out _udpPort);
        }
        var payload = enable ? BuildFeatureViewPayload(Host, LocalIp, _udpPort, SessionPort) : BuildFeatureStopPayload();
        var mess = BuildMessPacket(Host, payload);
        _udp.Send(mess, mess.Length, Host, SessionPort);
        Log(enable
            ? $"feature 8 观看触发已发 {Host}:{SessionPort}（MESS {mess.Length}B，本机 {LocalIp}:{_udpPort}）"
            : $"feature 13 停止观看已发 {Host}:{SessionPort}");
    }

    private UdpClient CreateUdp(out int localPort)
    {
        try
        {
            var u = new UdpClient();
            u.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            var bindAddr = IPAddress.Any;
            if (IPAddress.TryParse(LocalIp, out var parsed) && !parsed.Equals(IPAddress.Any)) bindAddr = parsed;
            u.Client.Bind(new IPEndPoint(bindAddr, SessionPort));
            localPort = SessionPort;
            return u;
        }
        catch (SocketException ex)
        {
            Log($"绑定本机 UDP {SessionPort} 失败（{ex.Message}），改用临时端口");
            var u = new UdpClient();
            u.Client.Bind(new IPEndPoint(IPAddress.Any, 0));
            localPort = ((IPEndPoint)u.Client.LocalEndPoint!).Port;
            return u;
        }
    }

    /// <summary>连接并订阅桌面流（channel 10）。</summary>
    public async Task<bool> ConnectAsync(CancellationToken ct = default)
    {
        try
        {
            if (TriggerEncoder)
            {
                try { SendFeature(true); }
                catch (Exception ex) { Log($"发送 feature 8 触发帧失败：{ex.Message}"); }
            }
            if (IPAddress.TryParse(LocalIp, out var localAddr) && !localAddr.Equals(IPAddress.Any))
                _client = new TcpClient(new IPEndPoint(localAddr, 0));
            else
                _client = new TcpClient();
            await _client.ConnectAsync(Host, Port, ct);
            _stream = _client.GetStream();
            var shco = JiYuPacket.BuildShcoSubscribe(DeskChannel);
            await _stream.WriteAsync(shco, ct);
            await _stream.FlushAsync(ct);
            Log($"已连接 {Host}:{Port}，SHCO 已订阅 channel={DeskChannel}");
            _ = Task.Run(() => ReadLoop(_cts.Token));
            return true;
        }
        catch (Exception ex)
        {
            Log($"连接失败 {Host}:{Port}: {ex.Message}");
            return false;
        }
    }

    // ------------------------------------------------------------------ 读取 / 解封装

    private async Task ReadLoop(CancellationToken ct)
    {
        var buf = new byte[256 * 1024];
        int used = 0;
        try
        {
            while (!ct.IsCancellationRequested && _stream != null)
            {
                if (used == buf.Length) Array.Resize(ref buf, buf.Length * 2);
                int n = await _stream.ReadAsync(buf.AsMemory(used, buf.Length - used), ct);
                if (n <= 0) { Log("学生端关闭了 TCP 连接"); break; }
                used += n;
                int consumed = ParseBuffer(buf, used);
                if (consumed > 0)
                {
                    Buffer.BlockCopy(buf, consumed, buf, 0, used - consumed);
                    used -= consumed;
                }
                ThrottledStat();
            }
        }
        catch (OperationCanceledException) { }
        catch (ObjectDisposedException) { }
        catch (IOException ex) { if (!ct.IsCancellationRequested) Log($"读取异常: {ex.Message}"); }
        catch (Exception ex) { if (!ct.IsCancellationRequested) Log($"读取异常: {ex.Message}"); }
    }

    /// <summary>从缓冲区解析外层帧；返回消耗的字节数。</summary>
    private int ParseBuffer(byte[] buf, int used)
    {
        int pos = 0;
        while (used - pos >= 12)
        {
            uint version = U32(buf, pos);
            uint magic = U32(buf, pos + 4);
            uint len = U32(buf, pos + 8);
            if (len > MaxFrameSize + 0x10000)
            {
                Log($"UMSP 负载长度异常（{len}B），丢弃当前缓冲 {used - pos}B");
                pos = used;
                break;
            }
            long packetLen = 12L + len;
            if (pos + packetLen > used) break;                   // 帧未收全
            if (version != UmspVersion && _outerPackets == 0)
                Log($"UMSP version=0x{version:X}（预期 0x{UmspVersion:X}）");
            _outerPackets++;
            if (magic == MagicTkpc)
            {
                _tkpcPackets++;
                if (len >= 4)
                {
                    uint channel = U32(buf, pos + 12);
                    if (channel == DeskChannel)
                    {
                        if (_tkpcPackets == 1) Log("收到首个 TKPC 数据帧（channel 10 桌面流）");
                        HandleFragment(buf, pos + 16, (int)len - 4);
                    }
                    else
                    {
                        _otherChannel++;
                        if (_otherChannel == 1) Log($"收到非桌面 channel={channel} 的 TKPC 数据（忽略，仅统计）");
                    }
                }
            }
            else if (_outerPackets <= 3)
            {
                Log($"外层帧 magic=0x{magic:X8} len={len}（非 TKPC，忽略）");
            }
            pos += (int)packetLen;
        }
        return pos;
    }

    /// <summary>data = payload[4..]：[frame_seq u32][offset u32][total u32][分片字节]。</summary>
    private void HandleFragment(byte[] buf, int off, int len)
    {
        if (len < 12) { _badFragments++; Log($"桌面分片过短：{len}B"); return; }
        uint seq = U32(buf, off);
        uint offset = U32(buf, off + 4);
        uint total = U32(buf, off + 8);
        int fragLen = len - 12;
        if (total < 1 || total > MaxFrameSize || offset > total || fragLen > total - offset)
        {
            _badFragments++;
            if (_badFragments <= 5) Log($"非法分片：seq={seq} off={offset} len={fragLen} total={total}");
            return;
        }
        byte[]? record = null;
        lock (_gate)
        {
            if (!_fragments.TryGetValue(seq, out var st) || st.Total != (int)total)
            {
                st = new FragState { Total = (int)total, Data = new byte[total], Seen = new byte[total] };
                _fragments[seq] = st;
                if (_fragments.Count > 4)
                {
                    // 丢最旧的不完整帧（保留当前 seq）
                    uint victim = seq; bool found = false;
                    foreach (var k in _fragments.Keys) { if (k != seq) { victim = k; found = true; break; } }
                    if (found) _fragments.Remove(victim);
                }
            }
            int start = (int)offset, end = start + fragLen, fresh = 0;
            for (int i = start; i < end; i++) if (st.Seen[i] == 0) fresh++;
            Buffer.BlockCopy(buf, off + 12, st.Data, start, fragLen);
            for (int i = start; i < end; i++) st.Seen[i] = 1;
            st.Received += fresh;
            if (st.Received == st.Total)
            {
                _fragments.Remove(seq);
                record = st.Data;
            }
        }
        if (record != null) HandleRecord(seq, record);
    }

    /// <summary>完整桌面记录（或控制记录）分派。</summary>
    private void HandleRecord(uint seq, byte[] r)
    {
        if (r.Length < 64)
        {
            ControlRecords++;
            if (r.Length >= 16 && r[0] == (byte)'S' && r[1] == (byte)'P' && r[2] == (byte)'U' && r[3] == (byte)'C')
            {
                uint packed = U32(r, 12);
                CursorX = (int)(packed & 0xFFFF); CursorY = (int)((packed >> 16) & 0xFFFF);
                _cursorUpdates++;
            }
            if (ControlRecords == 1 || ControlRecords % 200 == 0)
                Log($"控制记录 count={ControlRecords} seq={seq} len={r.Length}");
            return;
        }
        Records++;
        uint magic = U32(r, 0);
        int ew = Math.Abs((int)U32(r, 20) - (int)U32(r, 12));
        int eh = Math.Abs((int)U32(r, 24) - (int)U32(r, 16));
        int vw = Math.Abs((int)U32(r, 36) - (int)U32(r, 28));
        int vh = Math.Abs((int)U32(r, 40) - (int)U32(r, 32));
        uint frameType = U32(r, 44);
        var payload = new byte[r.Length - 64];
        Buffer.BlockCopy(r, 64, payload, 0, payload.Length);

        if (magic == MagicHhrf)
        {
            H264Frames++;
            if (H264Frames == 1 || H264Frames % 50 == 0)
                Log($"HHRF H.264 帧 #{H264Frames} seq={seq} 记录 {r.Length}B 载荷 {payload.Length}B 编码区 {ew}x{eh} 可视区 {vw}x{vh} type={frameType}");
            try { OnH264Frame?.Invoke(payload); } catch (Exception ex) { Log($"H.264 帧回调异常：{ex.Message}"); }
        }
        else if (magic == MagicHjrf)
        {
            JpegFrames++;
            int soi = IndexOf(payload, 0xFF, 0xD8);
            byte[] jpeg = soi >= 0 ? payload[soi..] : payload;
            if (JpegFrames == 1 || JpegFrames % 50 == 0)
                Log($"HJRF JPEG 帧 #{JpegFrames} seq={seq} 记录 {r.Length}B JPEG {jpeg.Length}B 编码区 {ew}x{eh} 可视区 {vw}x{vh} type={frameType}");
            try { OnJpegFrame?.Invoke(jpeg); } catch (Exception ex) { Log($"JPEG 帧回调异常：{ex.Message}"); }
        }
        else if (magic == MagicHmrf)
        {
            _hmrfFrames++;
            if (_hmrfFrames == 1 || _hmrfFrames % 100 == 0)
                Log($"HMRF legacy 帧 #{_hmrfFrames} seq={seq} {r.Length}B（旧编码，本客户端不解码）");
        }
        else
        {
            Log($"未知桌面记录 magic=0x{magic:X8} seq={seq} len={r.Length}");
        }
    }

    private void ThrottledStat()
    {
        long now = Environment.TickCount64;
        if (now - _lastStatTicks < 2000) return;
        _lastStatTicks = now;
        if (_outerPackets == 0 && _fragments.Count == 0) return;
        Log($"UMSP 统计：外层包 {_outerPackets}，TKPC {_tkpcPackets}，记录 {Records}（JPEG {JpegFrames} / H.264 {H264Frames} / 控制 {ControlRecords}），拼包中 {_fragments.Count}，坏片 {_badFragments}");
    }

    public int CursorX { get; private set; }
    public int CursorY { get; private set; }

    public void Log(string msg) => OnLog?.Invoke(msg);

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _cts.Cancel();
        if (_udp != null && TriggerEncoder)
        {
            try { SendFeature(false); } catch { }
        }
        try { _udp?.Dispose(); } catch { }
        try { _stream?.Dispose(); } catch { }
        try { _client?.Dispose(); } catch { }
        _cts.Dispose();
    }

    // ------------------------------------------------------------------ 小工具
    private static uint U32(byte[] b, int off) => BitConverter.ToUInt32(b, off);
    private static void PutU32(byte[] b, int off, uint v) => BitConverter.GetBytes(v).CopyTo(b, off);
    private static void PutU16(byte[] b, int off, ushort v) => BitConverter.GetBytes(v).CopyTo(b, off);
    private static void PutIp(byte[] b, int off, string ip) => IPAddress.Parse(ip).GetAddressBytes().CopyTo(b, off);

    private static int IndexOf(byte[] data, byte a, byte b)
    {
        for (int i = 0; i + 1 < data.Length; i++)
            if (data[i] == a && data[i + 1] == b) return i;
        return -1;
    }
}
