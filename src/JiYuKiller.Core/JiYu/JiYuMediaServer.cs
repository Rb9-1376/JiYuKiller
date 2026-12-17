using System.Net.Sockets;
using JiYuKiller.Core.Protocol;

namespace JiYuKiller.Core.JiYu;

/// <summary>
/// 极域 UMSP 媒体服务端（TCP 4806）—— 用于本地自测与"伪造学生端/教师端"实验：
/// 客户端连上并发 SHCO 订阅后，本服务按 fps 推送桌面帧，帧格式与极域 V6 真实协议一致（v3.3 校正）：
/// 外层 12B [version=0x10000]["TKPC"][len] + [channel=10][frame_seq][offset][total][分片字节]，
/// 记录 = 64B 头（"HJRF" 魔数 / 尺寸 / 时间戳 / 编码区 / 可视区 / 帧类型）+ JPEG。
/// </summary>
public sealed class JiYuMediaServer : IDisposable
{
    private readonly TcpListener _listener;
    private readonly Func<byte[]> _jpegProvider;
    private readonly int _fps;
    private readonly CancellationTokenSource _cts = new();
    private readonly List<Task> _sessions = new();
    private bool _disposed;

    public int Port { get; }
    public int ClientCount { get; private set; }
    public long FramesSent { get; private set; }
    public event Action<string>? OnLog;

    public JiYuMediaServer(int port, Func<byte[]> jpegProvider, int fps = 2)
    {
        Port = port;
        _jpegProvider = jpegProvider;
        _fps = Math.Clamp(fps, 1, 30);
        _listener = new TcpListener(System.Net.IPAddress.Any, port);
    }

    public void Start()
    {
        _listener.Start();
        Log($"UMSP 媒体服务已监听 {Port}（{_fps} fps，JPEG）");
        _ = Task.Run(AcceptLoop);
    }

    private async Task AcceptLoop()
    {
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                var client = await _listener.AcceptTcpClientAsync(_cts.Token);
                ClientCount++;
                Log($"媒体客户端接入：{client.Client.RemoteEndPoint}");
                _sessions.Add(Task.Run(() => ServeAsync(client)));
            }
        }
        catch (OperationCanceledException) { }
        catch (ObjectDisposedException) { }
        catch (Exception ex) { Log($"接收异常：{ex.Message}"); }
    }

    private async Task ServeAsync(TcpClient client)
    {
        using var _ = client;
        var stream = client.GetStream();
        uint seq = 0;
        try
        {
            // 先收订阅请求（SHCO）——异步读、不取消（取消 NetworkStream.ReadAsync 会中断连接）
            var buf = new byte[1024];
            Task.Run(async () => { try { await stream.ReadAsync(buf, _cts.Token); } catch { } });

            int delay = 1000 / _fps;
            while (!_cts.IsCancellationRequested)
            {
                byte[] jpeg = _jpegProvider();
                foreach (var frame in BuildDesktopFrames(seq, jpeg))
                    await stream.WriteAsync(frame, _cts.Token);
                await stream.FlushAsync(_cts.Token);
                seq++;
                FramesSent++;
                await Task.Delay(delay, _cts.Token);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { Log($"推流结束：{ex.Message}"); }
        finally { Log("媒体客户端断开"); }
    }

    /// <summary>
    /// 把一张 JPEG 包成真实 UMSP 桌面记录并按字节偏移切片（v3.3 按真实协议重写）：
    /// 记录 = 64B 头（magic "HJRF"、declared_size、timestamp、encoded_rect、visible_rect、frame_type）+ JPEG；
    /// 分片 = 外层 12B [version=0x10000]["TKPC"][payloadLen] + [channel=10][frame_seq][offset][total][分片字节]。
    /// 默认每片 1200B，用来真实演练「一条记录跨多个 TCP 包 + 按字节重组」。
    /// </summary>
    public static List<byte[]> BuildDesktopFrames(uint seq, byte[] jpeg, int chunkSize = 1200, int width = 1024, int height = 768)
    {
        int recLen = 64 + jpeg.Length;
        var record = new byte[recLen];
        PutU32(record, 0, JiYuScreenStream.MagicHjrf);      // "HJRF"
        PutU32(record, 4, (uint)recLen);                    // declared_size
        PutU32(record, 8, (uint)Environment.TickCount);     // timestamp
        PutU32(record, 12, 0); PutU32(record, 16, 0); PutU32(record, 20, (uint)width); PutU32(record, 24, (uint)height);   // encoded_rect
        PutU32(record, 28, 0); PutU32(record, 32, 0); PutU32(record, 36, (uint)width); PutU32(record, 40, (uint)height);  // visible_rect
        PutU32(record, 44, 0);                              // frame_type
        Buffer.BlockCopy(jpeg, 0, record, 64, jpeg.Length);

        var list = new List<byte[]>();
        int chunk = Math.Clamp(chunkSize, 64, 32 * 1024);
        for (int off = 0; off < recLen; off += chunk)
        {
            int len = Math.Min(chunk, recLen - off);
            int payloadLen = 4 + 12 + len;
            var pkt = new byte[12 + payloadLen];
            PutU32(pkt, 0, JiYuScreenStream.UmspVersion);
            PutU32(pkt, 4, JiYuScreenStream.MagicTkpc);
            PutU32(pkt, 8, (uint)payloadLen);
            PutU32(pkt, 12, JiYuScreenStream.DeskChannel);   // channel 10
            PutU32(pkt, 16, seq);                            // frame_seq
            PutU32(pkt, 20, (uint)off);                      // 分片在记录中的字节偏移
            PutU32(pkt, 24, (uint)recLen);                   // 记录总字节数
            Buffer.BlockCopy(record, off, pkt, 28, len);
            list.Add(pkt);
        }
        return list;
    }

    /// <summary>单片便捷版本：整条记录放进一个 TKPC 包（自测小图用）。</summary>
    public static byte[] BuildDesktopFrame(uint seq, byte[] jpeg) => BuildDesktopFrames(seq, jpeg, 1 << 20)[0];

    private static void PutU32(byte[] b, int off, uint v) => BitConverter.GetBytes(v).CopyTo(b, off);

    public void Log(string msg) => OnLog?.Invoke(msg);

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _cts.Cancel();
        try { _listener.Stop(); } catch { }
        try { Task.WaitAll(_sessions.ToArray(), 500); } catch { }
        _cts.Dispose();
    }
}
