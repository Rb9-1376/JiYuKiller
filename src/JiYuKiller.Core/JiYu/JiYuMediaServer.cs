using System.Net.Sockets;
using JiYuKiller.Core.Protocol;

namespace JiYuKiller.Core.JiYu;

/// <summary>
/// 极域 UMSP 媒体服务端（TCP 4806）—— 用于本地自测与"伪造学生端/教师端"实验：
/// 客户端连上并发 SHCO 订阅后，本服务按 fps 推送桌面帧，帧格式与极域一致：
/// 外层 12B [seq][magic "TKPC"][len]，内层 12B [frameId][total][index][codec] + "HJRF" + JPEG。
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

    /// <summary>把一张 JPEG 切成多片 UMSP 桌面帧（单片载荷 ≤ 32KB，客户端缓冲 64KB 必须分片）。</summary>
    public static List<byte[]> BuildDesktopFrames(uint seq, byte[] jpeg, int chunkSize = 32 * 1024)
    {
        var list = new List<byte[]>();
        int total = Math.Max(1, (jpeg.Length + chunkSize - 1) / chunkSize);
        for (int i = 0; i < total; i++)
        {
            int off = i * chunkSize;
            int len = Math.Min(chunkSize, jpeg.Length - off);
            using var ms = new MemoryStream();
            var w = new BinaryWriter(ms);
            // 内层：12B 分片头 + 每片都带 "HJRF" 魔数 + 分片数据
            // 注意：真实格式是 [frameId][total][index] 12B 之后直接跟魔数，没有单独的 codec 字段
            w.Write(seq);                     // frameId
            w.Write((uint)total);             // total
            w.Write((uint)i);                 // index
            w.Write(0x46524A48u);             // 内层魔数 "HJRF"
            w.Write(jpeg, off, len);
            var payload = ms.ToArray();

            using var outer = new MemoryStream();
            var ow = new BinaryWriter(outer);
            ow.Write(seq);                    // 序号
            ow.Write(0x43504B54u);            // "TKPC"
            ow.Write((uint)payload.Length);
            ow.Write(payload);
            list.Add(outer.ToArray());
        }
        return list;
    }

    /// <summary>单片便捷版本（小图可直接用）。</summary>
    public static byte[] BuildDesktopFrame(uint seq, byte[] jpeg) => BuildDesktopFrames(seq, jpeg)[0];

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
