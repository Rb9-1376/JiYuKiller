using System.Net.Sockets;
using JiYuKiller.Core.Protocol;

namespace JiYuKiller.Core.JiYu;

/// <summary>
/// UMSP 屏幕流客户端（TCP 4806）：SHCO 订阅 channel 10 后，
/// 解封装 TKPC → 12B 桌面分片 → HHRF(H.264 Annex-B) / HJRF(JPEG) 帧，
/// 支持乱序与重复分片重组。帧以事件抛出：JPEG 可直接绘制，H.264 交外部解码器。
/// </summary>
public class JiYuScreenStream : IDisposable
{
    private TcpClient? _client;
    private NetworkStream? _stream;
    private readonly CancellationTokenSource _cts = new();
    private readonly Dictionary<uint, Dictionary<uint, byte[]>> _fragCache = new();  // frameId → index → data

    public string Host { get; }
    public int Port { get; }
    public bool Connected => _client?.Connected == true;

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

    /// <summary>连接并订阅桌面流（channel 10）。</summary>
    public async Task<bool> ConnectAsync(CancellationToken ct = default)
    {
        try
        {
            _client = new TcpClient();
            await _client.ConnectAsync(Host, Port, ct);
            _stream = _client.GetStream();
            var shco = JiYuPacket.BuildShcoSubscribe(10);
            await _stream.WriteAsync(shco, ct);
            await _stream.FlushAsync(ct);
            Log($"已连接 {Host}:{Port}，SHCO 已订阅");
            _ = Task.Run(() => ReadLoop(_cts.Token));
            return true;
        }
        catch (Exception ex)
        {
            Log($"连接失败 {Host}:{Port}: {ex.Message}");
            return false;
        }
    }

    private async Task ReadLoop(CancellationToken ct)
    {
        var buf = new byte[65536];
        int used = 0;
        try
        {
            while (!ct.IsCancellationRequested && _stream != null)
            {
                int n = await _stream.ReadAsync(buf.AsMemory(used, buf.Length - used), ct);
                if (n <= 0) break;
                used += n;
                int consumed = ParseBuffer(buf, used);
                if (consumed > 0)
                {
                    Array.Copy(buf, consumed, buf, 0, used - consumed);
                    used -= consumed;
                }
                if (used >= buf.Length - 64) used = 0;  // 保护性重置（不应发生）
            }
        }
        catch (OperationCanceledException) { }
        catch (ObjectDisposedException) { }
        catch (Exception ex) { Log($"读取异常: {ex.Message}"); }
    }

    /// <summary>从缓冲区解析帧；返回消耗的字节数。</summary>
    private int ParseBuffer(byte[] buf, int used)
    {
        int pos = 0;
        while (used - pos >= 12)
        {
            uint magic = BitConverter.ToUInt32(buf, pos + 4);
            uint len = BitConverter.ToUInt32(buf, pos + 8);
            if (len > 64 * 1024 * 1024) { pos = used; break; }   // 坏长度，丢弃余量
            if ((long)pos + 12 + len > used) break;              // 帧未收全
            var payload = buf.AsSpan(pos + 12, (int)len).ToArray();
            switch (magic)
            {
                case 0x43504B54:   // "TKPC" 外层封装
                    ParseTkpc(payload);
                    break;
                case 0x43524554:   // "TERC"? 错误帧
                    Log($"错误帧 0x{magic:X8} len={len}");
                    break;
                default:
                    Log($"未知帧 0x{magic:X8} len={len}");
                    break;
            }
            pos += 12 + (int)len;
        }
        return pos;
    }

    /// <summary>TKPC 内层：12B 桌面分片头 + 分片数据。</summary>
    private void ParseTkpc(byte[] payload)
    {
        if (payload.Length < 12) return;
        // 桌面分片头（模拟器 :862-872）：frameId、total、index、magic 等（小端）
        uint frameId = BitConverter.ToUInt32(payload, 0);
        uint total = BitConverter.ToUInt32(payload, 4);
        uint index = BitConverter.ToUInt32(payload, 8);
        uint codec = BitConverter.ToUInt32(payload, 12);  // 后续字节包含 HHRF/HJRF
        var data = payload.AsSpan(12).ToArray();

        // 内层魔数在分片数据头部
        if (data.Length >= 4)
        {
            uint inner = BitConverter.ToUInt32(data, 0);
            if (inner == 0x46524848)      // "HHRF" H.264 Annex-B
            {
                EmitFragment(frameId, total, index, data[4..].ToArray(), false);
            }
            else if (inner == 0x46524A48) // "HJRF" JPEG
            {
                EmitFragment(frameId, total, index, data[4..].ToArray(), true);
            }
            else
            {
                // 有的实现不拆内层头：按 codec 判断
                if (codec == 0x46524848) EmitFragment(frameId, total, index, data, false);
                else if (codec == 0x46524A48) EmitFragment(frameId, total, index, data, true);
                else Log($"TKPC 未知内层 0x{inner:X8} codec=0x{codec:X8} id={frameId} {index}/{total}");
            }
        }
    }

    private void EmitFragment(uint frameId, uint total, uint index, byte[] data, bool jpeg)
    {
        if (total <= 1)
        {
            Raise(frameId, data, jpeg);
            return;
        }
        if (!_fragCache.TryGetValue(frameId, out var frags))
        {
            frags = new Dictionary<uint, byte[]>();
            _fragCache[frameId] = frags;
        }
        frags[index] = data;
        if (frags.Count >= total)
        {
            var ms = new MemoryStream();
            for (uint i = 0; i < total; i++)
                if (frags.TryGetValue(i, out var d)) ms.Write(d);
            _fragCache.Remove(frameId);
            Raise(frameId, ms.ToArray(), jpeg);
        }
        else if (_fragCache.Count > 64)   // 缓存上限：丢最旧帧
        {
            var oldest = _fragCache.Keys.First();
            _fragCache.Remove(oldest);
        }
    }

    private void Raise(uint frameId, byte[] data, bool jpeg)
    {
        if (jpeg) OnJpegFrame?.Invoke(data);
        else OnH264Frame?.Invoke(data);
    }

    public void Log(string msg) => OnLog?.Invoke(msg);

    public void Dispose()
    {
        _cts.Cancel();
        try { _client?.Dispose(); } catch { }
        _cts.Dispose();
    }
}
