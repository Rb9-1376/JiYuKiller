using System.Net;
using System.Net.Sockets;
using System.Text;

namespace JiYuKiller.Core.Net;

/// <summary>
/// 极简 TFTP 服务器（RFC 1350，不支持选项协商）：为 PXE 引导提供文件取用通道。
/// 仅用于授权机房网络的引导测试，读取根目录下的白名单文件。
/// </summary>
public sealed class TftpServer : IDisposable
{
    private readonly string _rootDir;
    private readonly CancellationTokenSource _cts = new();
    private UdpClient? _udp;
    private bool _disposed;

    public TftpServer(string rootDir, int port = 69)
    {
        _rootDir = Path.GetFullPath(rootDir);
        Port = port;
    }

    public int Port { get; }
    public event Action<string>? OnLog;
    public bool Running { get; private set; }
    public long BytesSent { get; private set; }
    public int Requests { get; private set; }

    public bool Start()
    {
        if (Running) return true;
        try
        {
            _udp = new UdpClient { EnableBroadcast = true };
            _udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            _udp.Client.Bind(new IPEndPoint(IPAddress.Any, Port));
        }
        catch (Exception ex)
        {
            Log($"绑定 UDP {Port} 失败：{ex.Message}");
            return false;
        }
        Running = true;
        _ = Task.Run(() => LoopAsync());
        Log($"TFTP 已启动：根目录 {_rootDir}，端口 {Port}");
        return true;
    }

    public void Stop()
    {
        Running = false;
        try { _cts.Cancel(); } catch { }
        _udp?.Dispose();
        _udp = null;
    }

    private async Task LoopAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            UdpReceiveResult r;
            try { r = await _udp!.ReceiveAsync(_cts.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (SocketException) { continue; }

            var pkt = r.Buffer;
            if (pkt.Length < 4) continue;
            int op = (pkt[0] << 8) | pkt[1];
            string name = CStr(pkt, 2);
            string mode = CStr(pkt, 2 + name.Length + 1);
            if (op == 1)
            {
                Requests++;
                _ = Task.Run(() => ServeReadAsync(name, mode, r.RemoteEndPoint));
            }
            else if (op == 2)
            {
                Log($"拒绝 WRQ 上传请求：{name}（只读服务器）");
            }
            else
            {
                Log($"忽略操作码 {op}（来自 {r.RemoteEndPoint}）");
            }
        }
    }

    private async Task ServeReadAsync(string name, string mode, IPEndPoint client)
    {
        // 只允许根目录内文件
        string safe = name.Replace('/', '\\').TrimStart('\\');
        if (safe.Contains("..")) { Log($"拒绝越权路径：{name}"); return; }
        string full = Path.GetFullPath(Path.Combine(_rootDir, safe));
        if (!full.StartsWith(_rootDir, StringComparison.OrdinalIgnoreCase)) { Log($"拒绝越权路径：{name}"); return; }
        if (!File.Exists(full)) { Log($"文件不存在：{name}"); await SendErrorAsync(client.Address, 1, "File not found"); return; }

        byte[] data;
        try { data = await File.ReadAllBytesAsync(full); }
        catch (Exception ex) { Log($"读取失败 {name}：{ex.Message}"); return; }

        using var sock = new UdpClient();
        sock.Client.ReceiveTimeout = 4000;
        var ep = client;
        int block = 1, off = 0;
        int totalBlocks = Math.Max(1, (data.Length + 511) / 512);

        while (off <= data.Length)
        {
            int len = Math.Min(512, data.Length - off);
            var pkt = new byte[4 + len];
            pkt[0] = 0; pkt[1] = 3;
            pkt[2] = (byte)(block >> 8); pkt[3] = (byte)block;
            Array.Copy(data, off, pkt, 4, len);

            bool acked = false;
            for (int attempt = 0; attempt < 5 && !acked; attempt++)
            {
                try
                {
                    await sock.SendAsync(pkt, pkt.Length, ep).ConfigureAwait(false);
                    if (ep.Port == 0) ep = lastKnownEp ?? ep;
                }
                catch (Exception ex) { Log($"发送失败：{ex.Message}"); break; }
                try
                {
                    var ack = await sock.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false);
                    lastKnownEp = ack.RemoteEndPoint;
                    ep = ack.RemoteEndPoint;
                    if (ack.Buffer.Length >= 4 && ack.Buffer[0] == 0 && ack.Buffer[1] == 4 &&
                        ((ack.Buffer[2] << 8) | ack.Buffer[3]) == block)
                    {
                        acked = true;
                    }
                }
                catch (TimeoutException) { }
            }
            if (!acked) { Log($"传输超时中断：{name} 块 {block}/{totalBlocks}"); return; }

            BytesSent += len;
            off += len;
            block++;
            if (block > 65535) block = 0;
            if (len < 512) break;
        }
        Log($"TFTP 发送完成：{name} {data.Length} 字节 / {totalBlocks} 块 → {client}");
    }

    private IPEndPoint? lastKnownEp;

    private async Task SendErrorAsync(IPAddress ip, int code, string msg)
    {
        using var sock = new UdpClient();
        var m = Encoding.ASCII.GetBytes(msg);
        var pkt = new byte[4 + m.Length + 1];
        pkt[1] = 5; pkt[2] = 0; pkt[3] = (byte)code;
        Array.Copy(m, 0, pkt, 4, m.Length);
        try { await sock.SendAsync(pkt, pkt.Length, new IPEndPoint(ip, 69)); } catch { }
    }

    private static string CStr(byte[] b, int off)
    {
        int end = off;
        while (end < b.Length && b[end] != 0) end++;
        return Encoding.ASCII.GetString(b, off, end - off);
    }

    private void Log(string m) => OnLog?.Invoke($"[TFTP] {m}");

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        Stop();
    }
}
