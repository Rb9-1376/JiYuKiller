using System.Net;
using System.Net.Sockets;
using System.Text;
using JiYuKiller.Core.Net;
using JiYuKiller.Core.Protocol;

namespace JiYuKiller.Core.JiYu;

/// <summary>
/// "挂起模式"（幽灵学生端）：真学生端 StudentMain 被杀掉之后，由本类按极域协议
/// 持续向教师机发送 NANC 上线宣告与 MESS type5 学生信息，使教师端仍认为本机在线；
/// 因为真正的学生端不在，教师端下发的锁屏/关机/黑屏/远程控制等指令无人执行，
/// 达到"老师看到我在线，但我已脱离控制"的效果。
/// </summary>
public sealed class JiYuGhostStudent : IDisposable
{
    public string TeacherIp { get; }
    public string StudentIp { get; }
    public string ComputerName { get; }
    public int HeartbeatMs { get; init; } = 3000;
    /// <summary>是否侦听教师机的信息索取请求并自动应答（需要能独占本机 4705）。</summary>
    public bool AnswerRequests { get; init; } = true;

    public event Action<string>? OnLog;

    private UdpClient? _client;
    private UdpClient? _listener;
    private CancellationTokenSource? _cts;
    private int _beat;

    public JiYuGhostStudent(string teacherIp, string? computerName = null)
    {
        TeacherIp = teacherIp;
        ComputerName = string.IsNullOrWhiteSpace(computerName) ? Environment.MachineName : computerName!;
        var ips = LanScanner.GetLocalIPv4s();
        var local = ips.FirstOrDefault(a => !IPAddress.IsLoopback(a)) ?? ips.FirstOrDefault();
        StudentIp = local?.ToString() ?? "127.0.0.1";
    }

    public void Start()
    {
        if (_cts != null) return;
        _cts = new CancellationTokenSource();
        _client = new UdpClient();
        try { _client.EnableBroadcast = true; } catch { }

        if (AnswerRequests)
        {
            try
            {
                _listener = new UdpClient();
                _listener.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                _listener.Client.Bind(new IPEndPoint(IPAddress.Any, JiYuPacket.PortMain));
                foreach (var group in new[] { "224.50.50.42" })
                {
                    try { _listener.JoinMulticastGroup(IPAddress.Parse(group)); } catch { }
                }
                _ = Task.Run(() => ListenLoopAsync(_listener, _cts.Token));
            }
            catch (Exception ex)
            {
                _listener = null;
                OnLog?.Invoke($"[挂起] 4705 侦听失败（可能被占用），仅发送心跳：{ex.Message}");
            }
        }

        _ = Task.Run(() => BeatLoopAsync(_cts.Token));
        OnLog?.Invoke($"[挂起] 已启动：本机 {StudentIp}（{ComputerName}）伪装在线 → 教师机 {TeacherIp}，每 {HeartbeatMs}ms 心跳");
    }

    private async Task BeatLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var nanc = JiYuPacket.BuildNanc(StudentIp, ComputerName);
                await SendAsync(nanc, ct);
                if (++_beat % 2 == 1)
                {
                    var info = JiYuPacket.BuildStudentInfoReply(StudentIp, TeacherIp,
                        ComputerName, Environment.UserName, Environment.OSVersion.VersionString,
                        MacOf(StudentIp), CpuName(), MemText());
                    await SendAsync(info, ct);
                }
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex) { OnLog?.Invoke($"[挂起] 发送异常：{ex.Message}"); }

            try { await Task.Delay(HeartbeatMs, ct); }
            catch (OperationCanceledException) { break; }
        }
    }

    private async Task SendAsync(byte[] pkt, CancellationToken ct)
    {
        if (_client == null) return;
        try { await _client.SendAsync(pkt, new IPEndPoint(IPAddress.Parse(TeacherIp), JiYuPacket.PortMain)); } catch { }
        try { await _client.SendAsync(pkt, new IPEndPoint(IPAddress.Broadcast, JiYuPacket.PortMain)); } catch { }
        try { await _client.SendAsync(pkt, new IPEndPoint(IPAddress.Parse("224.50.50.42"), JiYuPacket.PortMain)); } catch { }
    }

    private async Task ListenLoopAsync(UdpClient client, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var r = await client.ReceiveAsync(ct);
                var pkt = r.Buffer;
                if (pkt.Length < 16) continue;
                if (Encoding.ASCII.GetString(pkt, 0, 4) != "MESS") continue;
                var from = r.RemoteEndPoint.Address.ToString();
                if (from != TeacherIp && TeacherIp != "0.0.0.0") continue;
                int rcpt = BitConverter.ToInt32(pkt, 8);
                int hdr = 12 + 4 * Math.Clamp(rcpt, 0, 64);
                if (pkt.Length < hdr + 16) continue;
                uint cat = BitConverter.ToUInt32(pkt, hdr + 8);
                uint sub = BitConverter.ToUInt32(pkt, hdr + 12);
                OnLog?.Invoke($"[挂起] 教师机索取请求 cat=0x{cat:X} sub={sub}，自动应答");
                if (cat == 0x800000 && sub == 5)
                {
                    var reply = JiYuPacket.BuildStudentInfoReply(StudentIp, TeacherIp,
                        ComputerName, Environment.UserName, Environment.OSVersion.VersionString,
                        MacOf(StudentIp), CpuName(), MemText());
                    await SendAsync(reply, ct);
                }
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (Exception ex) { OnLog?.Invoke($"[挂起] 侦听异常：{ex.Message}"); }
        }
    }

    private static string MacOf(string ip)
        => IPAddress.TryParse(ip, out var a) ? (LanScanner.GetLocalMac(a) ?? "") : "";

    private static string CpuName()
    {
        try
        {
            using var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\CentralProcessor\0");
            return k?.GetValue("ProcessorNameString")?.ToString() ?? "";
        }
        catch { return ""; }
    }

    private static string MemText()
    {
        try
        {
            var bytes = GC.GetGCMemoryInfo().TotalAvailableMemoryBytes;
            return bytes > 0 ? $"{Math.Round(bytes / 1024.0 / 1024 / 1024)} GB" : "";
        }
        catch { return ""; }
    }

    public void Stop()
    {
        _cts?.Cancel();
        try { _cts?.Dispose(); } catch { }
        _cts = null;
        try { _client?.Dispose(); } catch { }
        _client = null;
        try { _listener?.Dispose(); } catch { }
        _listener = null;
        OnLog?.Invoke("[挂起] 已停止");
    }

    public void Dispose() => Stop();
}
