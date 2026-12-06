using System.Net;
using System.Net.Sockets;
using System.Text;

namespace JiYuKiller.Core.Net;

/// <summary>被动侦听结果：教师机 IP 集合、学生机 IP 集合、说明。</summary>
public sealed record TeacherSniffResult(HashSet<string> Teachers, HashSet<string> Students, string Note);

/// <summary>
/// 极域教师机自动识别：被动监听 UDP 4705（组播 224.50.50.42 / 会话 225.2.x.1），
/// 解析广播包前缀——"OONC" 为教师端在线宣告（TeacherMain 发出），"NANC" 为学生端注册请求，
/// "CANC" 为教师端应答。因此发送 OONC 的主机 = 教师机。
/// 注意：与 FakeTeacherServer 同时运行时端口可能被占用，会返回带说明的空结果。
/// </summary>
public static class TeacherSniffer
{
    private static readonly byte[] MagicOonc = "OONC"u8.ToArray();
    private static readonly byte[] MagicNanc = "NANC"u8.ToArray();

    public static async Task<TeacherSniffResult> SniffAsync(int seconds, Action<string>? log, CancellationToken ct)
    {
        var teachers = new HashSet<string>();
        var students = new HashSet<string>();
        var note = "";
        UdpClient? udp = null;
        try
        {
            udp = new UdpClient();
            udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            try { udp.Client.Bind(new IPEndPoint(IPAddress.Any, 4705)); }
            catch (Exception ex) { note = $"4705 端口被占用（假教师端运行中？）：{ex.Message}"; return new TeacherSniffResult(teachers, students, note); }
            foreach (var group in new[] { "224.50.50.42", "225.2.2.1" })
            {
                try { udp.JoinMulticastGroup(IPAddress.Parse(group)); } catch { }
            }

            var until = DateTime.UtcNow.AddSeconds(seconds);
            while (DateTime.UtcNow < until && !ct.IsCancellationRequested)
            {
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(TimeSpan.FromMilliseconds(500));
                try
                {
                    var r = await udp.ReceiveAsync(cts.Token).ConfigureAwait(false);
                    var ip = r.RemoteEndPoint.Address.ToString();
                    if (StartsWith(r.Buffer, MagicOonc)) teachers.Add(ip);
                    else if (StartsWith(r.Buffer, MagicNanc)) students.Add(ip);
                }
                catch (OperationCanceledException) { }
                catch (SocketException) { }
            }
            if (teachers.Count == 0 && students.Count == 0)
                note = "侦听窗口内未收到极域广播（可能不在机房网段，或教师端未运行）";
            else
                note = $"教师机 {teachers.Count} 台，学生机 {students.Count} 台";
        }
        finally { udp?.Dispose(); }
        log?.Invoke($"被动侦听完成：{note}");
        return new TeacherSniffResult(teachers, students, note);
    }

    private static bool StartsWith(byte[] buf, byte[] magic)
    {
        if (buf.Length < magic.Length) return false;
        for (int i = 0; i < magic.Length; i++) if (buf[i] != magic[i]) return false;
        return true;
    }
}
