using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

namespace JiYuKiller.Core.Agent;

/// <summary>
/// 被控端逻辑（自研 Agent）：连接控制面服务器，执行远程命令。
/// 能力：exec/shutdown/reboot/lock/unlock/msg/kill/screenshot/screenstart(JPEG流)/
/// input(键鼠)/qos(限速/断网)/fileput/fileget/info。
/// 用于 JiYuKiller.Agent.exe；测试里也可直接实例化。
/// </summary>
public class AgtClient : IDisposable
{
    private readonly TcpClient _client = new();
    private NetworkStream? _stream;
    private readonly CancellationTokenSource _cts = new();
    private Task? _loop;
    private volatile bool _streaming;
    private long _streamId;
    private int _streamFps = 5;
    private long _seq;

    public string ServerHost { get; }
    public int ServerPort { get; }
    public event Action<string>? OnLog;
    public bool Connected => _client.Connected;
    public string SessionId { get; set; } = "";   // 鉴权口令（服务端 hello 时带上）

    public AgtClient(string serverHost, int serverPort = AgtProtocol.DefaultPort)
    {
        ServerHost = serverHost; ServerPort = serverPort;
    }

    public async Task<bool> ConnectAsync(CancellationToken ct = default)
    {
        try
        {
            await _client.ConnectAsync(ServerHost, ServerPort, ct);
            _stream = _client.GetStream();
            var hello = new AgtHello
            {
                Name = Environment.MachineName,
                Ip = GetLocalIPv4(),
                Mac = GetLocalMac(),
                User = Environment.UserName,
                Os = RuntimeInformation.OSDescription,
                Ver = typeof(AgtClient).Assembly.GetName().Version?.ToString() ?? "1.0",
                StartedAt = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            };
            await SendAsync(AgtProtocol.Encode(hello));
            Log($"已连接 {ServerHost}:{ServerPort}");
            return true;
        }
        catch (Exception ex)
        {
            Log($"连接失败: {ex.Message}");
            return false;
        }
    }

    public void StartLoop() => _loop ??= Task.Run(() => RunAsync(_cts.Token));

    private async Task RunAsync(CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested && _stream != null)
            {
                var json = await AgtProtocol.ReadFrameAsync(_stream, ct);
                if (json == null) break;
                await Dispatch(json);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { Log($"连接断开: {ex.Message}"); }
        finally { _cts.Cancel(); }
    }

    private async Task Dispatch(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        var type = root.TryGetProperty("type", out var t) ? t.GetString() : "";
        switch (type)
        {
            case "ping":
                await SendAsync(AgtProtocol.Encode(new AgtPong()));
                break;
            case "cmd":
            {
                var cmd = JsonSerializer.Deserialize<AgtCmd>(json, AgtProtocol.Json);
                if (cmd != null) _ = Task.Run(() => ExecuteAsync(cmd));
                break;
            }
        }
    }

    private async Task ExecuteAsync(AgtCmd cmd)
    {
        AgtReply reply;
        try
        {
            switch (cmd.Kind)
            {
                case "exec": reply = await Exec(cmd); break;
                case "shutdown": reply = await PowerAsync(cmd, "shutdown"); break;
                case "reboot": reply = await PowerAsync(cmd, "reboot"); break;
                case "lock": reply = await RunProc("rundll32.exe", "user32.dll,LockWorkStation", 0); break;
                case "msg": reply = await RunProc("msg.exe", $"* {cmd.Text}", 0); break;
                case "kill": reply = await KillAsync(cmd); break;
                case "screenshot": reply = Screenshot(cmd); break;
                case "screenstart": reply = ScreenStart(cmd); break;
                case "screenstop": reply = ScreenStop(cmd); break;
                case "qos": reply = await QosAsync(cmd); break;
                case "fileput": reply = FilePut(cmd); break;
                case "fileget": reply = FileGet(cmd); break;
                case "info": reply = Info(cmd); break;
                case "input": reply = Input(cmd); break;
                default: reply = new AgtReply { Id = cmd.Id, Ok = false, Error = $"未知命令 {cmd.Kind}" }; break;
            }
        }
        catch (Exception ex)
        {
            reply = new AgtReply { Id = cmd.Id, Ok = false, Error = ex.Message };
        }
        reply.Id = cmd.Id;
        try { await SendAsync(AgtProtocol.Encode(reply)); }
        catch (Exception ex) { Log($"回复失败: {ex.Message}"); }
    }

    // ---- 命令实现 ----

    private async Task<AgtReply> Exec(AgtCmd cmd)
    {
        var psi = new ProcessStartInfo
        {
            FileName = "cmd.exe",
            Arguments = $"/d /s /c \"{cmd.Cmd} {cmd.Args}\"",
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        if (!string.IsNullOrEmpty(cmd.Path)) psi.WorkingDirectory = cmd.Path;
        using var p = Process.Start(psi);
        if (p == null) return new AgtReply { Ok = false, Error = "启动失败" };
        var (outT, errT) = await Task.Run(async () =>
        {
            var o = p.StandardOutput.ReadToEndAsync();
            var e = p.StandardError.ReadToEndAsync();
            await p.WaitForExitAsync();
            return (await o, await e);
        });
        return new AgtReply { Ok = true, Data = (outT + "\n" + errT).Trim(), Error = "" };
    }

    private async Task<AgtReply> PowerAsync(AgtCmd cmd, string what)
    {
        var args = what == "shutdown" ? "/s /t 0 /f" : "/r /t 0 /f";
        var r = await RunProc("shutdown.exe", args, 0);
        return r;
    }

    private async Task<AgtReply> RunProc(string file, string args, int ms)
    {
        var psi = new ProcessStartInfo(file, args) { UseShellExecute = false, CreateNoWindow = true };
        var p = Process.Start(psi);
        if (p == null) return new AgtReply { Ok = false, Error = "启动失败" };
        if (ms > 0) await p.WaitForExitAsync();
        return new AgtReply { Ok = true };
    }

    private async Task<AgtReply> KillAsync(AgtCmd cmd)
    {
        var killed = new List<string>();
        foreach (var name in cmd.Names ?? Array.Empty<string>())
        {
            try
            {
                foreach (var p in Process.GetProcessesByName(Path.GetFileNameWithoutExtension(name)))
                {
                    p.Kill(entireProcessTree: true);
                    killed.Add($"{p.ProcessName}:{p.Id}");
                }
            }
            catch { }
        }
        await Task.CompletedTask;
        return new AgtReply { Ok = true, Data = string.Join(",", killed) };
    }

    private AgtReply Screenshot(AgtCmd cmd)
    {
        using var bmp = CaptureScreen();
        var jpg = ToJpeg(bmp);
        return new AgtReply { Ok = true, Data = Convert.ToBase64String(jpg) };
    }

    private AgtReply ScreenStart(AgtCmd cmd)
    {
        _streamId = cmd.Id;
        _streamFps = cmd.Fps > 0 ? cmd.Fps : 5;
        if (!_streaming)
        {
            _streaming = true;
            _ = Task.Run(ScreenLoop);
        }
        return new AgtReply { Ok = true, Data = $"stream fps={_streamFps}" };
    }

    private AgtReply ScreenStop(AgtCmd cmd)
    {
        _streaming = false;
        return new AgtReply { Ok = true };
    }

    private async Task ScreenLoop()
    {
        var interval = 1000 / Math.Max(1, _streamFps);
        while (_streaming && !_cts.IsCancellationRequested)
        {
            try
            {
                using var bmp = CaptureScreen();
                var jpg = ToJpeg(bmp);
                var frame = new AgtFrame
                {
                    Id = _streamId,
                    Kind = "jpeg",
                    Frame = Convert.ToBase64String(jpg),
                    Seq = Interlocked.Increment(ref _seq),
                };
                await SendAsync(AgtProtocol.Encode(frame));
            }
            catch (Exception ex) { Log($"截图失败: {ex.Message}"); }
            await Task.Delay(interval);
        }
    }

    private async Task<AgtReply> QosAsync(AgtCmd cmd)
    {
        // 限速：PowerShell New-NetQosPolicy（需管理员）；断网：防火墙出站全禁。
        if (cmd.Block)
        {
            return await RunProc("netsh.exe", "advfirewall firewall add rule name=\"JYK-QOS\" dir=out action=block", 500);
        }
        if (cmd.Kbps > 0)
        {
            var ps = $"New-NetQosPolicy -Name JYK -ThrottleRateActionBitsPerSecond {(cmd.Kbps * 1024)} 2>$null";
            return await RunProc("powershell.exe", $"-NoProfile -WindowStyle Hidden -Command \"{ps}\"", 500);
        }
        return new AgtReply { Ok = false, Error = "需要 kbps 或 block 参数" };
    }

    private AgtReply FilePut(AgtCmd cmd)
    {
        try
        {
            var data = Convert.FromBase64String(cmd.Data);
            var dir = Path.GetDirectoryName(cmd.Path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            File.WriteAllBytes(cmd.Path, data);
            return new AgtReply { Ok = true, Data = $"写入 {data.Length} 字节" };
        }
        catch (Exception ex) { return new AgtReply { Ok = false, Error = ex.Message }; }
    }

    private AgtReply FileGet(AgtCmd cmd)
    {
        try
        {
            var data = File.ReadAllBytes(cmd.Path);
            return new AgtReply { Ok = true, Data = Convert.ToBase64String(data) };
        }
        catch (Exception ex) { return new AgtReply { Ok = false, Error = ex.Message }; }
    }

    private AgtReply Info(AgtCmd cmd)
    {
        var info = new
        {
            machine = Environment.MachineName,
            user = Environment.UserName,
            os = RuntimeInformation.OSDescription,
            dotnet = RuntimeInformation.FrameworkDescription,
            processors = Environment.ProcessorCount,
            memMb = GC.GetGCMemoryInfo().TotalAvailableMemoryBytes / 1024 / 1024,
            uptime = TimeSpan.FromMilliseconds(Environment.TickCount64),
        };
        return new AgtReply { Ok = true, Data = JsonSerializer.Serialize(info) };
    }

    private AgtReply Input(AgtCmd cmd)
    {
        // input 为 JSON：{keys:[{vk,down}], mouse:[{x,y,btn,down,rel}]}；rel=true 时 x/y 为 0..1 相对坐标
        try
        {
            var ev = JsonSerializer.Deserialize<InputEventSet>(cmd.Input, AgtProtocol.Json);
            if (ev != null)
            {
                var vs = SystemInformation.VirtualScreen;
                foreach (var k in ev.Keys ?? new())
                    Native.keybd_event((byte)k.Vk, 0, k.Down ? 0u : 2u, UIntPtr.Zero);
                foreach (var m in ev.Mouse ?? new())
                {
                    int x = m.X, y = m.Y;
                    if (m.Rel && vs.Width > 0 && vs.Height > 0) { x = (int)(m.X * vs.Width); y = (int)(m.Y * vs.Height); }
                    Native.SetCursorPos(x, y);
                    Native.mouse_event((uint)(m.Down ? (m.Btn == 1 ? 0x0002 : m.Btn == 2 ? 0x0008 : 0) : (m.Btn == 1 ? 0x0004 : m.Btn == 2 ? 0x0010 : 0)), 0u, 0u, 0u, UIntPtr.Zero);
                }
            }
            return new AgtReply { Ok = true, Data = $"keys={ev?.Keys?.Count ?? 0} mouse={ev?.Mouse?.Count ?? 0}" };
        }
        catch (Exception ex) { return new AgtReply { Ok = false, Error = ex.Message }; }
    }

    // ---- 采集 ----

    public static Bitmap CaptureScreen()
    {
        var virt = SystemInformationShim.VirtualScreen();
        var bmp = new Bitmap(virt.Width, virt.Height, PixelFormat.Format24bppRgb);
        using var g = Graphics.FromImage(bmp);
        g.CopyFromScreen(virt.X, virt.Y, 0, 0, virt.Size, CopyPixelOperation.SourceCopy);
        return bmp;
    }

    public static byte[] ToJpeg(Bitmap bmp)
    {
        using var ms = new MemoryStream();
        bmp.Save(ms, ImageFormat.Jpeg);
        return ms.ToArray();
    }

    public static string GetLocalIPv4()
    {
        foreach (var ip in Dns.GetHostAddresses(Dns.GetHostName()))
            if (ip.AddressFamily == AddressFamily.InterNetwork && !ip.ToString().StartsWith("127."))
                return ip.ToString();
        return "";
    }

    public static string GetLocalMac()
    {
        try
        {
            var ip = GetLocalIPv4();
            if (string.IsNullOrEmpty(ip)) return "";
            return Net.LanScanner.GetLocalMac(System.Net.IPAddress.Parse(ip)) ?? "";
        }
        catch { return ""; }
    }

    public async Task SendAsync(byte[] frame)
    {
        if (_stream == null) return;
        await _stream.WriteAsync(frame);
        await _stream.FlushAsync();
    }

    public void Log(string msg) => OnLog?.Invoke(msg);

    public void Dispose()
    {
        _streaming = false;
        _cts.Cancel();
        try { _client.Dispose(); } catch { }
        _cts.Dispose();
    }
}

public class InputEventSet
{
    public List<InputKey>? Keys { get; set; }
    public List<InputMouse>? Mouse { get; set; }
}
public class InputKey { public int Vk { get; set; } public bool Down { get; set; } }
public class InputMouse { public int X { get; set; } public int Y { get; set; } public int Btn { get; set; } public bool Down { get; set; } public bool Rel { get; set; } }

internal static class Native
{
    [DllImport("user32.dll")] public static extern void keybd_event(byte bVk, byte bScan, uint dwFlags, UIntPtr dwExtraInfo);
    [DllImport("user32.dll")] public static extern void mouse_event(uint dwFlags, uint dx, uint dy, uint dwData, UIntPtr dwExtraInfo);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
}

internal static class SystemInformationShim
{
    public static (int X, int Y, int Width, int Height, Size Size) VirtualScreen()
    {
        int x = GetSystemMetrics(76), y = GetSystemMetrics(77), w = GetSystemMetrics(78), h = GetSystemMetrics(79);
        return (x, y, w, h, new Size(w, h));
    }
    [DllImport("user32.dll")] private static extern int GetSystemMetrics(int nIndex);
}
