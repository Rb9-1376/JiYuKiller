using System.Net;
using System.Net.Sockets;
using System.Text.Json;

namespace JiYuKiller.Core.Agent;

/// <summary>Agent 会话：一条 TCP 连接对应一台被控机。</summary>
public class AgentSession
{
    public long Id { get; }
    public string Remote { get; }
    public string RemoteIp => Remote.Split(':')[0];
    public AgtHello Info { get; } = new();
    public DateTime LastSeen { get; set; } = DateTime.Now;
    private long _cmdSeq;
    private readonly Dictionary<long, TaskCompletionSource<AgtReply>> _pending = new();
    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private readonly TcpClient _client;
    private readonly NetworkStream _stream;
    private readonly CancellationTokenSource _cts = new();

    public event Action<AgentSession, AgtFrame>? OnFrame;
    public event Action<AgentSession, string>? OnLog;

    public AgentSession(TcpClient client, long id)
    {
        _client = client;
        Id = id;
        Remote = client.Client.RemoteEndPoint?.ToString() ?? "";
        _stream = client.GetStream();
    }

    public async Task RunAsync(CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested && !_cts.IsCancellationRequested)
            {
                var json = await AgtProtocol.ReadFrameAsync(_stream, _cts.Token);
                if (json == null) break;
                Dispatch(json);
            }
        }
        catch (Exception) { }
        finally
        {
            _cts.Cancel();
            foreach (var p in _pending.Values) p.TrySetCanceled();
            _pending.Clear();
            try { _client.Dispose(); } catch { }
        }
    }

    private void Dispatch(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        var type = root.TryGetProperty("type", out var t) ? t.GetString() : "";
        LastSeen = DateTime.Now;
        switch (type)
        {
            case "hello":
            {
                var hello = JsonSerializer.Deserialize<AgtHello>(json, AgtProtocol.Json);
                if (hello != null)
                {
                    CopyHello(hello);
                    OnLog?.Invoke(this, $"{Remote} hello name={hello.Name} user={hello.User}");
                }
                break;
            }
            case "reply":
            {
                var id = root.GetProperty("id").GetInt64();
                if (_pending.TryGetValue(id, out var tcs))
                {
                    _pending.Remove(id);
                    var reply = JsonSerializer.Deserialize<AgtReply>(json, AgtProtocol.Json);
                    tcs.TrySetResult(reply ?? new AgtReply { Ok = false, Error = "parse" });
                }
                break;
            }
            case "stream":
            {
                var frame = JsonSerializer.Deserialize<AgtFrame>(json, AgtProtocol.Json);
                if (frame != null) OnFrame?.Invoke(this, frame);
                break;
            }
            case "pong":
                break;
            default:
                OnLog?.Invoke(this, $"{Remote} 未知帧 {type}");
                break;
        }
    }

    private void CopyHello(AgtHello h)
    {
        Info.Name = h.Name; Info.Ip = h.Ip; Info.Mac = h.Mac;
        Info.User = h.User; Info.Os = h.Os; Info.Ver = h.Ver; Info.StartedAt = h.StartedAt;
    }

    /// <summary>下发命令，等待回复（timeout 秒）。</summary>
    public async Task<AgtReply> CommandAsync(string kind, Dictionary<string, object?>? extra = null, int timeoutSec = 30)
    {
        var id = Interlocked.Increment(ref _cmdSeq);
        var cmd = new AgtCmd { Id = id, Kind = kind };
        ApplyExtra(cmd, extra);
        var tcs = new TaskCompletionSource<AgtReply>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pending[id] = tcs;
        try
        {
            await SendAsync(AgtProtocol.Encode(cmd));
        }
        catch (Exception ex)
        {
            _pending.Remove(id);
            return new AgtReply { Id = id, Ok = false, Error = ex.Message };
        }
        var done = await Task.WhenAny(tcs.Task, Task.Delay(timeoutSec * 1000));
        if (done != tcs.Task)
        {
            _pending.Remove(id);
            return new AgtReply { Id = id, Ok = false, Error = $"超时 {timeoutSec}s" };
        }
        return await tcs.Task;
    }

    /// <summary>简化下发：字符串参数按命令类型自动映射（msg→text, exec→cmd, kill→进程名, fileget→路径, fileput/screenstart/qos→JSON）。</summary>
    public Task<AgtReply> CommandAsync(string kind, string simple, int timeoutSec = 30)
    {
        var extra = new Dictionary<string, object?>();
        switch (kind)
        {
            case "msg": extra["text"] = simple; break;
            case "exec": extra["cmd"] = simple; break;
            case "kill": extra["names"] = new[] { simple }; break;
            case "fileget": extra["path"] = simple; break;
            case "input": extra["input"] = simple; break;
            case "fileput" or "screenstart" or "qos":
                try
                {
                    using var doc = JsonDocument.Parse(simple);
                    foreach (var p in doc.RootElement.EnumerateObject())
                        extra[p.Name] = p.Value.ValueKind switch
                        {
                            JsonValueKind.Number => p.Value.GetInt32(),
                            JsonValueKind.True => true,
                            JsonValueKind.False => false,
                            _ => p.Value.GetString() ?? ""
                        };
                }
                catch { }
                break;
        }
        return CommandAsync(kind, extra, timeoutSec);
    }

    private static void ApplyExtra(AgtCmd cmd, Dictionary<string, object?>? extra)
    {
        if (extra == null) return;
        foreach (var kv in extra)
        {
            switch (kv.Key)
            {
                case "cmd": cmd.Cmd = (string?)kv.Value ?? ""; break;
                case "args": cmd.Args = (string?)kv.Value ?? ""; break;
                case "path": cmd.Path = (string?)kv.Value ?? ""; break;
                case "data": cmd.Data = (string?)kv.Value ?? ""; break;
                case "names": cmd.Names = ((System.Collections.IEnumerable?)kv.Value)?.Cast<string>().ToArray(); break;
                case "text": cmd.Text = (string?)kv.Value ?? ""; break;
                case "title": cmd.Title = (string?)kv.Value ?? ""; break;
                case "kbps": cmd.Kbps = Convert.ToInt32(kv.Value); break;
                case "block": cmd.Block = Convert.ToBoolean(kv.Value); break;
                case "fps": cmd.Fps = Convert.ToInt32(kv.Value); break;
                case "input": cmd.Input = (string?)kv.Value ?? ""; break;
            }
        }
    }

    /// <summary>不需要回复的快速命令（ping 等）。</summary>
    public async Task SendAsync(byte[] frame)
    {
        await _sendLock.WaitAsync();
        try { await _stream.WriteAsync(frame); await _stream.FlushAsync(); }
        finally { _sendLock.Release(); }
    }

    public void Close() => _cts.Cancel();

    public override string ToString() => $"{Info.Name}({Remote})";
}

/// <summary>Agent 控制面服务端：监听 9451，维护会话花名册。</summary>
public class AgentServer : IDisposable
{
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _cts = new();
    private UdpClient? _discovery;
    private Thread? _discoveryThread;
    private long _seq;
    private Task? _loop;

    public Dictionary<long, AgentSession> Sessions { get; } = new();
    /// <summary>控制面 TCP 端口（构造时传入，Start 后实际监听同一端口）。</summary>
    public int Port { get; }
    public event Action<AgentSession>? OnOnline;
    public event Action<AgentSession>? OnOffline;
    public event Action<string>? OnLog;

    public AgentServer(int port = AgtProtocol.DefaultPort)
    {
        Port = port;
        _listener = new TcpListener(IPAddress.Any, port);
    }

    public void Start()
    {
        _listener.Start();
        _loop = Task.Run(AcceptLoop);
        int actualPort = ((IPEndPoint)_listener.LocalEndpoint).Port;
        OnLog?.Invoke($"Agent 服务端启动 :{actualPort}");
        // UDP 发现应答：只对局域网内广播的 JYKDISC1 回一个端口号，不执行任何指令、不回传敏感信息。
        try
        {
            var udp = new UdpClient();
            udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            udp.Client.Bind(new IPEndPoint(IPAddress.Any, AgtProtocol.DiscoveryPort));
            udp.EnableBroadcast = true;
            _discovery = udp;
            _discoveryThread = new Thread(() => DiscoveryLoop(udp, actualPort)) { IsBackground = true, Name = "agt-discovery" };
            _discoveryThread.Start();
            OnLog?.Invoke($"Agent 自动发现已开启 UDP :{AgtProtocol.DiscoveryPort}（只应答 {AgtProtocol.DiscoveryHello} 广播）");
        }
        catch (Exception ex)
        {
            OnLog?.Invoke($"UDP 发现端口 {AgtProtocol.DiscoveryPort} 未监听：{ex.Message}（被动端仍可用局域网扫描回连）");
            try { _discovery?.Dispose(); } catch { }
            _discovery = null;
        }
    }

    private void DiscoveryLoop(UdpClient udp, int tcpPort)
    {
        while (!_cts.IsCancellationRequested)
        {
            try
            {
                var ep = new IPEndPoint(IPAddress.Any, 0);
                var data = udp.Receive(ref ep);
                var text = System.Text.Encoding.ASCII.GetString(data);
                if (!text.StartsWith(AgtProtocol.DiscoveryHello, StringComparison.Ordinal)) continue;
                var reply = System.Text.Encoding.ASCII.GetBytes($"{AgtProtocol.DiscoveryAck} {tcpPort}");
                udp.Send(reply, reply.Length, ep);
            }
            catch (ObjectDisposedException) { break; }
            catch (SocketException) { if (_cts.IsCancellationRequested) break; }
            catch (Exception) { if (_cts.IsCancellationRequested) break; }
        }
    }

    private async Task AcceptLoop()
    {
        while (!_cts.IsCancellationRequested)
        {
            try
            {
                var client = await _listener.AcceptTcpClientAsync(_cts.Token);
                var id = Interlocked.Increment(ref _seq);
                var session = new AgentSession(client, id);
                session.OnFrame += (s, f) => { };
                session.OnLog += (s, m) => OnLog?.Invoke(m);
                Sessions[id] = session;
                OnOnline?.Invoke(session);
                _ = Task.Run(async () =>
                {
                    await session.RunAsync(_cts.Token);
                    Sessions.Remove(id);
                    OnOffline?.Invoke(session);
                });
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex) { OnLog?.Invoke($"Accept 异常: {ex.Message}"); }
        }
    }

    /// <summary>群发命令，返回每个会话的结果。</summary>
    public async Task<Dictionary<long, AgtReply>> BroadcastAsync(string kind, Dictionary<string, object?>? extra = null, int timeoutSec = 30)
    {
        var tasks = Sessions.Values.ToDictionary(s => s.Id, s => s.CommandAsync(kind, extra, timeoutSec));
        var result = new Dictionary<long, AgtReply>();
        foreach (var kv in tasks) result[kv.Key] = await kv.Value;
        return result;
    }

    public void Dispose()
    {
        _cts.Cancel();
        try { _discovery?.Dispose(); } catch { }
        _discovery = null;
        foreach (var s in Sessions.Values) s.Close();
        _listener.Stop();
        _cts.Dispose();
    }
}
