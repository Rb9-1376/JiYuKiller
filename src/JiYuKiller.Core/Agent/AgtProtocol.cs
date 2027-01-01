using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace JiYuKiller.Core.Agent;

/// <summary>
/// 自研 Agent 控制协议：TCP + JSON 帧（4 字节小端长度 + UTF-8 JSON）。
/// 命令与回复均以 {id, type, ...} 形式；二进制数据 base64。
/// </summary>
public static class AgtProtocol
{
    public const int DefaultPort = 9451;
    /// <summary>UDP 自动发现端口：教师端小马启动后广播 JYKDISC1，控制面回 JYKACK1 &lt;port&gt;。</summary>
    public const int DiscoveryPort = 9452;
    public const string DiscoveryHello = "JYKDISC1";
    public const string DiscoveryAck = "JYKACK1";
    public const int MaxFrame = 32 * 1024 * 1024;

    public static readonly JsonSerializerOptions Json = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    // ---- 帧封装 ----
    public static byte[] Encode(object msg)
    {
        var json = JsonSerializer.SerializeToUtf8Bytes(msg, Json);
        var frame = new byte[4 + json.Length];
        BitConverter.GetBytes(json.Length).CopyTo(frame, 0);
        json.CopyTo(frame, 4);
        return frame;
    }

    public static string Decode(byte[] frame) => Encoding.UTF8.GetString(frame, 4, frame.Length - 4);

    /// <summary>从流读一帧（阻塞）。</summary>
    public static async Task<string?> ReadFrameAsync(Stream s, CancellationToken ct)
    {
        var lenBuf = new byte[4];
        int got = 0;
        while (got < 4)
        {
            int n = await s.ReadAsync(lenBuf.AsMemory(got, 4 - got), ct);
            if (n <= 0) return null;
            got += n;
        }
        int len = BitConverter.ToInt32(lenBuf, 0);
        if (len <= 0 || len > MaxFrame) return null;
        var buf = new byte[len];
        got = 0;
        while (got < len)
        {
            int n = await s.ReadAsync(buf.AsMemory(got, len - got), ct);
            if (n <= 0) return null;
            got += n;
        }
        return Encoding.UTF8.GetString(buf);
    }
}

/// <summary>客户端 hello。</summary>
public class AgtHello
{
    public string Type => "hello";
    public string Name { get; set; } = "";
    public string Ip { get; set; } = "";
    public string Mac { get; set; } = "";
    public string User { get; set; } = "";
    public string Os { get; set; } = "";
    public string Ver { get; set; } = "";
    public long StartedAt { get; set; }
}

/// <summary>服务端命令。</summary>
public class AgtCmd
{
    public string Type => "cmd";
    public long Id { get; set; }
    public string Kind { get; set; } = "";
    public string Cmd { get; set; } = "";
    public string Args { get; set; } = "";
    public string Path { get; set; } = "";
    public string Data { get; set; } = "";       // base64（文件内容等）
    public string[]? Names { get; set; }
    public string Text { get; set; } = "";
    public string Title { get; set; } = "";
    public int Kbps { get; set; }
    public bool Block { get; set; }
    public int Fps { get; set; } = 5;
    public string Input { get; set; } = "";      // JSON：键鼠事件序列
}

/// <summary>客户端命令回复。</summary>
public class AgtReply
{
    public string Type => "reply";
    public long Id { get; set; }
    public bool Ok { get; set; }
    public string Data { get; set; } = "";       // 文本结果或 base64 二进制
    public string Error { get; set; } = "";
}

/// <summary>屏幕帧流。</summary>
public class AgtFrame
{
    public string Type => "stream";
    public long Id { get; set; }                 // 对应的 screenstart 命令 id
    public string Kind { get; set; } = "jpeg";   // jpeg
    public string Frame { get; set; } = "";      // base64
    public long Seq { get; set; }
}

/// <summary>Ping / Pong。</summary>
public class AgtPing { public string Type => "ping"; }
public class AgtPong { public string Type => "pong"; }
