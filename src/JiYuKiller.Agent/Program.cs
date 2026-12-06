// 自研 Agent 被控端：-server <ip:port> -hide（无窗口静默）
// 若不带参数：单次测试模式，连接 127.0.0.1:9451。
using JiYuKiller.Core.Agent;

var server = "127.0.0.1";
var port = AgtProtocol.DefaultPort;
var hide = false;

for (int i = 0; i < args.Length; i++)
{
    switch (args[i].ToLowerInvariant())
    {
        case "-server" when i + 1 < args.Length:
        {
            var parts = args[++i].Split(':');
            server = parts[0];
            if (parts.Length > 1) int.TryParse(parts[1], out port);
            break;
        }
        case "-hide": hide = true; break;
    }
}

if (!hide)
    Console.WriteLine($"[agent] 连接 {server}:{port} ...");

var client = new AgtClient(server, port);
client.OnLog += m => { if (!hide) Console.WriteLine("[agent] " + m); };

if (!await client.ConnectAsync())
    return hide ? 1 : 2;

client.StartLoop();
try { await Task.Delay(Timeout.Infinite); }
finally { client.Dispose(); }
return 0;
