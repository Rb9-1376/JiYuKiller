// Mythland V1.5 协议（逆向自 _analysis\05-mythland-re.md）
// 消息信封: [Type:1B][Length:4B LE][Payload:JSON UTF-8]   (Length = Payload 字节数)
// 消息码与 JSON 类名/字段均与 Mythland.Control.dll #~ 表、agent.exe(Go) 一致。
// Go 侧 encoding/json 对 []byte 自动 base64 → Data 字段一律 base64 字符串。
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.Json;

namespace JiYuKiller.Core.Mythland
{
    /// <summary>Mythland 消息码（Protocol 静态常量类，#Blob 常量区）</summary>
    public static class MythMsg
    {
        public const byte Register      = 0x01; // → 注册
        public const byte Heartbeat     = 0x02; // → 心跳
        public const byte CmdExec       = 0x10; // ← 执行命令
        public const byte CmdOutput     = 0x11; // → 命令输出
        public const byte ScreenStart   = 0x20; // ← 开始屏幕流
        public const byte ScreenStop    = 0x21; // ← 停止屏幕流
        public const byte ScreenData    = 0x22; // → 屏幕帧(JPEG base64)
        public const byte MouseEvent    = 0x23; // ← 鼠标事件
        public const byte KeyEvent      = 0x24; // ← 键盘事件
        public const byte FileList      = 0x30; // ← 列目录
        public const byte FileDownload  = 0x31; // ← 下载请求
        public const byte FileUpload    = 0x32; // ← 上传请求
        public const byte FileData      = 0x33; // ↔ 文件数据
        public const byte ProcessList   = 0x40; // ← 进程列表
        public const byte ProcessKill   = 0x41; // ← 杀进程
        public const byte Broadcast     = 0x50; // ← 广播消息 (msg * /time:30)
        public const byte WanDisable    = 0x60; // ← 断外网 (防火墙 Mythland_Block_All_In)
        public const byte WanEnable     = 0x61; // ← 恢复外网
        public const byte LogRequest    = 0x70; // ← 请求日志
        public const byte LogData       = 0x71; // → 日志数据
        public const byte LogClear      = 0x72; // ← 清日志
        public const byte OpenURL       = 0x80; // ← 打开 URL
        public const byte NetworkStatus = 0x81; // → 网络状态上报
    }

    /// <summary>信封编解码</summary>
    public static class MythEnvelope
    {
        public static byte[] Encode(byte type, string json) => Encode(type, Encoding.UTF8.GetBytes(json));

        public static byte[] Encode(byte type, byte[] payload)
        {
            var buf = new byte[5 + payload.Length];
            buf[0] = type;
            BitConverter.TryWriteBytes(buf.AsSpan(1, 4), (uint)payload.Length);
            payload.CopyTo(buf, 5);
            return buf;
        }

        /// <summary>从流读一帧；连接断开返回 null。</summary>
        public static (byte Type, byte[] Payload)? ReadFrame(Stream s)
        {
            Span<byte> hdr = stackalloc byte[5];
            if (!ReadExact(s, hdr)) return null;
            uint len = BitConverter.ToUInt32(hdr.Slice(1));
            if (len > 32u * 1024 * 1024) throw new InvalidDataException($"Mythland 帧过长: {len}");
            var payload = new byte[len];
            if (!ReadExact(s, payload)) return null;
            return (hdr[0], payload);
        }

        private static bool ReadExact(Stream s, Span<byte> buf)
        {
            int got = 0;
            while (got < buf.Length)
            {
                int n = s.Read(buf.Slice(got));
                if (n <= 0) return false;
                got += n;
            }
            return true;
        }
    }

    // ============ 21 个消息类（字段与 Mythland.Control.dll 元数据一致） ============
    public class RegisterRequest  { public string Hostname { get; set; } = ""; public string Username { get; set; } = ""; public string OS { get; set; } = ""; public string IP { get; set; } = ""; public string MAC { get; set; } = ""; public string AgentID { get; set; } = ""; public string StudentID { get; set; } = ""; }
    public class RegisterResponse { public bool Success { get; set; } public string Message { get; set; } = ""; }
    public class Heartbeat        { public string AgentID { get; set; } = ""; public string Status { get; set; } = ""; public double CPUUsage { get; set; } public double MemUsage { get; set; } }
    public class CmdRequest       { public string AgentID { get; set; } = ""; public string Command { get; set; } = ""; }
    public class CmdResponse      { public string AgentID { get; set; } = ""; public string Output { get; set; } = ""; public string Error { get; set; } = ""; }
    public class ScreenConfig     { public string AgentID { get; set; } = ""; public int FPS { get; set; } public int Quality { get; set; } }
    public class ScreenData       { public string AgentID { get; set; } = ""; public int Width { get; set; } public int Height { get; set; } public string Data { get; set; } = ""; } // Data = base64 JPEG
    public class FileInfoM        { public string Name { get; set; } = ""; public string Path { get; set; } = ""; public bool IsDir { get; set; } public long Size { get; set; } }
    public class FileListResponse { public string AgentID { get; set; } = ""; public string Path { get; set; } = ""; public List<FileInfoM> Files { get; set; } = new(); public string Error { get; set; } = ""; }
    public class ProcessInfoM     { public int PID { get; set; } public string Name { get; set; } = ""; public double CPU { get; set; } public double Memory { get; set; } public string Path { get; set; } = ""; }
    public class ProcessListResponse { public string AgentID { get; set; } = ""; public List<ProcessInfoM> Processes { get; set; } = new(); }
    public class ProcessKillRequest { public string AgentID { get; set; } = ""; public int PID { get; set; } }
    public class MouseEventM      { public string AgentID { get; set; } = ""; public int Type { get; set; } public int X { get; set; } public int Y { get; set; } public int Button { get; set; } }
    public class KeyEventM        { public string AgentID { get; set; } = ""; public int Type { get; set; } public int KeyCode { get; set; } public int ScanCode { get; set; } }
    public class FileTransfer     { public string AgentID { get; set; } = ""; public string FilePath { get; set; } = ""; public string TargetPath { get; set; } = ""; public long TotalSize { get; set; } public long Offset { get; set; } public string Data { get; set; } = ""; public bool Done { get; set; } } // Data = base64
    public class FileRequest      { public string AgentID { get; set; } = ""; public string Path { get; set; } = ""; }
    public class LogRequest       { public string AgentID { get; set; } = ""; public int Lines { get; set; } }
    public class LogData          { public string AgentID { get; set; } = ""; public string Content { get; set; } = ""; public long Size { get; set; } public string Error { get; set; } = ""; }
    public class OpenURLRequest   { public string AgentID { get; set; } = ""; public string URL { get; set; } = ""; }
    public class NetworkStatusReport { public string AgentID { get; set; } = ""; public bool HasInternet { get; set; } public bool WANDisabled { get; set; } public DateTime TestTime { get; set; } }
    public class FileListRequest  { public string AgentID { get; set; } = ""; public string Path { get; set; } = ""; } // 控制端列目录请求（消息码 0x30，JSON 与 FileRequest 同构）

    public static class MythJson
    {
        public static readonly JsonSerializerOptions Opts = new()
        {
            PropertyNameCaseInsensitive = true, // Go 侧 json 大小写兼容
        };

        public static string Ser<T>(T obj) => JsonSerializer.Serialize(obj, Opts);
        public static T? De<T>(string json) => JsonSerializer.Deserialize<T>(json, Opts);
        public static T? De<T>(byte[] payload) => JsonSerializer.Deserialize<T>(payload, Opts);
    }
}
