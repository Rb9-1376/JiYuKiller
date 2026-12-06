using System.Net;
using System.Net.Sockets;

namespace JiYuKiller.Core.Net;

/// <summary>网络唤醒（Wake-on-LAN）魔法包。</summary>
public static class MagicPacket
{
    public static bool Wake(IPAddress ip, string? mac)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(mac)) return false;
            var bytes = mac.Split('-', ':').Select(x => Convert.ToByte(x, 16)).ToArray();
            if (bytes.Length != 6) return false;
            var packet = new byte[102];
            for (int i = 0; i < 6; i++) packet[i] = 0xFF;
            for (int i = 0; i < 16; i++) Array.Copy(bytes, 0, packet, 6 + i * 6, 6);
            using var c = new UdpClient();
            c.EnableBroadcast = true;
            c.Send(packet, packet.Length, new IPEndPoint(IPAddress.Broadcast, 9));
            // 也向该网段定向广播一次
            var b = ip.GetAddressBytes();
            var subnetBcast = new IPAddress(new[] { b[0], b[1], b[2], (byte)255 });
            c.Send(packet, packet.Length, new IPEndPoint(subnetBcast, 9));
            return true;
        }
        catch { return false; }
    }
}
