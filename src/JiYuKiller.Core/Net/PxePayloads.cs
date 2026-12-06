using System.Text;

namespace JiYuKiller.Core.Net;

/// <summary>
/// PXE 引导目录骨架生成：把系统自带的 Windows PXE 引导文件（若存在）+ iPXE/pxelinux 配置脚本
/// 铺到 TFTP 根目录，供 DhcpSpoofer 下发的引导文件名直接取用。
/// </summary>
public static class PxePayloads
{
    /// <summary>Windows 自带 PXE 引导文件位置（Windows Vista 以后均存在）。</summary>
    public static readonly string[] WindowsPxeSources =
    {
        @"C:\Windows\Boot\PXE\pxeboot.n12",
        @"C:\Windows\Boot\PXE\bootmgr.exe",
        @"C:\Windows\Boot\PXE\wdsnbp.com",
        @"C:\Windows\Boot\PXE\abortpxe.com",
        @"C:\Windows\Boot\BCD",
    };

    /// <summary>生成引导骨架，返回日志行。</summary>
    /// <param name="rootDir">TFTP 根目录（不存在会自动创建）。</param>
    /// <param name="serverIp">HTTP/TFTP 服务器地址，用于脚本中的 chain 地址。</param>
    /// <param name="httpPort">HTTP 服务端口（配合 MiniWeb 使用）。</param>
    public static List<string> GenerateSkeleton(string rootDir, string serverIp, int httpPort = 8080)
    {
        var log = new List<string>();
        Directory.CreateDirectory(rootDir);

        // 1) 复制系统自带 Windows PXE 引导链
        int copied = 0;
        foreach (var src in WindowsPxeSources)
        {
            try
            {
                if (!File.Exists(src)) { log.Add($"[跳过] 系统无此文件：{src}"); continue; }
                string dst = Path.Combine(rootDir, Path.GetFileName(src));
                File.Copy(src, dst, overwrite: true);
                copied++;
                log.Add($"[复制] {Path.GetFileName(src)} ← {src} ({new FileInfo(dst).Length / 1024} KB)");
            }
            catch (Exception ex) { log.Add($"[失败] {src}：{ex.Message}"); }
        }
        log.Add(copied > 0
            ? $"Windows PXE 链已就绪（{copied} 个文件）：DHCP 引导文件名填 pxeboot.n12 即可链到本机 bootmgr。"
            : "未找到系统 PXE 文件，请手动放入 ipxe.efi / pxelinux.0。");

        // 2) iPXE 脚本（用户自行下载 ipxe.efi 后放入即可生效）
        try
        {
            string ipxe = $"""
#!ipxe
# JiYuKiller PXE 引导脚本（授权机房测试用）
# 放入 ipxe.efi / undionly.kpxe 后，DHCP 引导文件名填 ipxe.efi
:start
dhcp || goto retry
echo ============================================
echo   JiYuKiller PXE 引导菜单
echo   1) 启动本地磁盘（退出 PXE）
echo   2) 从 HTTP 加载 WinPE（需自备 boot.wim）
echo   3) iPXE Shell
echo ============================================
prompt --key 1 --timeout 8000 请选择 [1-3]:
choose --default 1 --timeout 8000 target || goto local
goto $(target)

:local
exit

:wimpe
kernel http://{serverIp}:{httpPort}/wimboot || goto shell
initrd http://{serverIp}:{httpPort}/boot.wim boot.wim
boot || goto shell

:shell
shell

:retry
echo 未获取到 DHCP 地址，重试中...
sleep 2
goto start
""";
            File.WriteAllText(Path.Combine(rootDir, "boot.ipxe"), ipxe, new UTF8Encoding(false));
            log.Add("[写入] boot.ipxe（iPXE 菜单脚本，含本地启动/HTTP WinPE/iPXE Shell 三个入口）");
        }
        catch (Exception ex) { log.Add($"[失败] boot.ipxe：{ex.Message}"); }

        // 3) pxelinux 菜单骨架
        try
        {
            string dir = Path.Combine(rootDir, "pxelinux.cfg");
            Directory.CreateDirectory(dir);
            string menu = $"""
DEFAULT local
PROMPT 0
TIMEOUT 80
LABEL local
  LOCALBOOT 0
LABEL wimpe
  KERNEL http://{serverIp}:{httpPort}/wimboot
  INITRD http://{serverIp}:{httpPort}/boot.wim
""";
            File.WriteAllText(Path.Combine(dir, "default"), menu, new UTF8Encoding(false));
            log.Add("[写入] pxelinux.cfg\\default（本地启动 / HTTP WinPE 两项）");
        }
        catch (Exception ex) { log.Add($"[失败] pxelinux.cfg：{ex.Message}"); }

        // 4) 说明文件
        try
        {
            string readme = $"""
JiYuKiller PXE 引导目录说明（授权机房测试专用）
================================================
本目录由 JiYuKiller 生成，供 DHCP 伪装下发的 TFTP 引导使用。

一、最快跑通（Windows 自带链）
  1) 本目录应已包含 pxeboot.n12 / bootmgr.exe / BCD（来自 C:\Windows\Boot）
  2) 在工具 ⑩ 页填：TFTP 根目录 = 本目录，引导文件名 = pxeboot.n12
  3) 启动 DHCP 伪装 + TFTP，目标机 PXE 启动即可看到 Windows 启动管理器

二、iPXE 方式（功能最全，需自行下载 ipxe.efi）
  1) 从 https://boot.ipxe.org/ 或 iPXE GitHub Releases 下载 ipxe.efi / undionly.kpxe
  2) 放入本目录，引导文件名改 ipxe.efi
  3) boot.ipxe 已生成，可用 ⑩ 页"HTTP 文件服务"托管 boot.wim

三、HTTP 文件服务
  用 ⑩ 页的 MiniWeb 指向本目录，端口 {httpPort}，脚本里的 http://{serverIp}:{httpPort}/ 即可访问。

四、注意
  DHCP 伪装会与真实 DHCP 抢答，建议只在对单个网段、短时测试时开启（ProxyOnly 模式更安全）。
""";
            File.WriteAllText(Path.Combine(rootDir, "README-PXE.txt"), readme, new UTF8Encoding(false));
            log.Add("[写入] README-PXE.txt");
        }
        catch (Exception ex) { log.Add($"[失败] README：{ex.Message}"); }

        return log;
    }
}
