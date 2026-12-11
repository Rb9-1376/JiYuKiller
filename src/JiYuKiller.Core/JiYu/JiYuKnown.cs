namespace JiYuKiller.Core.JiYu;

/// <summary>
/// 极域实机/实包逆向得到的已知常量汇总（来源：
/// _analysis\11-冷麟脚本逆向.md、12-反控工具逆向.md、14-极域工具箱与硬盘保护卡.md、15-真实极域教师端逆向.md）。
/// 只放"证据确凿"的值，方便 GUI 与测试统一引用。
/// </summary>
public static class JiYuKnown
{
    /// <summary>
    /// 命令/消息 UDP 端口族。2010 之前 = 4705；2010/2016 = 4605/4705；2021 起 = 4988。
    /// 冷麟脚本与 MythwareToolkit 都会"三端口齐发"以提高命中率。
    /// </summary>
    public static readonly int[] CommandPorts = { 4705, 4988, 4605 };

    /// <summary>屏幕流/媒体通道端口（UMSP/TKPC）。</summary>
    public const int MediaPort = 4806;

    /// <summary>教师端广播/会话组播地址。</summary>
    public const string MulticastBroadcast = "224.50.50.42";

    /// <summary>会话组播（225.2.x.1 族，随教师 IP 变化）。</summary>
    public const string MulticastSessionPrefix = "225.2.";

    /// <summary>极域内置超级密码（SkiesKiller52 / UnMythware 中的字符串常量）。</summary>
    public const string SuperPassword = "mythware_super_password";

    /// <summary>极域广播窗口标题（True=完全匹配 "屏幕广播"；False=后缀 " 正在共享屏幕"）。</summary>
    public static readonly string[] BroadcastTitles = { "屏幕广播", " 正在共享屏幕", "TDDesk Render Window", "想让你安静", "想让你答题", "学生演示", "黑屏安静" };

    /// <summary>MFC 窗口类名前缀（广播窗口以 "Afx:" 开头）。</summary>
    public const string MfcClassPrefix = "Afx:";

    /// <summary>极域广播工具条窗口类（窗口化按钮所在容器）。</summary>
    public const string BroadcastToolbarClass = "AfxWnd80u";

    /// <summary>窗口化按钮 ID（BM_CLICK 模拟点击）。</summary>
    public const int WindowizeButtonId = 1004;

    /// <summary>WM_COMMAND 消息号。</summary>
    public const uint WM_COMMAND = 0x0111;

    /// <summary>BM_CLICK 消息号（低位 word 与 1004 组成 MAKEWPARAM）。</summary>
    public const uint BM_CLICK = 0x00F5;

    /// <summary>极域驱动设备名。</summary>
    public static readonly string[] DriverDevices = { @"\\.\TDKeybd", @"\\.\TDNetFilter", @"\\.\TDProcHook" };

    /// <summary>极域相关服务名。</summary>
    public static readonly string[] ServiceNames = { "TDNetFilter", "TDFileFilter", "zmserv", "JiYuTrainerDriver" };

    /// <summary>键鼠锁解除的兜底循环周期（毫秒，来自 JiYuTrainer / 极域工具箱的 25ms 说法）。</summary>
    public const int InputHookCycleMs = 25;

    /// <summary>极域自保护名单（教师端 ProcCheck.ini 实证）。</summary>
    public static readonly string[] TeacherProtected =
    {
        "StudentMain.exe", "GATESRV.exe", "Shutdown.exe", "TDOvrSet.exe", "MediaPlayer.exe",
        "TDChalk.exe", "Error.exe", "VRecordClt_Personal.exe", "LoopbackHelper.exe", "LoopbackMon.exe",
        "MasterHelper.exe", "ProcHelper64.exe", "VRCwPlayer.exe", "selftester.exe", "cad.exe",
        "EditCenter.exe", "unins000.exe",
    };
}
