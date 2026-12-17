using System.Runtime.CompilerServices;
using System.Text;

namespace JiYuKiller.Core;

/// <summary>
/// 模块初始化：.NET Core/10 默认不带 GBK(936) 等代码页，必须先注册 CodePagesEncodingProvider。
/// 否则 SmbPwn 里 Encoding.GetEncoding("GBK") 抛 NotSupportedException → net use 一次都没真正执行，
/// 真机实测表现为「27 个口令 48ms 未命中」的假阴性。
/// </summary>
internal static class EncodingSetup
{
    [ModuleInitializer]
    internal static void Init()
    {
        try { Encoding.RegisterProvider(CodePagesEncodingProvider.Instance); } catch { }
    }
}
