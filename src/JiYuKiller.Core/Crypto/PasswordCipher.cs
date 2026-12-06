using System.Security.Cryptography;
using System.Text;

namespace JiYuKiller.Core.Crypto;

/// <summary>
/// 机房管理助手 v7.2 ~ v9.98「用户密码」注册表密文算法。
/// 写入 HKCU\Software，值名 "n" (REG_SZ)。
/// 流程：DES-CBC(key="C:\WINDO", iv=":\WINDOW", PKCS7) → Base64 → 每字符 charCode-10
///       → MD5 → hex → 去掉前 10 位（v9.99+ 取前 20 位）。
/// 自检向量：password="12345678" → "8a29cc29f5951530ac69f4"
/// </summary>
public static class AssistantPasswordCipher
{
    private const string Src = @"C:\WINDOWS";

    public static string EncryptPassword(string password)
    {
        byte[] key = Encoding.UTF8.GetBytes(Src.Substring(0, 8));  // "C:\WINDO"
        byte[] iv = Encoding.UTF8.GetBytes(Src.Substring(1, 8));   // ":\WINDOW"

        // 纯 C# 单 DES-CBC（.NET TripleDES 拒绝该等价弱密钥，且平台实现有差异）
        byte[] cipher = PureDes.EncryptCbc(Encoding.UTF8.GetBytes(password), key, iv);
        string b64 = Convert.ToBase64String(cipher);

        // 每个字符 charCode - 10
        var shifted = new StringBuilder(b64.Length);
        foreach (char c in b64) shifted.Append((char)(c - 10));

        byte[] hash = MD5.HashData(Encoding.Latin1.GetBytes(shifted.ToString()));
        string hex = Convert.ToHexString(hash).ToLowerInvariant();
        return hex.Substring(10); // 22 位十六进制
    }

    /// <summary>v9.99 及以上取前 20 位。</summary>
    public static string EncryptPasswordShort(string password) => EncryptPassword(password).Substring(0, 20);
}
