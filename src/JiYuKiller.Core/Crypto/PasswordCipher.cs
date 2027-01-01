using System.Security.Cryptography;
using System.Text;

namespace JiYuKiller.Core.Crypto;

/// <summary>
/// 机房管理助手 10.2.0.0（已实测学生机 about.exe 10.2）的用户密码原语。
/// 内层 DES-CBC/PKCS7：key=ASCII "zm2025jf"，iv=ASCII "m2025jfg"，标准 Base64。
/// 实际决定“退出程序”能否通过的权威值是 HKLM\SOFTWARE(64位) 的值 zz：
///   zz = lowercase(hex(MD5(ASCII(Base64(DES(password))))))[10..29]（20 位）
/// 官方 set.exe 改密前后快照只出现该业务值变化；TestPass987 对应 2ace9a675fd5512c7576，
/// 真机管理员确认后实际退出密码随之改变。HKCU\Software\n 存同一 DES 密文只是旁支缓存；
/// 官方 set.exe 并不更新 n，因此读取时必须用 zz 校验 n 解出的候选，不可把陈旧 n 当成现密码。
/// </summary>
public static class AssistantPasswordCipher
{
    // 运行时实际观察到的 DES 密钥材料；zm2124kg 与 zm2025jf 因 DES 奇偶校验位等价。
    private static readonly byte[] Key = Encoding.ASCII.GetBytes("zm2025jf");
    private static readonly byte[] Iv = Encoding.ASCII.GetBytes("m2025jfg");
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    public const int MinPlainChars = 6;
    public const int MaxPlainChars = 127;
    public const int VerifierChars = 20;
    public const string AlgorithmName = "DES-CBC/PKCS7(zm2025jf/m2025jfg)→标准Base64→MD5(ASCII)→取[10..29]";
    public const string ExpectedResetCipher = "LN9dhgwoq+s=";
    public const string ExpectedResetVerifier = "5944217e9577a0857d4a";

    /// <summary>返回目标 10.2 使用的规范标准 Base64 DES 密文；该密文本身可逆，只作为候选载体。</summary>
    public static string EncryptPassword(string password)
    {
        var invalid = ValidateNewPassword(password);
        if (invalid != null) throw new ArgumentException(invalid, nameof(password));
        byte[] cipher = PureDes.EncryptCbc(Encoding.UTF8.GetBytes(password), Key, Iv);
        return Convert.ToBase64String(cipher);
    }

    /// <summary>解开 HKCU\Software\n 的 DES 密文候选。仅得到候选，是否当前有效还须与权威 zz 摘要比对。</summary>
    public static bool TryDecryptPassword(string? stored, out string password, out string error)
    {
        password = ""; error = "";
        if (string.IsNullOrEmpty(stored)) { error = "注册表 HKCU\\Software\\n 不存在或为空：未检测到候选密文。"; return false; }
        if (stored.Length == 64 && stored.All(Uri.IsHexDigit))
        {
            error = "当前 n 是 64 位十六进制 SHA-256（旧版误写的单向摘要），不是本机 10.2 的 DES 密文候选。";
            return false;
        }
        if (stored.Length == 22)
        {
            error = "当前 n 长 22 字符，形似旧版公开工具的移位截短密文；本机实测 10.2 使用标准 Base64。";
            return false;
        }
        if (stored.Any(c => char.IsWhiteSpace(c))) { error = "n 含空白，不是标准 Base64。"; return false; }
        if (stored.Length % 4 != 0) { error = $"n 的长度 {stored.Length} 不是标准 Base64 密文。"; return false; }
        try
        {
            byte[] raw = Convert.FromBase64String(stored);
            if (raw.Length == 0 || raw.Length % 8 != 0) { error = "DES 密文长度不是 8 字节的正整数倍。"; return false; }
            if (!string.Equals(Convert.ToBase64String(raw), stored, StringComparison.Ordinal)) { error = "n 不是规范的 Base64 编码。"; return false; }
            byte[] decoded = PureDes.DecryptCbc(raw, Key, Iv);
            string value = StrictUtf8.GetString(decoded);
            var invalid = ValidatePasswordText(value);
            if (invalid != null) { error = "n 解密结果不是可输入的密码文本：" + invalid; return false; }
            password = value;
            return true;
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or DecoderFallbackException or ArgumentException or InvalidDataException)
        {
            error = "n 不是本机 10.2 的有效 DES-CBC/PKCS7 密文：" + ex.Message;
            return false;
        }
    }

    public static bool IsStoredPassword(string? stored) => TryDecryptPassword(stored, out _, out _);

    /// <summary>对规范 DES 密文 ASCII 取标准 MD5 小写 hex 的第 11..30 个字符（0-based 起点 10、长度 20）。</summary>
    public static string ComputeVerifierFromCipher(string cipher)
    {
        if (string.IsNullOrEmpty(cipher)) throw new ArgumentException("密文不能为空", nameof(cipher));
        foreach (char c in cipher) if (c > 127) throw new ArgumentException("密文应为 ASCII", nameof(cipher));
        byte[] digest = MD5.HashData(Encoding.ASCII.GetBytes(cipher));
        return Convert.ToHexString(digest).ToLowerInvariant().Substring(10, VerifierChars);
    }

    public static string ComputeVerifierFromPassword(string password)
    {
        return ComputeVerifierFromCipher(EncryptPassword(password));
    }

    public static bool IsVerifier(string? value)
    {
        return value is { Length: VerifierChars } && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
    }

    /// <summary>候选密码是否通过权威 20 位摘要。摘要不可逆，未命中只能说明该候选不是密码。</summary>
    public static bool VerifyPassword(string password, string? verifier)
    {
        if (!IsVerifier(verifier) || ValidateNewPassword(password) != null) return false;
        return string.Equals(ComputeVerifierFromPassword(password), verifier, StringComparison.Ordinal);
    }

    /// <summary>从候选口令中查找与权威 zz 摘要相符者。未命中不等于证明不存在密码；调用方须保留 tested 计数。</summary>
    public static bool TryFindPassword(string? verifier, IEnumerable<string> candidates, out string password, out long tested, out string message)
    {
        password = ""; tested = 0;
        if (!IsVerifier(verifier)) { message = "目标校验值不是有效的 20 位小写十六进制摘要。"; return false; }
        foreach (var candidate in candidates)
        {
            if (ValidateNewPassword(candidate) != null) continue;
            tested++;
            if (VerifyPassword(candidate!, verifier)) { password = candidate!; message = $"已用目标 zz 摘要核验命中：{password}"; return true; }
        }
        message = $"已核验 {tested} 个候选，均与 zz 摘要不符；未命中不能证明不存在其他口令。";
        return false;
    }

    /// <summary>校验密码文本：原样使用（不裁剪空格），只接受 6..127 个可打印 ASCII（32..126）。</summary>
    public static string? ValidateNewPassword(string? password)
    {
        if (string.IsNullOrEmpty(password)) return "密码不能为空";
        if (password.Length < MinPlainChars) return $"密码过短（至少 {MinPlainChars} 个字母、数字或标点）";
        return ValidatePasswordText(password);
    }

    private static string? ValidatePasswordText(string? password)
    {
        if (string.IsNullOrEmpty(password)) return "密码不能为空";
        if (password.Length > MaxPlainChars) return $"密码过长（最多 {MaxPlainChars} 个 ASCII 字符）";
        foreach (char c in password)
            if (c < 32 || c > 126) return "密码仅允许可打印 ASCII 32..126（英文字母、数字和常见英文标点，可含空格）";
        return null;
    }
}
