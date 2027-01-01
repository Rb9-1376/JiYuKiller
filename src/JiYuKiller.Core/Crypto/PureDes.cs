namespace JiYuKiller.Core.Crypto;

/// <summary>
/// 纯 C# 单 DES（FIPS 46-3）实现——CBC 模式 + PKCS7。
/// 用途：机房管理助手用户密码密文链（DES-CBC, key="C:\WINDO", iv=":\WINDOW"）。
/// .NET 10 的 TripleDES 会拒绝该等价弱密钥，且平台各异，故自行实现以保证结果跨平台稳定。
/// 注意：这里的 iv 是 C:\WINDOWS 的 Substring(1,8)，即 ":\WINDOW"（最后是 W）。
/// </summary>
public static class PureDes
{
    // ---- 标准置换表（1-based 位序号）----
    private static readonly int[] Ip = {
        58,50,42,34,26,18,10,2, 60,52,44,36,28,20,12,4, 62,54,46,38,30,22,14,6, 64,56,48,40,32,24,16,8,
        57,49,41,33,25,17,9,1,  59,51,43,35,27,19,11,3, 61,53,45,37,29,21,13,5, 63,55,47,39,31,23,15,7
    };

    private static readonly int[] Fp = {
        40,8,48,16,56,24,64,32, 39,7,47,15,55,23,63,31, 38,6,46,14,54,22,62,30, 37,5,45,13,53,21,61,29,
        36,4,44,12,52,20,60,28, 35,3,43,11,51,19,59,27, 34,2,42,10,50,18,58,26, 33,1,41,9,49,17,57,25
    };

    private static readonly int[] E = {
        32,1,2,3,4,5, 4,5,6,7,8,9, 8,9,10,11,12,13, 12,13,14,15,16,17,
        16,17,18,19,20,21, 20,21,22,23,24,25, 24,25,26,27,28,29, 28,29,30,31,32,1
    };

    private static readonly int[] P = {
        16,7,20,21,29,12,28,17, 1,15,23,26,5,18,31,10, 2,8,24,14,32,27,3,9, 19,13,30,6,22,11,4,25
    };

    private static readonly int[] Pc1 = {
        57,49,41,33,25,17,9, 1,58,50,42,34,26,18, 10,2,59,51,43,35,27, 19,11,3,60,52,44,36,
        63,55,47,39,31,23,15, 7,62,54,46,38,30,22, 14,6,61,53,45,37,29, 21,13,5,28,20,12,4
    };

    private static readonly int[] Pc2 = {
        14,17,11,24,1,5, 3,28,15,6,21,10, 23,19,12,4,26,8, 16,7,27,20,13,2,
        41,52,31,37,47,55, 30,40,51,45,33,48, 44,49,39,56,34,53, 46,42,50,36,29,32
    };

    private static readonly int[] Shifts = { 1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1 };

    private static readonly byte[][,] SBoxes =
    {
        new byte[4,16] { {14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7}, {0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8}, {4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0}, {15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13} },
        new byte[4,16] { {15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10}, {3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5}, {0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15}, {13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9} },
        new byte[4,16] { {10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8}, {13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1}, {13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7}, {1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12} },
        new byte[4,16] { {7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15}, {13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9}, {10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4}, {3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14} },
        new byte[4,16] { {2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9}, {14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6}, {4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14}, {11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3} },
        new byte[4,16] { {12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11}, {10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8}, {9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6}, {4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13} },
        new byte[4,16] { {4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1}, {13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6}, {1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2}, {6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12} },
        new byte[4,16] { {13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7}, {1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2}, {7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8}, {2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11} },
    };

    private static ulong Permute(ulong input, int[] table, int inBits)
    {
        ulong outBits = 0;
        foreach (int pos in table)
        {
            outBits <<= 1;
            outBits |= (input >> (inBits - pos)) & 1UL;
        }
        return outBits;
    }

    private static ulong RotateLeft28(ulong v, int n)
    {
        ulong mask = (1UL << 28) - 1;
        v &= mask;
        return ((v << n) | (v >> (28 - n))) & mask;
    }

    private static ulong[] BuildSubKeys(ulong key64)
    {
        ulong cd = Permute(key64, Pc1, 64); // 56 bits: C(28)||D(28)
        ulong c = cd >> 28, d = cd & ((1UL << 28) - 1);
        var subKeys = new ulong[16];
        for (int r = 0; r < 16; r++)
        {
            c = RotateLeft28(c, Shifts[r]);
            d = RotateLeft28(d, Shifts[r]);
            ulong joined = (c << 28) | d;
            subKeys[r] = Permute(joined, Pc2, 56);
        }
        return subKeys;
    }

    private static ulong Feistel(ulong r32, ulong subKey)
    {
        ulong e = Permute(r32, E, 32);        // 48 bits
        ulong x = e ^ subKey;
        ulong out32 = 0;
        for (int i = 0; i < 8; i++)
        {
            int shift = 42 - i * 6;
            int six = (int)((x >> shift) & 0x3F);
            int row = ((six & 0x20) >> 4) | (six & 1);
            int col = (six >> 1) & 0x0F;
            out32 = (out32 << 4) | SBoxes[i][row, col];
        }
        return Permute(out32, P, 32);
    }

    /// <summary>单块加密：64-bit 输入 → 64-bit 输出（大端字节序换算）。</summary>
    public static ulong EncryptBlock(ulong block, ulong[] subKeys)
    {
        ulong ip = Permute(block, Ip, 64);
        ulong l = ip >> 32, r = ip & 0xFFFFFFFFUL;
        for (int i = 0; i < 16; i++)
        {
            ulong next = l ^ Feistel(r, subKeys[i]);
            l = r; r = next;
        }
        ulong pre = (r << 32) | l;      // 交换 L,R 后组合
        return Permute(pre, Fp, 64);
    }

    /// <summary>DES-CBC + PKCS7 加密。key/iv 各 8 字节。</summary>
    public static byte[] EncryptCbc(byte[] plain, byte[] key, byte[] iv)
    {
        if (key.Length != 8 || iv.Length != 8)
            throw new ArgumentException("DES key/iv 必须为 8 字节");
        var subKeys = BuildSubKeys(ToU64(key));
        int padLen = 8 - plain.Length % 8;
        byte[] padded = new byte[plain.Length + padLen];
        Array.Copy(plain, padded, plain.Length);
        for (int i = plain.Length; i < padded.Length; i++) padded[i] = (byte)padLen;

        var result = new byte[padded.Length];
        ulong prev = ToU64(iv);
        for (int off = 0; off < padded.Length; off += 8)
        {
            ulong block = ToU64(padded.AsSpan(off, 8)) ^ prev;
            ulong enc = EncryptBlock(block, subKeys);
            prev = enc;
            FromU64(enc, result.AsSpan(off, 8));
        }
        return result;
    }

    /// <summary>DES-CBC + PKCS7 解密（用于读取注册表密文链的反向步骤、agent 加密信道）。</summary>
    public static byte[] DecryptCbc(byte[] cipher, byte[] key, byte[] iv)
    {
        if (cipher.Length % 8 != 0) throw new ArgumentException("密文长度必须是 8 的倍数");
        var subKeys = BuildSubKeys(ToU64(key));
        var result = new byte[cipher.Length];
        ulong prev = ToU64(iv);
        for (int off = 0; off < cipher.Length; off += 8)
        {
            ulong enc = ToU64(cipher.AsSpan(off, 8));
            ulong block = DecryptBlock(enc, subKeys) ^ prev;
            prev = enc;
            FromU64(block, result.AsSpan(off, 8));
        }
        int pad = result[^1];
        if (pad is < 1 or > 8) throw new InvalidDataException("PKCS7 填充长度非法");
        for (int i = result.Length - pad; i < result.Length; i++)
            if (result[i] != pad) throw new InvalidDataException("PKCS7 填充字节非法");
        return result[..^pad];
    }

    private static ulong DecryptBlock(ulong block, ulong[] subKeys)
    {
        ulong ip = Permute(block, Ip, 64);
        ulong l = ip >> 32, r = ip & 0xFFFFFFFFUL;
        for (int i = 15; i >= 0; i--)
        {
            ulong next = l ^ Feistel(r, subKeys[i]);
            l = r; r = next;
        }
        ulong pre = (r << 32) | l;
        return Permute(pre, Fp, 64);
    }

    private static ulong ToU64(ReadOnlySpan<byte> b)
    {
        ulong v = 0;
        foreach (byte t in b) v = (v << 8) | t;
        return v;
    }

    private static void FromU64(ulong v, Span<byte> b)
    {
        for (int i = 7; i >= 0; i--) { b[i] = (byte)(v & 0xFF); v >>= 8; }
    }
}
