using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;

namespace JiYuKiller.App;

/// <summary>解码结果：BGRA32 像素（自上而下）。</summary>
public sealed class H264DecodedFrame
{
    public int Width;
    public int Height;
    public byte[] Bgra = Array.Empty<byte>();
}

/// <summary>
/// 基于 Windows 自带 Media Foundation「Microsoft H.264 Video Decoder MFT」的同步解码器。
/// 输入：Annex-B 访问单元（HHRF 记录载荷：SEI/SPS/PPS、IDR、P 帧）；输出：BGRA 位图字节。
/// 不依赖外部 ffmpeg，Win10/11 桌面版自带解码器即可工作。
/// </summary>
public sealed unsafe class H264MftDecoder : IDisposable
{
    private const uint MFVersion = 0x00020070;
    private static readonly Guid MftCategoryVideoDecoder = new("d6c02d4b-6833-45b4-971a-05a4b04bab91");
    private const uint MftEnumFlagSyncMft = 0x1;
    private const int MfETransformNeedMoreInput = unchecked((int)0xC00D6D72);
    private const int MfETransformStreamChange = unchecked((int)0xC00D6D61);

    private static readonly Guid IID_IMFTransform = new("bf94c121-5b05-4e6f-8000-ba598961414d");   // mftransform.h
    private static readonly Guid MFMediaType_Video = new("73646976-0000-0010-8000-00AA00389B71");
    private static readonly Guid MFVideoFormat_H264 = new("34363248-0000-0010-8000-00AA00389B71");
    private static readonly Guid MFVideoFormat_NV12 = new("3231564E-0000-0010-8000-00AA00389B71");
    private static readonly Guid MF_MT_MAJOR_TYPE = new("48eba18e-f8c9-4687-bf11-0a74c9f96a8f");
    private static readonly Guid MF_MT_SUBTYPE = new("f7e34c9a-42e8-4714-b74b-cb29d72c35e5");
    private static readonly Guid MF_MT_FRAME_SIZE = new("1652c33d-d6b2-4012-b834-72030849a37d");

    [StructLayout(LayoutKind.Sequential)] private struct MftRegisterTypeInfo { public Guid major; public Guid sub; }
    [StructLayout(LayoutKind.Sequential)] private struct MftOutputStreamInfo { public uint flags; public uint cbSize; public uint cbAlignment; }
    [StructLayout(LayoutKind.Sequential)] private struct MftOutputDataBuffer { public uint dwStreamID; public IntPtr pSample; public uint dwStatus; public IntPtr pEvents; }

    [DllImport("mfplat.dll", ExactSpelling = true)] private static extern int MFStartup(uint version, uint flags);
    [DllImport("mfplat.dll", ExactSpelling = true)] private static extern int MFShutdown();
    [DllImport("mfplat.dll", ExactSpelling = true)] private static extern int MFCreateMediaType(out IntPtr ppMFType);
    [DllImport("mfplat.dll", ExactSpelling = true)] private static extern int MFCreateSample(out IntPtr ppIMFSample);
    [DllImport("mfplat.dll", ExactSpelling = true)] private static extern int MFCreateMemoryBuffer(uint cbMaxLength, out IntPtr ppBuffer);
    [DllImport("mfplat.dll", ExactSpelling = true)] private static extern int MFTEnumEx(Guid guidCategory, uint flags, MftRegisterTypeInfo* pInputType, MftRegisterTypeInfo* pOutputType, out IntPtr pppMFTActivate, out uint pcMFTActivate);
    [DllImport("ole32.dll", ExactSpelling = true)] private static extern void CoTaskMemFree(IntPtr pv);

    private IntPtr _transform;
    private bool _mfStarted;
    private bool _disposed;
    private int _width, _height;
    private int _outBufSize;
    private long _ts;
    private int _inFailures, _outFailures, _streamChanges;

    public int Width => _width;
    public int Height => _height;
    public string LastError { get; private set; } = "";
    public string DecoderInfo { get; private set; } = "";
    public string NegotiationLog { get; private set; } = "";
    public string Diag { get; private set; } = "";
    public int StreamChanges => _streamChanges;

    // ------------------------------------------------------------------ COM vtable helpers
    private static IntPtr* Vt(IntPtr p) => *(IntPtr**)p;
    private static int ComRelease(IntPtr p) => p == IntPtr.Zero ? 0 : (int)((delegate* unmanaged[Stdcall]<IntPtr, uint>)Vt(p)[2])(p);
    private static int AttrSetGuid(IntPtr o, Guid key, Guid val) => ((delegate* unmanaged[Stdcall]<IntPtr, Guid*, Guid*, int>)Vt(o)[24])(o, &key, &val);
    private static int AttrSetU32(IntPtr o, Guid key, uint val) => ((delegate* unmanaged[Stdcall]<IntPtr, Guid*, uint, int>)Vt(o)[21])(o, &key, val);
    private static int AttrSetU64(IntPtr o, Guid key, ulong val) => ((delegate* unmanaged[Stdcall]<IntPtr, Guid*, ulong, int>)Vt(o)[22])(o, &key, val);
    private static int AttrGetU64(IntPtr o, Guid key, out ulong val) { ulong v = 0; int hr = ((delegate* unmanaged[Stdcall]<IntPtr, Guid*, ulong*, int>)Vt(o)[8])(o, &key, &v); val = v; return hr; }
    private static int AttrGetGuid(IntPtr o, Guid key, out Guid val) { Guid v = Guid.Empty; int hr = ((delegate* unmanaged[Stdcall]<IntPtr, Guid*, Guid*, int>)Vt(o)[10])(o, &key, &v); val = v; return hr; }
    private static int SetInputType(IntPtr t, uint id, IntPtr mt, uint flags) => ((delegate* unmanaged[Stdcall]<IntPtr, uint, IntPtr, uint, int>)Vt(t)[15])(t, id, mt, flags);
    private static int SetOutputType(IntPtr t, uint id, IntPtr mt, uint flags) => ((delegate* unmanaged[Stdcall]<IntPtr, uint, IntPtr, uint, int>)Vt(t)[16])(t, id, mt, flags);
    private static int GetOutputAvailableType(IntPtr t, uint id, uint index, out IntPtr mt) { IntPtr p = IntPtr.Zero; int hr = ((delegate* unmanaged[Stdcall]<IntPtr, uint, uint, IntPtr*, int>)Vt(t)[14])(t, id, index, &p); mt = p; return hr; }
    private static int GetOutputCurrentType(IntPtr t, uint id, out IntPtr mt) { IntPtr p = IntPtr.Zero; int hr = ((delegate* unmanaged[Stdcall]<IntPtr, uint, IntPtr*, int>)Vt(t)[18])(t, id, &p); mt = p; return hr; }
    private static int GetOutputStreamInfo(IntPtr t, uint id, out MftOutputStreamInfo info) { MftOutputStreamInfo i = default; int hr = ((delegate* unmanaged[Stdcall]<IntPtr, uint, MftOutputStreamInfo*, int>)Vt(t)[7])(t, id, &i); info = i; return hr; }
    private static int ProcessMessage(IntPtr t, uint msg, nuint param) => ((delegate* unmanaged[Stdcall]<IntPtr, uint, nuint, int>)Vt(t)[23])(t, msg, param);
    private static int ProcessInput(IntPtr t, uint id, IntPtr sample, uint flags) => ((delegate* unmanaged[Stdcall]<IntPtr, uint, IntPtr, uint, int>)Vt(t)[24])(t, id, sample, flags);
    private static int ProcessOutput(IntPtr t, uint flags, uint count, MftOutputDataBuffer* buffers, uint* status) => ((delegate* unmanaged[Stdcall]<IntPtr, uint, uint, MftOutputDataBuffer*, uint*, int>)Vt(t)[25])(t, flags, count, buffers, status);
    private static int BufLock(IntPtr b, out byte* p, out uint max, out uint cur) { byte* pp = null; uint m = 0, c = 0; int hr = ((delegate* unmanaged[Stdcall]<IntPtr, byte**, uint*, uint*, int>)Vt(b)[3])(b, &pp, &m, &c); p = pp; max = m; cur = c; return hr; }
    private static int BufUnlock(IntPtr b) => ((delegate* unmanaged[Stdcall]<IntPtr, int>)Vt(b)[4])(b);
    private static int BufGetLength(IntPtr b, out uint len) { uint l = 0; int hr = ((delegate* unmanaged[Stdcall]<IntPtr, uint*, int>)Vt(b)[5])(b, &l); len = l; return hr; }
    private static int BufSetLength(IntPtr b, uint len) => ((delegate* unmanaged[Stdcall]<IntPtr, uint, int>)Vt(b)[6])(b, len);
    private static int SampleAddBuffer(IntPtr s, IntPtr b) => ((delegate* unmanaged[Stdcall]<IntPtr, IntPtr, int>)Vt(s)[42])(s, b);
    private static int SampleSetTime(IntPtr s, long t) => ((delegate* unmanaged[Stdcall]<IntPtr, long, int>)Vt(s)[36])(s, t);
    private static int SampleConvertToContiguous(IntPtr s, out IntPtr b) { IntPtr p = IntPtr.Zero; int hr = ((delegate* unmanaged[Stdcall]<IntPtr, IntPtr*, int>)Vt(s)[41])(s, &p); b = p; return hr; }

    // ------------------------------------------------------------------ 构造 / 协商
    private int _wantW, _wantH;

    public H264MftDecoder(int wantWidth = 0, int wantHeight = 0)
    {
        _wantW = wantWidth; _wantH = wantHeight;
        int hr = MFStartup(MFVersion, 0);
        if (hr < 0) throw new InvalidOperationException($"MFStartup 失败 hr=0x{hr:X8}");
        _mfStarted = true;
        CreateTransform();
        SetInputTypeH264();
        NegotiateOutputType();
        ProcessMessage(_transform, 0x10000000, 0);   // MFT_MESSAGE_NOTIFY_BEGIN_STREAMING
        ProcessMessage(_transform, 0x10000003, 0);   // MFT_MESSAGE_NOTIFY_START_OF_STREAM
    }

    private void CreateTransform()
    {
        MftRegisterTypeInfo inInfo = new() { major = MFMediaType_Video, sub = MFVideoFormat_H264 };
        int hr = MFTEnumEx(MftCategoryVideoDecoder, MftEnumFlagSyncMft, &inInfo, null, out IntPtr arr, out uint count);
        if (hr < 0 || arr == IntPtr.Zero || count == 0) throw new InvalidOperationException($"未找到 H.264 解码器 MFT（hr=0x{hr:X8}, count={count}）");
        try
        {
            for (uint i = 0; i < count; i++)
            {
                IntPtr act = Marshal.ReadIntPtr(arr, (int)i * IntPtr.Size);
                if (act == IntPtr.Zero) continue;
                Guid iid = IID_IMFTransform;
                IntPtr tr = IntPtr.Zero;
                hr = ((delegate* unmanaged[Stdcall]<IntPtr, Guid*, IntPtr*, int>)Vt(act)[33])(act, &iid, &tr);
                if (hr >= 0 && tr != IntPtr.Zero)
                {
                    _transform = tr; DecoderInfo = $"MFT#{i}/{count}";
                    try
                    {
                        Guid nameKey = new("314FFBAE-5B41-4C95-9C19-4E7D586FACE3");
                        IntPtr pw = IntPtr.Zero; uint cch = 0;
                        int hrN = ((delegate* unmanaged[Stdcall]<IntPtr, Guid*, IntPtr*, uint*, int>)Vt(act)[13])(act, &nameKey, &pw, &cch);
                        if (hrN >= 0 && pw != IntPtr.Zero) { DecoderInfo += " " + Marshal.PtrToStringUni(pw); CoTaskMemFree(pw); }
                    }
                    catch { }
                    try
                    {
                        IntPtr attrs = IntPtr.Zero;
                        int hrA = ((delegate* unmanaged[Stdcall]<IntPtr, IntPtr*, int>)Vt(tr)[8])(tr, &attrs);
                        if (hrA >= 0 && attrs != IntPtr.Zero)
                        {
                            Guid kAsync = new("f81a699a-649a-497d-8c73-29f8fed6ad7a");
                            Guid kD3d = new("eaa35c29-775e-488e-9b61-b3283e49583b");
                            uint vAsync = 0, vD3d = 0;
                            ((delegate* unmanaged[Stdcall]<IntPtr, Guid*, uint*, int>)Vt(attrs)[7])(attrs, &kAsync, &vAsync);
                            ((delegate* unmanaged[Stdcall]<IntPtr, Guid*, uint*, int>)Vt(attrs)[7])(attrs, &kD3d, &vD3d);
                            DecoderInfo += $" async={vAsync} d3d={vD3d}";
                            ComRelease(attrs);
                        }
                    }
                    catch { }
                    break;
                }
                LastError = $"ActivateObject MFT#{i} hr=0x{hr:X8}";
            }
        }
        finally
        {
            for (uint i = 0; i < count; i++) { IntPtr act = Marshal.ReadIntPtr(arr, (int)i * IntPtr.Size); if (act != IntPtr.Zero) ComRelease(act); }
            CoTaskMemFree(arr);
        }
        if (_transform == IntPtr.Zero) throw new InvalidOperationException($"H.264 解码器 MFT 激活失败（count={count}, {LastError}）");
    }

    private void SetInputTypeH264()
    {
        IntPtr mt;
        if (MFCreateMediaType(out mt) < 0) throw new InvalidOperationException("MFCreateMediaType 失败");
        try
        {
            AttrSetGuid(mt, MF_MT_MAJOR_TYPE, MFMediaType_Video);
            AttrSetGuid(mt, MF_MT_SUBTYPE, MFVideoFormat_H264);
            int hr = SetInputType(_transform, 0, mt, 0);
            if (hr < 0) throw new InvalidOperationException($"SetInputType(H264) 失败 hr=0x{hr:X8}");
        }
        finally { ComRelease(mt); }
    }

    private void NegotiateOutputType()
    {
        var log = new System.Text.StringBuilder();
        IntPtr mt = IntPtr.Zero;
        if (MFCreateMediaType(out mt) >= 0)
        {
            AttrSetGuid(mt, MF_MT_MAJOR_TYPE, MFMediaType_Video);
            AttrSetGuid(mt, MF_MT_SUBTYPE, MFVideoFormat_NV12);
            int hr = SetOutputType(_transform, 0, mt, 0);
            ComRelease(mt);
            log.Append($"直接NV12 hr=0x{hr:X8}; ");
            if (hr >= 0) { NegotiationLog = log.ToString(); LastError = ""; RefreshOutputInfo(); return; }
            LastError = $"SetOutputType(NV12) hr=0x{hr:X8}";
        }
        for (uint i = 0; i < 32; i++)
        {
            int hr = GetOutputAvailableType(_transform, 0, i, out IntPtr avail);
            if (hr < 0) { log.Append($"avail[{i}] end hr=0x{hr:X8}; "); break; }
            AttrGetGuid(avail, MF_MT_SUBTYPE, out Guid sub);
            AttrGetU64(avail, MF_MT_FRAME_SIZE, out ulong fs);
            log.Append($"avail[{i}] sub={sub} fs={(fs >> 32)}x{(fs & 0xFFFFFFFF)}; ");
            if (sub == MFVideoFormat_NV12)
            {
                if (_wantW > 0 && _wantH > 0)
                {
                    int hrF = AttrSetU64(avail, MF_MT_FRAME_SIZE, ((ulong)(uint)_wantW << 32) | (uint)_wantH);
                    log.Append($"改分辨率→{_wantW}x{_wantH} hr=0x{hrF:X8}; ");
                }
                int hr2 = SetOutputType(_transform, 0, avail, 0);
                log.Append($"set hr=0x{hr2:X8}; ");
                ComRelease(avail);
                if (hr2 >= 0) { NegotiationLog = log.ToString(); LastError = ""; RefreshOutputInfo(); return; }
                LastError = $"SetOutputType(avail NV12) hr=0x{hr2:X8}";
            }
            else ComRelease(avail);
        }
        NegotiationLog = log.ToString();
    }

    private void RefreshOutputInfo()
    {
        if (GetOutputStreamInfo(_transform, 0, out var info) >= 0) _outBufSize = (int)info.cbSize;
        if (GetOutputCurrentType(_transform, 0, out IntPtr cur) >= 0)
        {
            if (AttrGetU64(cur, MF_MT_FRAME_SIZE, out ulong fs) >= 0)
            {
                _width = (int)(fs >> 32);
                _height = (int)(fs & 0xFFFFFFFF);
            }
            ComRelease(cur);
        }
    }

    // ------------------------------------------------------------------ 解码
    /// <summary>送入一条记录（一个完整访问单元），返回本次解出的帧（通常 0 或 1 帧）。</summary>
    public List<H264DecodedFrame> Feed(byte[] annexB)
    {
        var frames = new List<H264DecodedFrame>();
        if (_disposed || _transform == IntPtr.Zero || annexB.Length == 0) return frames;
        LastError = "";
        Drain(frames);                       // 清空上一次可能残留的输出
        _ts += 333333;                       // 30fps 名义时间戳
        if (MFCreateSample(out IntPtr sample) < 0) return frames;
        try
        {
            if (MFCreateMemoryBuffer((uint)annexB.Length, out IntPtr buf) < 0) return frames;
            try
            {
                if (BufLock(buf, out byte* p, out uint max, out uint cur) >= 0)
                {
                    Marshal.Copy(annexB, 0, (IntPtr)p, annexB.Length);
                    BufUnlock(buf);
                    BufSetLength(buf, (uint)annexB.Length);
                    if (BufLock(buf, out byte* q, out uint mm2, out uint cc2) >= 0)
                    {
                        Diag += $"verify[{q[0]:X2}{q[1]:X2}{q[2]:X2}{q[3]:X2} cur={cc2} max={mm2}] ";
                        BufUnlock(buf);
                    }
                }
                SampleAddBuffer(sample, buf);
            }
            finally { ComRelease(buf); }
            SampleSetTime(sample, _ts);
            { ulong tl = 0; int hrT = ((delegate* unmanaged[Stdcall]<IntPtr, ulong*, int>)Vt(sample)[45])(sample, &tl); Diag += $"sampleLen={tl}(hr=0x{hrT:X8}) "; }
            int hr = ProcessInput(_transform, 0, sample, 0);
            Diag += $"in(len={annexB.Length})=0x{hr:X8} ";
            if (hr >= 0)
            {
                uint st = 0;
                int hrS = ((delegate* unmanaged[Stdcall]<IntPtr, uint, uint*, int>)Vt(_transform)[19])(_transform, 0, &st);
                Diag += $"[acceptData hr=0x{hrS:X8} st={st}] ";
            }
            if (hr < 0)
            {
                _inFailures++;
                LastError = $"ProcessInput hr=0x{hr:X8}（第 {_inFailures} 次）";
            }
        }
        finally { ComRelease(sample); }
        Drain(frames);
        return frames;
    }

    private void Drain(List<H264DecodedFrame> frames)
    {
        for (int guard = 0; guard < 64; guard++)
        {
            if (_disposed || _transform == IntPtr.Zero) return;
            int size = _outBufSize > 0 ? _outBufSize : (_width > 0 ? _width * _height * 3 / 2 + 8192 : 8 * 1024 * 1024);
            if (size < 1024 * 1024) size += 65536;
            if (MFCreateSample(out IntPtr outSample) < 0) return;
            if (MFCreateMemoryBuffer((uint)size, out IntPtr outBuf) < 0) { ComRelease(outSample); return; }
            SampleAddBuffer(outSample, outBuf);
            ComRelease(outBuf);
            MftOutputDataBuffer odb = new() { dwStreamID = 0, pSample = outSample, dwStatus = 0, pEvents = IntPtr.Zero };
            uint status = 0;
            int hr = ProcessOutput(_transform, 0, 1, &odb, &status);
            Diag += $"out=0x{hr:X8},status={status} ";
            if (hr == 0)
            {
                IntPtr got = odb.pSample != IntPtr.Zero ? odb.pSample : outSample;
                try
                {
                    var fr = ReadFrame(got);
                    if (fr != null) frames.Add(fr);
                }
                finally
                {
                    if (odb.pEvents != IntPtr.Zero) ComRelease(odb.pEvents);
                    if (got == outSample) ComRelease(outSample);
                    else ComRelease(got);   // 解码器自供样本时原 outSample 由解码器释放
                }
                continue;
            }
            ComRelease(outSample);
            if (odb.pEvents != IntPtr.Zero) ComRelease(odb.pEvents);
            if (hr == MfETransformNeedMoreInput) return;
            if (hr == MfETransformStreamChange)
            {
                _streamChanges++;
                SetOutputType(_transform, 0, IntPtr.Zero, 0);
                NegotiateOutputType();
                continue;
            }
            _outFailures++;
            LastError = $"ProcessOutput hr=0x{hr:X8}（第 {_outFailures} 次）";
            return;
        }
    }

    /// <summary>发送 MFT_MESSAGE_COMMAND_DRAIN 并把解码器内部缓冲的帧全部取出（之后需 Flush 才能继续送数据）。</summary>
    public List<H264DecodedFrame> DrainEnd()
    {
        var frames = new List<H264DecodedFrame>();
        if (_disposed || _transform == IntPtr.Zero) return frames;
        int hr = ProcessMessage(_transform, 1, 0);
        Diag += $"drainMsg=0x{hr:X8} ";
        Drain(frames);
        return frames;
    }

    /// <summary>清空解码器状态（MFT_MESSAGE_COMMAND_FLUSH），保留媒体类型。</summary>
    public void Flush()
    {
        if (_disposed || _transform == IntPtr.Zero) return;
        ProcessMessage(_transform, 0, 0);
        ProcessMessage(_transform, 0x10000000, 0);
        ProcessMessage(_transform, 0x10000003, 0);
    }

    public void PostMessage(uint msg) { if (!_disposed && _transform != IntPtr.Zero) ProcessMessage(_transform, msg, 0); }

    private H264DecodedFrame? ReadFrame(IntPtr sample)
    {
        if (SampleConvertToContiguous(sample, out IntPtr buf) < 0 || buf == IntPtr.Zero) { LastError = "ConvertToContiguousBuffer 失败"; return null; }
        try
        {
            if (BufGetLength(buf, out uint len) < 0) { LastError = "GetCurrentLength 失败"; return null; }
            int w = _width, h = _height;
            if (w <= 0 || h <= 0 || len < (uint)(w * h * 3 / 2)) { LastError = $"输出样本 len={len} 小于期望 {w}x{h} 的 NV12 大小"; return null; }
            if (BufLock(buf, out byte* p, out uint max, out uint cur) < 0) { LastError = "Lock 失败"; return null; }
            try
            {
                byte[] nv12 = new byte[w * h * 3 / 2];
                Marshal.Copy((IntPtr)p, nv12, 0, nv12.Length);
                return new H264DecodedFrame { Width = w, Height = h, Bgra = Nv12ToBgra(nv12, w, h, w) };
            }
            finally { BufUnlock(buf); }
        }
        finally { ComRelease(buf); }
    }

    /// <summary>NV12 (BT.601 limited range) → BGRA32。</summary>
    public static byte[] Nv12ToBgra(byte[] nv12, int w, int h, int stride)
    {
        byte[] bgra = new byte[w * h * 4];
        int uvBase = stride * h;
        int uvStride = stride;
        fixed (byte* yp = nv12, op = bgra)
        {
            for (int y = 0; y < h; y++)
            {
                byte* yr = yp + y * stride;
                byte* uvr = yp + uvBase + (y >> 1) * uvStride;
                byte* orow = op + y * w * 4;
                for (int x = 0; x < w; x++)
                {
                    int Y = 298 * (yr[x] - 16);
                    int U = uvr[(x >> 1) << 1] - 128;
                    int V = uvr[((x >> 1) << 1) + 1] - 128;
                    int r = (Y + 409 * V + 128) >> 8;
                    int g = (Y - 100 * U - 208 * V + 128) >> 8;
                    int b = (Y + 516 * U + 128) >> 8;
                    if (r < 0) r = 0; else if (r > 255) r = 255;
                    if (g < 0) g = 0; else if (g > 255) g = 255;
                    if (b < 0) b = 0; else if (b > 255) b = 255;
                    orow[x * 4] = (byte)b;
                    orow[x * 4 + 1] = (byte)g;
                    orow[x * 4 + 2] = (byte)r;
                    orow[x * 4 + 3] = 255;
                }
            }
        }
        return bgra;
    }

    public static Bitmap ToBitmap(H264DecodedFrame f)
    {
        var bmp = new Bitmap(f.Width, f.Height, PixelFormat.Format32bppRgb);
        var data = bmp.LockBits(new Rectangle(0, 0, f.Width, f.Height), ImageLockMode.WriteOnly, PixelFormat.Format32bppRgb);
        try
        {
            int rowBytes = f.Width * 4;
            for (int y = 0; y < f.Height; y++)
                Marshal.Copy(f.Bgra, y * rowBytes, IntPtr.Add(data.Scan0, y * data.Stride), rowBytes);
        }
        finally { bmp.UnlockBits(data); }
        return bmp;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        if (_transform != IntPtr.Zero) { ComRelease(_transform); _transform = IntPtr.Zero; }
        if (_mfStarted) { try { MFShutdown(); } catch { } _mfStarted = false; }
    }
}
