// PE, .NET metadata and version-resource parser. Every file is hostile input: all offsets are bounds-checked,
// all loops are capped, and a broken directory is noted in Problems while the rest is still read.
namespace PcCheck
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.Text;

    /// <summary>Random access to a file or a buffer. Read returns the number of bytes copied, 0 past the end.</summary>
    public abstract class ByteSource
    {
        public abstract long Length { get; }
        public abstract int Read(long offset, byte[] buffer, int index, int count);
    }

    public sealed class ArraySource : ByteSource
    {
        private readonly byte[] _data;
        public ArraySource(byte[] data) { _data = data ?? new byte[0]; }
        public override long Length { get { return _data.Length; } }
        public override int Read(long offset, byte[] buffer, int index, int count)
        {
            if (offset < 0 || offset >= _data.Length || count <= 0) return 0;
            int n = (int)Math.Min(count, _data.Length - offset);
            Buffer.BlockCopy(_data, (int)offset, buffer, index, n);
            return n;
        }
    }

    public sealed class PeFormatException : Exception
    {
        public PeFormatException(string message) : base(message) { }
    }

    /// <summary>Small block cache over a ByteSource. Reusable, so a worker does not allocate per file.</summary>
    public sealed class ByteWindow
    {
        private const int BlockSize = 16384, Blocks = 8;
        private readonly byte[][] _block = new byte[Blocks][];
        private readonly long[] _start = new long[Blocks];
        private readonly int[] _len = new int[Blocks];
        private readonly long[] _used = new long[Blocks];
        private long _clock;
        private ByteSource _source;

        public long Length { get; private set; }

        public void Attach(ByteSource source)
        {
            _source = source;
            Length = source.Length;
            for (int i = 0; i < Blocks; i++) { _start[i] = -1; _len[i] = 0; _used[i] = 0; }
        }

        private int Locate(long offset)
        {
            long start = offset - offset % BlockSize;
            int oldest = 0;
            for (int i = 0; i < Blocks; i++)
            {
                if (_start[i] == start) { _used[i] = ++_clock; return i; }
                if (_used[i] < _used[oldest]) oldest = i;
            }
            if (_block[oldest] == null) _block[oldest] = new byte[BlockSize];
            _start[oldest] = -1;
            int got = 0;
            while (got < BlockSize)
            {
                int n = _source.Read(start + got, _block[oldest], got, BlockSize - got);
                if (n <= 0) break;
                got += n;
            }
            _start[oldest] = start; _len[oldest] = got; _used[oldest] = ++_clock;
            return oldest;
        }

        public byte U8(long offset)
        {
            if (offset < 0 || offset >= Length) throw new PeFormatException("offset outside the file");
            int b = Locate(offset), i = (int)(offset % BlockSize);
            if (i >= _len[b]) throw new PeFormatException("file could not be read to its full length");
            return _block[b][i];
        }

        public ushort U16(long offset) { return (ushort)(U8(offset) | U8(offset + 1) << 8); }
        public uint U32(long offset) { return (uint)(U16(offset) | U16(offset + 2) << 16); }
        public ulong U64(long offset) { return U32(offset) | (ulong)U32(offset + 4) << 32; }

        /// <summary>Copies up to count bytes. The result is shorter when the file ends first.</summary>
        public byte[] Bytes(long offset, int count)
        {
            if (offset < 0 || count <= 0 || offset >= Length) return new byte[0];
            byte[] result = new byte[(int)Math.Min(count, Length - offset)];
            int done = 0;
            while (done < result.Length)
            {
                int b = Locate(offset + done), i = (int)((offset + done) % BlockSize), n = Math.Min(_len[b] - i, result.Length - done);
                if (n <= 0) { Array.Resize(ref result, done); break; }
                Buffer.BlockCopy(_block[b], i, result, done, n);
                done += n;
            }
            return result;
        }

        /// <summary>NUL-terminated ASCII. Returns null when it is longer than max or holds non-printable bytes.</summary>
        public string Ascii(long offset, int max)
        {
            StringBuilder sb = new StringBuilder(32);
            for (int i = 0; i < max; i++)
            {
                byte c = U8(offset + i);
                if (c == 0) return sb.ToString();
                if (c < 0x20 || c > 0x7E) return null;
                sb.Append((char)c);
            }
            return null;
        }
    }

    public sealed class PeSection
    {
        public string Name;
        public uint VirtualSize, VirtualAddress, RawSize, RawPointer, Characteristics;
        public double Entropy = -1;    // bits per byte, sampled; -1 when the section has no usable data
        public bool Executable { get { return (Characteristics & 0x20000000) != 0; } }
        public bool Writable { get { return (Characteristics & 0x80000000) != 0; } }
    }

    public sealed class PeInfo
    {
        private const int MaxDlls = 1024, MaxFunctions = 20000, MaxHeap = 4 * 1024 * 1024, MaxVersion = 65536, MaxRawData = 64;

        public bool IsMz;
        public bool IsPe;
        public ushort Machine;
        public bool Is64;
        public bool IsDll;
        public ushort Subsystem;
        public uint TimeDateStamp;
        public bool Reproducible;      // the timestamp is a content hash, not a date
        public ulong ImageBase;
        public uint EntryPoint;
        public PeSection EntrySection;
        public List<PeSection> Sections = new List<PeSection>();
        public List<string> ImportDlls = new List<string>();
        public HashSet<string> Imports = new HashSet<string>(StringComparer.Ordinal);
        public HashSet<string> ManagedNames = new HashSet<string>(StringComparer.Ordinal); // only names asked for by the caller
        public int ExportCount;
        public string ExportName;
        public int TlsCallbacks;
        public long OverlayOffset;
        public long OverlaySize;       // data after the last section, without the certificate table
        public double OverlayEntropy = -1;
        public bool IsNet;
        public bool HasCertificate;
        public Dictionary<string, string> Version = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, string> RawData = new Dictionary<string, string>(StringComparer.Ordinal);   // RCDATA resources: name or #id -> first 64 bytes as text
        public List<string> Problems = new List<string>();

        private uint _headerSize;
        private uint[] _dirRva, _dirSize;
        private ByteWindow _w;

        public static PeInfo Parse(byte[] file) { return Parse(file, null); }

        public static PeInfo Parse(byte[] file, HashSet<string> managedNames)
        {
            ByteWindow w = new ByteWindow();
            w.Attach(new ArraySource(file));
            return Parse(w, managedNames);
        }

        /// <summary>Never throws for malformed content. I/O errors from the source do propagate.</summary>
        public static PeInfo Parse(ByteWindow window, HashSet<string> managedNames)
        {
            PeInfo p = new PeInfo();
            p._w = window;
            try { if (!p.ReadHeaders()) return p; }
            catch (PeFormatException ex) { p.Problems.Add("headers: " + ex.Message); return p; }
            p.Step("overlay", p.ReadOverlay);
            p.Step("imports", p.ReadImports);
            p.Step("delay imports", p.ReadDelayImports);
            p.Step("exports", p.ReadExports);
            p.Step("TLS", p.ReadTls);
            p.Step("debug directory", p.ReadDebug);
            p.Step("version resource", p.ReadVersion);
            p.Step("resources", p.ReadRawData);
            p.Step(".NET metadata", delegate { p.ReadNet(managedNames); });
            p.Step("entropy", p.ReadEntropy);
            p._w = null;
            return p;
        }

        private void Step(string name, Action action)
        {
            try { action(); }
            catch (PeFormatException ex) { Problems.Add(name + ": " + ex.Message); }
        }

        private bool ReadHeaders()
        {
            if (_w.Length < 64 || _w.U16(0) != 0x5A4D) return false;
            IsMz = true;
            long nt = _w.U32(0x3C);
            if (nt + 24 > _w.Length || _w.U32(nt) != 0x00004550) return false;
            IsPe = true;
            Machine = _w.U16(nt + 4);
            int count = _w.U16(nt + 6);
            TimeDateStamp = _w.U32(nt + 8);
            int optSize = _w.U16(nt + 20);
            IsDll = (_w.U16(nt + 22) & 0x2000) != 0;
            long opt = nt + 24;
            ushort magic = _w.U16(opt);
            if (magic != 0x10B && magic != 0x20B) throw new PeFormatException("unknown optional header");
            Is64 = magic == 0x20B;
            EntryPoint = _w.U32(opt + 16);
            ImageBase = Is64 ? _w.U64(opt + 24) : _w.U32(opt + 28);
            _headerSize = _w.U32(opt + 60);
            Subsystem = _w.U16(opt + 68);
            uint dirs = Math.Min(16, _w.U32(opt + (Is64 ? 108 : 92)));
            long dir = opt + (Is64 ? 112 : 96);
            _dirRva = new uint[16]; _dirSize = new uint[16];
            for (int i = 0; i < dirs && dir + i * 8 + 8 <= opt + optSize; i++) { _dirRva[i] = _w.U32(dir + i * 8); _dirSize[i] = _w.U32(dir + i * 8 + 4); }

            long table = opt + optSize;
            for (int i = 0; i < Math.Min(count, 96); i++)          // the Windows loader accepts at most 96
            {
                long s = table + i * 40;
                PeSection sec = new PeSection();
                StringBuilder name = new StringBuilder(8);
                for (int k = 0; k < 8; k++) { byte c = _w.U8(s + k); if (c == 0) break; name.Append(c >= 0x20 && c < 0x7F ? (char)c : '?'); }
                sec.Name = name.ToString();
                sec.VirtualSize = _w.U32(s + 8);
                sec.VirtualAddress = _w.U32(s + 12);
                sec.RawSize = _w.U32(s + 16);
                sec.RawPointer = _w.U32(s + 20);
                sec.Characteristics = _w.U32(s + 36);
                Sections.Add(sec);
                uint span = Math.Max(sec.VirtualSize, sec.RawSize);
                if (EntryPoint != 0 && EntryPoint >= sec.VirtualAddress && EntryPoint - sec.VirtualAddress < span) EntrySection = sec;
            }
            return true;
        }

        /// <summary>File offset for an RVA, or -1 when it has no data in the file.</summary>
        public long OffsetOf(uint rva)
        {
            foreach (PeSection s in Sections)
            {
                if (rva < s.VirtualAddress) continue;
                uint delta = rva - s.VirtualAddress;
                // The loader rounds the raw pointer down to a 512-byte boundary.
                if (delta < s.RawSize) return (long)(s.RawPointer & ~0x1FFu) + delta;
            }
            return rva < _headerSize ? (long)rva : -1;
        }

        private long Need(uint rva)
        {
            long o = OffsetOf(rva);
            if (o < 0) throw new PeFormatException("address is outside every section");
            return o;
        }

        private uint VaToRva(ulong va)
        {
            if (va < ImageBase || va - ImageBase > uint.MaxValue) throw new PeFormatException("address is outside the image");
            return (uint)(va - ImageBase);
        }

        private void ReadOverlay()
        {
            long end = _headerSize;
            foreach (PeSection s in Sections)
                if (s.RawSize != 0) end = Math.Max(end, (long)(s.RawPointer & ~0x1FFu) + s.RawSize);
            long limit = _w.Length;
            long cert = _dirRva[4], certSize = _dirSize[4];        // this directory holds a file offset, not an RVA
            if (cert != 0 && certSize >= 8 && cert + certSize <= _w.Length)
            {
                HasCertificate = true;
                if (cert >= end) limit = cert;
            }
            if (limit > end) { OverlayOffset = end; OverlaySize = limit - end; }
        }

        private void AddDll(string name)
        {
            if (string.IsNullOrEmpty(name)) return;
            name = name.ToLowerInvariant();
            if (!ImportDlls.Contains(name)) ImportDlls.Add(name);
        }

        private void ReadThunks(uint rva)
        {
            int size = Is64 ? 8 : 4;
            for (uint i = 0; Imports.Count < MaxFunctions && i < MaxFunctions; i++)
            {
                long at = Need(rva + i * (uint)size);
                ulong v = Is64 ? _w.U64(at) : _w.U32(at);
                if (v == 0) return;
                if ((v & (Is64 ? 0x8000000000000000UL : 0x80000000UL)) != 0) continue;   // import by ordinal
                string fn = _w.Ascii(Need((uint)(v & 0x7FFFFFFF)) + 2, 512);
                if (!string.IsNullOrEmpty(fn)) Imports.Add(fn);
            }
        }

        private void ReadImports()
        {
            if (_dirRva[1] == 0) return;
            for (uint i = 0; i < MaxDlls; i++)
            {
                long d = Need(_dirRva[1] + i * 20);
                uint lookup = _w.U32(d), name = _w.U32(d + 12), iat = _w.U32(d + 16);
                if (name == 0 || iat == 0) return;
                AddDll(_w.Ascii(Need(name), 260));
                ReadThunks(lookup != 0 ? lookup : iat);
            }
        }

        private void ReadDelayImports()
        {
            if (_dirRva[13] == 0) return;
            for (uint i = 0; i < MaxDlls; i++)
            {
                long d = Need(_dirRva[13] + i * 32);
                uint attributes = _w.U32(d), name = _w.U32(d + 4), table = _w.U32(d + 16);
                if (name == 0) return;
                if ((attributes & 1) == 0) { name = VaToRva(name); if (table != 0) table = VaToRva(table); }  // pre-VC7 files store addresses
                AddDll(_w.Ascii(Need(name), 260));
                if (table != 0) ReadThunks(table);
            }
        }

        private void ReadExports()
        {
            if (_dirRva[0] == 0) return;
            long d = Need(_dirRva[0]);
            ExportCount = (int)Math.Min(65536, _w.U32(d + 20));
            uint name = _w.U32(d + 12);
            if (name != 0) ExportName = _w.Ascii(Need(name), 260);
        }

        private void ReadTls()
        {
            if (_dirRva[9] == 0) return;
            long d = Need(_dirRva[9]);
            ulong va = Is64 ? _w.U64(d + 24) : _w.U32(d + 12);
            if (va == 0) return;
            uint rva = VaToRva(va);
            for (uint i = 0; i < 64; i++)
            {
                long at = OffsetOf(rva + i * (Is64 ? 8u : 4u));
                if (at < 0 || (Is64 ? _w.U64(at) : _w.U32(at)) == 0) return;    // the array may sit in zero-filled memory
                TlsCallbacks++;
            }
        }

        private void ReadDebug()
        {
            if (_dirRva[6] == 0) return;
            uint n = Math.Min(32, _dirSize[6] / 28);
            long d = Need(_dirRva[6]);
            for (uint i = 0; i < n; i++) if (_w.U32(d + i * 28 + 12) == 16) Reproducible = true;    // IMAGE_DEBUG_TYPE_REPRO
        }

        private uint ResourceChild(long root, uint dir, int wantedId)
        {
            long d = root + dir;
            int n = Math.Min(4096, _w.U16(d + 12) + _w.U16(d + 14));
            for (int i = 0; i < n; i++)
            {
                uint id = _w.U32(d + 16 + i * 8), to = _w.U32(d + 20 + i * 8);
                if (wantedId < 0 || id == (uint)wantedId) return to;
            }
            return 0;
        }

        private void ReadVersion()
        {
            if (_dirRva[2] == 0) return;
            long root = Need(_dirRva[2]);
            uint node = ResourceChild(root, 0, 16);                                 // RT_VERSION, then first name, then first language
            for (int level = 0; level < 2 && (node & 0x80000000) != 0; level++) node = ResourceChild(root, node & 0x7FFFFFFF, -1);
            if (node == 0 || (node & 0x80000000) != 0) return;
            uint rva = _w.U32(root + node), size = _w.U32(root + node + 4);
            Version = ParseVersion(_w.Bytes(Need(rva), (int)Math.Min(size, MaxVersion)));
        }

        /// <summary>Script runtimes keep the compiled script in an RCDATA resource; its name and first bytes tell which one.</summary>
        private void ReadRawData()
        {
            if (_dirRva[2] == 0) return;
            long root = Need(_dirRva[2]);
            uint type = ResourceChild(root, 0, 10);
            if ((type & 0x80000000) == 0) return;
            long d = root + (type & 0x7FFFFFFF);
            int n = Math.Min(MaxRawData, _w.U16(d + 12) + _w.U16(d + 14));
            for (int i = 0; i < n; i++)
            {
                uint id = _w.U32(d + 16 + i * 8), node = _w.U32(d + 20 + i * 8);
                string name = "#" + id.ToString(CultureInfo.InvariantCulture);
                if ((id & 0x80000000) != 0)
                {
                    long at = root + (id & 0x7FFFFFFF);
                    name = Clean(Encoding.Unicode.GetString(_w.Bytes(at + 2, Math.Min((int)_w.U16(at), 64) * 2)), 64);
                }
                if ((node & 0x80000000) != 0) node = ResourceChild(root, node & 0x7FFFFFFF, -1);
                if (node == 0 || (node & 0x80000000) != 0) continue;
                long data = OffsetOf(_w.U32(root + node));
                RawData[name] = data < 0 ? "" : Clean(Encoding.ASCII.GetString(_w.Bytes(data, (int)Math.Min(64, _w.U32(root + node + 4)))), 64);
            }
        }

        /// <summary>Reads a VS_VERSIONINFO block. The first language wins; later ones only fill gaps.</summary>
        public static Dictionary<string, string> ParseVersion(byte[] b)
        {
            Dictionary<string, string> result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            int valueAt, end;
            if (b == null || VersionNode(b, 0, b.Length, out valueAt, out end) != "VS_VERSION_INFO") return result;
            int valueLen = b[2] | b[3] << 8;
            int child = valueAt;
            if (valueLen >= 52 && valueAt + 52 <= end && BitConverter.ToUInt32(b, valueAt) == 0xFEEF04BD)
            {
                uint hi = BitConverter.ToUInt32(b, valueAt + 8), lo = BitConverter.ToUInt32(b, valueAt + 12);
                result["#FileVersion"] = string.Format(CultureInfo.InvariantCulture, "{0}.{1}.{2}.{3}", hi >> 16, hi & 0xFFFF, lo >> 16, lo & 0xFFFF);
                child = Align(valueAt + valueLen);
            }
            int guard = 0;
            while (child + 6 <= end && guard++ < 16)
            {
                int v, e;
                string key = VersionNode(b, child, end, out v, out e);
                if (key == null) break;
                if (key == "StringFileInfo") ReadStringTables(b, v, e, result);
                child = Align(e);
            }
            return result;
        }

        private static void ReadStringTables(byte[] b, int at, int end, Dictionary<string, string> result)
        {
            for (int tables = 0; at + 6 <= end && tables < 64; tables++)
            {
                int v, e;
                if (VersionNode(b, at, end, out v, out e) == null) return;
                for (int strings = 0; v + 6 <= e && strings < 256; strings++)
                {
                    int sv, se;
                    string key = VersionNode(b, v, e, out sv, out se);
                    if (key == null) break;
                    // Producers disagree about wValueLength, so read to the NUL or the end of the node.
                    StringBuilder text = new StringBuilder();
                    for (int i = sv; i + 1 < se && text.Length < 512; i += 2)
                    {
                        char c = (char)(b[i] | b[i + 1] << 8);
                        if (c == 0) break;
                        text.Append(c);
                    }
                    string value = Clean(text.ToString(), 260);
                    if (key.Length > 0 && value.Length > 0 && !result.ContainsKey(key)) result[key] = value;
                    v = Align(se);
                }
                at = Align(e);
            }
        }

        private static int Align(int x) { return (x + 3) & ~3; }

        /// <summary>Reads one node header and its key. Every node is at least 8 bytes, so callers always advance.</summary>
        private static string VersionNode(byte[] b, int at, int limit, out int valueAt, out int end)
        {
            valueAt = end = limit;
            if (at < 0 || at + 8 > limit) return null;
            int length = b[at] | b[at + 1] << 8;
            if (length < 8) return null;
            end = Math.Min(limit, at + length);
            StringBuilder key = new StringBuilder();
            int i = at + 6;
            for (; i + 1 < end; i += 2)
            {
                char c = (char)(b[i] | b[i + 1] << 8);
                if (c == 0) { i += 2; break; }
                if (key.Length >= 128) return null;
                key.Append(c);
            }
            valueAt = Math.Min(end, Align(i));
            return key.ToString();
        }

        /// <summary>Drops control and bidirectional-override characters and trims.</summary>
        public static string Clean(string s, int max)
        {
            if (string.IsNullOrEmpty(s)) return "";
            StringBuilder sb = new StringBuilder(Math.Min(s.Length, max));
            foreach (char c in s)
            {
                if (sb.Length >= max) break;
                if (c == '\r' || c == '\n' || c == '\t') sb.Append(' ');
                else if (!char.IsControl(c) && !IsBidiControl(c)) sb.Append(c);
            }
            return sb.ToString().Trim();
        }

        public static bool IsBidiControl(char c) { return (c >= 0x202A && c <= 0x202E) || (c >= 0x2066 && c <= 0x2069) || c == 0x200E || c == 0x200F; }

        private void ReadNet(HashSet<string> wanted)
        {
            if (_dirRva[14] == 0) return;
            long cor = Need(_dirRva[14]);
            if (_w.U32(cor) < 72) throw new PeFormatException("CLR header too small");
            IsNet = true;
            if (wanted == null || wanted.Count == 0) return;
            long meta = Need(_w.U32(cor + 8));
            if (_w.U32(meta) != 0x424A5342) throw new PeFormatException("bad metadata signature");
            uint versionLength = _w.U32(meta + 12);
            if (versionLength > 256) throw new PeFormatException("bad metadata version string");
            long at = meta + 16 + versionLength;
            int streams = Math.Min(16, (int)_w.U16(at + 2));
            at += 4;
            for (int i = 0; i < streams; i++)
            {
                uint offset = _w.U32(at), size = _w.U32(at + 4);
                string name = _w.Ascii(at + 8, 32);
                if (name == null) throw new PeFormatException("bad stream name");
                if (name == "#Strings") { CollectNames(_w.Bytes(meta + offset, (int)Math.Min(size, MaxHeap)), wanted); return; }
                at += 8 + ((name.Length + 4) & ~3);
            }
        }

        /// <summary>P/Invoke names of a managed program sit in the #Strings heap, not in the import table.</summary>
        private void CollectNames(byte[] heap, HashSet<string> wanted)
        {
            int start = 0;
            for (int i = 0; i < heap.Length; i++)
            {
                if (heap[i] != 0) continue;
                int n = i - start;
                if (n >= 6 && n <= 64)
                {
                    string s = Encoding.ASCII.GetString(heap, start, n);
                    if (wanted.Contains(s)) ManagedNames.Add(s);
                }
                start = i + 1;
            }
        }

        private void ReadEntropy()
        {
            foreach (PeSection s in Sections) { long at = s.RawPointer & ~0x1FFu; s.Entropy = Sample(at, Math.Min(s.RawSize, _w.Length - at)); }
            OverlayEntropy = Sample(OverlayOffset, OverlaySize);
        }

        /// <summary>Whole range up to 128 KB, otherwise eight evenly spread samples.</summary>
        private double Sample(long at, long size)
        {
            const int sample = 16384, samples = 8;
            if (size < 256) return -1;
            int[] histogram = new int[256];
            long total = 0;
            if (size <= sample * samples) total = Count(at, (int)size, histogram);
            else for (int i = 0; i < samples; i++) total += Count(at + (size - sample) / (samples - 1) * i, sample, histogram);
            return total > 0 ? Entropy(histogram, total) : -1;
        }

        private long Count(long at, int size, int[] histogram)
        {
            byte[] data = _w.Bytes(at, size);
            foreach (byte b in data) histogram[b]++;
            return data.Length;
        }

        public static double Entropy(int[] histogram, long total)
        {
            double h = 0;
            foreach (int n in histogram) if (n > 0) { double p = (double)n / total; h -= p * Math.Log(p, 2); }
            return h;
        }

        public string Get(string versionKey) { string v; return Version.TryGetValue(versionKey, out v) ? v : null; }
    }
}
