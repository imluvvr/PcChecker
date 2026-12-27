// Windows Prefetch: decompression (MS-XCA LZ77+Huffman, "MAM" files) and parsing of SCCA versions 17 to 31.
// Layouts: libyal libscca documentation. Compression: [MS-XCA] 2.2.
namespace PcCheck
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.IO;
    using System.Text;

    /// <summary>Helpers shared by the artifact parsers. All reads are bounds-checked: inputs are hostile.</summary>
    public static class ArtifactUtil
    {
        private static readonly HashSet<string> Extensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".exe", ".dll", ".msi", ".bat", ".cmd" };

        /// <summary>Extension in lower case with its dot, or "" (also for names Path.GetExtension would throw on).</summary>
        public static string ExtOf(string path)
        {
            string name = PathTools.FileNameOf(path ?? "");
            int dot = name.LastIndexOf('.');
            return dot < 0 ? "" : name.Substring(dot).ToLowerInvariant();
        }

        public static bool IsExecutable(string path) { return Extensions.Contains(ExtOf(path)); }

        public static DateTime? FileTime(long value)
        {
            // 1980 to 2200. Anything else is an empty or damaged field.
            if (value < 119600064000000000L || value > 189303264000000000L) return null;
            return DateTime.FromFileTimeUtc(value);
        }

        public static bool Has(byte[] b, long offset, long count)
        { return b != null && offset >= 0 && count >= 0 && offset <= b.Length && count <= b.Length - offset; }

        public static ushort U16(byte[] b, long offset) { Need(b, offset, 2); return BitConverter.ToUInt16(b, (int)offset); }
        public static uint U32(byte[] b, long offset) { Need(b, offset, 4); return BitConverter.ToUInt32(b, (int)offset); }
        public static int I32(byte[] b, long offset) { Need(b, offset, 4); return BitConverter.ToInt32(b, (int)offset); }
        public static long I64(byte[] b, long offset) { Need(b, offset, 8); return BitConverter.ToInt64(b, (int)offset); }
        public static ulong U64(byte[] b, long offset) { Need(b, offset, 8); return BitConverter.ToUInt64(b, (int)offset); }
        public static string Utf16(byte[] b, long offset, long bytes) { Need(b, offset, bytes); return Encoding.Unicode.GetString(b, (int)offset, (int)(bytes & ~1L)); }

        private static void Need(byte[] b, long offset, long count)
        { if (!Has(b, offset, count)) throw new InvalidDataException("data ends before offset 0x" + (offset + count).ToString("X")); }

        public static string CutAtNull(string s) { int z = s.IndexOf('\0'); return z < 0 ? s : s.Substring(0, z); }

        public static string Hex(byte[] b, int max)
        {
            if (b == null) return "";
            int n = Math.Min(b.Length, max);
            StringBuilder sb = new StringBuilder(n * 2 + 24);
            for (int i = 0; i < n; i++) sb.Append(b[i].ToString("x2"));
            if (b.Length > n) sb.Append("... (").Append(b.Length).Append(" bytes)");
            return sb.ToString();
        }

        public static string Stamp(DateTime t) { return t.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + " UTC"; }

        /// <summary>Reads a file that another process may hold open. Throws IOException when it is locked exclusively.</summary>
        public static byte[] ReadShared(string path, long maxBytes)
        {
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                if (fs.Length > maxBytes) throw new InvalidDataException("file is larger than " + (maxBytes >> 20) + " MB");
                byte[] data = new byte[fs.Length];
                int done = 0;
                while (done < data.Length)
                {
                    int n = fs.Read(data, done, data.Length - done);
                    if (n <= 0) { Array.Resize(ref data, done); break; }
                    done += n;
                }
                return data;
            }
        }
    }

    /// <summary>[MS-XCA] 2.2 LZ77+Huffman decompression, the COMPRESSION_FORMAT_XPRESS_HUFF used by prefetch files.</summary>
    public static class XpressHuffman
    {
        private const int TableBytes = 256;
        private const int BlockSize = 65536;

        public static byte[] Decompress(byte[] input, int offset, int outputSize)
        {
            if (input == null) throw new ArgumentNullException("input");
            if (offset < 0 || offset > input.Length || outputSize < 0) throw new InvalidDataException("bad compressed data bounds");
            byte[] output = new byte[outputSize];
            ushort[] table = new ushort[32768];
            byte[] lengths = new byte[512];
            int pos = offset, written = 0;
            while (written < outputSize)
            {
                if (input.Length - pos < TableBytes + 4) throw new InvalidDataException("compressed block is cut short");
                BuildTable(input, pos, lengths, table);
                pos += TableBytes;
                uint bits = ((uint)Read16(input, pos) << 16) | Read16(input, pos + 2);
                pos += 4;
                int extra = 16;
                int blockEnd = (int)Math.Min((long)written + BlockSize, outputSize);
                while (written < blockEnd)
                {
                    int symbol = table[bits >> 17];
                    int length = lengths[symbol];
                    bits <<= length;
                    extra -= length;
                    if (extra < 0) { bits |= (uint)Read16(input, pos) << -extra; extra += 16; pos += 2; }
                    if (symbol < 256) { output[written++] = (byte)symbol; continue; }

                    symbol -= 256;
                    long match = symbol & 15;
                    int distanceBits = symbol >> 4;
                    if (match == 15)
                    {
                        if (pos >= input.Length) throw new InvalidDataException("compressed data is cut short");
                        match = input[pos++];
                        if (match == 255)
                        {
                            if (input.Length - pos < 2) throw new InvalidDataException("compressed data is cut short");
                            match = Read16(input, pos); pos += 2;
                            if (match == 0)
                            {
                                if (input.Length - pos < 4) throw new InvalidDataException("compressed data is cut short");
                                match = BitConverter.ToUInt32(input, pos); pos += 4;
                            }
                            if (match < 15) throw new InvalidDataException("bad match length");
                            match -= 15;
                        }
                        match += 15;
                    }
                    match += 3;
                    int distance = 1 << distanceBits;
                    if (distanceBits > 0)
                    {
                        distance += (int)(bits >> (32 - distanceBits));
                        bits <<= distanceBits;
                        extra -= distanceBits;
                        if (extra < 0) { bits |= (uint)Read16(input, pos) << -extra; extra += 16; pos += 2; }
                    }
                    if (distance > written) throw new InvalidDataException("match points before the start of the data");
                    if (match > outputSize - written) throw new InvalidDataException("match runs past the end of the data");
                    for (long i = 0; i < match; i++, written++) output[written] = output[written - distance];
                }
            }
            return output;
        }

        // The bit reader is always up to 32 bits ahead, so a read just past the end is normal and yields zeros.
        private static ushort Read16(byte[] b, int pos)
        {
            if (pos + 1 < b.Length) return (ushort)(b[pos] | b[pos + 1] << 8);
            if (pos > b.Length + 8) throw new InvalidDataException("compressed data is cut short");
            return pos < b.Length ? b[pos] : (ushort)0;
        }

        private static void BuildTable(byte[] input, int pos, byte[] lengths, ushort[] table)
        {
            for (int i = 0; i < TableBytes; i++)
            {
                lengths[2 * i] = (byte)(input[pos + i] & 15);
                lengths[2 * i + 1] = (byte)(input[pos + i] >> 4);
            }
            int entry = 0;
            for (int len = 1; len <= 15; len++)
                for (int symbol = 0; symbol < 512; symbol++)
                {
                    if (lengths[symbol] != len) continue;
                    int count = 1 << (15 - len);
                    if (entry + count > table.Length) throw new InvalidDataException("invalid Huffman table");
                    for (int i = 0; i < count; i++) table[entry++] = (ushort)symbol;
                }
            if (entry != table.Length) throw new InvalidDataException("incomplete Huffman table");
        }
    }

    public sealed class PrefetchVolume
    {
        public string DevicePath;
        public DateTime? CreatedUtc;
        public uint Serial;
    }

    public sealed class PrefetchInfo
    {
        public int Version;
        public bool Compressed;
        public string ExecutableName;      // Windows stores at most 29 characters
        public uint Hash;
        public uint RunCount;
        public List<DateTime> RunTimesUtc = new List<DateTime>();
        public List<PrefetchVolume> Volumes = new List<PrefetchVolume>();
        public List<string> Files = new List<string>();
        public string HashString;          // package or command-line context, versions 30 and 31 only
        public string ExecutablePath;      // device path as stored, null when it cannot be told
        public string PathBasis;           // how ExecutablePath was chosen
    }

    public static class PrefetchParser
    {
        private const int MaxUncompressed = 64 * 1024 * 1024;

        public static byte[] Unpack(byte[] file, out bool compressed)
        {
            compressed = false;
            if (!ArtifactUtil.Has(file, 0, 8)) throw new InvalidDataException("file is too short");
            if (file[0] != 'M' || file[1] != 'A' || file[2] != 'M') return file;
            // Low nibble: compression format (4 = XPRESS Huffman). High nibble set: a CRC-32 follows the header.
            int format = file[3] & 0x0F;
            if (format != 4) throw new InvalidDataException("unsupported compression format " + format);
            uint size = ArtifactUtil.U32(file, 4);
            if (size > MaxUncompressed) throw new InvalidDataException("declared size is not plausible");
            compressed = true;
            return XpressHuffman.Decompress(file, (file[3] & 0xF0) != 0 ? 12 : 8, (int)size);
        }

        public static PrefetchInfo Parse(byte[] file)
        {
            bool compressed;
            byte[] d = Unpack(file, out compressed);
            if (!ArtifactUtil.Has(d, 0, 84 + 68) || ArtifactUtil.U32(d, 4) != 0x41434353) throw new InvalidDataException("no SCCA signature");
            PrefetchInfo p = new PrefetchInfo();
            p.Version = ArtifactUtil.I32(d, 0);
            p.Compressed = compressed;
            p.ExecutableName = ArtifactUtil.CutAtNull(ArtifactUtil.Utf16(d, 16, 60));
            p.Hash = ArtifactUtil.U32(d, 76);

            uint metrics = ArtifactUtil.U32(d, 84), metricCount = ArtifactUtil.U32(d, 88);
            uint strings = ArtifactUtil.U32(d, 100), stringBytes = ArtifactUtil.U32(d, 104);
            uint volumes = ArtifactUtil.U32(d, 108), volumeCount = ArtifactUtil.U32(d, 112);

            int timeOffset, timeCount, runOffset, volumeSize, hashOffset = 0;
            switch (p.Version)
            {
                case 17: timeOffset = 120; timeCount = 1; runOffset = 144; volumeSize = 40; break;
                case 23: timeOffset = 128; timeCount = 1; runOffset = 152; volumeSize = 104; break;
                case 26: timeOffset = 128; timeCount = 8; runOffset = 208; volumeSize = 104; break;
                case 30:
                case 31:
                    // Two layouts share these versions. Their information blocks are 220 and 212 bytes long, and the
                    // metrics array starts right after, so its offset (304 or 296) tells them apart.
                    timeOffset = 128; timeCount = 8; volumeSize = 96;
                    if (metrics == 304) { runOffset = 208; hashOffset = 220; }
                    else if (metrics == 296) { runOffset = 200; hashOffset = 212; }
                    else throw new InvalidDataException("unknown version " + p.Version + " layout (metrics at " + metrics + ")");
                    break;
                default: throw new InvalidDataException("unsupported prefetch version " + p.Version);
            }

            for (int i = 0; i < timeCount; i++)
            {
                DateTime? t = ArtifactUtil.FileTime(ArtifactUtil.I64(d, timeOffset + 8 * i));
                if (t.HasValue) p.RunTimesUtc.Add(t.Value);
            }
            p.RunCount = ArtifactUtil.U32(d, runOffset);

            if (ArtifactUtil.Has(d, strings, stringBytes))
            {
                foreach (string s in ArtifactUtil.Utf16(d, strings, stringBytes).Split('\0'))
                    if (s.Length > 0 && s[0] == '\\') p.Files.Add(s);
            }

            if (volumeCount > 64) volumeCount = 64;
            for (uint i = 0; i < volumeCount; i++)
            {
                long at = (long)volumes + (long)i * volumeSize;
                if (!ArtifactUtil.Has(d, at, volumeSize)) break;
                PrefetchVolume v = new PrefetchVolume();
                long name = (long)volumes + ArtifactUtil.U32(d, at), nameBytes = 2L * ArtifactUtil.U32(d, at + 4);
                v.DevicePath = nameBytes <= 2048 && ArtifactUtil.Has(d, name, nameBytes) ? ArtifactUtil.CutAtNull(ArtifactUtil.Utf16(d, name, nameBytes)) : null;
                v.CreatedUtc = ArtifactUtil.FileTime(ArtifactUtil.I64(d, at + 8));
                v.Serial = ArtifactUtil.U32(d, at + 16);
                p.Volumes.Add(v);
            }

            if (hashOffset != 0)
            {
                // The length field's unit is not documented, so the string is read up to its terminator within 4 KB.
                uint at = ArtifactUtil.U32(d, hashOffset), size = ArtifactUtil.U32(d, hashOffset + 4);
                if (at >= 84 && size > 0 && at < d.Length)
                {
                    string s = ArtifactUtil.CutAtNull(ArtifactUtil.Utf16(d, at, Math.Min(4096, (d.Length - at) & ~1L)));
                    if (s.Length > 0) p.HashString = s;
                }
            }
            ResolveExecutable(p);
            return p;
        }

        private static void ResolveExecutable(PrefetchInfo p)
        {
            if (p.ExecutableName.Length == 0) return;
            bool cut = p.ExecutableName.Length >= 29;
            List<string> named = new List<string>();
            foreach (string f in p.Files)
            {
                string name = PathTools.FileNameOf(f);
                if (name.Equals(p.ExecutableName, StringComparison.OrdinalIgnoreCase) || cut && name.StartsWith(p.ExecutableName, StringComparison.OrdinalIgnoreCase)) named.Add(f);
            }
            foreach (string f in named)
                if (HashMatches(f, p.Hash)) { p.ExecutablePath = f; p.PathBasis = "file name and path hash"; return; }
            // Hosts such as svchost add their command line to the hash, so a single name match without a hash match is still good.
            if (named.Count == 1) { p.ExecutablePath = named[0]; p.PathBasis = "file name"; return; }
            if (named.Count > 1 && p.HashString != null)
            {
                foreach (string f in named)
                    if (f.Equals(p.HashString, StringComparison.OrdinalIgnoreCase)) { p.ExecutablePath = f; p.PathBasis = "file name and context string"; return; }
            }
            if (named.Count > 1) p.PathBasis = "ambiguous: " + string.Join(" | ", named.ToArray());
        }

        /// <summary>Checks a stored path against the header hash. Newer versions store \VOLUME{id}\ but hash \DEVICE\HARDDISKVOLUMEn\.</summary>
        public static bool HashMatches(string devicePath, uint hash)
        {
            string path = devicePath.ToUpperInvariant();
            if (Matches(path, hash)) return true;
            if (!path.StartsWith("\\VOLUME{", StringComparison.Ordinal)) return false;
            int brace = path.IndexOf('}');
            if (brace < 0) return false;
            string rest = path.Substring(brace + 1);
            for (int n = 1; n <= 64; n++)
                if (Matches("\\DEVICE\\HARDDISKVOLUME" + n.ToString(CultureInfo.InvariantCulture) + rest, hash)) return true;
            return false;
        }

        private static bool Matches(string path, uint hash)
        { return HashVista(path) == hash || HashXp(path) == hash; }

        // Both hashes run over the bytes of the UTF-16LE text. The unrolled variant documented for Windows 7 and 8
        // ("SCCA 2008") gives the same result as this one.
        public static uint HashVista(string s)
        {
            uint h = 314159;
            foreach (byte b in Encoding.Unicode.GetBytes(s)) h = unchecked(h * 37 + b);
            return h;
        }

        public static uint HashXp(string s)
        {
            uint h = 0;
            foreach (byte b in Encoding.Unicode.GetBytes(s)) h = unchecked(h * 37 + b);
            h = unchecked(h * 314159269);
            if (h > 0x80000000) h = unchecked(0 - h);
            return h % 1000000007;
        }
    }

    public static class PrefetchScanner
    {
        public const string Source = "Prefetch";

        public static void Run(ScanContext ctx, CollectorResult r) { ScanFolder(ctx, ctx.Paths.WindowsDir + "\\Prefetch", r); }

        /// <summary>Parses every .pf file in a folder and returns the number of files present, or -1 when it cannot be listed.</summary>
        public static int ScanFolder(ScanContext ctx, string dir, CollectorResult r)
        {
            string[] files;
            try
            {
                if (!Directory.Exists(dir)) { r.Fail("Prefetch folder not found: " + dir); return -1; }
                files = Directory.GetFiles(dir, "*.pf");
            }
            catch (Exception ex) { r.Fail("Prefetch folder", ex); return -1; }
            int done = 0;
            foreach (string file in files)
            {
                ctx.Token.ThrowIfCancellationRequested();
                try
                {
                    DateTime firstSeen = File.GetCreationTimeUtc(file);
                    byte[] data = ArtifactUtil.ReadShared(file, 64 * 1024 * 1024);
                    r.Evidence.Add(ToEvidence(PrefetchParser.Parse(data), file, firstSeen, ctx.Paths));
                }
                catch (Exception ex) { r.Fail(Path.GetFileName(file), ex); }
                if (++done % 50 == 0) ctx.Report("Artifacts", "Prefetch", done, files.Length);
            }
            return files.Length;
        }

        public static Evidence ToEvidence(PrefetchInfo p, string file, DateTime? firstSeen, PathTools paths)
        {
            Evidence e = new Evidence();
            e.Source = Source;
            e.Location = file;
            e.Kind = TimeKind.Executed;
            e.RawValue = p.ExecutableName;
            e.Decoded = p.ExecutablePath;
            e.Path = p.ExecutablePath == null ? null : paths.Normalize(p.ExecutablePath);
            e.FileName = PathTools.FileNameOf(p.ExecutablePath ?? p.ExecutableName);
            if (e.FileName.Length == 0) e.FileName = PathTools.FileNameOf(file);
            e.RunCount = p.RunCount > int.MaxValue ? (int?)null : (int)p.RunCount;
            e.AllTimesUtc.AddRange(p.RunTimesUtc);
            if (p.RunTimesUtc.Count > 0) e.TimeUtc = p.RunTimesUtc[0];

            StringBuilder s = new StringBuilder();
            s.Append("format ").Append(p.Version).Append(p.Compressed ? ", compressed" : "").Append(", hash ").Append(p.Hash.ToString("X8"));
            if (p.PathBasis != null) s.Append("; path from ").Append(p.PathBasis);
            if (p.ExecutablePath != null && e.Path == null) s.Append("; the volume it ran from has no drive letter now");
            if (firstSeen.HasValue) s.Append("; .pf file created ").Append(ArtifactUtil.Stamp(firstSeen.Value));
            foreach (PrefetchVolume v in p.Volumes)
            {
                string drive = paths.DriveForSerial(v.Serial.ToString("X8"));
                s.Append("; volume ").Append(v.DevicePath ?? "?").Append(" serial ").Append(v.Serial.ToString("X8")).Append(drive == null ? " (not attached)" : " (" + drive + ")");
            }
            if (p.HashString != null) s.Append("; context ").Append(p.HashString);
            s.Append("; ").Append(p.Files.Count).Append(" files used while starting");
            List<string> outside = CodeOutsideSystem(p, paths);
            if (outside.Count > 0) s.Append("; code files used from other folders: ").Append(string.Join(" | ", outside.ToArray()));
            e.Detail = s.ToString();
            return e;
        }

        private static List<string> CodeOutsideSystem(PrefetchInfo p, PathTools paths)
        {
            List<string> list = new List<string>();
            foreach (string f in p.Files)
            {
                string ext = ArtifactUtil.ExtOf(f);
                if (ext != ".sys" && !ArtifactUtil.IsExecutable(f)) continue;
                if (f == p.ExecutablePath) continue;
                string full = paths.Normalize(f) ?? f;
                if (full.StartsWith(paths.WindowsDir + "\\", StringComparison.OrdinalIgnoreCase) || full.StartsWith(paths.SystemDrive + "\\Program Files", StringComparison.OrdinalIgnoreCase)) continue;
                list.Add(full);
                if (list.Count == 12) { list.Add("(more)"); break; }
            }
            return list;
        }
    }
}
