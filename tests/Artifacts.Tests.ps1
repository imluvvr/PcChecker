# Parser tests for prefetch, registry, hive and change-journal code, and for Events.ps1 with a fake Get-WinEvent.
# Runs on Linux. Every fixture is built here. Run it in its own process: it compiles a subset of src/native.

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    if (-not ('PcCheck.ArtifactsCollector' -as [type])) {
        $files = '00-Common.cs', '20-Prefetch.cs', '21-RegistryArtifacts.cs', '22-RegfHive.cs', '23-UsnJournal.cs', '40-SystemSecurity.cs'
        $parts = @'
namespace ArtifactParts
{
    using System;
    using System.Diagnostics;
    using System.Threading;
    using PcCheck;

    // Stand-ins for the artifact scanners: each adds evidence and then ends in its own way.
    public static class Parts
    {
        private static void Add(CollectorResult r, string name) { r.Evidence.Add(new Evidence { Source = "test", FileName = name }); }
        public static CollectorResult Run(int graceMs, bool cancel, out long ms)
        {
            using (CancellationTokenSource source = new CancellationTokenSource())
            {
                ScanContext ctx = new ScanContext { Token = source.Token };
                Action<ScanContext, CollectorResult>[] parts = {
                    delegate(ScanContext c, CollectorResult r) { Add(r, "stopped"); r.Fail("own error"); if (cancel) { source.Cancel(); c.Token.ThrowIfCancellationRequested(); } },
                    delegate(ScanContext c, CollectorResult r) { Add(r, "broken"); throw new InvalidOperationException("bad data"); },
                    delegate(ScanContext c, CollectorResult r) { Add(r, "stuck"); Thread.Sleep(cancel ? 20000 : 600); Add(r, "late"); },
                    delegate(ScanContext c, CollectorResult r) { Add(r, "fine"); r.Facts.Add(new SystemFact("Tamper", "f", "v", "info", "")); } };
                Stopwatch w = Stopwatch.StartNew();
                CollectorResult all = ArtifactsCollector.RunParts(ctx, new[] { "Stopped", "Broken", "Stuck", "Fine" }, parts, graceMs);
                ms = w.ElapsedMilliseconds;
                return all;
            }
        }
    }
}
'@
        Add-Type -TypeDefinition ((@($files | ForEach-Object { [IO.File]::ReadAllText("$root/src/native/$_") }) + $parts) -join "`n") -IgnoreWarnings -WarningAction SilentlyContinue
    }
    if (-not ('Fixture.Hive' -as [type])) {
        Add-Type -TypeDefinition @'
namespace Fixture
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Linq;
    using System.Text;

    // [MS-XCA] 2.1 LZ77+Huffman compression, written from the pseudocode in 2.1.4.3.
    public static class Xpress
    {
        class Writer
        {
            public List<byte> Out = new List<byte>();
            int free = 16, p1, p2; uint word;
            public Writer(byte[] table) { Out.AddRange(table); p1 = Out.Count; p2 = p1 + 2; Out.AddRange(new byte[4]); }
            void Put(int at, uint v) { Out[at] = (byte)v; Out[at + 1] = (byte)(v >> 8); }
            public void Bits(int n, uint v)
            {
                if (free >= n) { free -= n; word = (word << n) + v; return; }
                word = (word << free) + (v >> (n - free));
                free -= n;
                Put(p1, word); p1 = p2; p2 = Out.Count; Out.Add(0); Out.Add(0);
                free += 16; word = v;
            }
            public void Flush() { word <<= free; Put(p1, word); Put(p2, 0); }
        }

        static int High(int v) { int h = 0; while ((v >>= 1) != 0) h++; return h; }

        static int[] Lengths(long[] freq)
        {
            while (true)
            {
                int[] len = new int[512];
                List<KeyValuePair<long, List<int>>> nodes = new List<KeyValuePair<long, List<int>>>();
                for (int i = 0; i < 512; i++) if (freq[i] > 0) nodes.Add(new KeyValuePair<long, List<int>>(freq[i], new List<int> { i }));
                if (nodes.Count == 1) { len[nodes[0].Value[0]] = 1; len[nodes[0].Value[0] == 0 ? 1 : 0] = 1; return len; }
                while (nodes.Count > 1)
                {
                    nodes = nodes.OrderBy(n => n.Key).ToList();
                    List<int> all = nodes[0].Value.Concat(nodes[1].Value).ToList();
                    foreach (int s in all) len[s]++;
                    nodes.Add(new KeyValuePair<long, List<int>>(nodes[0].Key + nodes[1].Key, all));
                    nodes.RemoveRange(0, 2);
                }
                if (len.Max() <= 15) return len;
                for (int i = 0; i < 512; i++) if (freq[i] > 0) freq[i] = freq[i] / 2 + 1;
            }
        }

        public static byte[] Compress(byte[] data)
        {
            List<byte> result = new List<byte>();
            Dictionary<int, int> last = new Dictionary<int, int>();
            int pos = 0;
            while (pos < data.Length)
            {
                List<int[]> tokens = new List<int[]>();
                int end = Math.Min(pos + 65536, data.Length);
                while (pos < end)
                {
                    int best = 0, dist = 0, at;
                    if (pos + 3 <= data.Length)
                    {
                        int key = data[pos] | data[pos + 1] << 8 | data[pos + 2] << 16;
                        if (last.TryGetValue(key, out at) && pos - at < 65536)
                        {
                            dist = pos - at;
                            while (pos + best < end && data[at + best] == data[pos + best]) best++;
                        }
                        last[key] = pos;
                    }
                    if (best >= 3) { tokens.Add(new[] { best, dist }); pos += best; }
                    else tokens.Add(new[] { 0, data[pos++] });
                }
                long[] freq = new long[512];
                foreach (int[] t in tokens) freq[Symbol(t)]++;
                if (pos >= data.Length) freq[256]++;
                int[] len = Lengths(freq);
                uint[] code = new uint[512]; uint next = 0;
                for (int l = 1; l <= 15; l++) { next <<= 1; for (int s = 0; s < 512; s++) if (len[s] == l) code[s] = next++; }
                byte[] table = new byte[256];
                for (int i = 0; i < 256; i++) table[i] = (byte)(len[2 * i] | len[2 * i + 1] << 4);
                Writer w = new Writer(table);
                foreach (int[] t in tokens)
                {
                    int s = Symbol(t);
                    w.Bits(len[s], code[s]);
                    if (t[0] == 0) continue;
                    int m = t[0] - 3;
                    if (m >= 15)
                    {
                        if (m - 15 < 255) w.Out.Add((byte)(m - 15));
                        else { w.Out.Add(255); w.Out.Add((byte)m); w.Out.Add((byte)(m >> 8)); }
                    }
                    int h = High(t[1]);
                    w.Bits(h, (uint)(t[1] - (1 << h)));
                }
                if (pos >= data.Length) w.Bits(len[256], code[256]);
                w.Flush();
                result.AddRange(w.Out);
            }
            return result.ToArray();
        }

        static int Symbol(int[] t) { return t[0] == 0 ? t[1] : 256 + Math.Min(t[0] - 3, 15) + 16 * High(t[1]); }

        public static byte[] Mam(byte[] data)
        {
            return new byte[] { (byte)'M', (byte)'A', (byte)'M', 4 }.Concat(BitConverter.GetBytes(data.Length)).Concat(Compress(data)).ToArray();
        }
    }

    public static class Prefetch
    {
        // info: size of the information block. It decides the layout, as it does in real files.
        public static byte[] Build(int version, int info, string exe, uint hash, int runs, long[] times, string[] files, string volume, uint serial, string context)
        {
            int time = version == 17 ? 120 : 128, run = version == 17 ? 144 : version == 23 ? 152 : info == 212 ? 200 : 208;
            int entry = version == 17 ? 40 : version < 30 ? 104 : 96;
            byte[] strings = Encoding.Unicode.GetBytes(string.Join("\0", files) + "\0");
            byte[] ctx = context == null ? new byte[0] : Encoding.Unicode.GetBytes(context + "\0");
            byte[] dev = Encoding.Unicode.GetBytes(volume + "\0");
            int start = 84 + info, vol = start + strings.Length + ctx.Length;
            byte[] d = new byte[vol + entry + dev.Length];
            W(d, 0, version); W(d, 4, 0x41434353); W(d, 12, d.Length);
            byte[] name = Encoding.Unicode.GetBytes(exe.Length > 29 ? exe.Substring(0, 29) : exe);
            name.CopyTo(d, 16);
            BitConverter.GetBytes(hash).CopyTo(d, 76);
            W(d, 84, start); W(d, 100, start); W(d, 104, strings.Length); W(d, 108, vol); W(d, 112, 1); W(d, 116, entry + dev.Length);
            for (int i = 0; i < times.Length; i++) BitConverter.GetBytes(times[i]).CopyTo(d, time + 8 * i);
            W(d, run, runs);
            if (ctx.Length > 0) { W(d, info == 212 ? 212 : 220, start + strings.Length); W(d, info == 212 ? 216 : 224, ctx.Length); }
            strings.CopyTo(d, start); ctx.CopyTo(d, start + strings.Length);
            W(d, vol, entry); W(d, vol + 4, volume.Length);
            BitConverter.GetBytes(131000000000000000L).CopyTo(d, vol + 8); BitConverter.GetBytes(serial).CopyTo(d, vol + 16);
            dev.CopyTo(d, vol + entry);
            return d;
        }
        static void W(byte[] d, int at, int v) { BitConverter.GetBytes(v).CopyTo(d, at); }
    }

    /// Writes a regf 1.5 hive: nk, vk, lf, ri and db cells.
    public class Hive
    {
        class Node { public string Name; public SortedDictionary<string, Node> Sub = new SortedDictionary<string, Node>(StringComparer.OrdinalIgnoreCase); public List<object[]> Values = new List<object[]>(); }
        Node root = new Node { Name = "{root}" };
        MemoryStream bins = new MemoryStream();
        public long Time = 133500000000000000L;
        public bool SplitLists;

        Node Get(string path) { Node n = root; foreach (string p in path.Split('\\')) { Node c; if (!n.Sub.TryGetValue(p, out c)) n.Sub[p] = c = new Node { Name = p }; n = c; } return n; }
        public void Key(string path) { Get(path); }
        public void Set(string path, string name, uint type, byte[] data) { Get(path).Values.Add(new object[] { name, type, data }); }
        public void Text(string path, string name, string value) { Set(path, name, 1, Encoding.Unicode.GetBytes(value + "\0")); }

        uint Cell(byte[] body)
        {
            int size = (body.Length + 4 + 7) & ~7;
            uint at = (uint)bins.Position;
            bins.Write(BitConverter.GetBytes(-size), 0, 4); bins.Write(body, 0, body.Length); bins.Write(new byte[size - 4 - body.Length], 0, size - 4 - body.Length);
            return at;
        }
        static byte[] Join(params object[] parts)
        {
            MemoryStream m = new MemoryStream();
            foreach (object o in parts)
            {
                byte[] b = o is byte[] ? (byte[])o : o is ushort ? BitConverter.GetBytes((ushort)o) : o is uint ? BitConverter.GetBytes((uint)o) : o is long ? BitConverter.GetBytes((long)o) : Encoding.ASCII.GetBytes((string)o);
                m.Write(b, 0, b.Length);
            }
            return m.ToArray();
        }
        uint List(string sig, List<uint> items) { List<object> p = new List<object> { sig, (ushort)items.Count }; foreach (uint i in items) { p.Add(i); if (sig == "lf") p.Add(0u); } return Cell(Join(p.ToArray())); }

        uint Write(Node n)
        {
            List<uint> subs = new List<uint>(); foreach (Node c in n.Sub.Values) subs.Add(Write(c));
            uint list = 0xFFFFFFFF;
            if (subs.Count > 0)
                list = SplitLists && subs.Count > 1 ? List("ri", new List<uint> { List("lf", subs.Take(1).ToList()), List("li", subs.Skip(1).ToList()) }) : List("lf", subs);
            List<object> vals = new List<object>();
            foreach (object[] v in n.Values)
            {
                byte[] name = Encoding.ASCII.GetBytes((string)v[0]), data = (byte[])v[2];
                uint size = (uint)data.Length, at;
                if (data.Length <= 4) { byte[] four = new byte[4]; data.CopyTo(four, 0); at = BitConverter.ToUInt32(four, 0); size |= 0x80000000; }
                else if (data.Length > 16344)
                {
                    List<object> segs = new List<object>();
                    for (int i = 0; i < data.Length; i += 16344) segs.Add(Cell(data.Skip(i).Take(16344).ToArray()));
                    at = Cell(Join("db", (ushort)segs.Count, Cell(Join(segs.ToArray())), 0u));
                }
                else at = Cell(data);
                vals.Add(Cell(Join("vk", (ushort)name.Length, size, at, (uint)v[1], (ushort)1, (ushort)0, name)));
            }
            uint valueList = vals.Count > 0 ? Cell(Join(vals.ToArray())) : 0xFFFFFFFF;
            byte[] nm = Encoding.ASCII.GetBytes(n.Name);
            return Cell(Join("nk", (ushort)0x20, Time, 0u, 0u, (uint)subs.Count, 0u, list, 0xFFFFFFFFu, (uint)vals.Count, valueList, 0xFFFFFFFFu, 0xFFFFFFFFu, 0u, 0u, 0u, 0u, 0u, (ushort)nm.Length, (ushort)0, nm));
        }

        public byte[] ToArray(bool dirty)
        {
            bins = new MemoryStream(); bins.Write(new byte[32], 0, 32);
            uint top = Write(root);
            byte[] b = bins.ToArray(), d = new byte[4096 + ((b.Length + 4095) & ~4095)];
            b.CopyTo(d, 4096); Encoding.ASCII.GetBytes("hbin").CopyTo(d, 4096);
            Join("regf", 7u, dirty ? 6u : 7u, Time, 1u, 5u, 0u, 1u, top, (uint)(d.Length - 4096)).CopyTo(d, 0);
            uint sum = 0; for (int i = 0; i < 508; i += 4) sum ^= BitConverter.ToUInt32(d, i);
            BitConverter.GetBytes(sum).CopyTo(d, 508);
            return d;
        }
    }

    public static class Usn
    {
        public static byte[] Record(ulong file, ulong parent, long time, uint reason, uint attributes, string name)
        {
            byte[] n = Encoding.Unicode.GetBytes(name);
            byte[] d = new byte[(60 + n.Length + 7) & ~7];
            BitConverter.GetBytes(d.Length).CopyTo(d, 0); d[4] = 2;
            BitConverter.GetBytes(file).CopyTo(d, 8); BitConverter.GetBytes(parent).CopyTo(d, 16);
            BitConverter.GetBytes(time).CopyTo(d, 32); BitConverter.GetBytes(reason).CopyTo(d, 40); BitConverter.GetBytes(attributes).CopyTo(d, 52);
            BitConverter.GetBytes((ushort)n.Length).CopyTo(d, 56); BitConverter.GetBytes((ushort)60).CopyTo(d, 58);
            n.CopyTo(d, 60);
            return d;
        }
    }
}
'@
    }

    $now = [datetime]::new(2025, 6, 1, 12, 0, 0, [DateTimeKind]::Utc)
    $ctx = [PcCheck.ScanContext]::new()
    $ctx.StartedUtc = $now
    $ctx.Paths.AddDevice('\Device\HarddiskVolume3', 'C:')
    $ctx.Paths.AddSerial([uint32]0x1A2B3C4DL, 'C:')
    $ctx.Paths.AddKnownFolder('6D809377-6AF0-444B-8957-A3773F02200E', 'C:\Program Files')
    $bob = [PcCheck.UserProfile]@{ Sid = 'S-1-5-21-1-2-3-1001'; Name = 'bob'; Path = 'C:\Users\bob' }
    $ctx.Users.Add($bob)
    $volume = '\VOLUME{01d1a2b3c4d5e6f7-1a2b3c4d}'

    function Bytes([string]$Hex) { [Convert]::FromHexString(($Hex -replace '\s', '')) }
    function ToFt([datetime]$Time) { $Time.ToFileTimeUtc() }
    function RegRoot($Hive) { [PcCheck.RegfHive]::new($Hive.ToArray($false), 'T').Root }
}

Describe 'LZ77+Huffman decompression' {
    It 'decodes the literal example of MS-XCA 3.2' {
        $table = [byte[]]::new(256)
        # 'a' to 'z' and the end symbol, as published.
        $lengths = Bytes '50 55 55 55 55 55 55 55 55 55 55 45 44 04'
        $lengths.CopyTo($table, 48); $table[128] = 4
        $data = $table + (Bytes 'D8 52 3E D7 94 11 5B E9 19 5F F9 D6 7C DF 8D 04 00 00 00 00')
        [Text.Encoding]::ASCII.GetString([PcCheck.XpressHuffman]::Decompress($data, 0, 26)) | Should -BeExactly 'abcdefghijklmnopqrstuvwxyz'
    }
    It 'decodes the long match example of MS-XCA 3.2' {
        $table = [byte[]]::new(256)
        $table[48] = 0x30; $table[49] = 0x23; $table[128] = 2; $table[143] = 0x20
        $data = $table + (Bytes 'A8 DC 00 00 FF 26 01')
        [Text.Encoding]::ASCII.GetString([PcCheck.XpressHuffman]::Decompress($data, 0, 300)) | Should -BeExactly ('abc' * 100)
    }
    It 'round-trips <Name>' -ForEach @(
        @{ Name = 'one byte'; Size = 1; Mod = 256 }, @{ Name = 'random data over several blocks'; Size = 200000; Mod = 256 }
        @{ Name = 'text-like data'; Size = 150000; Mod = 7 }, @{ Name = 'exactly one block'; Size = 65536; Mod = 40 }, @{ Name = 'a single repeated byte'; Size = 131072; Mod = 1 }
    ) {
        $random = [Random]::new(5); $data = [byte[]]::new($Size); $random.NextBytes($data)
        for ($i = 0; $i -lt $Size; $i++) { $data[$i] = $data[$i] % $Mod }
        $back = [PcCheck.XpressHuffman]::Decompress([Fixture.Xpress]::Compress($data), 0, $Size)
        [Linq.Enumerable]::SequenceEqual($data, $back) | Should -BeTrue
    }
    It 'rejects damaged input with an exception of its own, never an index error' {
        $random = [Random]::new(9)
        $good = [Fixture.Xpress]::Compress([Text.Encoding]::ASCII.GetBytes('hostile input ' * 400))
        foreach ($n in 1..300) {
            $bad = [byte[]]$good.Clone()
            foreach ($k in 1..3) { $bad[$random.Next($bad.Length)] = $random.Next(256) }
            if ($n % 3 -eq 0) { $bad = $bad[0..($random.Next($bad.Length))] }
            try { $null = [PcCheck.XpressHuffman]::Decompress($bad, 0, 5600) }
            catch { $_.Exception.InnerException | Should -BeOfType ([IO.InvalidDataException]) }
        }
    }
}

Describe 'Prefetch' {
    It 'computes the hashes Windows puts in file names' {
        [PcCheck.PrefetchParser]::HashXp('\DEVICE\HARDDISKVOLUME1\WINDOWS\NOTEPAD.EXE').ToString('X8') | Should -Be '189578DA'
        [PcCheck.PrefetchParser]::HashVista('\DEVICE\HARDDISKVOLUME3\WINDOWS\SYSTEM32\CMD.EXE').ToString('X8') | Should -Be '0BD30981'
        [PcCheck.PrefetchParser]::HashVista('\DEVICE\HARDDISKVOLUME2\WINDOWS\SYSTEM32\NOTEPAD.EXE').ToString('X8') | Should -Be 'D8414F97'
        [PcCheck.PrefetchParser]::HashMatches("$volume\WINDOWS\SYSTEM32\CMD.EXE", 0x0BD30981) | Should -BeTrue
        [PcCheck.PrefetchParser]::HashMatches("$volume\TEMP\CMD.EXE", 0x0BD30981) | Should -BeFalse
    }
    It 'reads version <Version> with an information block of <Info> bytes' -ForEach @(
        @{ Version = 17; Info = 68; Times = 1 }, @{ Version = 23; Info = 156; Times = 1 }, @{ Version = 26; Info = 220; Times = 8 }
        @{ Version = 30; Info = 220; Times = 8 }, @{ Version = 30; Info = 212; Times = 8 }, @{ Version = 31; Info = 212; Times = 8 }
    ) {
        $stamps = [long[]](1..$Times | ForEach-Object { ToFt $now.AddDays(-$_) })
        # The right folder is only known from the hash: both files have the name.
        $files = "$volume\TEMP\CMD.EXE", "$volume\WINDOWS\SYSTEM32\NTDLL.DLL", "$volume\WINDOWS\SYSTEM32\CMD.EXE", "$volume\USERS\BOB\APPDATA\LOCAL\TEMP\X.DLL"
        $data = [Fixture.Prefetch]::Build($Version, $Info, 'CMD.EXE', 0x0BD30981, 12, $stamps, $files, $volume, 0x1A2B3C4D, $null)
        if ($Version -ge 30) { $data = [Fixture.Xpress]::Mam($data) }
        $p = [PcCheck.PrefetchParser]::Parse($data)
        $p.Version | Should -Be $Version
        $p.RunCount | Should -Be 12
        $p.RunTimesUtc.Count | Should -Be $Times
        $p.RunTimesUtc[0] | Should -Be $now.AddDays(-1)
        $p.Volumes[0].Serial.ToString('X8') | Should -Be '1A2B3C4D'
        $p.Volumes[0].DevicePath | Should -Be $volume
        $e = [PcCheck.PrefetchScanner]::ToEvidence($p, 'C:\Windows\Prefetch\CMD.EXE-0BD30981.pf', $null, $ctx.Paths)
        $e.Path | Should -Be 'C:\WINDOWS\SYSTEM32\CMD.EXE'
        $e.Kind | Should -Be 'Executed'
        $e.AllTimesUtc.Count | Should -Be $Times
        $e.Detail | Should -Match 'path from file name and path hash'
        $e.Detail | Should -Match 'from other folders: .*APPDATA\\LOCAL\\TEMP\\X.DLL'
        $e.Detail | Should -Not -Match 'NTDLL'
    }
    It 'completes names cut at 29 characters and shows a volume that is gone' {
        $exe = 'A-VERY-LONG-PROGRAM-NAME-FOR-A-LOADER.EXE'
        $data = [Fixture.Prefetch]::Build(31, 212, $exe, 1, 1, [long[]](ToFt $now), [string[]]"\VOLUME{01d1a2b3c4d5e6f7-deadbeef}\$exe", '\VOLUME{01d1a2b3c4d5e6f7-deadbeef}', [uint32]3735928559, 'SOME CONTEXT')
        $e = [PcCheck.PrefetchScanner]::ToEvidence([PcCheck.PrefetchParser]::Parse($data), 'x.pf', $null, $ctx.Paths)
        $e.FileName | Should -Be $exe
        $e.Path | Should -BeNullOrEmpty
        $e.Detail | Should -Match 'no drive letter now'
        $e.Detail | Should -Match 'context SOME CONTEXT'
    }
    It 'says so when the path is ambiguous' {
        $data = [Fixture.Prefetch]::Build(30, 220, 'A.EXE', 5, 1, [long[]](ToFt $now), [string[]]("$volume\X\A.EXE", "$volume\Y\A.EXE"), $volume, 0x1A2B3C4D, $null)
        $p = [PcCheck.PrefetchParser]::Parse($data)
        $p.ExecutablePath | Should -BeNullOrEmpty
        $p.PathBasis | Should -Match '^ambiguous'
    }
    It 'survives random damage' {
        $random = [Random]::new(3)
        $good = [Fixture.Prefetch]::Build(30, 212, 'A.EXE', 5, 1, [long[]](ToFt $now), [string[]]("$volume\X\A.EXE"), $volume, 1, 'C')
        foreach ($n in 1..500) {
            $bad = [byte[]]$good.Clone()
            foreach ($k in 1..4) { $bad[$random.Next(8, $bad.Length)] = $random.Next(256) }
            if ($n % 4 -eq 0) { $bad = $bad[0..($random.Next($bad.Length))] }
            try { $null = [PcCheck.PrefetchParser]::Parse($bad) } catch { $_.Exception.InnerException | Should -BeOfType ([IO.InvalidDataException]) }
        }
    }
    It 'reads a folder and reports the bad file only' {
        $dir = Join-Path $TestDrive 'Prefetch'; $null = New-Item -ItemType Directory $dir
        [IO.File]::WriteAllBytes("$dir/CMD.EXE-0BD30981.pf", [Fixture.Xpress]::Mam([Fixture.Prefetch]::Build(31, 212, 'CMD.EXE', 0x0BD30981, 3, [long[]](ToFt $now), [string[]]"$volume\WINDOWS\SYSTEM32\CMD.EXE", $volume, 0x1A2B3C4D, $null)))
        [IO.File]::WriteAllText("$dir/BAD.EXE-00000000.pf", 'not a prefetch file')
        $r = [PcCheck.CollectorResult]::new('t')
        [PcCheck.PrefetchScanner]::ScanFolder($ctx, $dir, $r) | Should -Be 2
        $r.Evidence.Count | Should -Be 1
        $r.Errors.Count | Should -Be 1
        $r.Errors[0] | Should -Match '^BAD.EXE'
    }
    It 'judges settings and an emptied folder' {
        [PcCheck.ArtifactsCollector]::PrefetchSetting(3, 2).State | Should -Be 'good'
        [PcCheck.ArtifactsCollector]::PrefetchSetting(0, 2).Findings[0].RuleId | Should -Be 'ART_PREFETCH_OFF'
        [PcCheck.ArtifactsCollector]::PrefetchSetting(3, 4).Findings[0].RuleId | Should -Be 'ART_PREFETCH_OFF'
        [PcCheck.ArtifactsCollector]::PrefetchSetting($null, 2).State | Should -Be 'unknown'
        $old = $now.AddDays(-300)
        [PcCheck.ArtifactsCollector]::PrefetchFolder(0, $null, $old, $now, $true).Findings.Count | Should -Be 1
        [PcCheck.ArtifactsCollector]::PrefetchFolder(80, $now.AddDays(-1), $old, $now, $true).Findings.Count | Should -Be 1
        [PcCheck.ArtifactsCollector]::PrefetchFolder(80, $now.AddDays(-90), $old, $now, $true).Findings.Count | Should -Be 0
        [PcCheck.ArtifactsCollector]::PrefetchFolder(1000, $now.AddDays(-1), $old, $now, $true).Findings.Count | Should -Be 0
        [PcCheck.ArtifactsCollector]::PrefetchFolder(0, $null, $now.AddDays(-1), $now, $true).Findings.Count | Should -Be 0
        [PcCheck.ArtifactsCollector]::PrefetchFolder(0, $null, $old, $now, $false).Findings.Count | Should -Be 0
    }
}

Describe 'Hive reader' {
    It 'reads keys, inline, normal and segmented values, with <Lists> subkey lists' -ForEach @(@{ Lists = 'plain'; Split = $false }, @{ Lists = 'nested'; Split = $true }) {
        $h = [Fixture.Hive]::new(); $h.SplitLists = $Split
        $big = [byte[]]::new(40000); [Random]::new(1).NextBytes($big)
        $h.Set('A\B', 'big', 3, $big); $h.Set('A\B', 'num', 4, [byte[]](5, 0, 0, 0)); $h.Text('A\C', 'text', 'hello'); $h.Key('A\D')
        $a = (RegRoot $h).Open('a')
        $a.SubKeyNames() -join ',' | Should -Be 'B,C,D'
        $v = $a.Open('b').Values()
        [Linq.Enumerable]::SequenceEqual($big, $v[0].Data) | Should -BeTrue
        $v[1].Dword | Should -Be 5
        $a.Open('C').Values()[0].Text | Should -Be 'hello'
        $a.Open('missing') | Should -BeNullOrEmpty
        $a.LastWriteUtc | Should -Be ([datetime]::FromFileTimeUtc($h.Time))
    }
    It 'notices unsaved changes' {
        $h = [Fixture.Hive]::new(); $h.Key('A')
        [PcCheck.RegfHive]::new($h.ToArray($false), 'T').Dirty | Should -BeFalse
        [PcCheck.RegfHive]::new($h.ToArray($true), 'T').Dirty | Should -BeTrue
        $file = Join-Path $TestDrive 'dirty.hve'; [IO.File]::WriteAllBytes($file, $h.ToArray($true))
        $r = [PcCheck.CollectorResult]::new('t'); $null = [PcCheck.HiveFiles]::Load($ctx, $file, $r)
        $r.Errors[0] | Should -Match 'log files'
    }
    It 'survives random damage and self-referencing lists' {
        $h = [Fixture.Hive]::new(); $h.SplitLists = $true
        foreach ($i in 1..5) { $h.Text("A\K$i", 'v', "value $i") }
        $good = $h.ToArray($false); $random = [Random]::new(2)
        foreach ($n in 1..400) {
            $bad = [byte[]]$good.Clone()
            foreach ($k in 1..6) { $bad[$random.Next(4096, 5400)] = $random.Next(256) }
            try {
                $top = [PcCheck.RegfHive]::new($bad, 'T').Root
                if (-not $top) { continue }    # PowerShell turns an exception in a property into null
                foreach ($s in $top.SubKeyNames()) { $k = $top.Open($s); if ($k) { foreach ($c in $k.SubKeyNames()) { $x = $k.Open($c); if ($x) { $null = $x.Values() } } } }
            } catch {
                $inner = $_.Exception; while ($inner.InnerException) { $inner = $inner.InnerException }
                $inner | Should -BeOfType ([IO.InvalidDataException])
            }
        }
    }
}

Describe 'Registry artifacts' {
    It 'decodes UserAssist' {
        [PcCheck.RegistryArtifacts]::Rot13('P:\Hfref\obo\Ybnqre.rkr') | Should -BeExactly 'C:\Users\bob\Loader.exe'
        $key = 'Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\Count'
        $data = [byte[]]::new(72)
        [BitConverter]::GetBytes(7).CopyTo($data, 4); [BitConverter]::GetBytes(9).CopyTo($data, 8); [BitConverter]::GetBytes(65000).CopyTo($data, 12); [BitConverter]::GetBytes((ToFt $now)).CopyTo($data, 60)
        $h = [Fixture.Hive]::new()
        $h.Set($key, [PcCheck.RegistryArtifacts]::Rot13('{6D809377-6AF0-444B-8957-A3773F02200E}\Tool\t.exe'), 3, $data)
        $h.Set($key, [PcCheck.RegistryArtifacts]::Rot13('C:\Users\bob\never.exe'), 3, [byte[]]::new(72))
        $h.Set($key, [PcCheck.RegistryArtifacts]::Rot13('UEME_CTLSESSION'), 3, [byte[]]::new(1612))
        $r = [PcCheck.RegistryArtifacts]::UserAssist($ctx, $bob, (RegRoot $h))
        $r.Count | Should -Be 3
        $r[0].Path | Should -Be 'C:\Program Files\Tool\t.exe'
        $r[0].RawValue | Should -Be '{6Q809377-6NS0-444O-8957-N3773S02200R}\Gbby\g.rkr'
        $r[0].Decoded | Should -Be '{6D809377-6AF0-444B-8957-A3773F02200E}\Tool\t.exe'
        $r[0].RunCount | Should -Be 7; $r[0].Kind | Should -Be 'Executed'; $r[0].TimeUtc | Should -Be $now; $r[0].User | Should -Be 'bob'
        $r[0].Detail | Should -Match 'focus count 9, focus time 0.00:01:05'
        $r[1].Kind | Should -Be 'Present'; $r[1].TimeUtc | Should -BeNullOrEmpty
        $r[2].Detail | Should -Match '^not a program entry'; $r[2].Path | Should -BeNullOrEmpty
    }
    It 'reads BAM in both places' {
        $data = [byte[]]::new(24); [BitConverter]::GetBytes((ToFt $now)).CopyTo($data, 0)
        $h = [Fixture.Hive]::new()
        $h.Set("bam\State\UserSettings\$($bob.Sid)", '\Device\HarddiskVolume3\Games\x.exe', 3, $data)
        $h.Set("bam\State\UserSettings\$($bob.Sid)", 'Version', 4, [byte[]](1, 0, 0, 0))
        $h.Set("bam\UserSettings\$($bob.Sid)", 'Microsoft.WindowsStore_8wekyb3d8bbwe', 3, $data)
        $r = [PcCheck.RegistryArtifacts]::Moderator($ctx, 'BAM', (RegRoot $h).Open('bam'))
        $r.Count | Should -Be 2
        $r[0].Path | Should -Be 'C:\Games\x.exe'; $r[0].TimeUtc | Should -Be $now; $r[0].User | Should -Be 'bob'; $r[0].Kind | Should -Be 'Executed'
        $r[1].Path | Should -BeNullOrEmpty; $r[1].FileName | Should -Be 'Microsoft.WindowsStore_8wekyb3d8bbwe'
        [PcCheck.RegistryArtifacts]::BamFact(4).Findings[0].RuleId | Should -Be 'ART_BAM_DISABLED'
        [PcCheck.RegistryArtifacts]::BamFact(1).Findings.Count | Should -Be 0
    }
    It 'reads FeatureUsage, RunMRU, the compatibility store and MuiCache' {
        $e = 'Software\Microsoft\Windows\CurrentVersion\Explorer\'
        $h = [Fixture.Hive]::new()
        $h.Set("${e}FeatureUsage\AppSwitched", 'C:\Games\x.exe', 4, [byte[]](12, 0, 0, 0))
        $h.Text("${e}RunMRU", 'a', 'cmd\1'); $h.Text("${e}RunMRU", 'b', '"D:\My Tools\x.bat" /q\1'); $h.Text("${e}RunMRU", 'MRUList', 'ba')
        $h.Set('Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store', 'C:\Users\bob\a.exe', 3, [byte[]](1..40))
        $m = 'Local Settings\Software\Microsoft\Windows\Shell\MuiCache'
        $h.Text($m, 'C:\Games\x.exe.FriendlyAppName', 'X Game'); $h.Text($m, 'C:\Games\x.exe.ApplicationCompany', 'X Corp'); $h.Set($m, 'LangID', 3, [byte[]](9, 4))
        $k = RegRoot $h
        $f = [PcCheck.RegistryArtifacts]::FeatureUsage($ctx, $bob, $k)
        $f[0].Path | Should -Be 'C:\Games\x.exe'; $f[0].Detail | Should -Match '12 times'; $f[0].Kind | Should -Be 'Present'
        $run = [PcCheck.RegistryArtifacts]::RunMru($ctx, $bob, $k)
        $run.Count | Should -Be 2
        $run[0].Decoded | Should -Be 'cmd'; $run[0].TimeUtc | Should -BeNullOrEmpty
        $run[1].Path | Should -Be 'D:\My Tools\x.bat'; $run[1].TimeUtc | Should -Not -BeNullOrEmpty
        $c = [PcCheck.RegistryArtifacts]::CompatibilityStore($ctx, $bob, $k)
        $c[0].Path | Should -Be 'C:\Users\bob\a.exe'; $c[0].Detail | Should -Match 'data 0102'
        $mui = [PcCheck.RegistryArtifacts]::MuiCache($ctx, $bob, $k)
        $mui.Count | Should -Be 1; $mui[0].Path | Should -Be 'C:\Games\x.exe'; $mui[0].Detail | Should -Be 'name: X Game; company: X Corp'
    }
    It 'reads ShimCache with a header of <Header> bytes and survives damage' -ForEach @(@{ Header = 0x30 }, @{ Header = 0x34 }) {
        $m = [IO.MemoryStream]::new(); $w = [IO.BinaryWriter]::new($m)
        $w.Write([int]$Header); $w.Write([byte[]]::new($Header - 4))
        foreach ($p in 'SYSVOL\Windows\a.exe', 'C:\Temp\cheat.exe') {
            $b = [Text.Encoding]::Unicode.GetBytes($p)
            $w.Write([Text.Encoding]::ASCII.GetBytes('10ts')); $w.Write([int]0); $w.Write([int](2 + $b.Length + 8 + 4 + 4))
            $w.Write([uint16]$b.Length); $w.Write($b); $w.Write([long](ToFt $now)); $w.Write([int]4); $w.Write([int]1)
        }
        $data = $m.ToArray(); $r = [PcCheck.CollectorResult]::new('t')
        [PcCheck.RegistryArtifacts]::ParseShimCache($ctx.Paths, $data, 'L', $r)
        $r.Errors.Count | Should -Be 0
        $r.Evidence.Path -join ',' | Should -Be 'C:\Windows\a.exe,C:\Temp\cheat.exe'
        $r.Evidence[1].Kind | Should -Be 'Modified'; $r.Evidence[1].TimeUtc | Should -Be $now
        $r2 = [PcCheck.CollectorResult]::new('t')
        [PcCheck.RegistryArtifacts]::ParseShimCache($ctx.Paths, $data[0..($data.Length - 9)], 'L', $r2)
        $r2.Evidence.Count | Should -Be 1; $r2.Errors.Count | Should -Be 1
    }
    It 'reads Amcache programs and drivers' {
        $h = [Fixture.Hive]::new(); $sha = 'ab' * 20
        $k = 'Root\InventoryApplicationFile\x.exe|1234'
        $h.Text($k, 'LowerCaseLongPath', 'c:\users\bob\x.exe'); $h.Text($k, 'FileId', "0000$sha"); $h.Text($k, 'Publisher', 'acme'); $h.Text($k, 'LinkDate', '01/02/2025 03:04:05'); $h.Set($k, 'Size', 11, [byte[]](0, 1, 0, 0, 0, 0, 0, 0))
        $h.Text('Root\InventoryDriverBinary\c:/windows/temp/evil.sys', 'DriverId', "0000$sha")
        $h.Text('Root\InventoryDriverBinary\c:/windows/system32/drivers/ok.sys', 'DriverCompany', 'Microsoft')
        $f = [PcCheck.RegistryArtifacts]::AmcacheFiles($ctx.Paths, (RegRoot $h))
        $f[0].Path | Should -Be 'C:\users\bob\x.exe'
        $f[0].Detail | Should -Match "^SHA1 $sha; size 256; publisher acme; link date 01/02/2025 03:04:05"
        $d = [PcCheck.RegistryArtifacts]::AmcacheDrivers($ctx.Paths, (RegRoot $h))
        ($d | Where-Object FileName -EQ 'evil.sys').Findings[0].RuleId | Should -Be 'ART_DRIVER_USER_PATH'
        ($d | Where-Object FileName -EQ 'ok.sys').Findings.Count | Should -Be 0
    }
    It 'reads the PCA files in <Name>' -ForEach @(@{ Name = 'UTF-16'; Enc = [Text.Encoding]::Unicode }, @{ Name = 'single-byte text'; Enc = [Text.Encoding]::ASCII }) {
        $r = [PcCheck.RegistryArtifacts]::PcaLaunches($ctx, $Enc.GetBytes("C:\Program Files\Everything\Everything.exe|2022-12-28 16:06:24.212`r`nC:\broken`r`n"), 'f')
        $r.Count | Should -Be 2
        $r[0].Path | Should -Be 'C:\Program Files\Everything\Everything.exe'; $r[0].Kind | Should -Be 'Executed'
        $r[0].TimeUtc | Should -Be ([datetime]::new(2022, 12, 28, 16, 6, 24, 212, [DateTimeKind]::Utc))
        $r[1].Kind | Should -Be 'Present'
        $g = [PcCheck.RegistryArtifacts]::PcaGeneral($ctx, $Enc.GetBytes("2022-05-12 21:32:42.556|2|%USERPROFILE%\appdata\git.exe|git|the git project|2.35|0006abcd|Abnormal process exit with code 0x1`r`n"), 'f')
        $g[0].Path | Should -Be 'C:\Users\bob\appdata\git.exe'; $g[0].Kind | Should -Be 'Present'
        $g[0].Detail | Should -Match 'type 2 \(program ended with an error code\); description git; vendor the git project; version 2.35; program ID 0006abcd'
    }
    It 'finds the program in a command line' {
        [PcCheck.RegistryArtifacts]::ProgramOf('"C:\a b\c.exe" -k') | Should -Be 'C:\a b\c.exe'
        [PcCheck.RegistryArtifacts]::ProgramOf('C:\a b\c.exe -k d.exe') | Should -Be 'C:\a b\c.exe'
        [PcCheck.RegistryArtifacts]::ProgramOf('\SystemRoot\System32\drivers\x.sys') | Should -Be '\SystemRoot\System32\drivers\x.sys'
        [PcCheck.RegistryArtifacts]::ProgramOf('notepad') | Should -BeNullOrEmpty
    }
}

Describe 'Change journal' {
    BeforeAll {
        function Analyze([byte[][]]$Records) {
            $buffer = [byte[]]::new(8) + ($Records | ForEach-Object { $_ })
            $list = [Collections.Generic.List[PcCheck.UsnRecord]]::new()
            $null = [PcCheck.UsnParser]::Parse($buffer, $buffer.Length, $list)
            $a = [PcCheck.UsnAnalyzer]::new([Func[uint64, string]] { param($id) if ($id -eq 1) { 'C:\Users\bob' } elseif ($id -eq 2) { 'C:\Windows\WinSxS\x' } elseif ($id -eq 3) { 'C:\Windows\Prefetch' } elseif ($id -eq 4) { 'C:\$Recycle.Bin\S-1' } else { [NullString]::Value } })
            $a.Add($list)
            , $a.Changes('C:\Windows')
        }
        $t = ToFt $now
    }
    It 'lists deletions and renames, and rebuilds folders that are gone' {
        $del = 0x80000200L
        $c = Analyze @(
            [Fixture.Usn]::Record(50, 1, $t, $del, 0x10, 'loader'), [Fixture.Usn]::Record(51, 50, $t, $del, 0x20, 'cheat.exe'),
            [Fixture.Usn]::Record(52, 2, $t, $del, 0x20, 'update.dll'), [Fixture.Usn]::Record(53, 1, $t, $del, 0x20, 'notes.txt'),
            [Fixture.Usn]::Record(54, 1, $t, 0x1000, 0x20, 'hack.exe'), [Fixture.Usn]::Record(54, 1, $t, 0x2000, 0x20, 'photo.jpg'), [Fixture.Usn]::Record(54, 1, $t, 0x80002000L, 0x20, 'photo.jpg'),
            [Fixture.Usn]::Record(55, 1, $t, 0x1000, 0x20, 'b.exe'), [Fixture.Usn]::Record(55, 4, $t, 0x2000, 0x20, '$RAB12CD.exe'),
            [Fixture.Usn]::Record(56, 1, $t, 0x1000, 0x20, 'x.crdownload'), [Fixture.Usn]::Record(56, 1, $t, 0x2000, 0x20, 'setup.exe'),
            [Fixture.Usn]::Record(57, 99, $t, $del, 0x20, 'lost.exe'), [Fixture.Usn]::Record(58, 3, $t, $del, 0x20, 'EVIL.EXE-0BD30981.pf')
        )
        $e = $c | ForEach-Object { [PcCheck.UsnJournal]::ToEvidence($_, 'C:', $ctx) }
        $e.Count | Should -Be 6
        $x = $e | Where-Object FileName -EQ 'cheat.exe'; $x.Path | Should -Be 'C:\Users\bob\loader\cheat.exe'; $x.Kind | Should -Be 'Deleted'; $x.User | Should -Be 'bob'
        ($e | Where-Object FileName -EQ 'hack.exe').Detail | Should -Be 'renamed or moved to C:\Users\bob\photo.jpg'
        $x = $e | Where-Object FileName -EQ 'b.exe'; $x.Kind | Should -Be 'Deleted'; $x.Detail | Should -Match 'Recycle Bin'
        $x = $e | Where-Object FileName -EQ 'setup.exe'; $x.Path | Should -Be 'C:\Users\bob\setup.exe'; $x.Detail | Should -Match 'from C:\\Users\\bob\\x.crdownload'
        $x = $e | Where-Object FileName -EQ 'lost.exe'; $x.Path | Should -BeNullOrEmpty; $x.Detail | Should -Match 'no longer exists'
        $x = $e | Where-Object FileName -EQ 'EVIL.EXE'; $x.Path | Should -BeNullOrEmpty; $x.Detail | Should -Match 'had run on this PC'
    }
    It 'flags a mass deletion of prefetch files, but not a few' {
        $many = 1..60 | ForEach-Object { [PcCheck.UsnChange]@{ Kind = 'Deleted'; Folder = 'C:\Windows\Prefetch'; Name = "A$_.EXE-0BD30981.pf"; TimeUtc = $now.AddMilliseconds($_ * 100) } }
        $f = [PcCheck.UsnJournal]::PrefetchDeletions([Collections.Generic.List[PcCheck.UsnChange]]$many, 'C:\Windows')
        $f[0].Findings[0].RuleId | Should -Be 'ART_PREFETCH_CLEARED'
        $f = [PcCheck.UsnJournal]::PrefetchDeletions([Collections.Generic.List[PcCheck.UsnChange]]$many[0..20], 'C:\Windows')
        $f[0].Findings.Count | Should -Be 0
    }
    It 'judges the age of the journal' {
        $old = $now.AddDays(-300)
        [PcCheck.UsnJournal]::JournalFact('C:', $true, $null, $null, -1, $old, $now).Findings[0].RuleId | Should -Be 'ART_USN_OFF'
        [PcCheck.UsnJournal]::JournalFact('D:', $false, $null, $null, -1, $old, $now).Findings.Count | Should -Be 0
        [PcCheck.UsnJournal]::JournalFact('C:', $true, $now.AddDays(-1), $null, 9, $old, $now).Findings[0].RuleId | Should -Be 'ART_USN_RECREATED'
        [PcCheck.UsnJournal]::JournalFact('C:', $true, $old, $null, 9, $old, $now).Findings.Count | Should -Be 0
        [PcCheck.UsnJournal]::JournalFact('C:', $true, $now.AddDays(-1), $null, 9, $now.AddDays(-1), $now).Findings.Count | Should -Be 0
    }
    It 'stops at damaged records' {
        $good = [byte[]]::new(8) + [Fixture.Usn]::Record(1, 1, $t, 0x200, 0, 'a.exe') + [Fixture.Usn]::Record(1, 1, $t, 0x200, 0, 'b.exe')
        $random = [Random]::new(4)
        foreach ($n in 1..400) {
            $bad = [byte[]]$good.Clone(); foreach ($k in 1..3) { $bad[$random.Next($bad.Length)] = $random.Next(256) }
            $list = [Collections.Generic.List[PcCheck.UsnRecord]]::new()
            { $null = [PcCheck.UsnParser]::Parse($bad, $bad.Length, $list) } | Should -Not -Throw
        }
    }
}

Describe 'Cancellation' {
    It 'keeps what every part found, also of parts that stopped, failed or hang' {
        $ms = [long]0
        $r = [ArtifactParts.Parts]::Run(500, $true, [ref]$ms)
        $r.Evidence.FileName -join ',' | Should -Be 'stopped,broken,stuck,fine'
        $r.Facts.Count | Should -Be 1; $r.Status | Should -Be 'partial'; $ms | Should -BeLessThan 8000
        $r.Errors -join '|' | Should -Be 'own error|Stopped: stopped before it finished|Broken: bad data|Stuck: did not end after the scan was stopped; only what it had found by then is shown'
    }
    It 'waits for slow parts when nothing was cancelled' {
        $ms = [long]0
        ([ArtifactParts.Parts]::Run(0, $false, [ref]$ms)).Evidence.FileName -join ',' | Should -Be 'stopped,broken,stuck,late,fine'
    }
    It 'stops the hive copy tool at once' {
        $source = [Threading.CancellationTokenSource]::new(400); $p = [Diagnostics.Process]::Start('sleep', '30'); $w = [Diagnostics.Stopwatch]::StartNew()
        $thrown = $null; try { $null = [PcCheck.HiveFiles]::WaitOrKill($p, 20000, $source.Token) } catch { $thrown = $_.Exception.GetBaseException() }
        $thrown | Should -BeOfType ([OperationCanceledException])
        $w.ElapsedMilliseconds | Should -BeLessThan 5000; $p.HasExited | Should -BeTrue
        $p = [Diagnostics.Process]::Start('sleep', '30')
        [PcCheck.HiveFiles]::WaitOrKill($p, 300, [Threading.CancellationToken]::None) | Should -BeFalse; $p.HasExited | Should -BeTrue
        [PcCheck.HiveFiles]::WaitOrKill([Diagnostics.Process]::Start('sleep', '0'), 5000, [Threading.CancellationToken]::None) | Should -BeTrue
    }
    It 'evaluates the change journal only as far as time allows, newest first' {
        $a = [PcCheck.UsnAnalyzer]::new([Func[uint64, string]] { param($id) 'C:\d' })
        $a.Add([PcCheck.UsnRecord[]](1..5 | ForEach-Object { $u = [PcCheck.UsnRecord]::new(); $u.File = $_; $u.Name = "f$_.exe"; $u.Reason = 0x200; $u.TimeUtc = $now.AddMinutes($_); $u }))
        $script:left = 2
        $list = $a.Changes('C:\Windows', [Func[bool]] { $script:left-- -le 0 })
        $list.Name -join ',' | Should -Be 'f5.exe,f4.exe'; $a.Cut | Should -BeTrue
        $a.Changes('C:\Windows').Count | Should -Be 5; $a.Cut | Should -BeFalse
    }
}

Describe 'Rules files' {
    It '<Name> is valid and covers every rule its code uses' -ForEach @(
        @{ Name = 'rules.ART_.json'; Prefix = 'ART_'; Code = 'native/2*.cs' }, @{ Name = 'rules.EVT_.json'; Prefix = 'EVT_'; Code = 'collectors/Events.ps1' }
    ) {
        $src = Join-Path (Split-Path $PSScriptRoot -Parent) 'src'
        $json = Get-Content "$src/rules/$Name" -Raw | ConvertFrom-Json
        $ids = $json.rules.PSObject.Properties.Name
        foreach ($p in $json.rules.PSObject.Properties) {
            $p.Name | Should -BeLike "$Prefix*"
            $p.Value.title | Should -Not -BeNullOrEmpty; $p.Value.explain | Should -Not -BeNullOrEmpty
            $p.Value.group | Should -BeIn 'identity', 'name', 'origin', 'structure', 'behaviour', 'location', 'trust', 'device', 'tamper', 'tweak'
        }
        $used = Get-ChildItem "$src/$Code" | Select-String "\b$Prefix[A-Z_]+\b" -AllMatches -CaseSensitive | ForEach-Object { $_.Matches.Value } | Sort-Object -Unique
        if ($json.defenderFamilies) { $used += $json.defenderFamilies.rule }
        $used | ForEach-Object { $_ | Should -BeIn $ids }
        $ids | ForEach-Object { $_ | Should -BeIn $used }
    }
    It 'are pure ASCII, like the code' {
        $src = Join-Path (Split-Path $PSScriptRoot -Parent) 'src'
        foreach ($f in 'rules/rules.ART_.json', 'rules/rules.EVT_.json', 'collectors/Artifacts.ps1', 'collectors/Events.ps1', 'native/20-Prefetch.cs', 'native/21-RegistryArtifacts.cs', 'native/22-RegfHive.cs', 'native/23-UsnJournal.cs') {
            [IO.File]::ReadAllText("$src/$f") | Should -Not -Match '[^\x00-\x7F]' -Because $f
        }
    }
}

Describe 'Events.ps1' {
    BeforeAll {
        $src = Join-Path (Split-Path $PSScriptRoot -Parent) 'src'
        $ctx.Rules['rules.EVT_.json'] = [IO.File]::ReadAllText("$src/rules/rules.EVT_.json")
        function New-Event([int]$Id, [datetime]$Time, $Data, [string]$UserData) {
            $body = if ($UserData) { "<UserData>$UserData</UserData>" } else { '<EventData>' + (($Data.GetEnumerator() | ForEach-Object { "<Data Name=`"$($_.Key)`">$([Security.SecurityElement]::Escape([string]$_.Value))</Data>" }) -join '') + '</EventData>' }
            $e = [pscustomobject]@{ Id = $Id; TimeCreated = $Time; Xml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>$Id</EventID></System>$body</Event>" }
            $e | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $this.Xml } -PassThru
        }
        # Stands in for the Windows cmdlet, with the same error IDs. It supports only what Events.ps1 uses.
        function global:Get-WinEvent {
            [CmdletBinding()] param([string]$LogName, [string]$FilterXPath, [int]$MaxEvents, [string]$ListLog, [switch]$Oldest)
            $log = $global:FakeLogs[$(if ($ListLog) { $ListLog } else { $LogName })]
            if ($null -eq $log) { Write-Error -Message 'no such log' -ErrorId 'NoMatchingLogsFound'; return }
            if ($log -is [string]) { Write-Error -Exception ([Exception]::new('no access', [UnauthorizedAccessException]::new())) -ErrorId 'LogInfoUnavailable'; return }
            if ($ListLog) { return [pscustomobject]@{ RecordCount = $log.Count; IsEnabled = $true } }
            $ids = [regex]::Matches($FilterXPath, 'EventID=(\d+)') | ForEach-Object { [int]$_.Groups[1].Value }
            $hits = @($log | Where-Object { -not $ids -or $_.Id -in $ids } | Sort-Object TimeCreated -Descending:(-not $Oldest) | Select-Object -First $MaxEvents)
            if ($hits.Count -eq 0) { Write-Error -Message 'none' -ErrorId 'NoMatchingEventsFound'; return }
            Write-Error -Message 'a message text is missing' -ErrorId 'x'
            $hits
        }
        $cheat = [ordered]@{ 'Detection ID' = '{1}'; 'Detection Time' = '2025-05-01T10:00:00.000Z'; 'Threat Name' = 'HackTool:Win64/GameHack!rfn'; 'Action Name' = '%%887'; 'Detection User' = 'PC\bob'; 'Process Name' = 'Unknown'; 'Path' = 'containerfile:_C:\Users\bob\a.zip; file:_C:\Users\bob\a.zip->x.exe; file:_C:\Users\bob\hack; tool.exe' }
        $cheatDone = [ordered]@{} ; foreach ($k in $cheat.Keys) { $cheatDone[$k] = $cheat[$k] }; $cheatDone['Action Name'] = 'Quarantine'
        $global:FakeLogs = @{
            'Security' = @(
                (New-Event 4688 $now.AddHours(-1) ([ordered]@{ NewProcessName = 'C:\Games\x.exe'; SubjectUserName = 'bob'; SubjectDomainName = 'PC'; TargetUserName = '-'; ParentProcessName = 'C:\Windows\explorer.exe'; CommandLine = "x.exe <&$([char]0x263A)" })),
                (New-Event 4688 $now.AddHours(-3) ([ordered]@{ NewProcessName = 'C:\Games\x.exe'; SubjectUserName = 'bob'; SubjectDomainName = 'PC'; ParentProcessName = 'C:\Windows\explorer.exe' })),
                (New-Event 4697 $now.AddSeconds(-1) ([ordered]@{ ServiceName = 'evil'; ServiceFileName = '\??\C:\Users\bob\evil.sys'; ServiceType = '0x1'; SubjectUserName = 'bob'; SubjectDomainName = 'PC' })),
                (New-Event 1102 $now.AddDays(-2) $null '<LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog"><SubjectUserName>bob</SubjectUserName><SubjectDomainName>PC</SubjectDomainName></LogFileCleared>')
            )
            'System' = @(
                (New-Event 7045 $now ([ordered]@{ ServiceName = 'evil'; ImagePath = '\??\C:\Users\bob\evil.sys'; ServiceType = 'Kernelmodustreiber'; StartType = 'x'; AccountName = '' })),
                (New-Event 7045 $now ([ordered]@{ ServiceName = 'net'; ImagePath = '\SystemRoot\System32\drivers\net.sys'; ServiceType = 'kernel mode driver'; StartType = 'demand start' })),
                (New-Event 104 $now.AddDays(-9) $null '<LogFileCleared><SubjectUserName>bob</SubjectUserName><Channel>Some-App/Operational</Channel></LogFileCleared>')
            )
            'Microsoft-Windows-Windows Defender/Operational' = @(
                (New-Event 1116 $now.AddMinutes(-9) $cheat), (New-Event 1117 $now.AddMinutes(-8) $cheatDone),
                (New-Event 1116 $now ([ordered]@{ 'Detection ID' = '{2}'; 'Threat Name' = 'Trojan:Win32/Occamy.C'; 'Path' = 'file:_C:\svchost\svchost.exe' }))
            )
            'Microsoft-Windows-CodeIntegrity/Operational' = @(
                (New-Event 3033 $now ([ordered]@{ FileNameLength = 9; FileNameBuffer = '\Device\HarddiskVolume3\a\overlay.dll'; ProcessNameLength = 9; ProcessNameBuffer = '\Device\HarddiskVolume3\g.exe' })),
                (New-Event 3077 $now ([ordered]@{ 'File Name' = '\Device\HarddiskVolume3\Windows\Temp\kd.sys'; 'Process Name' = 'System'; PolicyName = 'Block list' })),
                (New-Event 3099 $now ([ordered]@{ PolicyNameBuffer = 'Block list' }))
            )
        }
        $r = & "$src/collectors/Events.ps1" $ctx
    }
    AfterAll { Remove-Item function:Get-WinEvent; Remove-Variable FakeLogs -Scope Global }

    It 'returns one result and no unexpected errors' {
        @($r).Count | Should -Be 1
        $r | Should -BeOfType ([PcCheck.CollectorResult])
        $r.Errors | Should -BeNullOrEmpty
    }
    It 'merges repeated starts' {
        $e = @($r.Evidence | Where-Object Source -EQ 'Event4688')
        $e.Count | Should -Be 1
        $e[0].RunCount | Should -Be 2; $e[0].AllTimesUtc.Count | Should -Be 2; $e[0].TimeUtc | Should -Be $now.AddHours(-1); $e[0].User | Should -Be 'PC\bob'
        $e[0].Detail | Should -Match 'command line: x.exe <&'
    }
    It 'reports the cheat family as evidence, never as proof' {
        $e = @($r.Evidence | Where-Object Source -EQ 'Defender')
        $e.Count | Should -Be 3
        $hit = $e | Where-Object Path -EQ 'C:\Users\bob\hack; tool.exe'
        $hit.Findings[0].RuleId | Should -Be 'EVT_DEFENDER_CHEAT'; $hit.Detail | Should -Match 'action: Quarantine'; $hit.TimeUtc | Should -Be ([datetime]::new(2025, 5, 1, 10, 0, 0, [DateTimeKind]::Utc))
        ($e | Where-Object Path -EQ 'C:\Users\bob\a.zip').Detail | Should -Match 'inside the archive: x.exe'
        ($e | Where-Object FileName -EQ 'svchost.exe').Findings.Count | Should -Be 0
        $rules = (ConvertFrom-Json $ctx.Rules['rules.EVT_.json']).rules
        @($rules.PSObject.Properties | Where-Object { $_.Value.definitive }).Count | Should -Be 0
        $rules.EVT_DEFENDER_CHEAT.weight | Should -Be 50; $rules.EVT_DEFENDER_CHEAT.title | Should -Match 'game hack or trainer'; $rules.EVT_DEFENDER_CHEAT.explain | Should -Match 'offline'
        $rules.EVT_DEFENDER_CHEAT.weight | Should -BeGreaterThan $rules.EVT_DEFENDER_RELATED.weight
    }
    It 'classifies <Threat> as <Rule>' -ForEach @(
        @{ Threat = 'PUA:Win32/GameHack'; Rule = 'EVT_DEFENDER_CHEAT' }, @{ Threat = 'HackTool:Win32/CheatGame!MTB'; Rule = 'EVT_DEFENDER_CHEAT' }, @{ Threat = 'HackTool:Win32/Cheat.B'; Rule = 'EVT_DEFENDER_RELATED' }
        @{ Threat = 'Trojan:MSIL/GameHack.A!MTB'; Rule = 'EVT_DEFENDER_RELATED' }, @{ Threat = 'HackTool:Win32/CheatEngine.A'; Rule = 'EVT_DEFENDER_DUAL_USE' }
        @{ Threat = 'PWS:Win32/Aimbot'; Rule = $null }, @{ Threat = 'HackTool:Win32/AutoKMS'; Rule = $null }, @{ Threat = ''; Rule = $null }
    ) {
        $src = Join-Path (Split-Path $PSScriptRoot -Parent) 'src'
        $ast = [Management.Automation.Language.Parser]::ParseFile("$src/collectors/Events.ps1", [ref]$null, [ref]$null)
        . ([scriptblock]::Create($ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-DefenderRule' }, $true).Extent.Text))
        Get-DefenderRule $Threat (ConvertFrom-Json $ctx.Rules['rules.EVT_.json']).defenderFamilies | Should -Be $Rule
    }
    It 'pairs the two service events and flags only the driver in a user folder' {
        $e = @($r.Evidence | Where-Object Source -Like 'Event*' | Where-Object Kind -EQ 'Installed')
        $e.Count | Should -Be 2
        $x = $e | Where-Object FileName -EQ 'evil.sys'; $x.Path | Should -Be 'C:\Users\bob\evil.sys'; $x.User | Should -Be 'PC\bob'; $x.Findings[0].RuleId | Should -Be 'EVT_DRIVER_USER_PATH'
        $x = $e | Where-Object FileName -EQ 'net.sys'; $x.Path | Should -Be 'C:\Windows\System32\drivers\net.sys'; $x.Findings.Count | Should -Be 0
    }
    It 'recognises drivers on any Windows language' {
        $old = $global:FakeLogs
        # Get-ItemProperty stands in for the registry, which holds a numeric type for one of the services.
        function global:Get-ItemProperty { [CmdletBinding()] param([string]$LiteralPath, [string]$Name) if ($LiteralPath -like '*\Services\stillthere') { [pscustomobject]@{ Type = 1 } } }
        try {
            $image = 'C:\Users\bob\AppData\Local\Temp\kd.tmp'
            $global:FakeLogs = @{
                'Security' = @(New-Event 4697 $now ([ordered]@{ ServiceName = 'paired'; ServiceFileName = $image; ServiceType = '0x1'; SubjectUserName = 'bob'; SubjectDomainName = 'PC' }))
                'System' = @(
                    (New-Event 7045 $now ([ordered]@{ ServiceName = 'paired'; ImagePath = $image; ServiceType = 'Kernelmodustreiber' })),
                    (New-Event 7045 $now ([ordered]@{ ServiceName = 'stillthere'; ImagePath = $image; ServiceType = 'Kernelmodustreiber' })),
                    (New-Event 7045 $now ([ordered]@{ ServiceName = 'gone'; ImagePath = $image; ServiceType = 'Kernelmodustreiber' })),
                    (New-Event 7045 $now ([ordered]@{ ServiceName = 'updater'; ImagePath = '"C:\Users\bob\AppData\Local\up.exe" /svc'; ServiceType = 'Benutzermodusdienst' })),
                    (New-Event 7045 $now ([ordered]@{ ServiceName = 'plain'; ImagePath = 'C:\Users\bob\x.bin'; ServiceType = 'user mode service' })),
                    (New-Event 7045 $now ([ordered]@{ ServiceName = 'relative'; ImagePath = 'Temp\kd2.sys'; ServiceType = 'x' })))
            }
            $d = & (Join-Path (Split-Path $PSScriptRoot -Parent) 'src/collectors/Events.ps1') $ctx
        } finally { $global:FakeLogs = $old; Remove-Item function:Get-ItemProperty }
        $by = @{}; foreach ($e in $d.Evidence) { if ($e.Detail -match '"(\w+)" installed') { $by[$Matches[1]] = $e } }
        foreach ($n in 'paired', 'stillthere') { $by[$n].Detail | Should -Match '^driver '; $by[$n].Findings.RuleId | Should -Be 'EVT_DRIVER_USER_PATH' }
        $by['gone'].Detail | Should -Match '^service or driver '; $by['gone'].Findings[0].Detail | Should -Match 'could not be read'
        $by['updater'].Detail | Should -Match '^service or driver '; $by['updater'].Findings.Count | Should -Be 0
        $by['plain'].Detail | Should -Match '^service '; $by['plain'].Findings.Count | Should -Be 0
        $by['relative'].Path | Should -Be 'C:\Windows\Temp\kd2.sys'; $by['relative'].Findings.RuleId | Should -Be 'EVT_DRIVER_USER_PATH'
    }
    It 'reads both spellings of the code integrity fields' {
        $e = @($r.Evidence | Where-Object Source -EQ 'CodeIntegrity')
        $e.Count | Should -Be 2
        ($e | Where-Object FileName -EQ 'overlay.dll').Findings.Count | Should -Be 0
        ($e | Where-Object FileName -EQ 'kd.sys').Findings[0].RuleId | Should -Be 'EVT_DRIVER_BLOCKED'
        ($r.Facts | Where-Object Name -EQ 'App Control policies loaded').Value | Should -Be '1'
    }
    It 'scores a cleared Security log and only lists the clearing of an unimportant one' {
        $f = $r.Facts | Where-Object Name -EQ 'Event logs cleared'
        $f.Value | Should -Be 'Once'; $f.Findings[0].RuleId | Should -Be 'EVT_LOG_CLEARED'; $f.Detail | Should -Match 'by PC\\bob'
        ($r.Tables | Where-Object Id -EQ 'log-clears').Rows.Count | Should -Be 2
    }
    It 'reports logs it may not read instead of calling them clean' {
        $global:FakeLogs['Security'] = 'denied'
        $src = Join-Path (Split-Path $PSScriptRoot -Parent) 'src'
        $d = & "$src/collectors/Events.ps1" $ctx
        $d.Status | Should -Be 'partial'
        ($d.Errors -match 'no permission to read the Security log').Count | Should -BeGreaterThan 0
        ($d.Facts | Where-Object Name -EQ 'Event logs cleared').State | Should -Be 'unknown'
        ($d.Facts | Where-Object Name -EQ 'Process creation auditing').State | Should -Be 'unknown'
    }
    It 'keeps the events read before a cancel and draws no conclusion from the rest' {
        $source = [Threading.CancellationTokenSource]::new(); $c = [PcCheck.ScanContext]::new(); $c.Token = $source.Token; $global:FakeCancel = $source
        $last = New-Event 4688 $now.AddHours(-2) ([ordered]@{ NewProcessName = 'C:\b.exe' })
        $last | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $global:FakeCancel.Cancel(); $this.Xml } -Force
        $old = $global:FakeLogs
        $global:FakeLogs = @{ 'Security' = @((New-Event 4688 $now ([ordered]@{ NewProcessName = 'C:\a.exe' })), $last, (New-Event 4688 $now.AddHours(-3) ([ordered]@{ NewProcessName = 'C:\c.exe' }))); 'System' = @() }
        try { $d = & (Join-Path (Split-Path $PSScriptRoot -Parent) 'src/collectors/Events.ps1') $c } finally { $global:FakeLogs = $old; Remove-Variable FakeCancel -Scope Global }
        @($d).Count | Should -Be 1; $d.Status | Should -Be 'partial'
        $d.Evidence.Path | Should -Be 'C:\a.exe', 'C:\b.exe'
        ($d.Facts | Where-Object Name -EQ 'Process creation auditing').Detail | Should -Match '2 events were read before the check stopped'
        ($d.Facts | Where-Object Name -EQ 'Event logs cleared').State | Should -Be 'unknown'
    }
    It 'stops when the scan is cancelled, and says when the family list is missing' {
        $src = Join-Path (Split-Path $PSScriptRoot -Parent) 'src'
        $c = [PcCheck.ScanContext]::new(); $source = [Threading.CancellationTokenSource]::new(); $source.Cancel(); $c.Token = $source.Token
        $old = $global:FakeLogs
        $global:FakeLogs = @{ 'Security' = @(New-Event 4688 $now ([ordered]@{ NewProcessName = 'C:\x.exe' })); 'System' = @(New-Event 7045 $now ([ordered]@{ ServiceName = 'a'; ImagePath = 'C:\a.exe' })) }
        $d = & "$src/collectors/Events.ps1" $c
        @($d).Count | Should -Be 1
        $d.Evidence.Count | Should -Be 0
        $global:FakeLogs = $old
        ($d.Errors -match 'stopped before all events').Count | Should -BeGreaterThan 2
        ($d.Errors -match 'the list is empty').Count | Should -Be 1
        ($d.Facts | Where-Object Name -EQ 'Event logs cleared').State | Should -Be 'unknown' -Because 'a log that was not read to the end cannot show that nothing was cleared'
    }
}
