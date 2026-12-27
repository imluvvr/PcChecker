// Writes the report: JSON, compressed and base64-coded straight into the page, one row at a time.
namespace PcCheck
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.IO;
    using System.IO.Compression;
    using System.Text;

    /// <summary>Forward-only JSON writer. Text comes from the machine under test and may hold anything.</summary>
    public sealed class ReportJson
    {
        private const int MaxText = 8192;
        private const string Hex = "0123456789abcdef";
        private readonly TextWriter _w;
        private bool _comma;
        public ReportJson(TextWriter w) { _w = w; }

        private void Next() { if (_comma) _w.Write(','); _comma = true; }
        public void Open(char bracket) { Next(); _w.Write(bracket); _comma = false; }
        public void Close(char bracket) { _w.Write(bracket); _comma = true; }
        public void Name(string n) { Next(); Raw(n); _w.Write(':'); _comma = false; }

        public void Text(string s)
        {
            Next();
            if (s == null) { _w.Write("null"); return; }
            Raw(s);
        }
        public void Number(long n) { Next(); _w.Write(n.ToString(CultureInfo.InvariantCulture)); }
        public void Flag(bool b) { Next(); _w.Write(b ? "true" : "false"); }
        public void Null() { Next(); _w.Write("null"); }

        private static readonly DateTime Epoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        public void Time(DateTime? t)
        {
            if (t == null) { Null(); return; }
            DateTime u = t.Value.Kind == DateTimeKind.Local ? t.Value.ToUniversalTime() : t.Value;
            Number((u.Ticks - Epoch.Ticks) / TimeSpan.TicksPerMillisecond);
        }

        private void Raw(string s)
        {
            _w.Write('"');
            int end = Math.Min(s.Length, MaxText);
            if (end < s.Length && char.IsHighSurrogate(s[end - 1])) end--;
            int from = 0;                                   // start of the run that needs no escaping
            for (int i = 0; i < end; i++)
            {
                char c = s[i];
                if (c >= ' ' && c != '"' && c != '\\' && c < '\u007f') continue;
                if (char.IsHighSurrogate(c) && i + 1 < end && char.IsLowSurrogate(s[i + 1])) { i++; continue; }
                bool plain = c > '\u009f' && !char.IsSurrogate(c) && c != '\u2028' && c != '\u2029' && c < '\ufffe';
                if (plain) continue;
                Run(s, from, i);
                from = i + 1;
                if (c == '"' || c == '\\') { _w.Write('\\'); _w.Write(c); }
                else { _w.Write("\\u"); for (int k = 12; k >= 0; k -= 4) _w.Write(Hex[(c >> k) & 15]); }
            }
            Run(s, from, end);
            if (end < s.Length) _w.Write("...");
            _w.Write('"');
        }

        private void Run(string s, int from, int to)
        {
            if (to <= from) return;
            if (from == 0 && to == s.Length) _w.Write(s);
            else if (to - from > 32) _w.Write(s.Substring(from, to - from));
            else for (int i = from; i < to; i++) _w.Write(s[i]);
        }
    }

    /// <summary>Base64 as a stream. ToBase64Transform handles three bytes per call, which is far too slow here.</summary>
    internal sealed class Base64Stream : Stream
    {
        private readonly Stream _out;
        private readonly byte[] _in = new byte[3 * 8192];
        private readonly char[] _chars = new char[4 * 8192];
        private readonly byte[] _bytes = new byte[4 * 8192];
        private int _n;
        public Base64Stream(Stream target) { _out = target; }

        public override void Write(byte[] b, int offset, int count)
        {
            while (count > 0)
            {
                int k = Math.Min(count, _in.Length - _n);
                Buffer.BlockCopy(b, offset, _in, _n, k);
                _n += k; offset += k; count -= k;
                if (_n == _in.Length) Emit();
            }
        }
        private void Emit()
        {
            int c = Convert.ToBase64CharArray(_in, 0, _n, _chars, 0);
            for (int i = 0; i < c; i++) _bytes[i] = (byte)_chars[i];
            _out.Write(_bytes, 0, c);
            _n = 0;
        }
        /// <summary>Writes the last, possibly padded group. The target stays open for the rest of the page.</summary>
        public void Finish() { if (_n > 0) Emit(); }
        public override void Flush() { }                    // a partial group cannot be written early
        public override bool CanRead { get { return false; } }
        public override bool CanSeek { get { return false; } }
        public override bool CanWrite { get { return true; } }
        public override long Length { get { throw new NotSupportedException(); } }
        public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
        public override int Read(byte[] b, int o, int c) { throw new NotSupportedException(); }
        public override long Seek(long o, SeekOrigin s) { throw new NotSupportedException(); }
        public override void SetLength(long v) { throw new NotSupportedException(); }
    }

    public static class ReportWriter
    {
        public const string Marker = "__PAYLOAD__";
        private const int MaxEvidencePerFile = 100;
        private static readonly string[] FileColumns =
        {
            "name", "dir", "tier", "score", "ext", "size", "sig", "pub", "created", "modified", "lastRun", "lastRunSource", "runs", "exists", "sha256",
            "company", "product", "description", "original", "version", "zone", "hidden", "findings", "evidence"
        };

        /// <summary>Throws unless the page has the marker exactly once, so that a bad template is noticed before the scan.</summary>
        public static void CheckTemplate(string template)
        {
            int at = (template ?? "").IndexOf(Marker, StringComparison.Ordinal);
            if (at < 0) throw new InvalidDataException("the report template has no " + Marker);
            if (template.IndexOf(Marker, at + Marker.Length, StringComparison.Ordinal) >= 0) throw new InvalidDataException("the report template has " + Marker + " more than once");
        }

        /// <summary>Writes a new file; an existing one is never replaced, and a half-written one is removed.</summary>
        public static void Save(ScanReport report, string template, string path)
        {
            CheckTemplate(template);
            FileStream file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.Read, 1 << 16);
            bool done = false;
            try { using (file) Write(report, template, file); done = true; }
            finally { if (!done) try { File.Delete(path); } catch (IOException) { } catch (UnauthorizedAccessException) { } }
        }

        public static void Write(ScanReport report, string template, Stream target)
        {
            CheckTemplate(template);
            UTF8Encoding utf8 = new UTF8Encoding(false);
            int at = template.IndexOf(Marker, StringComparison.Ordinal);
            byte[] part = utf8.GetBytes(template.Substring(0, at));
            target.Write(part, 0, part.Length);
            Base64Stream b64 = new Base64Stream(target);
            using (GZipStream zip = new GZipStream(b64, CompressionLevel.Optimal, true))
            using (StreamWriter w = new StreamWriter(zip, utf8, 1 << 16))
                WriteJson(report, w);
            b64.Finish();
            part = utf8.GetBytes(template.Substring(at + Marker.Length));
            target.Write(part, 0, part.Length);
        }

        public static void WriteJson(ScanReport r, TextWriter target)
        {
            ReportJson j = new ReportJson(target);
            j.Open('{');
            j.Name("schema"); j.Number(2);
            j.Name("meta"); j.Open('{');
            Pair(j, "tool", r.Meta.Tool); Pair(j, "version", r.Meta.Version); Pair(j, "scanId", r.Meta.ScanId);
            Pair(j, "computer", r.Meta.Computer); Pair(j, "user", r.Meta.User); Pair(j, "game", r.Context.Game); Pair(j, "os", r.Meta.Os);
            j.Name("started"); j.Time(r.Context.StartedUtc);
            j.Name("finished"); j.Time(r.Meta.FinishedUtc);
            j.Name("admin"); j.Flag(r.Context.IsAdmin);
            j.Name("tzOffsetMin"); j.Number(r.Meta.TzOffsetMin);
            j.Name("verdict"); j.Open('{');
            j.Name("tier"); j.Number((int)r.Verdict.Tier);
            Pair(j, "headline", r.Verdict.Headline);
            j.Name("reasons"); Texts(j, r.Verdict.Reasons);
            j.Name("notChecked"); Texts(j, r.Verdict.NotChecked);
            j.Close('}');
            j.Close('}');

            j.Name("counts"); j.Open('{');
            Counts(j, "files", r.FileCounts); Counts(j, "devices", r.DeviceCounts); Counts(j, "downloads", r.DownloadCounts);
            j.Close('}');

            j.Name("rules"); j.Open('{');
            foreach (RuleDef d in r.Rules.Values)
            {
                j.Name(d.Id); j.Open('{');
                Pair(j, "title", d.Title); Pair(j, "explain", d.Explain);
                j.Name("weight"); j.Number(d.Weight);
                j.Name("definitive"); j.Flag(d.Definitive);
                Pair(j, "group", d.Group);
                j.Close('}');
            }
            j.Close('}');

            Files(j, r.Files);
            Devices(j, r.Devices);
            Downloads(j, r.Downloads);
            EvidenceLists(j, r);

            j.Name("facts"); j.Open('[');
            foreach (SystemFact f in r.Facts)
            {
                j.Open('{');
                Pair(j, "group", f.Group); Pair(j, "name", f.Name); Pair(j, "value", f.Value); Pair(j, "state", f.State); Pair(j, "detail", f.Detail);
                j.Name("tier"); j.Number((int)f.Tier);
                j.Name("score"); j.Number(f.Score);
                j.Name("findings"); Findings(j, f.Findings);
                j.Close('}');
            }
            j.Close(']');

            j.Name("tables"); j.Open('[');
            foreach (DataTableResult t in r.Tables)
            {
                j.Open('{');
                Pair(j, "id", t.Id); Pair(j, "tab", t.Tab); Pair(j, "title", t.Title); Pair(j, "note", t.Note);
                j.Name("columns"); Texts(j, t.Columns);
                j.Name("rows"); j.Open('[');
                foreach (string[] row in t.Rows) Texts(j, row);
                j.Close(']');
                j.Close('}');
            }
            j.Close(']');

            j.Name("collectors"); j.Open('[');
            foreach (CollectorResult c in r.Collectors)
            {
                j.Open('{');
                Pair(j, "name", c.Name); Pair(j, "status", c.Status);
                j.Name("ms"); j.Number(c.ElapsedMs);
                j.Name("errors"); Texts(j, c.Errors);
                j.Close('}');
            }
            j.Close(']');
            j.Close('}');
            target.Flush();
        }

        private static void Pair(ReportJson j, string name, string value) { j.Name(name); j.Text(value); }
        private static void Texts(ReportJson j, IEnumerable<string> list) { j.Open('['); if (list != null) foreach (string s in list) j.Text(s); j.Close(']'); }
        private static void Counts(ReportJson j, string name, int[] n) { j.Name(name); j.Open('['); foreach (int i in n) j.Number(i); j.Close(']'); }

        private static void Findings(ReportJson j, List<Finding> list)
        {
            j.Open('[');
            foreach (Finding f in list) if (f != null) { j.Open('['); j.Text(f.RuleId); j.Text(f.Detail); j.Close(']'); }
            j.Close(']');
        }

        private static int IndexOf(Dictionary<string, int> map, List<string> list, string s)
        {
            if (string.IsNullOrEmpty(s)) return -1;
            int i;
            if (!map.TryGetValue(s, out i)) { i = list.Count; map[s] = i; list.Add(s); }
            return i;
        }

        private static string DirOf(FileRecord f)
        {
            if (f.Path == null) return null;
            int i = f.Path.LastIndexOf('\\');
            return i < 0 ? null : f.Path.Substring(0, i == 2 ? 3 : i);     // keep the slash of a drive root
        }

        private static void Files(ReportJson j, List<FileRecord> files)
        {
            List<string> dirs = new List<string>(), pubs = new List<string>();
            Dictionary<string, int> dirMap = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase), pubMap = new Dictionary<string, int>(StringComparer.Ordinal);
            int[] dir = new int[files.Count];
            for (int i = 0; i < files.Count; i++) { dir[i] = IndexOf(dirMap, dirs, DirOf(files[i])); IndexOf(pubMap, pubs, files[i].Publisher); }
            j.Name("dirs"); Texts(j, dirs);
            j.Name("pubs"); Texts(j, pubs);

            j.Name("files"); j.Open('{');
            j.Name("cols"); Texts(j, FileColumns);
            j.Name("rows"); j.Open('[');
            for (int i = 0; i < files.Count; i++)
            {
                FileRecord f = files[i];
                j.Open('[');
                j.Text(f.Name); j.Number(dir[i]); j.Number((int)f.Tier); j.Number(f.Score); j.Text(f.Ext); j.Number(f.Size); j.Number((int)f.Signature);
                j.Number(IndexOf(pubMap, pubs, f.Publisher)); j.Time(f.CreatedUtc); j.Time(f.ModifiedUtc); j.Time(f.LastRunUtc); j.Text(f.LastRunSource);
                j.Number(f.RunCount); j.Flag(f.Exists); j.Text(f.Sha256); j.Text(f.Company); j.Text(f.Product); j.Text(f.Description);
                j.Text(f.OriginalName); j.Text(f.FileVersion); j.Text(f.Zone); j.Flag(f.Hidden);
                Findings(j, f.Findings);
                FileEvidence(j, f.Evidence);
                j.Close(']');
            }
            j.Close(']');
            j.Close('}');
        }

        private static void FileEvidence(ReportJson j, List<Evidence> list)
        {
            j.Open('[');
            int skipped = Math.Max(0, list.Count - MaxEvidencePerFile);
            // The newest entries matter most; the complete lists are in the prefetch, registry and event sections.
            if (skipped > 0) { list = new List<Evidence>(list); list.Sort((a, b) => (b.TimeUtc ?? DateTime.MinValue).CompareTo(a.TimeUtc ?? DateTime.MinValue)); }
            for (int i = 0; i < list.Count - skipped; i++)
            {
                Evidence e = list[i];
                j.Open('['); j.Text(e.Source); j.Number((int)e.Kind); j.Time(e.TimeUtc); j.Text(e.User); j.Text(e.Detail); j.Close(']');
            }
            if (skipped > 0)
            { j.Open('['); j.Text("PcCheck"); j.Number(0); j.Null(); j.Null(); j.Text(skipped.ToString(CultureInfo.InvariantCulture) + " older entries are not repeated here"); j.Close(']'); }
            j.Close(']');
        }

        private static void Devices(ReportJson j, List<DeviceRecord> devices)
        {
            j.Name("devices"); j.Open('[');
            foreach (DeviceRecord d in devices)
            {
                j.Open('{');
                Pair(j, "name", d.Name); Pair(j, "id", d.InstanceId); Pair(j, "bus", d.Bus); Pair(j, "class", d.Class); Pair(j, "vendor", d.Vendor); Pair(j, "status", d.Status);
                j.Name("present"); j.Flag(d.Present);
                Pair(j, "driver", d.Driver);
                j.Name("lastSeen"); j.Time(d.LastSeenUtc);
                j.Name("tier"); j.Number((int)d.Tier);
                j.Name("score"); j.Number(d.Score);
                j.Name("props"); j.Open('[');
                foreach (KeyValuePair<string, string> p in d.Props) { j.Open('['); j.Text(p.Key); j.Text(p.Value); j.Close(']'); }
                j.Close(']');
                j.Name("findings"); Findings(j, d.Findings);
                j.Close('}');
            }
            j.Close(']');
        }

        private static void Downloads(ReportJson j, List<DownloadRecord> downloads)
        {
            j.Name("downloads"); j.Open('[');
            foreach (DownloadRecord d in downloads)
            {
                j.Open('{');
                Pair(j, "browser", d.Browser); Pair(j, "profile", d.Profile); Pair(j, "user", d.User); Pair(j, "target", d.TargetPath);
                Pair(j, "url", d.Url); Pair(j, "referrer", d.Referrer); Pair(j, "tab", d.TabUrl);
                j.Name("time"); j.Time(d.TimeUtc);
                j.Name("bytes"); j.Number(d.Bytes);
                Pair(j, "state", d.State);
                j.Name("chain"); Texts(j, d.Chain);
                j.Name("tier"); j.Number((int)d.Tier);
                j.Name("score"); j.Number(d.Score);
                j.Name("findings"); Findings(j, d.Findings);
                j.Close('}');
            }
            j.Close(']');
        }

        // Prefetch and registry rows have no findings of their own in the page, so what a rule said goes into the detail.
        private static string DetailWithFindings(ScanReport r, Evidence e)
        {
            StringBuilder sb = new StringBuilder(e.Detail);
            foreach (Finding f in e.Findings)
            {
                RuleDef d;
                if (f == null || f.RuleId == null || !r.Rules.TryGetValue(f.RuleId, out d)) continue;
                if (sb.Length > 0) sb.Append("; ");
                sb.Append(d.Title);
                if (!string.IsNullOrEmpty(f.Detail)) sb.Append(": ").Append(f.Detail);
            }
            return sb.Length == 0 ? null : sb.ToString();
        }

        private static void EvidenceLists(ReportJson j, ScanReport r)
        {
            j.Name("prefetch"); j.Open('[');
            foreach (EvidenceRow row in r.Prefetch)
            {
                Evidence e = row.Item;
                j.Open('{');
                Pair(j, "name", e.FileName); Pair(j, "path", e.Path);
                j.Name("runs"); if (e.RunCount == null) j.Null(); else j.Number(e.RunCount.Value);
                j.Name("times"); j.Open('[');
                if (e.AllTimesUtc.Count == 0 && e.TimeUtc != null) j.Time(e.TimeUtc);
                foreach (DateTime t in e.AllTimesUtc) j.Time(t);
                j.Close(']');
                Pair(j, "file", e.Location); Pair(j, "detail", DetailWithFindings(r, e));
                j.Name("tier"); j.Number((int)row.Tier);
                Pair(j, "tierFrom", row.TierFrom);
                j.Close('}');
            }
            j.Close(']');

            j.Name("registry"); j.Open('[');
            foreach (EvidenceRow row in r.Registry)
            {
                Evidence e = row.Item;
                j.Open('{');
                Pair(j, "source", e.Source); Pair(j, "location", e.Location); Pair(j, "raw", e.RawValue); Pair(j, "decoded", e.Decoded); Pair(j, "path", e.Path ?? e.FileName);
                j.Name("time"); j.Time(e.TimeUtc);
                j.Name("kind"); j.Number((int)e.Kind);
                j.Name("runs"); if (e.RunCount == null) j.Null(); else j.Number(e.RunCount.Value);
                Pair(j, "user", e.User); Pair(j, "detail", DetailWithFindings(r, e));
                j.Name("tier"); j.Number((int)row.Tier);
                Pair(j, "tierFrom", row.TierFrom);
                j.Close('}');
            }
            j.Close(']');

            j.Name("events"); j.Open('[');
            foreach (EvidenceRow row in r.Events)
            {
                Evidence e = row.Item;
                j.Open('{');
                Pair(j, "source", e.Source); Pair(j, "path", string.IsNullOrEmpty(e.Path ?? e.FileName) ? null : e.Path ?? e.FileName);
                j.Name("time"); j.Time(e.TimeUtc);
                j.Name("kind"); j.Number((int)e.Kind);
                Pair(j, "user", e.User); Pair(j, "detail", e.Detail);
                j.Name("tier"); j.Number((int)row.Tier);
                Pair(j, "tierFrom", row.TierFrom);
                j.Name("findings"); Findings(j, e.Findings);
                j.Close('}');
            }
            j.Close(']');
        }
    }
}
