// Merges what the collectors found into one list per kind, applies the rules and works out the verdict.
// Nothing here names a cheat: names, hashes and publishers all come from src/rules.
namespace PcCheck
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.IO;
    using System.Runtime.InteropServices;
    using System.Security.Cryptography;
    using System.Text;
    using System.Threading;

    /// <summary>Small strict JSON reader. The .NET Framework one lives in an assembly that is missing elsewhere,
    /// and it builds far more than the rule files need. Objects become case-insensitive dictionaries.</summary>
    public sealed class EngineJson
    {
        private readonly string _s;
        private int _i;
        private EngineJson(string s) { _s = s; }

        public static object Parse(string text)
        {
            if (text == null) throw new FormatException("no JSON text");
            EngineJson p = new EngineJson(text);
            if (text.Length > 0 && text[0] == '\uFEFF') p._i = 1;
            object v = p.Value(0);
            p.Space();
            if (p._i != text.Length) throw p.Bad("text after the end of the document");
            return v;
        }

        private FormatException Bad(string what) { return new FormatException("JSON: " + what + " at character " + _i.ToString(CultureInfo.InvariantCulture)); }
        private void Space() { while (_i < _s.Length && (_s[_i] == ' ' || _s[_i] == '\t' || _s[_i] == '\r' || _s[_i] == '\n')) _i++; }
        private char Peek() { if (_i >= _s.Length) throw Bad("unexpected end"); return _s[_i]; }

        private object Value(int depth)
        {
            if (depth > 64) throw Bad("nested too deeply");
            Space();
            char c = Peek();
            if (c == '{')
            {
                Dictionary<string, object> o = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
                _i++; Space();
                if (Peek() == '}') { _i++; return o; }
                while (true)
                {
                    Space();
                    if (Peek() != '"') throw Bad("expected a name");
                    string k = Text();
                    Space();
                    if (Peek() != ':') throw Bad("expected ':'");
                    _i++;
                    o[k] = Value(depth + 1);
                    Space();
                    char e = Peek(); _i++;
                    if (e == '}') return o;
                    if (e != ',') throw Bad("expected ',' or '}'");
                }
            }
            if (c == '[')
            {
                List<object> a = new List<object>();
                _i++; Space();
                if (Peek() == ']') { _i++; return a; }
                while (true)
                {
                    a.Add(Value(depth + 1));
                    Space();
                    char e = Peek(); _i++;
                    if (e == ']') return a;
                    if (e != ',') throw Bad("expected ',' or ']'");
                }
            }
            if (c == '"') return Text();
            if (Word("true")) return true;
            if (Word("false")) return false;
            if (Word("null")) return null;
            int start = _i;
            while (_i < _s.Length && "+-.0123456789eE".IndexOf(_s[_i]) >= 0) _i++;
            double d;
            if (_i == start || !double.TryParse(_s.Substring(start, _i - start), NumberStyles.Float, CultureInfo.InvariantCulture, out d)) throw Bad("unexpected text");
            return d;
        }

        private bool Word(string w)
        {
            if (string.CompareOrdinal(_s, _i, w, 0, w.Length) != 0) return false;
            _i += w.Length;
            return true;
        }

        private string Text()
        {
            StringBuilder sb = new StringBuilder();
            _i++;
            while (true)
            {
                char c = Peek(); _i++;
                if (c == '"') return sb.ToString();
                if (c < ' ') throw Bad("control character in text");
                if (c != '\\') { sb.Append(c); continue; }
                c = Peek(); _i++;
                switch (c)
                {
                    case '"': case '\\': case '/': sb.Append(c); break;
                    case 'b': sb.Append('\b'); break;
                    case 'f': sb.Append('\f'); break;
                    case 'n': sb.Append('\n'); break;
                    case 'r': sb.Append('\r'); break;
                    case 't': sb.Append('\t'); break;
                    case 'u':
                        ushort u;
                        if (_i + 4 > _s.Length || !ushort.TryParse(_s.Substring(_i, 4), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out u)) throw Bad("bad \\u escape");
                        sb.Append((char)u); _i += 4; break;
                    default: throw Bad("bad escape");
                }
            }
        }

        // Access helpers: a wrong or missing type reads as "nothing" so that one bad entry cannot stop a scan.
        public static object Get(object o, string key)
        {
            Dictionary<string, object> d = o as Dictionary<string, object>; object v;
            return d != null && d.TryGetValue(key, out v) ? v : null;
        }
        public static string Str(object o, string key) { return Get(o, key) as string; }
        public static bool Flag(object o, string key) { object v = Get(o, key); return v is bool && (bool)v; }
        public static int Int(object o, string key) { object v = Get(o, key); return v is double ? (int)Math.Max(-100000, Math.Min(100000, (double)v)) : 0; }
        public static List<object> Items(object o, string key) { return (Get(o, key) as List<object>) ?? new List<object>(); }
        public static List<string> Strings(object o, string key)
        {
            List<string> r = new List<string>();
            object v = Get(o, key);
            if (v is string) r.Add((string)v);
            foreach (object x in (v as List<object>) ?? new List<object>()) if (x is string) r.Add((string)x);
            return r;
        }
    }

    public sealed class RuleDef
    {
        public string Id, Title, Explain, Group;
        public int Weight;
        public bool Definitive;
    }

    /// <summary>What a name in the detection data stands for.
    /// Known: a cheat or its maker. Feature: a word for what cheats do. Weak: a cheat uses this word, but so does everyone else.</summary>
    public enum NameKind { Known, Feature, Weak, DualUse, Allowed, WeakAllowed }

    public sealed class NameEntry
    {
        public string Label;
        public NameKind Kind;
        public HashSet<string> Games;     // null when it is not tied to a game
        public bool IsFeature;            // a cheat function and not a brand, so "anti" in front of it reverses the meaning
        public bool Always;               // allowed even without a signature
        public bool InGame(string game) { return Games != null && game != null && Games.Contains(game); }
    }

    public struct NameHit
    {
        public NameEntry Entry;
        public string Matched;
    }

    /// <summary>
    /// Finds whole words in names. "esp" matches "my-esp.exe" and "SuperESP.exe" but not "response.exe" or
    /// "esp32.exe". A longer name also matches when it is split up: "engineowning", "Engine Owning", "EngineOwning".
    /// </summary>
    public sealed class NameMatcher
    {
        private const int Digit = 1, Camel = 2, Hard = 3;
        private readonly Dictionary<string, List<NameEntry>> _map = new Dictionary<string, List<NameEntry>>(StringComparer.Ordinal);
        private readonly HashSet<int> _shape = new HashSet<int>();    // first letter and length, checked before a string is built
        private int _maxLen;
        // Work space, so matching allocates nothing for the usual case of no hit. One matcher is used by one thread.
        private char[] _norm = new char[512];
        private int[] _at = new int[512];
        private byte[] _type = new byte[512];

        public int Count { get { return _map.Count; } }

        public static string Key(string phrase)
        {
            StringBuilder sb = new StringBuilder();
            foreach (char c in phrase ?? "") if (char.IsLetterOrDigit(c)) sb.Append(char.ToLowerInvariant(c));
            return sb.ToString();
        }

        public void Add(string phrase, NameEntry entry)
        {
            string k = Key(phrase);
            if (k.Length < 2) return;
            List<NameEntry> list;
            if (!_map.TryGetValue(k, out list)) _map[k] = list = new List<NameEntry>(1);
            foreach (NameEntry e in list)
                if (e.Kind == entry.Kind)
                {
                    if (e.Games == null || entry.Games == null) e.Games = null; else e.Games.UnionWith(entry.Games);
                    return;
                }
            list.Add(entry);
            _shape.Add((k[0] << 8) | Math.Min(k.Length, 255));
            _maxLen = Math.Max(_maxLen, k.Length);
        }

        public List<NameHit> Match(string text)
        {
            if (string.IsNullOrEmpty(text) || _map.Count == 0) return null;
            if (text.Length > 4096) text = text.Substring(0, 4096);
            if (text.Length + 1 > _norm.Length) { _norm = new char[text.Length + 1]; _at = new int[text.Length + 2]; _type = new byte[text.Length + 2]; }

            int n = 0, b = 0;
            bool gap = true;
            char prev = '\0';
            for (int i = 0; i < text.Length; i++)
            {
                char c = text[i];
                if (!char.IsLetterOrDigit(c)) { gap = true; continue; }
                byte t = 0;
                if (gap) t = Hard;
                else if (char.IsDigit(c) != char.IsDigit(prev)) t = Digit;
                else if (char.IsUpper(c) && (char.IsLower(prev) || (char.IsUpper(prev) && i + 1 < text.Length && char.IsLower(text[i + 1])))) t = Camel;
                if (t != 0) { _at[b] = n; _type[b++] = t; }
                _norm[n++] = char.ToLowerInvariant(c);
                prev = c; gap = false;
            }
            if (n == 0) return null;
            _at[b] = n; _type[b] = Hard;

            List<NameHit> hits = null;
            for (int i = 0; i < b; i++)
            {
                bool crossesWord = false;
                for (int j = i + 1; j <= b; j++)
                {
                    int len = _at[j] - _at[i];
                    if (len > _maxLen) break;
                    if (j - 1 > i && _type[j - 1] != Digit) crossesWord = true;
                    if (!_shape.Contains((_norm[_at[i]] << 8) | Math.Min(len, 255))) continue;
                    if (crossesWord && len < 6) continue;                                       // too short to trust when glued together
                    if (len < 5 && (_type[i] == Digit || _type[j] == Digit)) continue;          // "esp32" is not "esp"
                    string key = new string(_norm, _at[i], len);
                    List<NameEntry> found;
                    if (!_map.TryGetValue(key, out found)) continue;
                    bool anti = i > 0 && _at[i] >= 4 && new string(_norm, _at[i] - 4, 4) == "anti";
                    bool sheet = key == "cheat" && n - _at[j] >= 5 && new string(_norm, _at[j], 5) == "sheet";
                    foreach (NameEntry e in found)
                    {
                        if (sheet || (anti && (e.Kind == NameKind.Feature || e.IsFeature))) continue;       // cheat sheet, Anti-Cheat
                        if (hits == null) hits = new List<NameHit>(2);
                        hits.Add(new NameHit { Entry = e, Matched = key });
                    }
                }
            }
            return hits;
        }
    }

    /// <summary>Everything read from src/rules that the engine uses.</summary>
    public sealed class Detections
    {
        private sealed class VersionValue { public string Field; public string Name; public string Rule; }

        public readonly Dictionary<string, RuleDef> Rules = new Dictionary<string, RuleDef>(StringComparer.Ordinal);
        public readonly List<string> Problems = new List<string>();
        public readonly NameMatcher Names = new NameMatcher();
        public readonly HashSet<string> TrustedPublishers = new HashSet<string>(StringComparer.Ordinal);
        private readonly Dictionary<string, string> _hashes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _toolHashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _publishers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _dualUseProducts = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _domains = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, List<VersionValue>> _versions = new Dictionary<string, List<VersionValue>>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _sha512 = new Dictionary<string, string>(StringComparer.Ordinal);

        /// <summary>Number of known cheat names. Zero means that a scan cannot recognise anything by name.</summary>
        public int Families;

        public Detections(IDictionary<string, string> files)
        {
            foreach (KeyValuePair<string, string> f in files)
            {
                string name = PathTools.FileNameOf(f.Key).ToLowerInvariant();
                try
                {
                    if (name.StartsWith("rules.", StringComparison.Ordinal) || name == "rules.json") LoadRules(EngineJson.Parse(f.Value));
                    else if (name == "cheats.json") LoadCheats(EngineJson.Parse(f.Value));
                    else if (name == "trust.json")
                        foreach (string p in EngineJson.Strings(EngineJson.Parse(f.Value), "publishers")) TrustedPublishers.Add(p);
                }
                catch (FormatException ex) { Problems.Add(f.Key + " could not be read: " + ex.Message); }
            }
            if (Rules.Count == 0) Problems.Add("no scoring rules were loaded");
            if (Families == 0) Problems.Add("no list of known cheat names was loaded, so cheats were not looked for by name");
        }

        private void LoadRules(object doc)
        {
            Dictionary<string, object> rules = EngineJson.Get(doc, "rules") as Dictionary<string, object>;
            if (rules == null) throw new FormatException("\"rules\" is missing");
            foreach (string t in EngineJson.Strings(EngineJson.Get(doc, "data"), "featureWords")) Names.Add(t, new NameEntry { Label = t, Kind = NameKind.Feature });
            foreach (KeyValuePair<string, object> r in rules)
                Rules[r.Key] = new RuleDef
                {
                    Id = r.Key, Title = EngineJson.Str(r.Value, "title") ?? r.Key, Explain = EngineJson.Str(r.Value, "explain") ?? "",
                    Group = EngineJson.Str(r.Value, "group") ?? "", Weight = EngineJson.Int(r.Value, "weight"), Definitive = EngineJson.Flag(r.Value, "definitive")
                };
        }

        private void LoadCheats(object doc)
        {
            LoadNames(doc, "families", NameKind.Known);
            LoadNames(doc, "dualUse", NameKind.DualUse);
            LoadNames(doc, "allow", NameKind.Allowed);
            foreach (string t in EngineJson.Strings(doc, "weakAllow")) Names.Add(t, new NameEntry { Label = t, Kind = NameKind.WeakAllowed });
            Dictionary<string, HashSet<string>> weak = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
            foreach (string t in EngineJson.Strings(doc, "weakTokens")) weak[t] = null;
            foreach (KeyValuePair<string, object> game in (EngineJson.Get(doc, "weakByGame") as Dictionary<string, object>) ?? new Dictionary<string, object>())
                foreach (object t in (game.Value as List<object>) ?? new List<object>())
                {
                    if (!(t is string)) continue;
                    HashSet<string> games;
                    if (!weak.TryGetValue((string)t, out games) || games == null) weak[(string)t] = games = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    games.Add(game.Key);
                }
            foreach (KeyValuePair<string, HashSet<string>> w in weak) Names.Add(w.Key, new NameEntry { Label = w.Key, Kind = NameKind.Weak, Games = w.Value });
            int unusable = 0;
            foreach (object o in EngineJson.Items(doc, "hashes"))
            {
                string h = EngineJson.Str(o, "sha256") ?? EngineJson.Str(o, "sha1");
                if (h == null || (h.Length != 64 && h.Length != 40)) { unusable++; continue; }
                Put(_hashes, h, EngineJson.Str(o, "name"));
                if (EngineJson.Flag(o, "tool")) _toolHashes.Add(h);
            }
            foreach (object o in EngineJson.Items(doc, "publishers"))
            {
                string p = o as string ?? EngineJson.Str(o, "publisher");
                if (string.IsNullOrEmpty(p)) unusable++; else Put(_publishers, p, EngineJson.Str(o, "name"));
            }
            foreach (object o in EngineJson.Items(doc, "domains"))
            {
                string h = EngineJson.Str(o, "domain");
                if (string.IsNullOrEmpty(h)) unusable++; else Put(_domains, h, EngineJson.Str(o, "kind") ?? "vendor");
            }
            foreach (object o in EngineJson.Items(doc, "versionValues"))
            {
                string h = EngineJson.Str(o, "sha512"), exact = EngineJson.Str(o, "exact");
                if (!string.IsNullOrEmpty(exact)) h = Sha512(exact);
                if (h == null || h.Length != 128) { unusable++; continue; }
                List<VersionValue> l;
                if (!_versions.TryGetValue(h, out l)) _versions[h] = l = new List<VersionValue>(1);
                l.Add(new VersionValue { Field = EngineJson.Str(o, "field"), Name = EngineJson.Str(o, "name") ?? "known cheat",
                    Rule = EngineJson.Flag(o, "definitive") ? "ENG_VERSION_KNOWN" : EngineJson.Flag(o, "common") ? "ENG_VERSION_COMMON" : "ENG_VERSION_SUSPECT" });
            }
            if (unusable > 0) Problems.Add("cheats.json: " + unusable.ToString(CultureInfo.InvariantCulture) + " entries have a form that is not understood and were not used");
        }

        private static string Sha512(string s)
        { using (SHA512 h = SHA512.Create()) return BitConverter.ToString(h.ComputeHash(new UTF8Encoding(false).GetBytes(s))).Replace("-", ""); }

        private static void Put(Dictionary<string, string> d, string key, string name)
        { if (!string.IsNullOrEmpty(key)) d[key.Trim()] = string.IsNullOrEmpty(name) ? key.Trim() : name; }

        // { "name", "tokens": [..], "games": [..], "productNames": [..] }
        private void LoadNames(object doc, string section, NameKind kind)
        {
            foreach (object o in EngineJson.Items(doc, section))
            {
                string label = EngineJson.Str(o, "name");
                if (string.IsNullOrEmpty(label)) continue;
                List<string> tokens = EngineJson.Strings(o, "tokens"), games = EngineJson.Strings(o, "games");
                if (kind == NameKind.DualUse) foreach (string n in EngineJson.Strings(o, "productNames")) _dualUseProducts[n.Trim()] = label;
                if (kind == NameKind.Known && tokens.Count > 0) Families++;
                foreach (string t in tokens)
                    Names.Add(t, new NameEntry { Label = label, Kind = kind, IsFeature = EngineJson.Flag(o, "feature"), Always = EngineJson.Flag(o, "always"), Games = games.Count == 0 ? null : new HashSet<string>(games, StringComparer.OrdinalIgnoreCase) });
            }
        }

        public string KnownHash(string hash, out bool tool)
        { string n; tool = hash != null && _toolHashes.Contains(hash); return hash != null && _hashes.TryGetValue(hash, out n) ? n : null; }
        public string CheatPublisher(string cn) { string n; return cn != null && _publishers.TryGetValue(cn, out n) ? n : null; }

        public string DualUseProduct(string product) { string n; return product != null && _dualUseProducts.TryGetValue(product.Trim(), out n) ? n : null; }

        /// <summary>The listed domain a URL belongs to, or null. "notexample.com" does not belong to "example.com".</summary>
        public string CheatDomain(string url, out bool seller)
        {
            Uri u;
            seller = false;
            if (_domains.Count == 0 || string.IsNullOrEmpty(url) || !Uri.TryCreate(url, UriKind.Absolute, out u)) return null;
            string h = u.Host.TrimEnd('.');
            while (h.Length > 0)
            {
                string kind;
                if (_domains.TryGetValue(h, out kind)) { seller = kind != "forum"; return h.ToLowerInvariant(); }
                int dot = h.IndexOf('.');
                if (dot < 0) return null;
                h = h.Substring(dot + 1);
            }
            return null;
        }

        /// <summary>Compares the SHA-512 of a version-info value with the known ones, so the data file never spells the value out.</summary>
        public string KnownVersionValue(string field, string value, out string rule)
        {
            rule = null;
            if (_versions.Count == 0 || string.IsNullOrEmpty(value)) return null;
            string h;
            if (!_sha512.TryGetValue(value, out h))
            {
                h = Sha512(value);
                if (!_versions.ContainsKey(h)) h = "";      // keep the cache small: nearly every value ends here
                _sha512[value] = h;
            }
            List<VersionValue> list;
            if (h.Length == 0 || !_versions.TryGetValue(h, out list)) return null;
            foreach (VersionValue v in list)
                if (string.IsNullOrEmpty(v.Field) || string.Equals(v.Field, field, StringComparison.OrdinalIgnoreCase)) { rule = v.Rule; return v.Name; }
            return null;
        }
    }

    public enum ProbeState { Exists, Missing, Directory, Unknown }

    public sealed class ProbeResult
    {
        public ProbeState State;
        public string Reason;        // why it is Unknown
        public string LongPath;      // set when the path was given in 8.3 form
        public long Size;
        public DateTime? CreatedUtc, ModifiedUtc;
        public bool Hidden;
    }

    /// <summary>Looks at one path that an artifact mentions but the file index does not have. Never touches the network:
    /// opening a UNC path planted in an artifact would hand the account's credentials to a stranger's server.</summary>
    public sealed class SystemProbe
    {
        private readonly Dictionary<char, DriveType> _drives = new Dictionary<char, DriveType>();

        public SystemProbe()
        {
            foreach (DriveInfo d in DriveInfo.GetDrives()) if (d.Name.Length > 0) _drives[char.ToUpperInvariant(d.Name[0])] = d.DriveType;
        }

        public ProbeResult Look(string path)
        {
            if (path == null || path.Length < 4 || path[1] != ':') return new ProbeResult { State = ProbeState.Unknown, Reason = "it is on the network" };
            DriveType type;
            if (!_drives.TryGetValue(char.ToUpperInvariant(path[0]), out type)) return new ProbeResult { State = ProbeState.Unknown, Reason = "drive " + path.Substring(0, 2) + " is not connected" };
            if (type != DriveType.Fixed && type != DriveType.Removable && type != DriveType.Ram) return new ProbeResult { State = ProbeState.Unknown, Reason = "drive " + path.Substring(0, 2) + " is not a local disk" };

            FileData d;
            if (!GetFileAttributesEx("\\\\?\\" + path, 0, out d))
            {
                int e = Marshal.GetLastWin32Error();
                // 2 file, 3 path, 123 invalid name, 1168 not found, 161 bad path name
                if (e == 2 || e == 3 || e == 123 || e == 161 || e == 1168) return new ProbeResult { State = ProbeState.Missing };
                return new ProbeResult { State = ProbeState.Unknown, Reason = "Windows returned error " + e.ToString(CultureInfo.InvariantCulture) };
            }
            ProbeResult r = new ProbeResult
            {
                State = (d.Attributes & 0x10) != 0 ? ProbeState.Directory : ProbeState.Exists,
                Size = ((long)d.SizeHigh << 32) | d.SizeLow, CreatedUtc = Time(d.CreatedHigh, d.CreatedLow), ModifiedUtc = Time(d.WrittenHigh, d.WrittenLow),
                Hidden = (d.Attributes & 0x2) != 0
            };
            if (path.IndexOf('~') > 0)
            {
                StringBuilder sb = new StringBuilder(1024);
                uint n = GetLongPathName(path, sb, (uint)sb.Capacity);
                if (n > 0 && n < sb.Capacity) r.LongPath = sb.ToString();
            }
            return r;
        }

        private static DateTime? Time(uint high, uint low)
        {
            long t = ((long)high << 32) | low;
            return t <= 0 || t > 2650467743990000000L ? (DateTime?)null : DateTime.FromFileTimeUtc(t);
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FileData      // WIN32_FILE_ATTRIBUTE_DATA
        {
            public uint Attributes, CreatedLow, CreatedHigh, AccessLow, AccessHigh, WrittenLow, WrittenHigh, SizeHigh, SizeLow;
        }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "GetFileAttributesExW")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileAttributesEx(string name, int level, out FileData data);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "GetLongPathNameW")]
        private static extern uint GetLongPathName(string path, StringBuilder longPath, uint size);
    }

    public sealed class ReportMeta
    {
        public string Tool = "PcCheck", Version, ScanId, Computer, User, Os;
        public DateTime FinishedUtc = DateTime.UtcNow;
        public int TzOffsetMin;
    }

    public sealed class Verdict
    {
        public Tier Tier;
        public string Headline;
        public List<string> Reasons = new List<string>();
        public List<string> NotChecked = new List<string>();
    }

    /// <summary>One artifact as a report row, with the file it belongs to when that is known.</summary>
    public sealed class EvidenceRow
    {
        public Evidence Item;
        public FileRecord File;
        public Tier Tier;
        public string TierFrom;      // set when the tier is the file's and not the row's own
    }

    public sealed class ScanReport
    {
        public ScanContext Context;
        public ReportMeta Meta;
        public Verdict Verdict;
        public Dictionary<string, RuleDef> Rules;
        public List<FileRecord> Files;
        public List<DeviceRecord> Devices = new List<DeviceRecord>();
        public List<DownloadRecord> Downloads = new List<DownloadRecord>();
        public List<EvidenceRow> Prefetch = new List<EvidenceRow>();
        public List<EvidenceRow> Registry = new List<EvidenceRow>();
        public List<EvidenceRow> Events = new List<EvidenceRow>();
        public List<SystemFact> Facts = new List<SystemFact>();
        public List<DataTableResult> Tables = new List<DataTableResult>();
        public List<CollectorResult> Collectors = new List<CollectorResult>();
        public int[] FileCounts = new int[5], DeviceCounts = new int[5], DownloadCounts = new int[5];
    }

    public sealed class Engine
    {
        private const int LowFrom = 15, MediumFrom = 40, HighFrom = 70, NameCap = 30, TweakCap = 30;
        private static readonly string[] Important = { "Files", "Artifacts", "Events", "Browsers", "System", "Devices" };
        private static readonly Dictionary<string, string> Covers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            { "Files", "program files on the disks" }, { "Artifacts", "traces of programs that were run" }, { "Events", "Windows event logs" },
            { "Browsers", "browser downloads" }, { "System", "security settings and firmware" }, { "Devices", "connected hardware" },
            { "Network", "network ports" }, { "Games", "game accounts" }
        };
        private static readonly HashSet<string> Runnable = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".exe", ".dll", ".msi", ".bat", ".cmd", ".com", ".scr", ".pif", ".cpl", ".sys", ".ocx", ".efi", ".ps1", ".psm1", ".vbs", ".vbe",
            ".js", ".jse", ".wsf", ".hta", ".jar", ".py", ".ahk", ".msix", ".msixbundle", ".appx", ".appxbundle"
        };
        private static readonly HashSet<string> Indexed = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".exe", ".dll", ".msi", ".bat", ".cmd" };
        private static readonly string[] Unfinished = { ".crdownload", ".part", ".partial", ".download", ".opdownload" };
        private static readonly HashSet<string> RegistrySources = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        { "BAM", "DAM", "UserAssist", "ShimCache", "Amcache", "MuiCache", "FeatureUsage", "RunMRU", "PCA" };

        private readonly ScanContext _ctx;
        private readonly Detections _data;
        private readonly Func<string, ProbeResult> _probe;
        private readonly DateTime _latest;
        private readonly Dictionary<string, FileRecord> _byPath;
        private readonly List<FileRecord> _files;
        private readonly HashSet<string> _undefined = new HashSet<string>(StringComparer.Ordinal);
        private readonly Dictionary<string, List<NameHit>> _folderHits = new Dictionary<string, List<NameHit>>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, List<NameHit>> _textHits = new Dictionary<string, List<NameHit>>(StringComparer.Ordinal);
        private readonly HashSet<FileRecord> _presenceUnknown = new HashSet<FileRecord>();
        private Dictionary<string, List<FileRecord>> _byName;
        private bool _indexComplete;

        private Engine(ScanContext ctx, Detections data, Func<string, ProbeResult> probe, int expected)
        {
            _ctx = ctx; _data = data; _probe = probe;
            _latest = ctx.StartedUtc.AddDays(1);
            _byPath = new Dictionary<string, FileRecord>(expected, StringComparer.OrdinalIgnoreCase);
            _files = new List<FileRecord>(expected);
        }

        public static ScanReport Build(ScanContext ctx, IEnumerable<CollectorResult> results, ReportMeta meta) { return Build(ctx, results, meta, new SystemProbe().Look); }

        /// <summary>Takes the collectors' results apart to save memory; the results must not be used afterwards.</summary>
        public static ScanReport Build(ScanContext ctx, IEnumerable<CollectorResult> results, ReportMeta meta, Func<string, ProbeResult> probe)
        {
            if (ctx == null) throw new ArgumentNullException("ctx");
            List<CollectorResult> all = new List<CollectorResult>();
            int expected = 1024;
            foreach (CollectorResult r in results) if (r != null) { all.Add(r); expected += r.Files.Count; }
            Detections data = new Detections(ctx.Rules);
            return new Engine(ctx, data, probe, expected).Run(all, meta ?? new ReportMeta());
        }

        private ScanReport Run(List<CollectorResult> all, ReportMeta meta)
        {
            ScanReport rep = new ScanReport { Context = _ctx, Meta = meta, Rules = _data.Rules };
            List<Evidence> evidence = new List<Evidence>();
            _ctx.Report("Engine", "Merging", 0, 0);
            foreach (CollectorResult r in all)
            {
                if (r.Name == "Files" && r.Status == "ok") _indexComplete = true;
                foreach (FileRecord f in r.Files) if (f != null) AddFile(f);
                foreach (Evidence e in r.Evidence)
                    if (e != null) { if (e.Path != null && e.Path.Length == 0) e.Path = null; evidence.Add(e); }   // PowerShell turns $null into ""
                foreach (DeviceRecord d in r.Devices) if (d != null) rep.Devices.Add(d);
                foreach (DownloadRecord d in r.Downloads) if (d != null) rep.Downloads.Add(d);
                foreach (SystemFact f in r.Facts) if (f != null) rep.Facts.Add(f);
                foreach (DataTableResult t in r.Tables) if (t != null) rep.Tables.Add(t);
                r.Files = new List<FileRecord>();
                rep.Collectors.Add(r);
            }

            IndexNames(evidence, rep.Downloads);
            foreach (Evidence e in evidence) AddEvidence(rep, e);
            foreach (DownloadRecord d in rep.Downloads) { bool cap = MatchDownloadName(d); d.Score = Score(d.Findings, cap, out d.Tier); }
            foreach (DownloadRecord d in rep.Downloads) LinkDownload(d);

            _ctx.Report("Engine", "Applying the rules", 0, _files.Count);
            for (int i = 0; i < _files.Count; i++)
            {
                Judge(_files[i]);
                if ((i & 0x3fff) == 0x3fff) _ctx.Report("Engine", "Applying the rules", i, _files.Count);
            }
            foreach (DeviceRecord d in rep.Devices) d.Score = Score(d.Findings, false, out d.Tier);
            JudgeRows(rep.Prefetch); JudgeRows(rep.Registry); JudgeRows(rep.Events);
            foreach (string s in _ctx.Paths.SharedSerials)
                rep.Facts.Add(new SystemFact("Hardware", "Cloned drive", s, "info", "These drives have the same volume serial number. Prefetch tells drives apart by that number, so its paths are shown on the Windows drive, or without a path."));
            foreach (SystemFact f in rep.Facts) f.Score = Score(f.Findings, false, out f.Tier);
            SortFindings(rep);

            _ctx.Report("Engine", "Sorting", 0, 0);
            Sort(rep);
            foreach (FileRecord f in _files) rep.FileCounts[(int)f.Tier]++;
            foreach (DeviceRecord d in rep.Devices) rep.DeviceCounts[(int)d.Tier]++;
            foreach (DownloadRecord d in rep.Downloads) rep.DownloadCounts[(int)d.Tier]++;
            rep.Files = _files;
            rep.Verdict = Decide(rep);          // may find more undefined rules, so it comes before the problem list

            CollectorResult own = new CollectorResult("Engine");
            foreach (string p in _data.Problems) own.Fail(p);
            foreach (string id in _undefined) own.Fail("rule " + id + " is not defined, so it was not scored");
            rep.Collectors.Add(own);
            return rep;
        }

        // ---- merging -------------------------------------------------------------------------------------------

        private FileRecord AddFile(FileRecord f)
        {
            if (string.IsNullOrEmpty(f.Path)) { if (!string.IsNullOrEmpty(f.Name)) _files.Add(f); return f; }
            if (f.Name == null) f.Name = PathTools.FileNameOf(f.Path);
            if (f.Ext == null) f.Ext = ExtOf(f.Name);
            FileRecord old;
            if (!_byPath.TryGetValue(f.Path, out old)) { _byPath[f.Path] = f; _files.Add(f); return f; }
            if (ReferenceEquals(old, f)) return f;
            old.Exists |= f.Exists;
            if (old.Size == 0) old.Size = f.Size;
            if (old.CreatedUtc == null) old.CreatedUtc = f.CreatedUtc;
            if (old.ModifiedUtc == null) old.ModifiedUtc = f.ModifiedUtc;
            if (old.Signature == SigState.NotChecked) { old.Signature = f.Signature; old.Publisher = f.Publisher; }
            old.Sha256 = old.Sha256 ?? f.Sha256;
            old.Company = old.Company ?? f.Company;
            old.Product = old.Product ?? f.Product;
            old.Description = old.Description ?? f.Description;
            old.OriginalName = old.OriginalName ?? f.OriginalName;
            old.FileVersion = old.FileVersion ?? f.FileVersion;
            old.Zone = old.Zone ?? f.Zone;
            old.Hidden |= f.Hidden;
            old.Findings.AddRange(f.Findings);
            old.Evidence.AddRange(f.Evidence);
            return old;
        }

        private static string ExtOf(string name)
        {
            int dot = name.LastIndexOf('.');
            return dot < 0 ? "" : name.Substring(dot).ToLowerInvariant();
        }

        // Only names that some artifact is waiting for are indexed, so 400k files cost one pass and little memory.
        private void IndexNames(List<Evidence> evidence, List<DownloadRecord> downloads)
        {
            _byName = new Dictionary<string, List<FileRecord>>(StringComparer.OrdinalIgnoreCase);
            foreach (Evidence e in evidence) if (e.Path == null && !string.IsNullOrEmpty(e.FileName)) _byName[e.FileName] = null;
            foreach (DownloadRecord d in downloads)
                if (_ctx.Paths.Normalize(d.TargetPath) == null) { string n = FinalName(PathTools.FileNameOf(d.TargetPath)); if (n.Length > 0) _byName[n] = null; }
            if (_byName.Count == 0) return;
            foreach (FileRecord f in _files)
            {
                List<FileRecord> l;
                if (f.Name == null || !_byName.TryGetValue(f.Name, out l)) continue;
                if (l == null) _byName[f.Name] = l = new List<FileRecord>(1);
                l.Add(f);
            }
        }

        private void AddEvidence(ScanReport rep, Evidence e)
        {
            if (string.IsNullOrEmpty(e.FileName)) e.FileName = PathTools.FileNameOf(e.Path);
            EvidenceRow row = new EvidenceRow { Item = e };
            string src = e.Source ?? "";
            if (src.Equals("Prefetch", StringComparison.OrdinalIgnoreCase)) rep.Prefetch.Add(row);
            else if (RegistrySources.Contains(src) || (e.Location ?? "").StartsWith("HK", StringComparison.OrdinalIgnoreCase)) rep.Registry.Add(row);
            else rep.Events.Add(row);

            FileRecord f = null;
            if (e.Path != null) f = ForPath(e.Path, e.Kind == TimeKind.Executed || e.Findings.Count > 0);
            else if (KnowsPlace(e)) f = Elsewhere(e);
            else if (!string.IsNullOrEmpty(e.FileName))
            {
                f = ForName(e.FileName, ref e.Detail);
                if (f == null && _byName[e.FileName] == null && _indexComplete && Indexed.Contains(ExtOf(e.FileName)))
                {
                    f = new FileRecord { Name = e.FileName, Ext = ExtOf(e.FileName) };
                    _files.Add(f);
                    _byName[e.FileName] = new List<FileRecord> { f };
                }
            }
            if (f == null) return;
            row.File = f;
            f.Evidence.Add(e);
        }

        // The source recorded a full path, but on a drive that has no letter now. A file of the same name here is another file.
        private static bool KnowsPlace(Evidence e)
        {
            string raw = e.Decoded ?? e.RawValue ?? "";
            return raw.StartsWith("\\VOLUME{", StringComparison.OrdinalIgnoreCase) || raw.StartsWith("\\Device\\HarddiskVolume", StringComparison.OrdinalIgnoreCase);
        }

        private FileRecord Elsewhere(Evidence e)
        {
            string key = e.Decoded ?? e.RawValue;
            FileRecord f;
            if (_elsewhere.TryGetValue(key, out f)) return f;
            if (!Indexed.Contains(ExtOf(e.FileName))) return null;
            f = new FileRecord { Name = e.FileName, Ext = ExtOf(e.FileName) };
            f.Findings.Add(new Finding("ENG_NOT_CHECKED", "it was on a drive that is not connected now: " + Short(key, 300)));
            _presenceUnknown.Add(f);
            _elsewhere[key] = f;
            _files.Add(f);
            return f;
        }
        private readonly Dictionary<string, FileRecord> _elsewhere = new Dictionary<string, FileRecord>(StringComparer.OrdinalIgnoreCase);

        private FileRecord ForName(string name, ref string detail)
        {
            List<FileRecord> l;
            if (!_byName.TryGetValue(name, out l) || l == null) return null;
            if (l.Count > 1) { detail = Join(detail, "only the name is recorded and " + l.Count.ToString(CultureInfo.InvariantCulture) + " files have it, so it is not linked to one"); return null; }
            detail = Join(detail, l[0].Path == null ? "only the name is recorded and no file with that name was found" : "a program of this name; the full path is not recorded, so this does not count as a run of this very file");
            return l[0];
        }

        /// <summary>The record for a path, made from the disk when the index does not have it. Null for folders and for
        /// things that are not programs, unless <paramref name="always"/> says something ran or was flagged.</summary>
        private FileRecord ForPath(string path, bool always)
        {
            FileRecord f;
            if (_byPath.TryGetValue(path, out f))
            {
                // Prefetch stores names in capitals; a better spelling from another artifact replaces it.
                if (!f.Exists && !HasLower(f.Name) && HasLower(PathTools.FileNameOf(path))) { f.Path = path; f.Name = PathTools.FileNameOf(path); }
                return f;
            }
            string name = PathTools.FileNameOf(path), ext = ExtOf(name);
            if (name.Length == 0 || ext == ".lnk" || (!always && !Runnable.Contains(ext))) return null;
            ProbeResult p = _probe(path);
            if (p.State == ProbeState.Directory) return null;
            if (p.LongPath != null && !p.LongPath.Equals(path, StringComparison.OrdinalIgnoreCase))
            {
                if (_byPath.TryGetValue(p.LongPath, out f)) { _byPath[path] = f; return f; }
                path = p.LongPath; name = PathTools.FileNameOf(path); ext = ExtOf(name);
            }
            f = new FileRecord { Path = path, Name = name, Ext = ext, Exists = p.State == ProbeState.Exists, Size = p.Size, CreatedUtc = p.CreatedUtc, ModifiedUtc = p.ModifiedUtc, Hidden = p.Hidden };
            if (p.State == ProbeState.Unknown) { _presenceUnknown.Add(f); f.Findings.Add(new Finding("ENG_NOT_CHECKED", "could not look for this file: " + (p.Reason ?? "unknown reason"))); }
            _byPath[path] = f;
            _files.Add(f);
            return f;
        }

        private static bool HasLower(string s) { foreach (char c in s ?? "") if (char.IsLower(c)) return true; return false; }
        private static string Join(string a, string b) { return string.IsNullOrEmpty(a) ? b : string.IsNullOrEmpty(b) ? a : a + "; " + b; }

        private static string FinalName(string name)
        {
            foreach (string u in Unfinished) if (name.Length > u.Length && name.EndsWith(u, StringComparison.OrdinalIgnoreCase)) return name.Substring(0, name.Length - u.Length);
            return name;
        }

        private void LinkDownload(DownloadRecord d)
        {
            string target = _ctx.Paths.Normalize(d.TargetPath);
            FileRecord f = null;
            string note = null;
            if (target != null)
            {
                string final = FinalName(target);
                if (!_byPath.TryGetValue(target, out f) && !_byPath.TryGetValue(final, out f) && Runnable.Contains(ExtOf(final))) f = ForPath(final, false);
            }
            else
            {
                string n = FinalName(PathTools.FileNameOf(d.TargetPath));
                if (n.Length > 0) f = ForName(n, ref note);
            }
            if (f == null) return;

            string url = string.IsNullOrEmpty(d.Url) && d.Chain.Count > 0 ? d.Chain[d.Chain.Count - 1] : d.Url;
            f.Evidence.Add(new Evidence
            {
                Source = "Download", Location = Join(d.Browser, d.Profile), RawValue = url, Path = f.Path, FileName = f.Name, TimeUtc = d.TimeUtc,
                Kind = TimeKind.Downloaded, User = d.User, Detail = Join(Short(url, 300), note)
            });
            bool seller;
            string site = ListedSite(d, out seller);
            if (site == null) return;
            if (!Has(f.Findings, "ENG_FROM_FLAGGED_SITE")) f.Findings.Add(new Finding("ENG_FROM_FLAGGED_SITE", "the browser history connects the download with " + site));
            Origin had;
            if (seller && (!_fromSeller.TryGetValue(f, out had) || (d.TimeUtc != null && d.TimeUtc < had.SinceUtc))) _fromSeller[f] = new Origin { Site = site, SinceUtc = d.TimeUtc };
        }
        private struct Origin { public string Site; public DateTime? SinceUtc; }
        private readonly Dictionary<FileRecord, Origin> _fromSeller = new Dictionary<FileRecord, Origin>();

        /// <summary>The listed domain a download is connected with, a seller before a forum. Names never count here.</summary>
        private string ListedSite(DownloadRecord d, out bool seller)
        {
            string forum = null;
            List<string> urls = new List<string> { d.Url, d.Referrer, d.TabUrl };
            urls.AddRange(d.Chain);
            foreach (string u in urls)
            {
                string site = _data.CheatDomain(u, out seller);
                if (site != null && seller) return site;
                forum = forum ?? site;
            }
            seller = false;
            return forum;
        }

        private static string SiteOf(DownloadRecord d)
        {
            Uri u;
            foreach (string s in new[] { d.TabUrl, d.Referrer, d.Url }) if (!string.IsNullOrEmpty(s) && Uri.TryCreate(s, UriKind.Absolute, out u) && u.Host.Length > 0) return u.Host;
            return "an unknown site";
        }

        private static string Short(string s, int max) { return s == null || s.Length <= max ? s : s.Substring(0, max) + "..."; }

        // ---- rules ---------------------------------------------------------------------------------------------

        /// <summary>Scores a list of findings by the contract: each rule once, names capped, negatives never touching a definitive hit.</summary>
        private int Score(List<Finding> findings, bool capLow, out Tier tier)
        {
            int plus = 0, minus = 0, name = 0, tweak = 0;
            bool definitive = false;
            for (int i = 0; i < findings.Count; i++)
            {
                Finding f = findings[i];
                if (f == null || f.RuleId == null) continue;
                bool seen = false;
                for (int j = 0; j < i && !seen; j++) seen = findings[j] != null && findings[j].RuleId == f.RuleId;
                if (seen) continue;
                RuleDef r;
                if (!_data.Rules.TryGetValue(f.RuleId, out r)) { _undefined.Add(f.RuleId); continue; }
                definitive |= r.Definitive;
                if (r.Weight < 0) minus += r.Weight;
                else if (r.Group == "name") name += r.Weight;
                else if (r.Group == "tweak") tweak += r.Weight;
                else plus += r.Weight;
            }
            plus += Math.Min(name, NameCap) + Math.Min(tweak, TweakCap);
            if (definitive) { tier = Tier.Confirmed; return plus; }
            int s = plus + minus;
            if (capLow) s = Math.Min(s, MediumFrom - 1);
            tier = s >= HighFrom ? Tier.High : s >= MediumFrom ? Tier.Medium : s >= LowFrom ? Tier.Low : Tier.Clean;
            return s;
        }

        private static void Add(List<Finding> to, string rule, string detail) { to.Add(new Finding(rule, detail)); }

        private void Judge(FileRecord f)
        {
            List<Finding> own = f.Findings;
            foreach (Evidence e in f.Evidence) if (e.Findings.Count > 0) own.AddRange(e.Findings);
            ComputeRuns(f);

            CheckHash(own, f.Sha256, "SHA-256");
            foreach (Evidence e in f.Evidence) if (e.Source == "Amcache") CheckHash(own, Sha1In(e.Detail), "SHA-1 that Windows recorded in Amcache");
            CheckVersion(own, "FileVersion", f.FileVersion);
            CheckVersion(own, "FileDescription", f.Description);
            CheckVersion(own, "ProductName", f.Product);
            CheckVersion(own, "CompanyName", f.Company);

            bool signed = f.Signature == SigState.Valid || f.Signature == SigState.Catalog;
            string cheatPublisher = signed ? _data.CheatPublisher(f.Publisher) : null;
            if (cheatPublisher != null) Add(own, "ENG_PUBLISHER_CHEAT", "signed by " + f.Publisher + (cheatPublisher == f.Publisher ? "" : " (" + cheatPublisher + ")"));

            // A vulnerable driver is always properly signed, so a good signature says nothing in favour of a driver.
            bool trusted = signed && cheatPublisher == null && f.Ext != ".sys" && f.Publisher != null && _data.TrustedPublishers.Contains(f.Publisher);
            if (trusted) Add(own, "ENG_TRUSTED_PUBLISHER", f.Publisher);

            bool unsigned = f.Signature == SigState.Unsigned || f.Signature == SigState.Invalid || f.Signature == SigState.Untrusted;
            bool gone = !f.Exists && !_presenceUnknown.Contains(f);
            string low = (f.Path ?? "").ToLowerInvariant();
            if (low.Length > 0 && (unsigned || gone)) ApplyLocation(own, low, Has(own, "FILE_UNSIGNED_DROP"));

            bool seller;
            string zoneSite = _data.CheatDomain(f.Zone, out seller);
            if (zoneSite != null && !Has(own, "ENG_FROM_FLAGGED_SITE")) Add(own, "ENG_FROM_FLAGGED_SITE", "Windows marked the file as coming from " + zoneSite);
            Origin from;
            if (!_fromSeller.TryGetValue(f, out from) && zoneSite != null && seller) from = new Origin { Site = zoneSite, SinceUtc = f.CreatedUtc };
            bool capLow = ApplyNames(own, f, signed, from.Site != null);
            // An older run at the same path was a run of whatever was there before this download.
            if (from.Site != null && unsigned && from.SinceUtc != null && f.LastRunUtc != null && f.LastRunUtc.Value >= from.SinceUtc.Value.AddSeconds(-5))
                Add(own, "ENG_RUN_FROM_FLAGGED", "not properly signed, downloaded from " + from.Site + " on " + When(from.SinceUtc.Value) + ", and run on " + When(f.LastRunUtc.Value));
            if (gone && f.LastRunUtc != null) CheckDeletion(own, f, low);

            f.Score = Score(own, capLow, out f.Tier);
        }

        private void CheckHash(List<Finding> own, string hash, string kind)
        {
            bool tool;
            string known = _data.KnownHash(hash, out tool);
            if (known != null) Add(own, tool ? "ENG_HASH_TOOL" : "ENG_HASH_KNOWN", known + ", by " + kind);
        }

        private static string Sha1In(string detail)
        {
            int i = (detail ?? "").IndexOf("SHA1 ", StringComparison.Ordinal);
            return i < 0 || detail.Length < i + 45 ? null : detail.Substring(i + 5, 40);
        }

        private static string When(DateTime utc) { return utc.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + " UTC"; }

        /// <summary>Only Executed evidence counts. Sources overlap, so the highest count of one source is used, not the sum of all.</summary>
        private void ComputeRuns(FileRecord f)
        {
            f.LastRunUtc = null; f.LastRunSource = null; f.RunCount = 0;
            Dictionary<string, int> perSource = null;
            HashSet<string> seen = null;
            foreach (Evidence e in f.Evidence)
            {
                if (e.Kind != TimeKind.Executed || (e.Path == null && f.Path != null)) continue;      // a namesake's run is not this file's run
                if (perSource == null) { perSource = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase); seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase); }
                string src = e.Source ?? "unknown";
                Newer(f, e.TimeUtc, src);
                foreach (DateTime t in e.AllTimesUtc) Newer(f, t, src);
                int had; perSource.TryGetValue(src, out had);
                if (e.RunCount == null)
                    // One event is one start. Other sources without a count only prove at least one.
                    perSource[src] = src.StartsWith("Event", StringComparison.OrdinalIgnoreCase) || src.StartsWith("Sysmon", StringComparison.OrdinalIgnoreCase) ? had + 1 : Math.Max(had, 1);
                else if (seen.Add(src + "|" + e.Location + "|" + e.RawValue + "|" + e.User))
                    perSource[src] = (int)Math.Min(int.MaxValue, (long)had + Math.Max(0, e.RunCount.Value));
            }
            if (perSource == null) return;
            foreach (int n in perSource.Values) f.RunCount = Math.Max(f.RunCount, n);
            if (f.RunCount == 0) f.RunCount = 1;
        }

        private void Newer(FileRecord f, DateTime? t, string source)
        {
            // Damaged records can hold any date; one from before Windows NT or after the scan is not a run time.
            if (t == null || t.Value.Year < 1993 || t.Value > _latest || (f.LastRunUtc != null && t.Value <= f.LastRunUtc.Value)) return;
            f.LastRunUtc = t; f.LastRunSource = source;
        }

        private void CheckVersion(List<Finding> own, string field, string value)
        {
            string rule;
            string name = _data.KnownVersionValue(field, value, out rule);
            if (name != null) Add(own, rule, field + " is the one used by " + name);
        }

        private List<NameHit> TextHits(string s)
        {
            if (string.IsNullOrEmpty(s)) return null;
            List<NameHit> h;
            if (!_textHits.TryGetValue(s, out h)) _textHits[s] = h = _data.Names.Match(s);
            return h;
        }

        private static string BaseName(string name)
        {
            int dot = name == null ? -1 : name.LastIndexOf('.');
            return dot > 0 ? name.Substring(0, dot) : name;
        }

        private static bool Has(List<Finding> own, string rule) { foreach (Finding f in own) if (f != null && f.RuleId == rule) return true; return false; }

        /// <summary>Adds name findings. Returns true for allowlisted and dual-use products, which stay at Low at most.</summary>
        private bool ApplyNames(List<Finding> own, FileRecord f, bool signed, bool fromSeller)
        {
            List<NameHit> file = _data.Names.Match(BaseName(f.Name));
            ApplyHits(own, file, "in the file name", "ENG_NAME_KNOWN", !signed);
            foreach (string s in new[] { f.Product, f.Description, f.OriginalName, f.Company })
                foreach (NameHit h in TextHits(s) ?? None)
                    if (h.Entry.Kind == NameKind.Known) AddHit(own, "ENG_VERSION_NAME", h, "in the version information");
            if (f.Path != null)
            {
                string dir = FolderOf(f.Path);
                List<NameHit> folder;
                if (!_folderHits.TryGetValue(dir, out folder)) _folderHits[dir] = folder = _data.Names.Match(WithoutUser(dir));
                foreach (NameHit h in folder ?? None) if (h.Entry.Kind == NameKind.Known) AddHit(own, "ENG_FOLDER_KNOWN", h, "in the folder name");
            }
            return ApplyLabels(own, file, _data.DualUseProduct(f.Product), signed, fromSeller);
        }

        private static readonly List<NameHit> None = new List<NameHit>();

        /// <summary>
        /// Labels dual-use tools and allowlisted products and drops the word hits that their own name explains. Anyone can
        /// call a file "discord.exe", so the label is refused when something says that the file is not that product.
        /// </summary>
        private bool ApplyLabels(List<Finding> own, List<NameHit> hits, string dualUse, bool signed, bool fromSeller)
        {
            string allowed = null;
            bool always = false;
            foreach (NameHit h in hits ?? None)
            {
                if (h.Entry.Kind == NameKind.DualUse) dualUse = dualUse ?? h.Entry.Label;
                else if (h.Entry.Kind == NameKind.Allowed) { allowed = allowed ?? h.Entry.Label; always |= h.Entry.Always; }
            }
            if ((dualUse == null && allowed == null) || fromSeller) return false;
            foreach (string against in Contradicting) if (Has(own, against)) return false;
            Tier t;
            // "steam" in a name proves nothing, so without a valid signature it cannot excuse serious findings.
            if (dualUse == null && !signed && !always && Score(own.FindAll(x => !InGroup(x, "name")), false, out t) >= MediumFrom) return false;
            int dropped = own.RemoveAll(x => x != null && (x.RuleId == "ENG_NAME_FEATURE" || x.RuleId == "ENG_NAME_GAME" || x.RuleId == "ENG_NAME_WEAK"));
            if (dualUse != null) Add(own, "ENG_DUAL_USE", dualUse);
            else if (dropped > 0 || Score(own, false, out t) >= MediumFrom) Add(own, "ENG_ALLOWED", allowed);      // only where it makes a difference
            return true;
        }
        private static readonly string[] Contradicting =
        { "ENG_NAME_KNOWN", "ENG_VERSION_NAME", "ENG_VERSION_SUSPECT", "ENG_PUBLISHER_CHEAT", "ENG_HASH_TOOL", "FILE_SIG_FAKE_MICROSOFT", "FILE_DMA_LIB", "FILE_PROTECTOR_DROP" };

        private bool InGroup(Finding f, string group) { RuleDef r; return f != null && f.RuleId != null && _data.Rules.TryGetValue(f.RuleId, out r) && r.Group == group; }

        private void ApplyHits(List<Finding> own, List<NameHit> hits, string where, string knownRule, bool weak)
        {
            bool explained = false;
            foreach (NameHit h in hits ?? None) explained |= h.Entry.Kind == NameKind.WeakAllowed;
            foreach (NameHit h in hits ?? None)
            {
                NameKind k = h.Entry.Kind;
                if (k == NameKind.Known) AddHit(own, knownRule, h, where);
                else if (k == NameKind.Feature) AddHit(own, "ENG_NAME_FEATURE", h, where);
                else if (k == NameKind.Weak && !explained && !hits.Exists(x => x.Matched == h.Matched && (x.Entry.Kind == NameKind.Feature || x.Entry.Kind == NameKind.Known)))
                {
                    if (h.Entry.InGame(_ctx.Game)) AddHit(own, "ENG_NAME_GAME", h, where);
                    else if (weak) AddHit(own, "ENG_NAME_WEAK", h, where);
                }
            }
        }

        private void AddHit(List<Finding> own, string rule, NameHit h, string where)
        {
            string d = "\"" + h.Matched + "\" " + where;
            if (NameMatcher.Key(h.Entry.Label) != h.Matched) d += " (" + h.Entry.Label + ")";
            if (h.Entry.InGame(_ctx.Game)) d += ", used for " + _ctx.Game;
            Finding old = own.Find(x => x != null && x.RuleId == rule);
            if (old == null) Add(own, rule, d);
            else if ((old.Detail ?? "").IndexOf(d, StringComparison.Ordinal) < 0 && (old.Detail ?? "").Length < 400) old.Detail = Join(old.Detail, d);
        }

        private static string FolderOf(string path) { int i = path.LastIndexOf('\\'); return i < 0 ? "" : path.Substring(0, i); }

        // The account name is the owner's choice and says nothing: C:\Users\Phantom\...
        private static string WithoutUser(string dir)
        {
            if (dir.Length < 9 || string.Compare(dir, 2, "\\Users\\", 0, 7, StringComparison.OrdinalIgnoreCase) != 0) return dir;
            int next = dir.IndexOf('\\', 9);
            return next < 0 ? "" : dir.Substring(next);
        }

        private static bool InTemp(string low) { return low.Contains("\\appdata\\local\\temp\\") || low.Contains("\\windows\\temp\\") || low.IndexOf("\\temp\\", StringComparison.Ordinal) == 2; }

        // The file collector already scores unsigned programs in user folders; the same fact must not count twice.
        private static void ApplyLocation(List<Finding> own, string low, bool scored)
        {
            if (low.Contains("\\$recycle.bin\\")) Add(own, "ENG_LOC_RECYCLE", null);
            else if (InTemp(low)) { if (!scored) Add(own, "ENG_LOC_TEMP", null); }
            else if (low.Contains("\\downloads\\")) { if (!scored) Add(own, "ENG_LOC_DOWNLOADS", null); }
            else if (low.LastIndexOf('\\') == 2) Add(own, "ENG_LOC_ROOT", null);
        }

        private void CheckDeletion(List<Finding> own, FileRecord f, string low)
        {
            if (low.Length == 0) return;
            // Updaters run and remove their own programs in these places all the time.
            string win = _ctx.Paths.WindowsDir.ToLowerInvariant() + "\\";
            if ((low.StartsWith(win, StringComparison.Ordinal) && !InTemp(low)) || low.IndexOf("\\program files", StringComparison.Ordinal) == 2 || low.Contains("\\package cache\\")) return;
            DateTime run = f.LastRunUtc.Value;
            string detail = null;
            foreach (Evidence e in f.Evidence)
                if (e.Kind == TimeKind.Deleted && e.TimeUtc != null && e.TimeUtc.Value >= run.AddSeconds(-5) && e.TimeUtc.Value <= run.AddHours(1))
                    detail = "last run " + When(run) + ", deleted " + When(e.TimeUtc.Value);
            if (detail == null && run >= _ctx.StartedUtc.AddHours(-24)) detail = "last run " + When(run) + ", less than a day before this check, and no longer there";
            if (detail != null && !InTemp(low) && Updated(f)) return;
            if (detail != null) Add(own, InTemp(low) ? "ENG_DELETED_TEMP" : "ENG_DELETED_AFTER_RUN", detail);
        }

        /// <summary>True when the same program sits in a sibling folder with another version number, as after an update of Discord.</summary>
        private bool Updated(FileRecord f)
        {
            string dir = FolderOf(f.Path), parent = FolderOf(dir);
            if (parent.Length < 4 || !HasDigit(dir.Substring(parent.Length))) return false;
            if (_versioned == null)
            {
                _versioned = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (FileRecord x in _files)
                {
                    if (!x.Exists || x.Path == null) continue;
                    string d = FolderOf(x.Path), p = FolderOf(d);
                    if (p.Length >= 4 && HasDigit(d.Substring(p.Length))) _versioned.Add(p + "\\*\\" + x.Name);
                }
            }
            return _versioned.Contains(parent + "\\*\\" + f.Name);
        }
        private HashSet<string> _versioned;
        private static bool HasDigit(string s) { foreach (char c in s) if (c >= '0' && c <= '9') return true; return false; }

        private static readonly HashSet<string> Archives = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        { ".zip", ".rar", ".7z", ".gz", ".xz", ".tar", ".tgz", ".iso", ".img", ".vhd", ".vhdx", ".cab" };

        /// <summary>Returns true when the download is a labelled tool or product, which stays at Low at most.</summary>
        private bool MatchDownloadName(DownloadRecord d)
        {
            string name = FinalName(PathTools.FileNameOf(d.TargetPath)), ext = ExtOf(name);
            if (name.Length == 0 || (!Runnable.Contains(ext) && !Archives.Contains(ext))) return false;       // a PDF about cheats is not a cheat
            List<NameHit> hits = _data.Names.Match(BaseName(name));
            if (hits == null) return false;
            ApplyHits(d.Findings, hits, "in the file name", "ENG_NAME_KNOWN", false);
            bool seller;
            ListedSite(d, out seller);
            return ApplyLabels(d.Findings, hits, null, false, seller);
        }

        private void JudgeRows(List<EvidenceRow> rows)
        {
            foreach (EvidenceRow r in rows)
            {
                Evidence e = r.Item;
                List<Finding> own = new List<Finding>(e.Findings);
                bool cap = false;
                if (r.File == null && !string.IsNullOrEmpty(e.FileName))
                {
                    List<NameHit> hits = _data.Names.Match(BaseName(e.FileName));
                    if (hits != null) { ApplyHits(own, hits, "in the file name", "ENG_NAME_KNOWN", false); cap = ApplyLabels(own, hits, null, false, false); }
                }
                Score(own, cap, out r.Tier);
                if (r.File == null) { if (own.Count > e.Findings.Count) e.Findings = own; }
                else if (r.File.Tier > r.Tier) { r.Tier = r.File.Tier; r.TierFrom = "Rated " + r.Tier + " because of the file: " + Titles(r.File.Findings); }
            }
        }

        // Definitive first, then the heaviest, so that every list shows the finding that decided the tier.
        private void SortFindings(ScanReport rep)
        {
            foreach (FileRecord f in _files) SortFindings(f.Findings);
            foreach (DeviceRecord d in rep.Devices) SortFindings(d.Findings);
            foreach (DownloadRecord d in rep.Downloads) SortFindings(d.Findings);
            foreach (SystemFact f in rep.Facts) SortFindings(f.Findings);
            foreach (List<EvidenceRow> rows in new[] { rep.Prefetch, rep.Registry, rep.Events }) foreach (EvidenceRow r in rows) SortFindings(r.Item.Findings);
        }

        private void SortFindings(List<Finding> l)
        {
            l.RemoveAll(x => x == null || x.RuleId == null);
            if (l.Count < 2) return;
            l.Sort((a, b) =>
            {
                RuleDef x, y;
                _data.Rules.TryGetValue(a.RuleId, out x); _data.Rules.TryGetValue(b.RuleId, out y);
                bool dx = x != null && x.Definitive, dy = y != null && y.Definitive;
                int wx = x == null ? int.MinValue : x.Weight, wy = y == null ? int.MinValue : y.Weight;
                int c = dx != dy ? (dx ? -1 : 1) : wy.CompareTo(wx);
                return c != 0 ? c : (c = string.CompareOrdinal(a.RuleId, b.RuleId)) != 0 ? c : string.CompareOrdinal(a.Detail, b.Detail);
            });
        }

        // ---- order and verdict ---------------------------------------------------------------------------------

        private static int Order(Tier ta, string na, string pa, Tier tb, string nb, string pb)
        {
            if (ta != tb) return ta > tb ? -1 : 1;
            int c = string.Compare(na ?? "", nb ?? "", StringComparison.OrdinalIgnoreCase);
            return c != 0 ? c : string.Compare(pa ?? "", pb ?? "", StringComparison.OrdinalIgnoreCase);
        }

        private static int OrderRows(EvidenceRow a, EvidenceRow b)
        {
            int c = Order(a.Tier, a.Item.FileName, a.Item.Path, b.Tier, b.Item.FileName, b.Item.Path);
            return c != 0 ? c : (b.Item.TimeUtc ?? DateTime.MinValue).CompareTo(a.Item.TimeUtc ?? DateTime.MinValue);
        }

        private void Sort(ScanReport rep)
        {
            _files.Sort((a, b) => Order(a.Tier, a.Name, a.Path, b.Tier, b.Name, b.Path));
            rep.Devices.Sort((a, b) => Order(a.Tier, a.Name, a.InstanceId, b.Tier, b.Name, b.InstanceId));
            rep.Downloads.Sort((a, b) =>
            {
                int c = Order(a.Tier, PathTools.FileNameOf(a.TargetPath), a.TargetPath, b.Tier, PathTools.FileNameOf(b.TargetPath), b.TargetPath);
                return c != 0 ? c : (b.TimeUtc ?? DateTime.MinValue).CompareTo(a.TimeUtc ?? DateTime.MinValue);
            });
            rep.Prefetch.Sort(OrderRows); rep.Registry.Sort(OrderRows); rep.Events.Sort(OrderRows);
        }

        /// <summary>The titles of the rules that count towards a tier, heaviest first.</summary>
        private string Titles(List<Finding> findings)
        {
            List<RuleDef> rules = new List<RuleDef>();
            foreach (Finding f in findings)
            {
                RuleDef r;
                if (f != null && f.RuleId != null && _data.Rules.TryGetValue(f.RuleId, out r) && (r.Weight > 0 || r.Definitive) && !rules.Contains(r)) rules.Add(r);
            }
            rules.Sort((a, b) => a.Definitive != b.Definitive ? (a.Definitive ? -1 : 1) : b.Weight != a.Weight ? b.Weight.CompareTo(a.Weight) : string.CompareOrdinal(a.Id, b.Id));
            List<string> t = new List<string>();
            foreach (RuleDef r in rules) if (t.Count < 3) t.Add(r.Title);
            return string.Join("; ", t.ToArray());
        }

        private struct Item { public Tier Tier; public int Score; public string Text; }

        private Verdict Decide(ScanReport rep)
        {
            Verdict v = new Verdict();
            List<Item> items = new List<Item>();
            foreach (FileRecord f in _files)
            {
                if (f.Tier == Tier.Clean) break;                       // sorted, so only clean ones follow
                items.Add(new Item { Tier = f.Tier, Score = f.Score, Text = "File " + Short(f.Name, 120) + ": " + Titles(f.Findings) });
            }
            foreach (DeviceRecord d in rep.Devices) if (d.Tier != Tier.Clean) items.Add(new Item { Tier = d.Tier, Score = d.Score, Text = "Device " + Short(d.Name, 120) + ": " + Titles(d.Findings) });
            foreach (DownloadRecord d in rep.Downloads) if (d.Tier != Tier.Clean) items.Add(new Item { Tier = d.Tier, Score = d.Score, Text = "Download " + Short(PathTools.FileNameOf(d.TargetPath), 120) + " from " + SiteOf(d) + ": " + Titles(d.Findings) });
            foreach (SystemFact s in rep.Facts)
            {
                if (s.Tier != Tier.Clean) items.Add(new Item { Tier = s.Tier, Score = s.Score, Text = "System, " + s.Name + ": " + Titles(s.Findings) });
            }
            foreach (List<EvidenceRow> rows in new[] { rep.Prefetch, rep.Registry, rep.Events })
                foreach (EvidenceRow r in rows)
                    if (r.File == null && r.Tier != Tier.Clean)
                    {
                        Tier t; int n = Score(r.Item.Findings, false, out t);
                        items.Add(new Item { Tier = r.Tier, Score = n, Text = r.Item.Source + (string.IsNullOrEmpty(r.Item.FileName) ? "" : " " + Short(r.Item.FileName, 120)) + ": " + Titles(r.Item.Findings) });
                    }
            items.Sort((a, b) => a.Tier != b.Tier ? b.Tier.CompareTo(a.Tier) : a.Score != b.Score ? b.Score.CompareTo(a.Score) : string.CompareOrdinal(a.Text, b.Text));

            int[] count = new int[5];
            foreach (Item i in items) count[(int)i.Tier]++;
            v.Tier = items.Count == 0 ? Tier.Clean : items[0].Tier;
            foreach (string name in Important)
            {
                CollectorResult r = rep.Collectors.Find(c => string.Equals(c.Name, name, StringComparison.OrdinalIgnoreCase));
                string what = Covers[name];
                if (r == null) v.NotChecked.Add(what + " (this part did not run)");
                else if (r.Status == "skipped") v.NotChecked.Add(what + " (turned off)");
                else if (r.Status != "ok" && r.Status != "partial") v.NotChecked.Add(what + " (" + Short(r.Errors.Count > 0 ? r.Errors[0] : "failed", 160) + ")");
                else if (r.CutShort) v.NotChecked.Add("some of the " + what + " (stopped at the time limit)");
            }
            if (_data.Families == 0 || _data.Rules.Count == 0) v.NotChecked.Add("known cheats (the detection data is missing or damaged)");
            if (!_ctx.IsAdmin) v.NotChecked.Add("anything that needs administrator rights");

            switch (v.Tier)
            {
                case Tier.Confirmed: v.Headline = "Known cheat software or hardware was identified"; break;
                case Tier.High: v.Headline = "Strong signs of cheat software or hardware, not proof"; break;
                case Tier.Medium: v.Headline = "Suspicious items were found and need a closer look"; break;
                case Tier.Low: v.Headline = v.NotChecked.Count > 0 ? "Only weak signs were found, but the check is incomplete" : "Only weak signs were found"; break;
                default: v.Headline = v.NotChecked.Count > 0 ? "Nothing suspicious was found, but the check is incomplete" : "Nothing suspicious was found in what was checked"; break;
            }

            string[] names = { "", "low", "medium", "high", "confirmed" };
            List<string> sums = new List<string>();
            for (int t = 4; t > 0; t--) if (count[t] > 0) sums.Add(count[t].ToString(CultureInfo.InvariantCulture) + " " + names[t]);
            if (sums.Count > 0) v.Reasons.Add("Findings: " + string.Join(", ", sums.ToArray()));
            HashSet<string> said = new HashSet<string>(StringComparer.Ordinal);
            // Low items are too many and too weak to be listed next to stronger ones.
            foreach (Item i in items) if (said.Count < 6 && (i.Tier > Tier.Low || v.Tier == Tier.Low)) if (said.Add(i.Text)) v.Reasons.Add(i.Text);
            if (v.NotChecked.Count > 0) v.Reasons.Add("Not checked: " + string.Join("; ", v.NotChecked.ToArray()));
            List<string> partly = new List<string>();
            foreach (CollectorResult r in rep.Collectors) if (r.Status == "partial") partly.Add(r.Name != null && Covers.ContainsKey(r.Name) ? Covers[r.Name] : r.Name);
            if (partly.Count > 0) v.Reasons.Add("Only partly read: " + string.Join("; ", partly.ToArray()));
            if (v.Tier < Tier.High) v.Reasons.Add("A script cannot rule out a carefully hidden cheat or a fully cloned DMA device");
            return v;
        }
    }

    /// <summary>Small things about the running PC that the launcher needs and PowerShell 5.1 has no simple way to get.</summary>
    public static class HostInfo
    {
        [DllImport("kernel32.dll")]
        private static extern ulong GetTickCount64();
        public static DateTime BootUtc() { return DateTime.UtcNow.AddMilliseconds(-(double)GetTickCount64()); }

        /// <summary>A copy with another token. Progress, rules, users and paths stay shared.</summary>
        public static ScanContext CopyContext(ScanContext from, CancellationToken token)
        {
            ScanContext to = new ScanContext();
            foreach (System.Reflection.FieldInfo f in typeof(ScanContext).GetFields(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Instance)) f.SetValue(to, f.GetValue(from));
            to.Token = token;
            return to;
        }
    }
}
