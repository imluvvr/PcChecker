// Finds every program and script on the local drives and gathers the facts about each one.
// Phase 1 lists folders with a work-stealing pool per volume; phase 2 checks the files found, again per volume,
// so one slow disk does not hold up the others.
namespace PcCheck
{
    using System;
    using System.Collections.Concurrent;
    using System.Collections.Generic;
    using System.ComponentModel;
    using System.Diagnostics;
    using System.Globalization;
    using System.IO;
    using System.Runtime.InteropServices;
    using System.Security;
    using System.Text;
    using System.Text.RegularExpressions;
    using System.Threading;
    using Microsoft.Win32.SafeHandles;

    /// <summary>The "data" part of rules.FILE_.json.</summary>
    public sealed class FileRuleData
    {
        /// <summary>Unless: rule that already counts the same functions. ByRuntime: a script runtime has these functions for every script.</summary>
        public sealed class ImportRule { public string Rule, Unless; public bool ByRuntime; public List<string[]> Need = new List<string[]>(); }
        public sealed class ScriptRuntime { public string Rule, Name; public string[] Products, Resources, Marks; }
        public sealed class LibraryRule { public string Rule; public HashSet<string> Names; }
        public sealed class ScriptRule { public string Rule; public Regex Pattern; }

        public Dictionary<string, string> Protectors = new Dictionary<string, string>(StringComparer.Ordinal);   // section name -> product
        public Dictionary<string, string> Packers = new Dictionary<string, string>(StringComparer.Ordinal);
        public List<ImportRule> Imports = new List<ImportRule>();
        public List<LibraryRule> Libraries = new List<LibraryRule>();
        public List<ScriptRule> Scripts = new List<ScriptRule>();
        public List<ScriptRuntime> Runtimes = new List<ScriptRuntime>();
        public HashSet<string> SystemNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> DocumentExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> GenericExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> ProbeSkip = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> ManagedNames = new HashSet<string>(StringComparer.Ordinal);
        public string[] DropDirs = new string[0], DropParents = new string[0], ShareHosts = new string[0];

        /// <summary>Throws FormatException when the text is not valid.</summary>
        public static FileRuleData Parse(string json)
        {
            Dictionary<string, object> root = JsonText.Parse(json) as Dictionary<string, object>;
            object o;
            Dictionary<string, object> d = root != null && root.TryGetValue("data", out o) ? o as Dictionary<string, object> : null;
            if (d == null) throw new FormatException("no \"data\" object");
            FileRuleData r = new FileRuleData();
            FillSections(d, "protectors", r.Protectors);
            FillSections(d, "packers", r.Packers);
            foreach (Dictionary<string, object> i in Objects(d, "imports"))
            {
                ImportRule rule = new ImportRule { Rule = (string)i["rule"], Unless = i.TryGetValue("unless", out o) ? (string)o : null, ByRuntime = i.ContainsKey("byRuntime") };
                foreach (object group in (List<object>)i["need"])
                {
                    string[] names = Strings(group);
                    rule.Need.Add(names);
                    foreach (string n in names) { r.ManagedNames.Add(n); r.ManagedNames.Add(n + "A"); r.ManagedNames.Add(n + "W"); }
                }
                r.Imports.Add(rule);
            }
            foreach (Dictionary<string, object> l in Objects(d, "libraries"))
            {
                LibraryRule rule = new LibraryRule { Rule = (string)l["rule"], Names = new HashSet<string>(Strings(l["names"]), StringComparer.OrdinalIgnoreCase) };
                r.Libraries.Add(rule);
                foreach (string n in rule.Names) { r.ManagedNames.Add(n); r.ManagedNames.Add(Path.GetFileNameWithoutExtension(n)); }
            }
            foreach (Dictionary<string, object> s in Objects(d, "scriptRuntimes"))
                r.Runtimes.Add(new ScriptRuntime { Rule = (string)s["rule"], Name = (string)s["name"], Products = Strings(s["products"]), Resources = Strings(s["resources"]), Marks = Strings(s["marks"]) });
            foreach (Dictionary<string, object> s in Objects(d, "scripts"))
                r.Scripts.Add(new ScriptRule
                {
                    Rule = (string)s["rule"],
                    Pattern = new Regex((string)s["pattern"], RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(200))
                });
            r.SystemNames.UnionWith(Strings(d["systemNames"]));
            r.DocumentExtensions.UnionWith(Strings(d["documentExtensions"]));
            r.GenericExtensions.UnionWith(Strings(d["genericExtensions"]));
            r.ProbeSkip.UnionWith(Strings(d["probeSkip"]));
            r.DropDirs = Strings(d["dropDirs"]);
            r.DropParents = Strings(d["dropParents"]);
            r.ShareHosts = Strings(d["shareHosts"]);
            return r;
        }

        private static void FillSections(Dictionary<string, object> d, string key, Dictionary<string, string> into)
        {
            foreach (KeyValuePair<string, object> kv in (Dictionary<string, object>)d[key])
                foreach (string s in Strings(kv.Value)) into[s] = kv.Key;
        }

        private static IEnumerable<Dictionary<string, object>> Objects(Dictionary<string, object> d, string key)
        { foreach (object o in (List<object>)d[key]) yield return (Dictionary<string, object>)o; }

        private static string[] Strings(object list)
        {
            List<string> r = new List<string>();
            foreach (object o in (List<object>)list) r.Add((string)o);
            return r.ToArray();
        }

        /// <summary>Minimal JSON reader: objects, lists, strings, doubles, bools and null.</summary>
        private sealed class JsonText
        {
            private readonly string _s;
            private int _i;
            private JsonText(string s) { _s = s; }

            public static object Parse(string s)
            {
                JsonText p = new JsonText(s ?? "");
                object v = p.Value(0);
                p.Space();
                if (p._i != p._s.Length) throw p.Error();
                return v;
            }

            private FormatException Error() { return new FormatException("invalid JSON at character " + _i); }
            private void Space() { while (_i < _s.Length && (char.IsWhiteSpace(_s[_i]) || _s[_i] == 0xFEFF)) _i++; }
            private char Peek() { Space(); if (_i >= _s.Length) throw Error(); return _s[_i]; }
            private void Expect(char c) { if (Peek() != c) throw Error(); _i++; }
            private bool Take(char c) { if (Peek() != c) return false; _i++; return true; }

            private object Value(int depth)
            {
                if (depth > 32) throw Error();
                char c = Peek();
                if (c == '"') return String();
                if (c == '{')
                {
                    Dictionary<string, object> d = new Dictionary<string, object>(StringComparer.Ordinal);
                    _i++;
                    if (Take('}')) return d;
                    do { Peek(); string k = String(); Expect(':'); d[k] = Value(depth + 1); } while (Take(','));
                    Expect('}');
                    return d;
                }
                if (c == '[')
                {
                    List<object> l = new List<object>();
                    _i++;
                    if (Take(']')) return l;
                    do l.Add(Value(depth + 1)); while (Take(','));
                    Expect(']');
                    return l;
                }
                int start = _i;
                while (_i < _s.Length && (char.IsLetterOrDigit(_s[_i]) || _s[_i] == '-' || _s[_i] == '+' || _s[_i] == '.')) _i++;
                string word = _s.Substring(start, _i - start);
                if (word == "true") return true;
                if (word == "false") return false;
                if (word == "null") return null;
                double n;
                if (!double.TryParse(word, NumberStyles.Float, CultureInfo.InvariantCulture, out n)) throw Error();
                return n;
            }

            private string String()
            {
                if (_s[_i] != '"') throw Error();
                StringBuilder sb = new StringBuilder();
                for (_i++; ; _i++)
                {
                    if (_i >= _s.Length) throw Error();
                    char c = _s[_i];
                    if (c == '"') { _i++; return sb.ToString(); }
                    if (c != '\\') { sb.Append(c); continue; }
                    if (++_i >= _s.Length) throw Error();
                    int k = "nrtbf".IndexOf(_s[_i]);
                    if (k >= 0) sb.Append("\n\r\t\b\f"[k]);
                    else if (_s[_i] == 'u')
                    {
                        int code;
                        if (_i + 4 >= _s.Length || !int.TryParse(_s.Substring(_i + 1, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out code)) throw Error();
                        sb.Append((char)code);
                        _i += 4;
                    }
                    else sb.Append(_s[_i]);
                }
            }
        }
    }

    /// <summary>Tests that look only at a file name.</summary>
    public static class NameTests
    {
        // Cost in quarter bits of each character given the one before it, as (char)(35 + cost). Rows: previous a-z, digit,
        // start of word. Columns: a-z, digit. Built from PCI device names, Windows, Wine and .NET library names and web packages.
        private static readonly string[] Cost =
        {
            "?734?@7@7M=150F4C010:9?:=A2", "0?/=2?8B4?C2:@18<4895EG>=H-", "2>8;2@A22R793</7G6739DJ;@K-", "1967.;:>/QB77<77@5697:>8@X-",
            "7<25:<:B<M@350;:E-13@:=4CE1", "1:5536==.?N2<916F6;85B>6EH/", "20?:/9B73Q;26896N4:7:@F6>C.", "078709>@/TG78;28C9858BA<8:.",
            "6:/56<6G<IA66-07C533?8F:O?4", ".A::.DJ40J?D0A89J?6@6J:<:D-", "3?2<0:A;3QA9;876H8349===9I+", "/;87-@<C/NC38A27X6756?I=;X0",
            "/65<0?@?2RA<8D33JB668>D;CA+", "3=33/72A2F8A>85;CA3/>6B;?I0", "9:35?;9A?N<31,75L.677;8;AA9", "3>0<1<@73CG54A5:H1647AD<EO-",
            "<M28<<M;:MM,5A@<M?5?,?>><M,", "/>66.?=F1@;;8:/:I;52;8D>9G2", "374909?82P=:6;53E:5/8=>=9H/", "1;9=.<B3/KI9<B3:H17;7<>9:G.",
            "39977=9;5EA130A4K1.1MB=<KD2", "2=69-@:F.DT<9@59F893<EF8AF,", "0<<90B<>,Q955816C83??KF9EQ/", "7>796=6A7KO<9E@2L:93A>H0BO(",
            "35898@?A@BD65/5-N9-4;@<=A<4", "167>->K58EKA?<5=K9?<:>:7:5*", "<?<>=A9AAKFC:EU=HB><FDF:SK$", "484569697A<937=3=626<8:9IB,"
        };
        public const double RandomThreshold = 10;

        private static readonly Regex GuidName = new Regex("^\\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\}?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        private static readonly Regex Noise = new Regex("\\s*\\(\\d+\\)|\\s*- copy|x86|x64|amd64|arm64|win(32|64)|32bit|64bit|[^a-z]", RegexOptions.CultureInvariant);

        /// <summary>
        /// Likelihood ratio, in bits, of "uniformly random characters" against "ordinary name". Positive favours random.
        /// Returns 0 when the name has fewer than eight ASCII letters and digits, or is a GUID.
        /// </summary>
        public static double RandomBits(string baseName)
        {
            if (string.IsNullOrEmpty(baseName) || baseName.Length > 64 || GuidName.IsMatch(baseName)) return 0;
            bool digits = false, lower = false, upper = false;
            foreach (char c in baseName)
            {
                if (c > 0x7E) return 0;                                      // other scripts are outside the model
                digits |= c >= '0' && c <= '9'; lower |= c >= 'a' && c <= 'z'; upper |= c >= 'A' && c <= 'Z';
            }
            double uniform = Math.Log(digits ? 36 : 26, 2), bits = 0, digit = Math.Log(10, 2);
            int row = 27, count = 0;
            char prev = '\0';
            foreach (char c in baseName)
            {
                int col;
                if (c >= '0' && c <= '9') col = 26;
                else if (c >= 'a' && c <= 'z') col = c - 'a';
                else if (c >= 'A' && c <= 'Z') col = c - 'A';
                else { row = 27; prev = '\0'; continue; }
                bits += (Cost[row][col] - 35) / 4.0 + (col == 26 ? digit : 0) - uniform;
                // Ordinary mixed-case names change case at about 12% of letter pairs, random ones at 50%.
                if (lower && upper && prev != '\0' && col != 26) bits += char.IsUpper(prev) != char.IsUpper(c) ? 2.06 : -0.82;
                prev = col == 26 ? '\0' : c;
                row = col;
                count++;
            }
            return count < 8 ? 0 : bits;
        }

        /// <summary>The extension Windows acts on; trailing dots and spaces are ignored. Lower case, with dot, or "".</summary>
        public static string ExtensionOf(string name)
        {
            string n = name.TrimEnd(' ', '.');
            int dot = n.LastIndexOf('.');
            return dot < 0 || n.Length - dot > 16 ? "" : n.Substring(dot).ToLowerInvariant();
        }

        public static string DeceptiveReason(string name)
        {
            foreach (char c in name) if (PeInfo.IsBidiControl(c)) return "contains the text direction character U+" + ((int)c).ToString("X4");
            if (name.EndsWith(" ", StringComparison.Ordinal) || name.EndsWith(".", StringComparison.Ordinal)) return "ends with a dot or space, which Explorer cannot open or delete";
            return name.IndexOf("     ", StringComparison.Ordinal) >= 0 ? "long run of spaces in the name" : null;
        }

        /// <summary>The fake inner extension of names like photo.jpg.exe, or null.</summary>
        public static string InnerExtension(string name, HashSet<string> documentExtensions)
        {
            string ext = ExtensionOf(name), n = name.TrimEnd(' ', '.');
            if (ext.Length == 0) return null;
            string stem = n.Substring(0, n.Length - ext.Length).TrimEnd(' '), inner = ExtensionOf(stem);
            return inner.Length > 0 && inner.Length < stem.Length && documentExtensions.Contains(inner) ? inner : null;
        }

        /// <summary>True when the stored original name is unrelated to the current one. Versions, copies and bitness are ignored.</summary>
        public static bool IsRenamed(string name, string original)
        {
            if (string.IsNullOrEmpty(original)) return false;
            string o = original.Trim().ToLowerInvariant();
            if (o.EndsWith(".mui", StringComparison.Ordinal)) o = o.Substring(0, o.Length - 4);
            if (!o.EndsWith(".exe", StringComparison.Ordinal)) return false;
            string a = Noise.Replace(o.Substring(0, o.Length - 4), ""), b = Noise.Replace(Path.GetFileNameWithoutExtension(name).ToLowerInvariant(), "");
            if (a.Length < 3 || b.Length == 0) return false;
            return a.IndexOf(b, StringComparison.Ordinal) < 0 && b.IndexOf(a, StringComparison.Ordinal) < 0;
        }
    }

    /// <summary>Reads batch files the way cmd.exe would, far enough to see through simple tricks.</summary>
    public static class ScriptTests
    {
        private static readonly TimeSpan Limit = TimeSpan.FromMilliseconds(200);
        private const RegexOptions Options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
        private static readonly Regex Substring = new Regex("%[^%\\s:]{1,40}:~-?\\d+(,-?\\d+)?%", Options, Limit);
        private static readonly Regex Caret = new Regex("[a-z]\\^[a-z]", Options, Limit);
        private static readonly Regex Encoded = new Regex("\\s-e(c|nc|ncodedcommand)?\\s+[a-z0-9+/=]{40,}", Options, Limit);
        private static readonly Regex Spaces = new Regex("[ \\t]+", RegexOptions.CultureInvariant, Limit);

        /// <summary>Decodes the text. wrongBom is set for the trick where a UTF-16 mark is put before plain ASCII to blind editors.</summary>
        public static string Decode(byte[] b, out bool wrongBom)
        {
            wrongBom = false;
            if (b == null) return "";
            if (b.Length >= 2 && b[0] == 0xFF && b[1] == 0xFE)
            {
                int zero = 0, n = Math.Min(b.Length, 512);
                for (int i = 3; i < n; i += 2) if (b[i] == 0) zero++;
                if (n > 8 && zero * 8 < n) { wrongBom = true; return Latin(b, 2); }
                return Encoding.Unicode.GetString(b, 2, (b.Length - 2) & ~1);
            }
            return b.Length >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF ? Latin(b, 3) : Latin(b, 0);
        }

        private static string Latin(byte[] b, int from) { return Encoding.GetEncoding(28591).GetString(b, from, b.Length - from); }

        /// <summary>
        /// Counts variables that spell out a line: at least eight different ones, in runs of three or more with at most two letters
        /// between them. Colour codes, dates and script arguments stay below that. Follows cmd: %% is a plain sign, %1, %* and %~ are arguments.
        /// </summary>
        public static int GluedVariables(string line)
        {
            HashSet<string> names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            List<string> run = new List<string>();
            int total = 0, gap = 0;
            for (int i = 0; i <= line.Length; )
            {
                char c = i < line.Length ? line[i] : ' ';
                if (c == '%')
                {
                    char next = i + 1 < line.Length ? line[i + 1] : ' ';
                    if (next != '%' && next != '*' && next != '~' && !(next >= '0' && next <= '9'))
                    {
                        int end = i + 1;
                        while (end < line.Length && end - i <= 17 && line[end] != '%' && line[end] != ' ' && line[end] != ':') end++;
                        if (end < line.Length && line[end] == '%') { run.Add(line.Substring(i + 1, end - i - 1)); i = end + 1; gap = 0; continue; }
                    }
                    i += 2;
                }
                else
                {
                    i++;
                    if (((c | 0x20) >= 'a' && (c | 0x20) <= 'z') && ++gap <= 2) continue;
                }
                if (run.Count >= 3) { total += run.Count; names.UnionWith(run); }
                run.Clear();
                gap = 0;
            }
            return names.Count >= 8 ? total : 0;
        }

        public static List<Finding> Scan(byte[] content, FileRuleData data)
        {
            bool wrongBom;
            string text = Decode(content, out wrongBom);
            List<Finding> found = new List<Finding>();
            HashSet<string> seen = new HashSet<string>(StringComparer.Ordinal);
            int substrings = 0, variables = 0, carets = 0, lines = 0;
            bool encoded = false;
            string carry = "";
            foreach (string part in text.Split('\n'))
            {
                if (++lines > 50000) break;
                string raw = carry + part.TrimEnd('\r');
                carry = "";
                if (raw.Length < 8000 && raw.EndsWith("^", StringComparison.Ordinal) && !raw.EndsWith("^^", StringComparison.Ordinal)) { carry = raw.Substring(0, raw.Length - 1); continue; }
                if (raw.Length > 8191) raw = raw.Substring(0, 8191);         // cmd.exe's own line limit
                string t = raw.TrimStart(' ', '\t', '@');
                if (t.Length < 4 || t.StartsWith("::", StringComparison.Ordinal) || t.StartsWith("rem ", StringComparison.OrdinalIgnoreCase)) continue;
                try
                {
                    if (t.IndexOf('%') >= 0) { substrings += Substring.Matches(t).Count; variables += GluedVariables(t); }
                    if (t.IndexOf('^') >= 0) carets += Caret.Matches(t).Count;
                    string plain = Spaces.Replace(t.Replace("^", "").Replace("\"", "").Replace("'", ""), " ");
                    encoded |= plain.IndexOf("powershell", StringComparison.OrdinalIgnoreCase) >= 0 && Encoded.IsMatch(plain);
                    foreach (FileRuleData.ScriptRule r in data.Scripts)
                        if (!seen.Contains(r.Rule) && r.Pattern.IsMatch(plain)) { seen.Add(r.Rule); found.Add(new Finding(r.Rule, "line " + lines + ": " + PeInfo.Clean(plain, 200))); }
                }
                catch (RegexMatchTimeoutException) { }                       // a line built to stall the matcher is skipped
            }
            List<string> why = new List<string>();
            if (wrongBom) why.Add("a false UTF-16 mark hides the text from editors");
            if (encoded) why.Add("runs an encoded PowerShell command");
            if (substrings >= 8) why.Add(substrings + " commands cut out of variables");
            if (variables >= 16) why.Add(variables + " variables joined to spell out commands");
            if (carets >= 15) why.Add(carets + " escape characters inside words");
            if (why.Count > 0) found.Add(new Finding("FILE_BAT_OBFUSCATED", string.Join("; ", why.ToArray())));
            return found;
        }
    }

    /// <summary>Turns the facts about one file into findings. Needs no Windows API.</summary>
    public static class FileJudge
    {
        public static bool IsProgramExtension(string ext) { return ext == ".exe" || ext == ".dll" || ext == ".msi" || ext == ".bat" || ext == ".cmd"; }

        public static bool InWindows(string path, string windowsDir)
        {
            string w = windowsDir.TrimEnd('\\') + "\\";
            return path.StartsWith(w, StringComparison.OrdinalIgnoreCase) && !path.StartsWith(w + "Temp\\", StringComparison.OrdinalIgnoreCase);
        }

        public static bool InDropFolder(string path, string windowsDir, FileRuleData data)
        {
            if (InWindows(path, windowsDir)) return false;
            int slash = path.LastIndexOf('\\');
            if (slash < 0) return false;
            string folder = path.Substring(0, slash).ToLowerInvariant();
            if (folder.Length == 2) return true;                             // directly in the root of a drive
            foreach (string d in data.DropDirs) if ((folder + "\\").IndexOf(d, StringComparison.Ordinal) >= 0) return true;
            foreach (string d in data.DropParents) if (folder.EndsWith(d, StringComparison.Ordinal)) return true;
            return false;
        }

        /// <summary>Reads a Zone.Identifier stream.</summary>
        public static bool ParseZone(byte[] stream, out string zoneId, out string host, out string referrer)
        {
            zoneId = host = referrer = null;
            if (stream == null || stream.Length == 0) return false;
            foreach (string line in Encoding.UTF8.GetString(stream).Split('\n'))
            {
                int eq = line.IndexOf('=');
                if (eq <= 0) continue;
                string key = line.Substring(0, eq).Trim(), value = PeInfo.Clean(line.Substring(eq + 1), 2048);
                if (value.Length == 0) continue;
                if (zoneId == null && key.Equals("ZoneId", StringComparison.OrdinalIgnoreCase)) zoneId = value;
                else if (host == null && key.Equals("HostUrl", StringComparison.OrdinalIgnoreCase)) host = value;
                else if (referrer == null && key.Equals("ReferrerUrl", StringComparison.OrdinalIgnoreCase)) referrer = value;
            }
            return zoneId != null || host != null || referrer != null;
        }

        public static string ShareHost(string url, FileRuleData data)
        {
            Uri u;
            if (string.IsNullOrEmpty(url) || !Uri.TryCreate(url, UriKind.Absolute, out u)) return null;
            string host = u.Host.ToLowerInvariant();
            foreach (string h in data.ShareHosts) if (host == h || host.EndsWith("." + h, StringComparison.Ordinal)) return h;
            return null;
        }

        private static string Match(PeInfo pe, string[] any)
        {
            foreach (string n in any)
                foreach (string s in new[] { n, n + "W", n + "A" })
                    if (pe.Imports.Contains(s) || pe.ManagedNames.Contains(s)) return n;
            return null;
        }

        private static bool Starts(string s, string prefix) { return s != null && s.StartsWith(prefix, StringComparison.OrdinalIgnoreCase); }

        /// <param name="pe">Null when the content was not read.</param>
        /// <param name="trust">Never null; NotChecked when signatures were skipped.</param>
        public static void Judge(FileRecord r, PeInfo pe, TrustResult trust, FileRuleData data, string windowsDir)
        {
            List<Finding> f = r.Findings;
            int before = 0;
            foreach (Finding x in f) if (x.RuleId.StartsWith("FILE_BAT_", StringComparison.Ordinal) || x.RuleId == "FILE_DOWNLOADED_SHARE") before++;
            int start = f.Count;
            bool windows = InWindows(r.Path, windowsDir), drop = InDropFolder(r.Path, windowsDir, data), exe = r.Ext == ".exe";
            bool known = trust.State != SigState.NotChecked && trust.State != SigState.Error, untrusted = known && !trust.Trusted;
            bool program = IsProgramExtension(r.Ext);

            string trick = NameTests.DeceptiveReason(r.Name);
            if (trick != null && !trust.Trusted) f.Add(new Finding("FILE_NAME_TRICK", trick));
            string inner = program && r.Ext != ".dll" ? NameTests.InnerExtension(r.Name, data.DocumentExtensions) : null;
            if (inner != null && !trust.Trusted && !windows) f.Add(new Finding("FILE_DOUBLE_EXT", inner + " before " + r.Ext));

            if (trust.State == SigState.Invalid) f.Add(new Finding("FILE_SIG_INVALID", Join(trust.Detail, trust.Publisher)));
            if (trust.MicrosoftRoot == false && (trust.Code == 0 || trust.Code == unchecked((int)0x800B0109))) f.Add(new Finding("FILE_SIG_FAKE_MICROSOFT", trust.Publisher));
            else if (trust.State == SigState.Untrusted) f.Add(new Finding("FILE_SIG_UNTRUSTED", Join(trust.Detail, trust.Publisher)));

            if (exe && untrusted && !windows)
            {
                string stem = r.Name.Substring(0, Math.Max(0, r.Name.LastIndexOf('.')));
                double bits = NameTests.RandomBits(stem);
                if (bits >= NameTests.RandomThreshold) f.Add(new Finding("FILE_RANDOM_NAME", string.Format(CultureInfo.InvariantCulture, "2^{0:0} times more likely as random characters than as a name", bits)));
                bool oldWindows = r.Path.IndexOf("\\windows.old\\", StringComparison.OrdinalIgnoreCase) >= 0 || r.Path.IndexOf("\\$windows.~", StringComparison.OrdinalIgnoreCase) >= 0;
                if (data.SystemNames.Contains(r.Name) && !oldWindows) f.Add(new Finding("FILE_SYSTEM_NAME", r.Name + " outside " + windowsDir));
                if (Starts(r.Company, "Microsoft")) f.Add(new Finding("FILE_CLAIMS_MICROSOFT", "company: " + r.Company));
            }
            if (exe && !windows && !trust.Trusted && NameTests.IsRenamed(r.Name, r.OriginalName)) f.Add(new Finding("FILE_RENAMED", "original name: " + r.OriginalName));
            if (drop && untrusted && exe) f.Add(new Finding("FILE_UNSIGNED_DROP", null));
            if (r.Hidden && untrusted && !windows) f.Add(new Finding("FILE_HIDDEN", null));

            if (pe != null) JudgeContent(r, pe, trust, data, drop, windows, untrusted, windowsDir);

            // Credit for a signature is only meaningful against something else that was found.
            if (trust.Trusted && before + f.Count - start > 0)
            {
                // The compatibility publishers sign software made by others.
                bool own = trust.MicrosoftRoot == true && trust.Publisher.IndexOf("Compatibility Publisher", StringComparison.OrdinalIgnoreCase) < 0;
                if (own) f.Add(new Finding("FILE_SIGNED_MICROSOFT", trust.Publisher));
                else if (trust.MicrosoftRoot != false) f.Add(new Finding("FILE_SIGNED", trust.Publisher));
            }
        }

        private static void JudgeContent(FileRecord r, PeInfo pe, TrustResult trust, FileRuleData data, bool drop, bool windows, bool untrusted, string windowsDir)
        {
            List<Finding> f = r.Findings;
            bool nativeExt = r.Ext == ".exe" || r.Ext == ".dll";
            if (!pe.IsPe)
            {
                // Windows keeps thousands of update patches under the real file names in its component stores.
                bool patch = !pe.IsMz && TrustVerifier.IsServicingStore(r.Path, windowsDir);
                if (nativeExt && !trust.Trusted && r.Size > 0 && !patch) f.Add(new Finding("FILE_NOT_PE", pe.IsMz ? "DOS or 16-bit program" : "no program header"));
                return;
            }
            string kind = (pe.IsNet ? ".NET " : "") + (pe.Is64 ? "64-bit " : "32-bit ") + (pe.IsDll ? "library" : "program");
            if (!nativeExt) f.Add(new Finding(data.GenericExtensions.Contains(r.Ext) ? "FILE_PE_ODD_EXT" : "FILE_PE_DISGUISED", kind + " with extension " + (r.Ext.Length == 0 ? "(none)" : r.Ext)));

            string product = null, packer = null;
            foreach (PeSection s in pe.Sections)
            {
                string hit;
                if (product == null && data.Protectors.TryGetValue(s.Name, out hit)) product = hit + " (section " + s.Name + ")";
                if (packer == null && data.Packers.TryGetValue(s.Name, out hit)) packer = hit + " (section " + s.Name + ")";
            }
            if (product != null) f.Add(new Finding(untrusted && drop ? "FILE_PROTECTOR_DROP" : "FILE_PROTECTOR", product));
            else if (packer != null) f.Add(new Finding("FILE_PACKER", packer));
            else if (!pe.IsNet && !trust.Trusted && pe.EntrySection != null && pe.EntrySection.Executable && pe.EntrySection.RawSize >= 4096 && pe.EntrySection.Entropy >= 7.4)
                f.Add(new Finding("FILE_PACKED_UNKNOWN", string.Format(CultureInfo.InvariantCulture, "section {0}: {1:0.00} of 8 bits{2}, {3} imported functions",
                    pe.EntrySection.Name, pe.EntrySection.Entropy, pe.EntrySection.Writable ? ", writable" : "", pe.Imports.Count)));

            if (!trust.Trusted && !windows && pe.Problems.Count > 0) f.Add(new Finding("FILE_MALFORMED_PE", string.Join("; ", pe.Problems.ToArray())));
            if (!trust.Trusted && pe.OverlaySize >= 100L * 1024 * 1024 && pe.OverlayEntropy >= 0 && pe.OverlayEntropy < 1)
                f.Add(new Finding("FILE_PADDED", pe.OverlaySize / (1024 * 1024) + " MB of padding"));

            FileRuleData.ScriptRuntime runtime = null;
            string sign = null;
            foreach (FileRuleData.ScriptRuntime s in data.Runtimes) if (sign == null && (sign = RuntimeSign(pe, s)) != null) runtime = s;
            int at = f.Count;
            List<string> explained = new List<string>();
            // .NET compiles these from its libraries on each PC, so they carry no signature. The signed originals are judged.
            bool compiled = Starts(r.Path, windowsDir.TrimEnd('\\') + "\\assembly\\NativeImages_");
            foreach (FileRuleData.ImportRule rule in data.Imports)
            {
                if (compiled) break;
                if (rule.Unless != null && (explained.Count > 0 || f.Exists(delegate(Finding x) { return x.RuleId == rule.Unless; }))) continue;
                List<string> names = new List<string>();
                foreach (string[] any in rule.Need)
                {
                    string m = Match(pe, any);
                    if (m == null) { names = null; break; }
                    if (!names.Contains(m)) names.Add(m);
                }
                if (names == null || names.Count == 0) continue;
                if (runtime != null && rule.ByRuntime) explained = names;
                else f.Add(new Finding(rule.Rule, string.Join(", ", names.ToArray())));
            }
            if (runtime != null)
                f.Insert(at, new Finding(runtime.Rule, runtime.Name + ": " + sign + (explained.Count > 0 ? "; the runtime itself contains " + string.Join(", ", explained.ToArray()) : "")));
            foreach (FileRuleData.LibraryRule rule in data.Libraries)
                foreach (string lib in rule.Names)
                    if (pe.ImportDlls.Contains(lib) || (pe.IsNet && (pe.ManagedNames.Contains(lib) || (lib.Length > 8 && pe.ManagedNames.Contains(Path.GetFileNameWithoutExtension(lib))))))
                    { f.Add(new Finding(rule.Rule, lib)); break; }
        }

        /// <summary>What shows that the program is this script runtime, or null.</summary>
        private static string RuntimeSign(PeInfo pe, FileRuleData.ScriptRuntime s)
        {
            foreach (string p in s.Products)
                foreach (string key in new[] { "ProductName", "FileDescription" })
                    if (Starts(pe.Get(key), p)) return "version information \"" + pe.Get(key) + "\"";
            foreach (KeyValuePair<string, string> r in pe.RawData)
            {
                if (Array.IndexOf(s.Resources, r.Key) >= 0) return "script resource " + r.Key;
                foreach (string m in s.Marks) if (r.Value.IndexOf(m, StringComparison.Ordinal) >= 0) return "script resource " + r.Key + " with the mark " + m;
            }
            return null;
        }

        private static string Join(string a, string b) { return string.IsNullOrEmpty(b) ? a : a + "; signer: " + b; }
    }

    /// <summary>Reads through a handle at explicit offsets, so WinVerifyTrust moving the file pointer does not matter.</summary>
    internal sealed class HandleSource : ByteSource
    {
        private readonly SafeFileHandle _h;
        private readonly long _length;
        private byte[] _buffer;                 // only needed when a read comes back short
        public HandleSource(SafeFileHandle h) { _h = h; if (!GetFileSizeEx(h, out _length)) throw new Win32Exception(Marshal.GetLastWin32Error()); }
        public override long Length { get { return _length; } }

        public override int Read(long offset, byte[] buffer, int index, int count)
        {
            if (offset < 0 || offset >= _length || count <= 0) return 0;
            byte[] target = buffer;
            if (index != 0)
            {
                if (_buffer == null) _buffer = new byte[16384];
                target = _buffer;
                count = Math.Min(count, target.Length);
            }
            NativeOverlapped o = new NativeOverlapped();
            o.OffsetLow = unchecked((int)offset);
            o.OffsetHigh = (int)(offset >> 32);
            int got;
            if (!ReadFile(_h, target, count, out got, ref o))
            {
                int e = Marshal.GetLastWin32Error();
                if (e == 38) return 0;                                       // ERROR_HANDLE_EOF
                throw new Win32Exception(e);
            }
            if (index != 0) Buffer.BlockCopy(target, 0, buffer, index, got);
            return got;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ReadFile(SafeFileHandle file, [Out] byte[] buffer, int count, out int read, ref NativeOverlapped overlapped);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileSizeEx(SafeFileHandle file, out long size);
    }

    public sealed class FileIndexer
    {
        private const int Hidden = 0x2, Directory = 0x10, Reparse = 0x400, Offline = 0x1000, Recall = 0x40000 | 0x400000;   // RECALL_ON_OPEN, RECALL_ON_DATA_ACCESS
        private const long HashLimit = 512L * 1024 * 1024;
        private const int StuckMs = 7000;        // how long to wait for a thread after a cancel; the launcher gives a collector 20 s
        private const int ProbeFiles = 60000, ProbeSeconds = 45, ScriptLimit = 1024 * 1024;

        private struct Folder { public string Path; public bool Probe; }
        private struct Item { public FileRecord Record; public bool Remote, Link; }

        private sealed class Volume
        {
            public string Root;                  // "C:" or a mount folder, without trailing backslash
            public string Type, FileSystem, Note;
            public long Size;
            public bool Rotating, Streams;
            public int Error;
            public int Threads;
            public readonly List<Item> Items = new List<Item>();
            public readonly List<Item> Probes = new List<Item>();
            public readonly List<Item> Stores = new List<Item>();    // deep check only: component store files, checked last
            public WorkQueue[] Queues;
            public int Pending;                  // folders queued or being listed; the volume is done at zero
            public int Next, NextProbe, NextStore;
            public long ProbeStart;
            public string[] Row;                 // this volume's line in the report table
        }

        /// <summary>The owner takes the newest entry (depth first, so the queue stays short); thieves take the oldest.</summary>
        private sealed class WorkQueue
        {
            private readonly List<Folder> _list = new List<Folder>();
            private int _head;
            public void Push(Folder f) { lock (_list) _list.Add(f); }
            public bool Pop(out Folder f)
            {
                lock (_list)
                {
                    int n = _list.Count;
                    if (n <= _head) { f = default(Folder); return false; }
                    f = _list[n - 1];
                    _list.RemoveAt(n - 1);
                    if (_list.Count == _head) { _list.Clear(); _head = 0; }
                    return true;
                }
            }
            public bool Steal(out Folder f)
            {
                lock (_list)
                {
                    if (_list.Count <= _head) { f = default(Folder); return false; }
                    f = _list[_head];
                    _list[_head++] = default(Folder);
                    if (_list.Count == _head) { _list.Clear(); _head = 0; }
                    return true;
                }
            }
        }

        /// <summary>Counts failures by kind and keeps a few examples, so 10,000 locked folders make one line.</summary>
        private sealed class Problems
        {
            private readonly Dictionary<string, List<string>> _examples = new Dictionary<string, List<string>>();
            private readonly Dictionary<string, int> _counts = new Dictionary<string, int>();
            public void Add(string kind, string path)
            {
                lock (_counts)
                {
                    int n;
                    _counts.TryGetValue(kind, out n);
                    _counts[kind] = n + 1;
                    if (n == 0) _examples[kind] = new List<string>();
                    if (n < 3) _examples[kind].Add(path);
                }
            }
            public void WriteTo(CollectorResult r)
            {
                lock (_counts) foreach (KeyValuePair<string, int> kv in _counts)
                    r.Fail(kv.Key + ": " + kv.Value.ToString("N0", CultureInfo.InvariantCulture) + ", for example " + string.Join(" | ", _examples[kv.Key].ToArray()));
            }
        }

        private readonly ScanContext _ctx;
        private readonly CollectorResult _result = new CollectorResult("Files");
        private readonly Problems _problems = new Problems();
        private readonly ConcurrentDictionary<string, TrustResult> _catalogs = new ConcurrentDictionary<string, TrustResult>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, string> _strings = new ConcurrentDictionary<string, string>(StringComparer.Ordinal);
        private readonly string _windows;
        private FileRuleData _data = new FileRuleData();
        private long _folders, _found, _checked, _servicing;
        private int _probesCut;
        private readonly List<Worker> _workers = new List<Worker>();

        private FileIndexer(ScanContext ctx) { _ctx = ctx; _windows = ctx.Paths.WindowsDir.TrimEnd('\\'); }

        public static CollectorResult Run(ScanContext ctx) { return Run(ctx, null); }

        /// <param name="roots">Folders to scan instead of all local drives, or null.</param>
        public static CollectorResult Run(ScanContext ctx, string[] roots)
        {
            FileIndexer x = new FileIndexer(ctx);
            Stopwatch clock = Stopwatch.StartNew();
            try
            {
                if (!ctx.ScanFiles && roots == null) x._result.Status = "skipped";
                else x.Scan(roots);
            }
            catch (Exception ex) { x._result.Fail("file scan", ex); x._result.Status = "failed"; }
            x._result.ElapsedMs = clock.ElapsedMilliseconds;
            return x._result;
        }

        private bool Cancelled { get { return _ctx.Token.IsCancellationRequested; } }

        private void Scan(string[] roots)
        {
            LoadRules();
            if (_ctx.IsAdmin) EnableBackupPrivilege();
            List<Volume> volumes = FindVolumes(roots);
            List<Thread> threads = new List<Thread>();
            foreach (Volume v in volumes)
            {
                v.Queues = new WorkQueue[v.Threads];
                for (int i = 0; i < v.Threads; i++) v.Queues[i] = new WorkQueue();
                v.Pending = 1;
                v.Queues[0].Push(new Folder { Path = v.Root, Probe = roots != null || !v.Root.Equals(_ctx.Paths.SystemDrive, StringComparison.OrdinalIgnoreCase) });
                for (int i = 0; i < v.Threads; i++) { Volume vol = v; int me = i; threads.Add(Start(delegate { ListWorker(vol, me); })); }
            }
            int stuck = WaitFor(threads, _ctx.Token, StuckMs, delegate { _ctx.Report("Files", "Listing folders: " + Num(_folders) + " folders, " + Num(_found) + " programs", _folders, 0); });

            if (stuck > 0) _result.Fail(stuck + " folder listings did not end after the scan was stopped; files of the folders they were in can be missing.");
            long total = 0;
            foreach (Volume v in volumes)
                lock (v.Items)
                {
                    total += v.Items.Count;
                    KeepNewest(v.Probes);
                }
            threads.Clear();
            // The component stores are huge, only the system can write to them and they mostly repeat other files, so they
            // go last: whatever the time limit cuts off is then what matters least.
            if (_ctx.DeepSignatures) foreach (Volume v in volumes) lock (v.Items)
            {
                Predicate<Item> store = delegate(Item i) { return !i.Link && TrustVerifier.IsServicingStore(i.Record.Path, _windows); };
                v.Stores.AddRange(v.Items.FindAll(store));
                v.Items.RemoveAll(store);
            }
            if (!Cancelled) foreach (Volume v in volumes)
                for (int i = 0; i < v.Threads; i++) { Volume vol = v; threads.Add(Start(delegate { CheckWorker(vol); })); }
            Action progress = delegate { _ctx.Report("Files", "Checking programs", Interlocked.Read(ref _checked), total); };
            stuck = WaitFor(threads, _ctx.Token, StuckMs, progress);
            // The stores wait until every drive is done with everything else.
            threads.Clear();
            if (!Cancelled) foreach (Volume v in volumes)
                for (int i = 0; v.Stores.Count > 0 && i < v.Threads; i++) { Volume vol = v; threads.Add(Start(delegate { StoreWorker(vol); })); }
            stuck += WaitFor(threads, _ctx.Token, StuckMs, progress);

            Dictionary<FileRecord, bool> busy = new Dictionary<FileRecord, bool>();
            if (stuck > 0)
                lock (_workers) foreach (Worker w in _workers)
                {
                    FileRecord r = w.Current;
                    if (r == null) continue;
                    busy[r] = true;
                    _result.Fail("Not checked, the check did not end after the scan was stopped: " + r.Path);
                }
            foreach (Volume v in volumes) lock (v.Items)
            {
                foreach (Item i in v.Items) _result.Files.Add(i.Record);
                foreach (Item i in v.Stores) _result.Files.Add(i.Record);
            }
            lock (_late) _result.Files.AddRange(_late);
            for (int i = 0; busy.Count > 0 && i < _result.Files.Count; i++) if (busy.ContainsKey(_result.Files[i])) _result.Files[i] = ListedOnly(_result.Files[i]);
            _problems.WriteTo(_result);
            if (Cancelled)
            {
                _result.Fail("The scan was cancelled. " + Num(_checked) + " of " + Num(total) + " programs were checked.");
                long left = 0;
                foreach (Volume v in volumes) left += Math.Max(0, v.Stores.Count - v.NextStore);
                if (left > 0) _result.Fail(Num(left) + " files in Windows component stores were not reached. They are checked last, after everything else.");
                foreach (Volume v in volumes) if (v.Row != null) v.Row[4] = "cancelled before the end";
            }
            if (_probesCut != 0) _result.Fail("Programs hidden behind other extensions: only the newest files were opened, to limit the time.");
            if (_servicing > 0)
                _result.Facts.Add(new SystemFact("OS", "Files in Windows component stores", Num(_servicing), "info", "Listed without checking signature, structure or hash, because the deep signature check was turned off."));
            _ctx.Report("Files", "Done: " + Num(_result.Files.Count) + " programs", total, total);
        }

        /// <summary>Sorts newest first and drops what is over the limit.</summary>
        private void KeepNewest(List<Item> probes)
        {
            probes.Sort(delegate(Item a, Item b) { return Nullable.Compare(b.Record.ModifiedUtc, a.Record.ModifiedUtc); });
            if (probes.Count <= ProbeFiles) return;
            probes.RemoveRange(ProbeFiles, probes.Count - ProbeFiles);
            _probesCut = 1;
        }

        private static string Num(long n) { return n.ToString("N0", CultureInfo.InvariantCulture); }

        private Thread Start(ThreadStart body)
        {
            Thread t = new Thread(delegate()
            {
                try { body(); }
                catch (OperationCanceledException) { }
                catch (Exception ex) { _problems.Add("A scan thread stopped (" + ex.GetType().Name + ")", ex.Message); }
            });
            t.IsBackground = true;
            t.Start();
            return t;
        }

        /// <summary>Waits for all threads, but only graceMs after a cancel. Returns how many are still running.</summary>
        public static int WaitFor(IList<Thread> threads, CancellationToken token, int graceMs, Action report)
        {
            Stopwatch cancelled = null;
            int running = 0;
            foreach (Thread t in threads)
                while (!t.Join(cancelled != null && cancelled.ElapsedMilliseconds >= graceMs ? 0 : 200))
                {
                    if (cancelled == null && token.IsCancellationRequested) cancelled = Stopwatch.StartNew();
                    if (cancelled != null && cancelled.ElapsedMilliseconds >= graceMs) { running++; break; }
                    report();
                }
            report();
            return running;
        }

        /// <summary>A fresh record with what the folder listing said, for a file whose check is stuck and may still write to the old one.</summary>
        private static FileRecord ListedOnly(FileRecord r)
        { return new FileRecord { Name = r.Name, Path = r.Path, Ext = r.Ext, Exists = true, Size = r.Size, CreatedUtc = r.CreatedUtc, ModifiedUtc = r.ModifiedUtc, Hidden = r.Hidden }; }

        /// <summary>
        /// True when reading would fetch the content from elsewhere. OFFLINE alone proves nothing: "attrib +o" sets it on any file or
        /// folder, so it counts only together with a cloud reparse tag. Opening with OPEN_NO_RECALL keeps the rest safe.
        /// </summary>
        public static bool IsRemote(int attributes, uint tag) { return (attributes & Recall) != 0 || ((attributes & Offline) != 0 && IsCloud(tag)); }

        private static bool IsCloud(uint tag) { return (tag & 0xFFFF0FFF) == 0x9000001A; }     // IO_REPARSE_TAG_CLOUD to CLOUD_F

        private void LoadRules()
        {
            string json = null;
            foreach (KeyValuePair<string, string> kv in _ctx.Rules)
                if (PathTools.FileNameOf(kv.Key).Equals("rules.FILE_.json", StringComparison.OrdinalIgnoreCase)) json = kv.Value;
            if (json == null) { _result.Fail("rules.FILE_.json was not loaded; files are listed without structure and script analysis"); return; }
            try { _data = FileRuleData.Parse(json); }
            catch (Exception ex) { _data = new FileRuleData(); _result.Fail("rules.FILE_.json", ex); }
        }

        // ---- volumes ----

        private List<Volume> FindVolumes(string[] roots)
        {
            List<Volume> list = new List<Volume>();
            DataTableResult table = new DataTableResult { Id = "volumes", Tab = "system", Title = "Volumes and file scan", Note = "Network drives and optical discs are not scanned." };
            table.Columns.AddRange(new[] { "Volume", "Type", "File system", "Size", "Scan" });
            if (roots != null)
            {
                foreach (string r in roots) list.Add(Describe(r.TrimEnd('\\')));
                return list;
            }
            int oldMode;
            SetThreadErrorMode(1, out oldMode);                              // no "insert a disk" dialogs
            foreach (string root in Environment.GetLogicalDrives())
            {
                string drive = root.TrimEnd('\\');
                int type = GetDriveType(root);
                if (type == 4 || type == 5) { table.Rows.Add(new[] { drive, type == 4 ? "network" : "optical", "", "", "not scanned" }); continue; }
                StringBuilder target = new StringBuilder(1024);
                if (QueryDosDevice(drive, target, target.Capacity) != 0 && target.ToString().StartsWith("\\??\\", StringComparison.Ordinal))
                { table.Rows.Add(new[] { drive, "substitute", "", "", "not scanned: points to " + target.ToString().Substring(4) }); continue; }
                Volume v = Describe(drive);
                if (v.FileSystem != null) { list.Add(v); continue; }
                table.Rows.Add(new[] { drive, v.Type, "", "", "not scanned: " + v.Note });
                if (v.Error != 21) _result.Fail("Drive " + drive + " was not scanned: " + v.Note);      // 21: card reader or drive without a disk
            }
            AddMountedFolders(list, table);
            foreach (Volume v in list) { v.Row = new[] { v.Root, v.Type + (v.Rotating ? ", hard disk" : ""), v.FileSystem ?? "", SizeText(v.Size), "scanned" }; table.Rows.Add(v.Row); }
            _result.Tables.Add(table);
            return list;
        }

        private static string SizeText(long bytes) { return bytes <= 0 ? "" : (bytes / 1073741824.0).ToString("0.0", CultureInfo.InvariantCulture) + " GB"; }

        private Volume Describe(string root)
        {
            Volume v = new Volume { Root = root };
            string slash = root + "\\";
            int type = GetDriveType(slash);
            v.Type = type == 2 ? "removable" : type == 3 ? "fixed" : type == 6 ? "RAM disk" : "unknown";
            StringBuilder fs = new StringBuilder(64);
            uint serial, max, flags;
            if (GetVolumeInformation(slash, null, 0, out serial, out max, out flags, fs, fs.Capacity)) { v.FileSystem = fs.ToString(); v.Streams = (flags & 0x40000) != 0; }   // FILE_NAMED_STREAMS
            else { v.Error = Marshal.GetLastWin32Error(); v.Note = new Win32Exception(v.Error).Message; v.Streams = true; }
            long free, total, totalFree;
            if (GetDiskFreeSpaceEx(slash, out free, out total, out totalFree)) v.Size = total;
            v.Rotating = root.Length == 2 && HasSeekPenalty(root);
            v.Threads = v.Rotating ? 2 : Math.Max(1, Math.Min(_ctx.Threads, type == 2 ? 4 : 32));
            return v;
        }

        /// <summary>A volume without a drive letter is a hiding place: scan it through its mount folder, or at least list it.</summary>
        private void AddMountedFolders(List<Volume> list, DataTableResult table)
        {
            StringBuilder name = new StringBuilder(64);
            IntPtr find = FindFirstVolume(name, name.Capacity);
            if (find == new IntPtr(-1)) { _result.Fail("volume list", new Win32Exception(Marshal.GetLastWin32Error())); return; }
            try
            {
                do
                {
                    string volume = name.ToString();
                    int type = GetDriveType(volume);
                    if (type != 2 && type != 3) continue;
                    char[] buffer = new char[4096];
                    int length;
                    if (!GetVolumePathNamesForVolumeName(volume, buffer, buffer.Length, out length)) continue;
                    string[] mounts = new string(buffer, 0, Math.Min(length, buffer.Length)).Split(new[] { '\0' }, StringSplitOptions.RemoveEmptyEntries);
                    bool letter = false;
                    foreach (string m in mounts) if (m.Length == 3) letter = true;
                    if (letter) continue;
                    if (mounts.Length > 0) { list.Add(Describe(mounts[0].TrimEnd('\\'))); continue; }
                    Volume v = Describe(volume.TrimEnd('\\'));
                    table.Rows.Add(new[] { volume.TrimEnd('\\'), v.Type, v.FileSystem ?? "", SizeText(v.Size), "not scanned: no drive letter (normal for boot and recovery partitions)" });
                }
                while (FindNextVolume(find, name, name.Capacity));
            }
            finally { FindVolumeClose(find); }
        }

        private static bool HasSeekPenalty(string drive)
        {
            using (SafeFileHandle h = CreateFile("\\\\.\\" + drive, 0, 7, IntPtr.Zero, 3, 0, IntPtr.Zero))
            {
                if (h.IsInvalid) return false;
                byte[] query = new byte[12], answer = new byte[12];
                query[0] = 7;                                                // StorageDeviceSeekPenaltyProperty, PropertyStandardQuery
                int got;
                return DeviceIoControl(h, 0x2D1400, query, query.Length, answer, answer.Length, out got, IntPtr.Zero) && got >= 9 && answer[8] != 0;
            }
        }

        // ---- phase 1: list folders ----

        private void ListWorker(Volume v, int me)
        {
            IntPtr data = Marshal.AllocHGlobal(592);                         // WIN32_FIND_DATAW
            char[] name = new char[260];
            List<Item> items = new List<Item>(), probes = new List<Item>();
            try
            {
                SpinWait spin = new SpinWait();
                while (Volatile.Read(ref v.Pending) > 0 && !Cancelled)
                {
                    Folder f;
                    bool have = v.Queues[me].Pop(out f);
                    for (int i = 1; !have && i < v.Queues.Length; i++) have = v.Queues[(me + i) % v.Queues.Length].Steal(out f);
                    if (!have) { spin.SpinOnce(); continue; }
                    spin.Reset();
                    try { ListFolder(v, me, f, data, name, items, probes); }
                    catch (Exception ex) { _problems.Add("Folders not listed (" + ex.GetType().Name + ")", f.Path); }
                    finally
                    {
                        // Handed over folder by folder, so a thread that hangs later loses nothing.
                        if (items.Count + probes.Count > 0) lock (v.Items)
                        {
                            v.Items.AddRange(items); v.Probes.AddRange(probes);
                            if (v.Probes.Count >= 2 * ProbeFiles) KeepNewest(v.Probes);
                        }
                        items.Clear(); probes.Clear();
                        Interlocked.Decrement(ref v.Pending); Interlocked.Increment(ref _folders);
                    }
                }
            }
            finally { Marshal.FreeHGlobal(data); }
        }

        private void ListFolder(Volume v, int me, Folder folder, IntPtr data, char[] name, List<Item> items, List<Item> probes)
        {
            using (SafeFindHandle h = FindFirstFileEx("\\\\?\\" + folder.Path + "\\*", 1, data, 0, IntPtr.Zero, 2))   // FindExInfoBasic, FIND_FIRST_EX_LARGE_FETCH
            {
                if (h.IsInvalid)
                {
                    int e = Marshal.GetLastWin32Error();
                    if (e != 2 && e != 3) _problems.Add("Folders not listed (" + new Win32Exception(e).Message + ")", folder.Path);   // 2, 3: empty or already gone
                    return;
                }
                do
                {
                    Marshal.Copy(new IntPtr(data.ToInt64() + 44), name, 0, 260);
                    int n = Array.IndexOf(name, '\0');
                    if (n < 0) n = 260;
                    if (n == 0 || (name[0] == '.' && (n == 1 || (n == 2 && name[1] == '.')))) continue;
                    int attributes = Marshal.ReadInt32(data);
                    uint tag = (attributes & Reparse) != 0 ? (uint)Marshal.ReadInt32(data, 36) : 0;
                    bool cloud = IsCloud(tag), remote = IsRemote(attributes, tag);
                    if ((attributes & Directory) != 0)
                    {
                        string sub = new string(name, 0, n), path = folder.Path + "\\" + sub;
                        if (tag != 0 && !cloud)
                        {
                            // Junctions, symlinks and mounted volumes are name surrogates: their target is scanned on its own.
                            if ((tag & 0x20000000) == 0) _problems.Add("Folders with a special reparse point, not entered (tag 0x" + tag.ToString("X8") + ")", path);
                            continue;
                        }
                        if (remote) { _problems.Add("Cloud folders not stored on this PC, not entered", path); continue; }
                        Interlocked.Increment(ref v.Pending);
                        v.Queues[me].Push(new Folder { Path = path, Probe = ProbeFolder(folder, sub) });
                        continue;
                    }
                    int kind = Kind(name, n);
                    if (kind == 0 && !folder.Probe) continue;
                    long size = (long)(uint)Marshal.ReadInt32(data, 28) << 32 | (uint)Marshal.ReadInt32(data, 32);
                    string file = new string(name, 0, n), ext = NameTests.ExtensionOf(file);
                    if (kind == 0 && (size < 1024 || (attributes & Reparse) != 0 || remote || !(_data.DocumentExtensions.Contains(ext) || _data.GenericExtensions.Contains(ext)))) continue;
                    FileRecord r = new FileRecord();
                    r.Name = file;
                    r.Path = folder.Path + "\\" + file;
                    r.Ext = Intern(ext);
                    r.Exists = true;
                    r.Size = size;
                    r.CreatedUtc = Time(data, 4);
                    r.ModifiedUtc = Time(data, 20);
                    r.Hidden = (attributes & Hidden) != 0;
                    Item item = new Item { Record = r, Remote = remote, Link = tag != 0 && !cloud && ((tag & 0x20000000) != 0 || tag == 0x8000001B) };   // 1B: app execution alias
                    if (kind == 0) { probes.Add(item); continue; }
                    items.Add(item);
                    Interlocked.Increment(ref _found);
                }
                while (FindNextFile(h, data));
                int last = Marshal.GetLastWin32Error();
                if (last != 18) _problems.Add("Folders listed only in part (" + new Win32Exception(last).Message + ")", folder.Path);    // 18: no more files
            }
        }

        /// <summary>Looking for programs behind other extensions means opening files, so it is limited to places users write to.</summary>
        private bool ProbeFolder(Folder parent, string name)
        {
            if (_data.ProbeSkip.Contains(name)) return false;
            if (parent.Probe) return !(parent.Path + "\\" + name).Equals(_windows, StringComparison.OrdinalIgnoreCase);
            if (parent.Path.Equals(_ctx.Paths.SystemDrive, StringComparison.OrdinalIgnoreCase))
                return name.Equals("Users", StringComparison.OrdinalIgnoreCase) || name.Equals("ProgramData", StringComparison.OrdinalIgnoreCase);
            return parent.Path.Equals(_windows, StringComparison.OrdinalIgnoreCase) && name.Equals("Temp", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>1 when the name ends in one of the five wanted extensions, without allocating a string for the other names.</summary>
        private static int Kind(char[] s, int n)
        {
            while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '.')) n--;
            if (n < 4 || s[n - 4] != '.') return 0;
            int a = s[n - 3] | 0x20, b = s[n - 2] | 0x20, c = s[n - 1] | 0x20;
            return (a == 'e' && b == 'x' && c == 'e') || (a == 'd' && b == 'l' && c == 'l') || (a == 'm' && b == 's' && c == 'i') ||
                   (a == 'b' && b == 'a' && c == 't') || (a == 'c' && b == 'm' && c == 'd') ? 1 : 0;
        }

        private static DateTime? Time(IntPtr data, int at)
        {
            long t = (long)(uint)Marshal.ReadInt32(data, at + 4) << 32 | (uint)Marshal.ReadInt32(data, at);
            return t <= 0 || t > 2650467743999999999L ? (DateTime?)null : DateTime.FromFileTimeUtc(t);        // upper bound: end of year 9999
        }

        private string Intern(string s) { return s == null ? null : _strings.GetOrAdd(s, s); }

        // ---- phase 2: check files ----

        private sealed class Worker : IDisposable
        {
            public readonly ByteWindow Window = new ByteWindow();
            public readonly byte[] Buffer = new byte[1024 * 1024];
            public readonly TrustVerifier Trust;
            public volatile FileRecord Current;      // being checked now
            public Worker(TrustVerifier trust) { Trust = trust; }
            public void Dispose() { Trust.Dispose(); }
        }

        private void CheckWorker(Volume v)
        {
            using (Worker w = new Worker(new TrustVerifier(_windows, _catalogs)))
            {
                lock (_workers) _workers.Add(w);
                int i;
                while (!Cancelled && (i = Interlocked.Increment(ref v.Next) - 1) < v.Items.Count)
                    if (!CheckListed(v, v.Items[i], w)) return;
                Interlocked.CompareExchange(ref v.ProbeStart, Stopwatch.GetTimestamp(), 0);
                while (!Cancelled && (i = Interlocked.Increment(ref v.NextProbe) - 1) < v.Probes.Count)
                {
                    if ((Stopwatch.GetTimestamp() - Interlocked.Read(ref v.ProbeStart)) / Stopwatch.Frequency >= ProbeSeconds) { _probesCut = 1; break; }
                    w.Current = v.Probes[i].Record;
                    try { if (IsProgram(v.Probes[i].Record.Path, w)) { lock (_late) _late.Add(v.Probes[i].Record); Check(v, v.Probes[i], w); } }
                    catch (OperationCanceledException) { break; }
                    catch (Exception ex) { _problems.Add("Files checked only in part (" + ex.GetType().Name + ": " + ex.Message + ")", v.Probes[i].Record.Path); }
                    finally { w.Current = null; }
                }
                if (w.Trust.CatalogProblem != null) _problems.Add("Signature catalogs not fully available", w.Trust.CatalogProblem);
            }
        }

        private void StoreWorker(Volume v)
        {
            using (Worker w = new Worker(new TrustVerifier(_windows, _catalogs)))
            {
                lock (_workers) _workers.Add(w);
                int i;
                while (!Cancelled && (i = Interlocked.Increment(ref v.NextStore) - 1) < v.Stores.Count)
                    if (!CheckListed(v, v.Stores[i], w)) return;
                if (w.Trust.CatalogProblem != null) _problems.Add("Signature catalogs not fully available", w.Trust.CatalogProblem);
            }
        }

        /// <returns>False when the scan was cancelled in the middle of the file.</returns>
        private bool CheckListed(Volume v, Item item, Worker w)
        {
            w.Current = item.Record;
            try { Check(v, item, w); }
            catch (OperationCanceledException) { return false; }
            catch (Exception ex) { _problems.Add("Files checked only in part (" + ex.GetType().Name + ": " + ex.Message + ")", item.Record.Path); }
            finally { w.Current = null; }
            Interlocked.Increment(ref _checked);
            return true;
        }

        private readonly List<FileRecord> _late = new List<FileRecord>();   // programs found behind other extensions

        private static bool IsProgram(string path, Worker w)
        {
            using (SafeFileHandle h = Open("\\\\?\\" + path))
            {
                if (h.IsInvalid) return false;                               // caches and logs in use; only a proven program is reported
                byte[] b = new byte[64], sig = new byte[4];
                HandleSource s = new HandleSource(h);
                if (s.Read(0, b, 0, 64) < 64 || b[0] != 'M' || b[1] != 'Z') return false;
                return s.Read(BitConverter.ToUInt32(b, 60), sig, 0, 4) == 4 && sig[0] == 'P' && sig[1] == 'E' && sig[2] == 0 && sig[3] == 0;
            }
        }

        private static SafeFileHandle Open(string path)
        {
            // GENERIC_READ; share everything; BACKUP_SEMANTICS lets the backup privilege pass deny rules; OPEN_NO_RECALL keeps cloud files in the cloud.
            return CreateFile(path, 0x80000000, 7, IntPtr.Zero, 3, 0x02000000 | 0x00100000, IntPtr.Zero);
        }

        private void Check(Volume v, Item item, Worker w)
        {
            FileRecord r = item.Record;
            TrustResult trust = new TrustResult();
            if (item.Link || (!_ctx.DeepSignatures && TrustVerifier.IsServicingStore(r.Path, _windows)))
            {
                if (!item.Link) Interlocked.Increment(ref _servicing);
                FileJudge.Judge(r, null, trust, _data, _windows);
                return;
            }
            if (item.Remote)
            {
                r.Findings.Add(new Finding("FILE_CLOUD_ONLY", null));
                FileJudge.Judge(r, null, trust, _data, _windows);
                return;
            }
            string real = "\\\\?\\" + r.Path;
            using (SafeFileHandle h = Open(real))
            {
                if (h.IsInvalid)
                {
                    r.Signature = SigState.Error;
                    r.Findings.Add(new Finding("FILE_UNREADABLE", new Win32Exception(Marshal.GetLastWin32Error()).Message));
                    FileJudge.Judge(r, null, trust, _data, _windows);
                    return;
                }
                HandleSource source = new HandleSource(h);
                r.Size = source.Length;                                      // folder entries of hard links can be out of date
                PeInfo pe = null;
                bool script = r.Ext == ".bat" || r.Ext == ".cmd", embedded = r.Ext == ".msi";
                if (r.Size > 0)
                {
                    w.Window.Attach(source);
                    pe = PeInfo.Parse(w.Window, _data.ManagedNames);
                    if (pe.IsPe)
                    {
                        embedded |= pe.HasCertificate;
                        r.Company = Intern(pe.Get("CompanyName"));
                        r.Product = Intern(pe.Get("ProductName"));
                        r.Description = Intern(pe.Get("FileDescription"));
                        r.OriginalName = pe.Get("OriginalFilename");
                        r.FileVersion = pe.Get("FileVersion") ?? pe.Get("#FileVersion");
                    }
                    else if (script) r.Findings.AddRange(ScriptTests.Scan(w.Window.Bytes(0, ScriptLimit), _data));
                }
                if (v.Streams && !FileJudge.InWindows(r.Path, _windows)) ReadZone(r, real);

                bool large = r.Size > HashLimit;
                if (r.Size > 0) trust = w.Trust.Verify(real, h, embedded, !large);
                if (large && !trust.Trusted && trust.State == SigState.Unsigned) trust.State = SigState.NotChecked;   // the catalogs were not searched
                r.Signature = trust.State;
                r.Publisher = Intern(trust.Publisher);
                if (trust.State == SigState.Error) _problems.Add("Signatures not checked (" + trust.Detail + ")", r.Path);
                FileJudge.Judge(r, pe, trust, _data, _windows);

                if (r.Size == 0 || (trust.Trusted && r.Findings.Count == 0)) return;
                if (large) r.Findings.Add(new Finding("FILE_HASH_SKIPPED", "larger than 512 MB"));
                else r.Sha256 = TrustVerifier.Sha256(source, w.Buffer, _ctx.Token);
            }
        }

        private void ReadZone(FileRecord r, string real)
        {
            byte[] b = new byte[4096];
            int n;
            using (SafeFileHandle z = Open(real + ":Zone.Identifier"))
            {
                if (z.IsInvalid) return;                                     // nearly every file: no such stream
                n = new HandleSource(z).Read(0, b, 0, b.Length);
            }
            Array.Resize(ref b, n);
            string zone, host, referrer;
            if (!FileJudge.ParseZone(b, out zone, out host, out referrer)) return;
            r.Zone = host ?? referrer;
            if (zone != "3" && zone != "4" && r.Zone == null) return;        // 3 internet, 4 restricted
            List<string> detail = new List<string>();
            if (host != null) detail.Add("from " + host);
            if (referrer != null) detail.Add("page " + referrer);
            if (detail.Count == 0) detail.Add("no address stored");
            r.Findings.Add(new Finding("FILE_DOWNLOADED", string.Join("; ", detail.ToArray())));
            string share = FileJudge.ShareHost(host, _data) ?? FileJudge.ShareHost(referrer, _data);
            if (share != null) r.Findings.Add(new Finding("FILE_DOWNLOADED_SHARE", share));
        }

        // ---- Win32 ----

        /// <summary>Lets this process read files whose permissions lock administrators out. Changes only its own token.</summary>
        private void EnableBackupPrivilege()
        {
            IntPtr token;
            if (!OpenProcessToken(GetCurrentProcess(), 0x28, out token)) { _result.Fail("backup privilege", new Win32Exception(Marshal.GetLastWin32Error())); return; }
            try
            {
                TOKEN_PRIVILEGES p = new TOKEN_PRIVILEGES();
                p.Count = 1;
                p.Attributes = 2;                                            // SE_PRIVILEGE_ENABLED
                bool ok = LookupPrivilegeValue(null, "SeBackupPrivilege", out p.Luid) && AdjustTokenPrivileges(token, false, ref p, 0, IntPtr.Zero, IntPtr.Zero);
                int e = Marshal.GetLastWin32Error();                         // AdjustTokenPrivileges succeeds even when nothing was assigned
                if (!ok || e != 0) _result.Fail("backup privilege", new Win32Exception(e));
            }
            finally { CloseHandle(token); }
        }

        private sealed class SafeFindHandle : SafeHandleMinusOneIsInvalid
        {
            private SafeFindHandle() : base(true) { }
            protected override bool ReleaseHandle() { return FindClose(handle); }
        }

        [StructLayout(LayoutKind.Sequential, Pack = 4)]
        private struct TOKEN_PRIVILEGES { public int Count; public long Luid; public int Attributes; }

        [DllImport("kernel32.dll", EntryPoint = "FindFirstFileExW", CharSet = CharSet.Unicode, SetLastError = true), SuppressUnmanagedCodeSecurity]
        private static extern SafeFindHandle FindFirstFileEx(string name, int level, IntPtr data, int search, IntPtr filter, int flags);
        [DllImport("kernel32.dll", EntryPoint = "FindNextFileW", CharSet = CharSet.Unicode, SetLastError = true), SuppressUnmanagedCodeSecurity]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool FindNextFile(SafeFindHandle h, IntPtr data);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true), SuppressUnmanagedCodeSecurity]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool FindClose(IntPtr h);
        [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern int GetDriveType(string root);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetThreadErrorMode(int mode, out int old);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint QueryDosDevice(string name, StringBuilder target, int max);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetVolumeInformation(string root, StringBuilder name, int nameLength, out uint serial, out uint maxLength, out uint flags, StringBuilder fs, int fsLength);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetDiskFreeSpaceEx(string root, out long available, out long total, out long free);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr FindFirstVolume(StringBuilder name, int length);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool FindNextVolume(IntPtr h, StringBuilder name, int length);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool FindVolumeClose(IntPtr h);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetVolumePathNamesForVolumeName(string volume, [Out] char[] names, int length, out int needed);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] input, int inputLength, [Out] byte[] output, int outputLength, out int returned, IntPtr overlapped);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr h);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool LookupPrivilegeValue(string system, string name, out long luid);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool AdjustTokenPrivileges(IntPtr token, [MarshalAs(UnmanagedType.Bool)] bool disableAll, ref TOKEN_PRIVILEGES state, int length, IntPtr previous, IntPtr returnLength);
    }
}
