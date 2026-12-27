// Deterministic, offline judgement of where a download came from. Every host and name comes from cheats.json.
namespace PcCheck
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.Net;
    using System.Net.Sockets;
    using System.Text;

    /// <summary>A small strict JSON reader. Objects become Dictionary, arrays List, numbers double.</summary>
    public static class BrowserJson
    {
        public static object Parse(string text)
        {
            int i = 0;
            object value = Value(text ?? "", ref i, 0);
            Space(text, ref i);
            if (i != text.Length) throw Bad(i);
            return value;
        }

        public static object Get(object o, string key)
        {
            Dictionary<string, object> d = o as Dictionary<string, object>;
            object v;
            return d != null && d.TryGetValue(key, out v) ? v : null;
        }
        public static string Str(object o, string key) { return Get(o, key) as string; }
        public static double Num(object o, string key, double missing) { object v = Get(o, key); return v is double ? (double)v : missing; }
        public static List<object> Items(object o, string key) { return Get(o, key) as List<object> ?? new List<object>(); }
        public static List<string> Strings(object o, string key)
        {
            List<string> r = new List<string>();
            foreach (object v in Items(o, key)) { string s = v as string; if (!string.IsNullOrEmpty(s)) r.Add(s); }
            return r;
        }

        private static FormatException Bad(int at) { return new FormatException("Invalid JSON at character " + at); }
        private static void Space(string s, ref int i) { while (i < s.Length && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++; }

        private static object Value(string s, ref int i, int depth)
        {
            if (depth > 64) throw Bad(i);
            Space(s, ref i);
            if (i >= s.Length) throw Bad(i);
            char c = s[i];
            if (c == '"') return Text(s, ref i);
            if (c == '{')
            {
                Dictionary<string, object> d = new Dictionary<string, object>(StringComparer.Ordinal);
                i++; Space(s, ref i);
                if (i < s.Length && s[i] == '}') { i++; return d; }
                while (true)
                {
                    Space(s, ref i);
                    if (i >= s.Length || s[i] != '"') throw Bad(i);
                    string key = Text(s, ref i);
                    Space(s, ref i);
                    if (i >= s.Length || s[i++] != ':') throw Bad(i);
                    d[key] = Value(s, ref i, depth + 1);
                    Space(s, ref i);
                    if (i >= s.Length) throw Bad(i);
                    if (s[i] == ',') { i++; continue; }
                    if (s[i] == '}') { i++; return d; }
                    throw Bad(i);
                }
            }
            if (c == '[')
            {
                List<object> l = new List<object>();
                i++; Space(s, ref i);
                if (i < s.Length && s[i] == ']') { i++; return l; }
                while (true)
                {
                    l.Add(Value(s, ref i, depth + 1));
                    Space(s, ref i);
                    if (i >= s.Length) throw Bad(i);
                    if (s[i] == ',') { i++; continue; }
                    if (s[i] == ']') { i++; return l; }
                    throw Bad(i);
                }
            }
            if (Word(s, ref i, "true")) return true;
            if (Word(s, ref i, "false")) return false;
            if (Word(s, ref i, "null")) return null;
            int start = i;
            while (i < s.Length && (char.IsDigit(s[i]) || "+-.eE".IndexOf(s[i]) >= 0)) i++;
            double n;
            if (i == start || !double.TryParse(s.Substring(start, i - start), NumberStyles.Float, CultureInfo.InvariantCulture, out n)) throw Bad(start);
            return n;
        }

        private static bool Word(string s, ref int i, string w)
        {
            if (string.CompareOrdinal(s, i, w, 0, w.Length) != 0) return false;
            i += w.Length;
            return true;
        }

        private static string Text(string s, ref int i)
        {
            StringBuilder sb = new StringBuilder();
            for (i++; i < s.Length; i++)
            {
                char c = s[i];
                if (c == '"') { i++; return sb.ToString(); }
                if (c != '\\') { sb.Append(c); continue; }
                if (++i >= s.Length) break;
                switch (s[i])
                {
                    case 'b': sb.Append('\b'); break;
                    case 'f': sb.Append('\f'); break;
                    case 'n': sb.Append('\n'); break;
                    case 'r': sb.Append('\r'); break;
                    case 't': sb.Append('\t'); break;
                    case '"': case '\\': case '/': sb.Append(s[i]); break;
                    case 'u':
                        ushort u;
                        if (i + 4 >= s.Length || !ushort.TryParse(s.Substring(i + 1, 4), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out u)) throw Bad(i);
                        sb.Append((char)u); i += 4; break;
                    default: throw Bad(i);
                }
            }
            throw Bad(i);
        }
    }

    /// <summary>A URL split the way a browser splits it. Never throws; an unusable host is an empty string.</summary>
    public sealed class UrlParts
    {
        public string Scheme = "";
        public string UserInfo;       // null when there is none
        public string Host = "";      // lower case, no trailing dot
        public string Path = "";
        public string Query;          // null when there is none
        public string Fragment;
        public bool IsWeb { get { return Scheme == "http" || Scheme == "https" || Scheme == "ftp"; } }

        public static UrlParts Parse(string url)
        {
            UrlParts u = new UrlParts();
            string s = (url ?? "").Trim();
            int colon = s.IndexOf(':');
            for (int i = 0; i < colon; i++)
                if (!((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z') || (i > 0 && (char.IsDigit(s[i]) || s[i] == '+' || s[i] == '-' || s[i] == '.')))) colon = -1;
            if (colon <= 0) { u.Path = s; return u; }
            u.Scheme = s.Substring(0, colon).ToLowerInvariant();
            s = s.Substring(colon + 1);
            if (u.Scheme == "blob" || u.Scheme == "filesystem") return Parse(s);   // blob:https://host/id was created by that page

            int cut = s.IndexOf('#');
            if (cut >= 0) { u.Fragment = s.Substring(cut + 1); s = s.Substring(0, cut); }
            cut = s.IndexOf('?');
            if (cut >= 0) { u.Query = s.Substring(cut + 1); s = s.Substring(0, cut); }
            if (!u.IsWeb) { u.Path = s; return u; }

            int from = 0;
            while (from < s.Length && (s[from] == '/' || s[from] == '\\')) from++;    // browsers accept any mix
            int end = s.IndexOfAny(new[] { '/', '\\' }, from);
            if (end < 0) end = s.Length;
            string authority = s.Substring(from, end - from);
            u.Path = s.Substring(end);
            int at = authority.LastIndexOf('@');
            if (at >= 0) { u.UserInfo = authority.Substring(0, at); authority = authority.Substring(at + 1); }
            int port = authority.LastIndexOf(':');
            if (port >= 0 && port > authority.LastIndexOf(']')) authority = authority.Substring(0, port);
            u.Host = UrlAnalysis.Decode(authority).Trim('.').ToLowerInvariant();
            return u;
        }
    }

    /// <summary>The parts of cheats.json that say something about URLs.</summary>
    public sealed class UrlRules
    {
        private sealed class Site { public string Domain; public string Kind; }
        private readonly Dictionary<string, Site> _sites = new Dictionary<string, Site>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, HashSet<string>> _hosts = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        private readonly Dictionary<string, string> _tokens = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _hashes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        public int SiteCount { get { return _sites.Count; } }

        /// <summary>Throws FormatException when the text is not valid JSON.</summary>
        public UrlRules(string json)
        {
            object root = BrowserJson.Parse(json);
            foreach (object o in BrowserJson.Items(root, "domains"))
            {
                string d = BrowserJson.Str(o, "domain");
                if (!string.IsNullOrEmpty(d)) _sites[d.Trim('.')] = new Site { Domain = d.Trim('.').ToLowerInvariant(), Kind = BrowserJson.Str(o, "kind") ?? "vendor" };
            }
            foreach (object o in BrowserJson.Items(root, "families"))
            {
                string name = BrowserJson.Str(o, "name");
                foreach (string t in BrowserJson.Strings(o, "tokens")) if (Squash(t).Length >= 4) _tokens[Squash(t)] = name ?? t;
            }
            foreach (object o in BrowserJson.Items(root, "hashes"))
            {
                string h = BrowserJson.Str(o, "sha256");
                if (h == null || h.Length != 64) continue;
                _hashes[h] = BrowserJson.Str(o, "name") ?? "known cheat";
                object tool = BrowserJson.Get(o, "tool");
                if (tool is bool && (bool)tool) _toolHashes.Add(h);
            }
            object hosts = BrowserJson.Get(root, "urlHosts");
            foreach (string kind in new[] { "shorteners", "lockers", "fileHosts", "chatCdn" })
                _hosts[kind] = new HashSet<string>(BrowserJson.Strings(hosts, kind), StringComparer.OrdinalIgnoreCase);
        }

        /// <summary>True when the host is the domain itself or below it, so notexample.com is not example.com.</summary>
        public bool FindSite(string host, out string domain, out string kind)
        {
            domain = kind = null;
            foreach (string h in Parents(host))
            {
                Site s;
                if (_sites.TryGetValue(h, out s)) { domain = s.Domain; kind = s.Kind; return true; }
            }
            return false;
        }

        public bool InList(string list, string host)
        {
            foreach (string h in Parents(host)) if (_hosts[list].Contains(h)) return true;
            return false;
        }

        private readonly HashSet<string> _toolHashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        /// <summary>True for a general injector or driver loader, which is not a cheat by itself.</summary>
        public bool IsTool(string sha256) { return sha256 != null && _toolHashes.Contains(sha256); }
        public string KnownHash(string sha256) { string n; return sha256 != null && _hashes.TryGetValue(sha256, out n) ? n : null; }

        private static IEnumerable<string> Parents(string host)
        {
            string h = host ?? "";
            for (int n = 0; h.Length > 0 && n < 128; n++)
            {
                yield return h;
                int dot = h.IndexOf('.');
                h = dot < 0 ? "" : h.Substring(dot + 1);
            }
        }

        private static string Squash(string s)
        {
            StringBuilder sb = new StringBuilder();
            foreach (char c in s ?? "") if (char.IsLetterOrDigit(c)) sb.Append(char.ToLowerInvariant(c));
            return sb.ToString();
        }

        /// <summary>Finds a cheat name as whole words: "neverlose-cs2", "Engine_Owning" and "NeverloseLoader", never inside a longer word.</summary>
        public string FindName(string text, out string family)
        {
            family = null;
            List<string> words = new List<string>();
            StringBuilder w = new StringBuilder();
            char prev = '\0';
            foreach (char c in text ?? "")
            {
                bool letter = char.IsLetterOrDigit(c);
                if (!letter || (char.IsUpper(c) && char.IsLower(prev))) { if (w.Length > 0) words.Add(w.ToString()); w.Length = 0; }
                if (letter) w.Append(char.ToLowerInvariant(c));
                prev = c;
                if (words.Count > 256) break;
            }
            if (w.Length > 0) words.Add(w.ToString());
            for (int i = 0; i < words.Count; i++)
            {
                string run = "";
                for (int j = i; j < words.Count && j < i + 4; j++)
                {
                    run += words[j];
                    if (_tokens.TryGetValue(run, out family)) return run;
                }
            }
            return null;
        }
    }

    /// <summary>One download as the browser stored it, before anything is removed from its URLs.</summary>
    public sealed class DownloadFacts
    {
        public string Target;                               // path the browser saved to
        public List<string> Chain = new List<string>();     // every URL from the click to the file, in order
        public List<string> Pages = new List<string>();     // referrer, tab, and the tab's own referrer
        public string Mime;
        public string Sha256;
        public string Warning;                              // what the browser said about the file
        public bool PasswordArchive;                        // the browser itself saw an encrypted archive
    }

    public static class UrlAnalysis
    {
        public const string Hidden = "[redacted]";
        private const int MaxUrl = 8192;
        private static readonly HashSet<string> Programs = Set("exe dll msi msix appx bat cmd com scr pif ps1 vbs vbe js jse wsf hta jar sys cpl lnk reg");
        private static readonly HashSet<string> Containers = Set("zip rar 7z gz tgz xz tar cab iso img vhd vhdx ace arj lzh");
        private static readonly HashSet<string> Harmless = Set("jpg jpeg png gif webp bmp svg ico pdf txt doc docx xls xlsx ppt pptx csv rtf mp3 wav ogg flac mp4 avi mkv mov webm");
        private static readonly HashSet<string> Secrets = Set("sig sign signature key auth oauth jwt hm hmac hdnts hdnea sid ticket nonce otp pin pass passwd pwd passcode code state policy keypairid at expiresig verify user username login email mail");
        private static readonly string[] SecretParts = { "token", "signature", "secret", "password", "credential", "apikey", "accesskey", "session", "authkey", "authorization", "passphrase", "privatekey" };

        private static HashSet<string> Set(string words) { return new HashSet<string>(words.Split(' '), StringComparer.OrdinalIgnoreCase); }

        /// <summary>Lower-case extension without the dot; trailing dots and spaces are dropped as Windows does.</summary>
        public static string Extension(string name)
        {
            string n = PathTools.FileNameOf(name ?? "").TrimEnd('.', ' ');
            int dot = n.LastIndexOf('.');
            return dot < 0 ? "" : n.Substring(dot + 1).ToLowerInvariant();
        }
        public static bool IsProgram(string name) { return Programs.Contains(Extension(name)); }
        public static bool IsContainer(string name) { return Containers.Contains(Extension(name)); }

        /// <summary>Percent-decodes as UTF-8. Broken escapes stay as they are.</summary>
        public static string Decode(string s)
        {
            if (string.IsNullOrEmpty(s) || s.IndexOf('%') < 0) return s ?? "";
            byte[] src = Encoding.UTF8.GetBytes(s), dst = new byte[src.Length];
            int n = 0;
            for (int i = 0; i < src.Length; i++)
            {
                int hi, lo;
                if (src[i] == '%' && i + 2 < src.Length && (hi = Hex(src[i + 1])) >= 0 && (lo = Hex(src[i + 2])) >= 0) { dst[n++] = (byte)(hi * 16 + lo); i += 2; }
                else dst[n++] = src[i];
            }
            return Encoding.UTF8.GetString(dst, 0, n);
        }
        private static int Hex(int c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }

        // ---- Redaction -----------------------------------------------------------------------------------------

        /// <summary>Removes passwords, tokens and signatures. Applied to every URL before it is stored.</summary>
        public static string Redact(string url) { return Redact(url, 0); }

        private static string Redact(string url, int depth)
        {
            if (string.IsNullOrEmpty(url)) return url;
            string s = url.Trim();
            bool cut = s.Length > MaxUrl;
            if (cut) s = s.Substring(0, MaxUrl);
            if (s.StartsWith("data:", StringComparison.OrdinalIgnoreCase))
            {
                int comma = s.IndexOf(',');
                return (comma < 0 || comma > 200 ? "data:" : s.Substring(0, comma + 1)) + "[" + url.Length + " characters]";
            }
            string fragment = null, query = null;
            int i = s.IndexOf('#');
            if (i >= 0) { fragment = s.Substring(i + 1); s = s.Substring(0, i); }
            i = s.IndexOf('?');
            if (i >= 0) { query = s.Substring(i + 1); s = s.Substring(0, i); }

            int slashes = s.IndexOf("//", StringComparison.Ordinal);
            if (slashes >= 0)
            {
                int start = slashes + 2, end = s.IndexOfAny(new[] { '/', '\\' }, start);
                if (end < 0) end = s.Length;
                int at = end > start ? s.LastIndexOf('@', end - 1, end - start) : -1;
                if (at >= 0) { s = s.Substring(0, start) + Hidden + s.Substring(at); end = s.IndexOfAny(new[] { '/', '\\' }, start); }
                if (end >= 0 && end < s.Length) s = s.Substring(0, end) + Segments(s.Substring(end));
            }
            StringBuilder sb = new StringBuilder(s);
            if (query != null) sb.Append('?').Append(Parameters(query, depth));
            if (fragment != null) sb.Append('#').Append(fragment.IndexOf('=') >= 0 ? Parameters(fragment, depth) : LooksOpaque(fragment) ? Hidden : fragment);
            if (cut) sb.Append("[cut]");
            return sb.ToString();
        }

        private static string Segments(string path)
        {
            string[] parts = path.Split('/');
            for (int i = 0; i < parts.Length; i++)
            {
                string p = parts[i], plain = Decode(p);
                int colon = plain.IndexOf(':');
                if (IsJwt(plain)) parts[i] = Hidden;
                else if (colon > 3 && plain.StartsWith("bot", StringComparison.Ordinal) && char.IsDigit(plain[3])) parts[i] = "bot" + Hidden;  // Telegram: /file/bot<id>:<token>/
                else if (p.IndexOf(';') >= 0 && p.IndexOf('=') > p.IndexOf(';')) parts[i] = p.Substring(0, p.IndexOf(';') + 1) + Parameters(p.Substring(p.IndexOf(';') + 1), 9);
            }
            return string.Join("/", parts);
        }

        private static string Parameters(string query, int depth)
        {
            StringBuilder sb = new StringBuilder(query.Length);
            int start = 0;
            while (start <= query.Length)
            {
                int end = query.IndexOfAny(new[] { '&', ';' }, start);
                if (end < 0) end = query.Length;
                string item = query.Substring(start, end - start);
                int eq = item.IndexOf('=');
                string name = eq < 0 ? "" : item.Substring(0, eq + 1), value = item.Substring(eq + 1);
                sb.Append(name).Append(Value(eq < 0 ? "" : item.Substring(0, eq), value, depth));
                if (end < query.Length) sb.Append(query[end]);
                start = end + 1;
            }
            return sb.ToString();
        }

        private static string Value(string name, string value, int depth)
        {
            if (value.Length == 0) return value;
            if (IsSecretName(name)) return Hidden;
            string plain = Decode(value);
            for (int n = 0; n < 3 && plain.IndexOf('%') >= 0 && !IsWebUrl(plain); n++) plain = Decode(plain);
            if (IsJwt(plain)) return Hidden;
            string nested = IsWebUrl(plain) ? plain : DecodedUrl(plain);
            if (nested == null) return value;
            if (depth >= 4) return Hidden;
            string clean = Redact(nested, depth + 1);
            return clean == nested ? value : Uri.EscapeDataString(clean).Replace("%5Bredacted%5D", Hidden);
        }

        private static bool IsWebUrl(string s) { return s.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || s.StartsWith("https://", StringComparison.OrdinalIgnoreCase); }

        public static bool IsSecretName(string name)
        {
            StringBuilder sb = new StringBuilder();
            foreach (char c in Decode(name)) if (char.IsLetterOrDigit(c)) sb.Append(char.ToLowerInvariant(c));
            string n = sb.ToString();
            if (Secrets.Contains(n) || n.StartsWith("xamz", StringComparison.Ordinal) || n.StartsWith("xgoog", StringComparison.Ordinal)) return true;
            foreach (string p in SecretParts) if (n.IndexOf(p, StringComparison.Ordinal) >= 0) return true;
            return n.EndsWith("key", StringComparison.Ordinal) || n.EndsWith("sig", StringComparison.Ordinal) || n.EndsWith("auth", StringComparison.Ordinal);
        }

        private static bool IsJwt(string s)
        {
            if (s.Length < 20 || !s.StartsWith("eyJ", StringComparison.Ordinal)) return false;
            int a = s.IndexOf('.');
            return a > 0 && s.IndexOf('.', a + 1) > 0;
        }

        // Mega keeps the file's decryption key in the fragment, and single-page apps keep access tokens there.
        private static bool LooksOpaque(string s)
        {
            if (s.Length < 20) return false;
            bool upper = false, lower = false, digit = false;
            foreach (char c in s)
            {
                if (char.IsUpper(c)) upper = true; else if (char.IsLower(c)) lower = true; else if (char.IsDigit(c)) digit = true;
                else if (c == '/' || c == ' ') return false;
            }
            return upper && lower && digit;
        }

        // ---- Hidden content ------------------------------------------------------------------------------------

        private static byte[] FromBase64(string s)
        {
            if (s.Length < 16 || s.Length > MaxUrl) return null;
            string t = s.Replace('-', '+').Replace('_', '/').TrimEnd('=');
            foreach (char c in t) if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '+' || c == '/')) return null;
            if (t.Length % 4 == 1) return null;
            try { return Convert.FromBase64String(t + new string('=', (4 - t.Length % 4) % 4)); }
            catch (FormatException) { return null; }
        }

        private static string PrintableBase64(string s)
        {
            byte[] b = FromBase64(s);
            if (b == null || b.Length == 0) return null;
            foreach (byte c in b) if (c < 0x20 || c > 0x7E) return null;
            return Encoding.ASCII.GetString(b);
        }

        private static string DecodedUrl(string s) { string t = PrintableBase64(s); return t != null && IsWebUrl(t) ? t : null; }

        // Collects URLs written inside another URL, and says what else was found there.
        private static void Unwrap(string url, int depth, List<string> found, ref string payload, ref string password)
        {
            if (depth > 4 || found.Count > 32) return;
            UrlParts u = UrlParts.Parse(url);
            List<string> pieces = new List<string>(u.Path.Split('/'));
            foreach (string source in new[] { u.Query, u.Fragment })
                foreach (string item in (source ?? "").Split('&', ';'))
                {
                    int eq = item.IndexOf('=');
                    string name = eq < 0 ? "" : Decode(item.Substring(0, eq)).ToLowerInvariant();
                    if (eq > 0 && eq < item.Length - 1 && (name == "pass" || name == "password" || name == "pw" || name == "pwd")) password = "the link carries a password";
                    pieces.Add(item.Substring(eq + 1));
                }
            foreach (string piece in pieces)
            {
                string plain = Decode(piece);
                for (int n = 0; n < 3 && plain.IndexOf('%') >= 0 && !IsWebUrl(plain); n++) plain = Decode(plain);
                if (IsWebUrl(plain)) { found.Add(plain); Unwrap(plain, depth + 1, found, ref payload, ref password); continue; }
                byte[] raw = FromBase64(plain);
                if (raw == null) continue;
                if (raw.Length > 3 && raw[0] == 'M' && raw[1] == 'Z' && raw[2] == 0x90) { payload = "a program is encoded in the link"; continue; }
                string text = PrintableBase64(plain);
                if (text == null) continue;
                string low = text.ToLowerInvariant();
                if (IsWebUrl(text)) { payload = "base64 hides a link to " + Show(UrlParts.Parse(text).Host); found.Add(text); Unwrap(text, depth + 1, found, ref payload, ref password); }
                else if (low.Contains("powershell") || low.Contains("cmd.exe") || low.EndsWith(".exe", StringComparison.Ordinal)) payload = "base64 hides a command or program name";
            }
        }

        // Browsers never escape plain letters and digits, so %65%78%65 was written by hand.
        private static bool HasNeedlessEscapes(string s)
        {
            int n = 0;
            for (int i = 0; i + 2 < s.Length; i++)
            {
                if (s[i] != '%') continue;
                int hi = Hex(s[i + 1]), lo = Hex(s[i + 2]);
                if (hi < 0 || lo < 0) continue;
                char c = (char)(hi * 16 + lo);
                if (c < 128 && char.IsLetterOrDigit(c)) n++;
                i += 2;
            }
            return n >= 3;
        }

        /// <summary>Reads every IPv4 spelling browsers accept: dotted, short, decimal, octal and hexadecimal.</summary>
        public static bool TryIPv4(string host, out uint address, out bool plain)
        {
            address = 0; plain = false;
            string[] parts = (host ?? "").Split('.');
            if (parts.Length > 4) return false;
            ulong value = 0;
            plain = parts.Length == 4;
            for (int i = 0; i < parts.Length; i++)
            {
                string p = parts[i];
                ulong n = 0;
                int radix = 10;
                if (p.Length == 0) return false;
                if (p.StartsWith("0x", StringComparison.Ordinal)) { radix = 16; p = p.Substring(2); plain = false; }
                else if (p.Length > 1 && p[0] == '0') { radix = 8; plain = false; }
                foreach (char c in p)
                {
                    int d = Hex(c);
                    if (d < 0 || d >= radix) return false;
                    n = n * (uint)radix + (uint)d;
                    if (n > uint.MaxValue) return false;
                }
                if (i < parts.Length - 1) { if (n > 255) return false; value |= n << (24 - 8 * i); }
                else { if (n >= 1UL << (8 * (5 - parts.Length))) return false; value |= n; }
            }
            address = (uint)value;
            return true;
        }

        private static string PublicAddress(string host)
        {
            uint a; bool plain;
            if (TryIPv4(host, out a, out plain))
            {
                bool local = a >> 24 == 10 || a >> 24 == 127 || a >> 24 == 0 || a >> 20 == 0xAC1 || a >> 16 == 0xC0A8 || a >> 16 == 0xA9FE || a >> 22 == 0x191;
                if (local) return null;
                string dotted = (a >> 24) + "." + (a >> 16 & 255) + "." + (a >> 8 & 255) + "." + (a & 255);
                return plain ? dotted : dotted + ", written as " + Show(host);
            }
            IPAddress ip;
            if (host.StartsWith("[", StringComparison.Ordinal) && IPAddress.TryParse(host.Trim('[', ']'), out ip) && ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                byte[] b = ip.GetAddressBytes();
                bool local = IPAddress.IsLoopback(ip) || ip.IsIPv6LinkLocal || (b[0] & 0xFE) == 0xFC;
                return local ? null : ip.ToString();
            }
            return null;
        }

        // Text from the machine goes into a sentence, so control and direction characters are made visible.
        private static string Show(string s)
        {
            StringBuilder sb = new StringBuilder();
            foreach (char c in s ?? "")
            {
                if (sb.Length >= 120) { sb.Append("..."); break; }
                bool odd = char.IsControl(c) || (c >= 0x200B && c <= 0x200F) || (c >= 0x202A && c <= 0x202E) || (c >= 0x2060 && c <= 0x206F) || c == 0xFEFF;
                if (odd) sb.Append("<U+").Append(((int)c).ToString("X4")).Append('>'); else sb.Append(c);
            }
            return sb.ToString();
        }

        // ---- Judgement -----------------------------------------------------------------------------------------

        public static List<Finding> Analyze(DownloadFacts d, UrlRules rules)
        {
            List<Finding> found = new List<Finding>();
            string last = d.Chain.Count > 0 ? d.Chain[d.Chain.Count - 1] : "";
            UrlParts final = UrlParts.Parse(last);
            string urlName = PathTools.FileNameOf(Decode(final.IsWeb ? final.Path : ""));
            string target = PathTools.FileNameOf(d.Target);
            if (target.Length == 0) target = urlName;
            bool program = IsProgram(target), container = IsContainer(target);

            string payload = null, password = d.PasswordArchive ? "the browser saw an encrypted archive" : null;
            List<string> inside = new List<string>();
            foreach (string url in d.Chain) Unwrap(url, 0, inside, ref payload, ref password);
            string pagePayload = null, pagePassword = null;
            foreach (string url in d.Pages) Unwrap(url, 0, inside, ref pagePayload, ref pagePassword);

            string known = rules.KnownHash(d.Sha256);
            if (known != null) found.Add(new Finding(rules.IsTool(d.Sha256) ? "URL_HASH_TOOL" : "URL_HASH_KNOWN", known + ", SHA-256 " + d.Sha256));

            // Which listed site, if any. The file's own address counts for more than the page it was found on.
            string site = null, kind = null, how = null;
            Pick(d.Chain, "the file came from ", rules, ref site, ref kind, ref how);
            bool direct = site != null;
            Pick(d.Pages, "the download was started from ", rules, ref site, ref kind, ref how);
            Pick(inside, "the link points to ", rules, ref site, ref kind, ref how);
            if (site != null)
            {
                bool seller = kind == "vendor" || kind == "marketplace";
                direct = how.StartsWith("the file", StringComparison.Ordinal);
                string rule = kind == "forum" ? "URL_CHEAT_FORUM" : kind == "marketplace" ? "URL_CHEAT_MARKET" : direct ? "URL_CHEAT_VENDOR" : "URL_CHEAT_VENDOR_PAGE";
                found.Add(new Finding(rule, how + site));
                if (seller && (program || container)) found.Add(new Finding("URL_CHEAT_SITE_FILE", Show(target)));
            }

            foreach (string url in d.Chain)
            {
                UrlParts u = UrlParts.Parse(url);
                string family, token = u.IsWeb ? rules.FindName(Decode(u.Path), out family) : (family = null);
                if (token == null) continue;
                found.Add(new Finding("URL_CHEAT_NAME", "\"" + token + "\" (" + family + ") in the address"));
                break;
            }

            if (d.Warning != null) found.Add(new Finding("URL_BROWSER_WARNING", d.Warning));
            Disguise(d, target, urlName, found);
            if (!program && !container) return found;

            // From here on: weak hints, only worth a word when the file can run or can hold something that does.
            List<string> hosts = new List<string>(), all = new List<string>(d.Chain);
            foreach (string url in all)
            {
                UrlParts u = UrlParts.Parse(url);
                if (u.IsWeb && u.Host.Length > 0 && !hosts.Contains(u.Host)) hosts.Add(u.Host);
                if (u.IsWeb && u.UserInfo != null) AddOnce(found, "URL_USERINFO", "text before @ hides the real host " + Show(u.Host));
                if (u.IsWeb && payload == null && (HasNeedlessEscapes(u.Path) || HasNeedlessEscapes(u.Query ?? ""))) payload = "ordinary letters are written as escapes";
                if (u.Scheme == "data") payload = "the file was inside the link itself";
            }
            List<string> pageHosts = new List<string>(hosts);
            foreach (string url in d.Pages) { UrlParts u = UrlParts.Parse(url); if (u.IsWeb && u.Host.Length > 0 && !pageHosts.Contains(u.Host)) pageHosts.Add(u.Host); }
            foreach (string url in inside) { UrlParts u = UrlParts.Parse(url); if (u.Host.Length > 0 && !pageHosts.Contains(u.Host)) pageHosts.Add(u.Host); }

            foreach (string h in hosts)
            {
                string ip = PublicAddress(h);
                if (ip != null) AddOnce(found, "URL_RAW_IP", ip);
                if (rules.InList("chatCdn", h)) AddOnce(found, program ? "URL_CHAT_PROGRAM" : "URL_CHAT_ARCHIVE", Show(h));
            }
            foreach (string h in pageHosts)
            {
                if (rules.InList("lockers", h)) AddOnce(found, "URL_LINK_LOCKER", Show(h));
                if (rules.InList("shorteners", h)) AddOnce(found, "URL_SHORTENER", Show(h));
                if (rules.InList("fileHosts", h)) AddOnce(found, "URL_FILE_HOST", Show(h));
                bool puny = h.StartsWith("xn--", StringComparison.Ordinal) || h.Contains(".xn--");
                foreach (char c in h) if (c > 127) puny = true;
                if (puny) AddOnce(found, "URL_PUNYCODE", Show(h));
            }
            if (payload != null) found.Add(new Finding("URL_ENCODED", payload));
            if (d.Chain.Count >= 6 || hosts.Count >= 5) found.Add(new Finding("URL_LONG_CHAIN", d.Chain.Count + " addresses on " + hosts.Count + " hosts"));
            if (container)
            {
                if (password == null && NamesPassword(target)) password = "the file name gives a password";
                if (password != null) found.Add(new Finding("URL_ARCHIVE_PASSWORD", password));
            }
            return found;
        }

        private static void AddOnce(List<Finding> found, string rule, string detail)
        {
            foreach (Finding f in found) if (f.RuleId == rule) return;
            found.Add(new Finding(rule, detail));
        }

        private static int Rank(string kind) { return kind == "vendor" ? 3 : kind == "marketplace" ? 2 : kind == null ? 0 : 1; }

        private static void Pick(List<string> urls, string words, UrlRules rules, ref string site, ref string kind, ref string how)
        {
            foreach (string url in urls)
            {
                string s, k;
                if (!rules.FindSite(UrlParts.Parse(url).Host, out s, out k) || Rank(k) <= Rank(kind)) continue;
                site = s; kind = k; how = words;
            }
        }

        private static void Disguise(DownloadFacts d, string target, string urlName, List<Finding> found)
        {
            foreach (char c in target)
                if (c == 0x202E || c == 0x202D || c == 0x2066 || c == 0x2067 || c == 0x2068) { found.Add(new Finding("URL_NAME_DISGUISED", "the name contains a text-direction character: " + Show(target))); return; }
            if (!IsProgram(target)) return;
            string stem = target.TrimEnd('.', ' ');
            stem = stem.Substring(0, stem.LastIndexOf('.')).TrimEnd();
            if (Harmless.Contains(Extension(stem))) { found.Add(new Finding("URL_NAME_DISGUISED", "two extensions: " + Show(target))); return; }
            string shown = Extension(urlName);
            string mime = (d.Mime ?? "").ToLowerInvariant();
            bool media = mime.StartsWith("image/", StringComparison.Ordinal) || mime.StartsWith("audio/", StringComparison.Ordinal) || mime.StartsWith("video/", StringComparison.Ordinal) || mime == "application/pdf";
            if (Harmless.Contains(shown)) found.Add(new Finding("URL_TYPE_MISMATCH", "the link ends in ." + shown + ", the saved file in ." + Extension(target)));
            else if (media) found.Add(new Finding("URL_TYPE_MISMATCH", "the server called it " + Show(mime) + ", the saved file ends in ." + Extension(target)));
        }

        // "tool pass 1234.zip", "tool_password-abc.rar", "tool [pw=x].7z"
        private static bool NamesPassword(string name)
        {
            int dot = name.LastIndexOf('.');
            string[] words = (dot > 0 ? name.Substring(0, dot) : name).ToLowerInvariant().Split(' ', '_', '-', '.', '(', ')', '[', ']', '=', ':', '+');
            List<string> w = new List<string>();
            foreach (string x in words) if (x.Length > 0) w.Add(x);
            for (int i = 0; i < w.Count - 1; i++)
                if (w[i] == "pass" || w[i] == "password" || w[i] == "pw" || w[i] == "pwd")
                    if (w[i] != "password" || (w[i + 1] != "manager" && w[i + 1] != "generator" && w[i + 1] != "safe")) return true;
            return false;
        }
    }
}
