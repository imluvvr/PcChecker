// Download history of every browser, browser profile and Windows user. Only download tables are read: no page
// history, no cookies, no passwords. URLs lose their credentials before they are stored.
namespace PcCheck
{
    using System;
    using System.Collections.Generic;
    using System.Diagnostics;
    using System.IO;
    using System.Security;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;

    public sealed class BrowserStore
    {
        public string Browser;
        public string Profile;
        public string User;
        public string Path;          // History or places.sqlite
        public bool Firefox;
        public bool Snapshot;        // an older copy that Chromium keeps after an update
    }

    /// <summary>Finds browser databases by folder layout, so unknown forks are found as well.</summary>
    public static class BrowserFinder
    {
        // Folder below AppData, and the name to show. Anything else is named after its folder.
        private static readonly string[] Names =
        {
            @"Google\Chrome", "Chrome", @"Google\Chrome Beta", "Chrome Beta", @"Google\Chrome Dev", "Chrome Dev", @"Google\Chrome SxS", "Chrome Canary",
            @"Google\Chrome for Testing", "Chrome for Testing", @"Microsoft\Edge", "Edge", @"Microsoft\Edge Beta", "Edge Beta", @"Microsoft\Edge Dev", "Edge Dev",
            @"Microsoft\Edge SxS", "Edge Canary", @"BraveSoftware\Brave-Browser", "Brave", @"BraveSoftware\Brave-Browser-Beta", "Brave Beta",
            @"BraveSoftware\Brave-Browser-Nightly", "Brave Nightly", @"Yandex\YandexBrowser", "Yandex", @"Opera Software\Opera Stable", "Opera",
            @"Opera Software\Opera GX Stable", "Opera GX", @"Mozilla\Firefox", "Firefox", "zen", "Zen", "librewolf", "LibreWolf"
        };

        public static List<BrowserStore> Find(UserProfile user, Action<string> fail)
        {
            Search s = new Search { User = user.Name, Fail = fail };
            s.Local(Path.Combine(user.Path, "AppData", "Local"));
            s.Roaming(Path.Combine(user.Path, "AppData", "Roaming"));
            // The signed-in user may have moved AppData elsewhere.
            string me = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (!string.IsNullOrEmpty(me) && string.Equals(me.TrimEnd('\\'), user.Path.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
            {
                s.Local(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));
                s.Roaming(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData));
            }
            return s.Found;
        }

        private sealed class Search
        {
            public string User;
            public Action<string> Fail;
            public readonly List<BrowserStore> Found = new List<BrowserStore>();
            private readonly HashSet<string> _seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            private string[] Folders(string dir)
            {
                try { return Directory.Exists(dir) ? Directory.GetDirectories(dir) : new string[0]; }
                catch (UnauthorizedAccessException) { Fail(dir + ": access denied"); }
                catch (IOException ex) { Fail(dir + ": " + ex.Message); }
                return new string[0];
            }

            // "Application Data" and similar compatibility links point back here and deny listing to everyone.
            private static bool IsLegacyLink(string dir)
            {
                const FileAttributes link = FileAttributes.ReparsePoint | FileAttributes.System;
                try { return (File.GetAttributes(dir) & link) == link; }
                catch (IOException) { return false; }
                catch (UnauthorizedAccessException) { return false; }
            }

            private static string NameOf(string root, string dir)
            {
                string rel = dir.Length > root.Length ? dir.Substring(root.Length).Trim('\\', '/').Replace('/', '\\') : dir;
                for (int i = 0; i < Names.Length; i += 2) if (string.Equals(Names[i], rel, StringComparison.OrdinalIgnoreCase)) return Names[i + 1];
                return PathTools.FileNameOf(rel);
            }

            private void Add(string file, string browser, string profile, bool firefox, bool snapshot)
            {
                if (File.Exists(file) && _seen.Add(file)) Found.Add(new BrowserStore { Browser = browser, Profile = profile, User = User, Path = file, Firefox = firefox, Snapshot = snapshot });
            }

            public void Local(string root)
            {
                if (string.IsNullOrEmpty(root) || !_seen.Add("L|" + root)) return;
                foreach (string a in Folders(root))
                {
                    if (IsLegacyLink(a)) continue;
                    string name = PathTools.FileNameOf(a);
                    if (name.Equals("Temp", StringComparison.OrdinalIgnoreCase)) continue;
                    if (name.Equals("Packages", StringComparison.OrdinalIgnoreCase))
                    {
                        // Firefox from the Microsoft Store keeps its roaming data inside its package.
                        foreach (string p in Folders(a))
                            if (PathTools.FileNameOf(p).StartsWith("Mozilla.", StringComparison.OrdinalIgnoreCase)) Roaming(Path.Combine(p, "LocalCache", "Roaming"));
                        continue;
                    }
                    Chromium(root, a);
                    foreach (string b in Folders(a)) Chromium(root, b);
                }
            }

            public void Roaming(string root)
            {
                if (string.IsNullOrEmpty(root) || !_seen.Add("R|" + root)) return;
                foreach (string a in Folders(root))
                {
                    Chromium(root, a);
                    Gecko(root, a);
                    bool opera = PathTools.FileNameOf(a).Equals("Opera Software", StringComparison.OrdinalIgnoreCase);
                    foreach (string b in Folders(a))
                    {
                        Chromium(root, b);
                        Gecko(root, b);
                        if (!opera) continue;
                        // Opera has no "User Data" level: the root is itself a profile, or holds Default and side profiles.
                        string browser = NameOf(root, b);
                        Add(Path.Combine(b, "History"), browser, "Default", false, false);
                        Profiles(b, browser);
                        foreach (string side in Folders(Path.Combine(b, "_side_profiles")))
                        {
                            string label = "side profile " + PathTools.FileNameOf(side);
                            Add(Path.Combine(side, "History"), browser, label, false, false);
                            foreach (string p in Folders(side)) Add(Path.Combine(p, "History"), browser, label + "\\" + PathTools.FileNameOf(p), false, false);
                        }
                    }
                }
            }

            private void Chromium(string root, string dir)
            {
                string data = Path.Combine(dir, "User Data");
                if (!Directory.Exists(data)) return;
                string browser = NameOf(root, dir);
                Add(Path.Combine(data, "History"), browser, "(root)", false, false);
                Profiles(data, browser);
                foreach (string version in Folders(Path.Combine(data, "Snapshots")))
                    foreach (string p in Folders(version))
                        Add(Path.Combine(p, "History"), browser, PathTools.FileNameOf(p) + " (kept from version " + PathTools.FileNameOf(version) + ")", false, true);
            }

            private void Profiles(string data, string browser)
            {
                foreach (string p in Folders(data)) Add(Path.Combine(p, "History"), browser, PathTools.FileNameOf(p), false, false);
            }

            private void Gecko(string root, string dir)
            {
                string browser = NameOf(root, dir);
                foreach (string p in Folders(Path.Combine(dir, "Profiles"))) Add(Path.Combine(p, "places.sqlite"), browser, PathTools.FileNameOf(p), true, false);
                string ini = Path.Combine(dir, "profiles.ini");
                if (!File.Exists(ini)) return;
                try
                {
                    if (new FileInfo(ini).Length > 1 << 20) return;
                    foreach (string line in File.ReadAllLines(ini, Encoding.UTF8))
                    {
                        if (!line.StartsWith("Path=", StringComparison.OrdinalIgnoreCase)) continue;
                        string p = line.Substring(5).Trim().Replace('/', Path.DirectorySeparatorChar);
                        // Never follow a network path: Windows would sign in to that server.
                        if (p.Length == 0 || p.StartsWith("\\", StringComparison.Ordinal) || p.IndexOfAny(Path.GetInvalidPathChars()) >= 0) continue;
                        Add(Path.Combine(Path.Combine(dir, p), "places.sqlite"), browser, PathTools.FileNameOf(p), true, false);
                    }
                }
                catch (IOException ex) { Fail(ini + ": " + ex.Message); }
                catch (UnauthorizedAccessException) { Fail(ini + ": access denied"); }
                catch (ArgumentException) { Fail(ini + ": contains an invalid path"); }
            }
        }
    }

    public static class Browsers
    {
        private const string Name = "Browsers";
        private const int MaxRows = 200000;
        private const int MaxChain = 64;

        public static CollectorResult Run(ScanContext ctx)
        {
            Stopwatch clock = Stopwatch.StartNew();
            CollectorResult result = new CollectorResult(Name);
            if (!ctx.ScanBrowsers) { result.Status = "skipped"; return result; }

            UrlRules rules = LoadRules(ctx, result);
            List<UserProfile> users = new List<UserProfile>(ctx.Users);
            if (users.Count == 0)
            {
                result.Fail("The user accounts of this PC could not be listed, so only the browsers of the current account were looked at");
                users.Add(new UserProfile { Name = Environment.UserName, Path = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) });
            }

            List<BrowserStore> stores = new List<BrowserStore>();
            foreach (UserProfile u in users)
            {
                if (string.IsNullOrEmpty(u.Path)) continue;
                ctx.Report(Name, "Looking for browsers of " + u.Name, 0, 0);
                try { stores.AddRange(BrowserFinder.Find(u, result.Fail)); }
                catch (ArgumentException ex) { result.Fail("Browsers of " + u.Name, ex); }
                catch (IOException ex) { result.Fail("Browsers of " + u.Name, ex); }
                catch (UnauthorizedAccessException ex) { result.Fail("Browsers of " + u.Name, ex); }
                catch (SecurityException ex) { result.Fail("Browsers of " + u.Name, ex); }
            }

            List<DownloadRecord>[] rows = new List<DownloadRecord>[stores.Count];
            string[] states = new string[stores.Count];
            int done = 0;
            ParallelOptions options = new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, Math.Min(4, ctx.Threads)) };
            Parallel.For(0, stores.Count, options, delegate(int i, ParallelLoopState loop)
            {
                BrowserStore s = stores[i];
                rows[i] = new List<DownloadRecord>();
                if (ctx.Token.IsCancellationRequested) { states[i] = "cancelled"; loop.Stop(); return; }
                try { states[i] = Read(s, ctx, rules, rows[i], result); }
                catch (Exception ex)      // one unreadable profile must not end the others
                {
                    if (ex is OutOfMemoryException) throw;
                    states[i] = ctx.Token.IsCancellationRequested ? "cancelled" : "could not be read: " + ex.Message;
                    result.Fail(s.Browser + " " + s.Profile + " of " + s.User, ex);
                }
                ctx.Report(Name, s.Browser + " " + s.Profile, Interlocked.Increment(ref done), stores.Count);
            });

            // A kept snapshot repeats most of the live history; only what is gone from the live one is new.
            HashSet<string> seen = new HashSet<string>(StringComparer.Ordinal);
            for (int pass = 0; pass < 2; pass++)
                for (int i = 0; i < stores.Count; i++)
                {
                    if (stores[i].Snapshot != (pass == 1) || rows[i] == null) continue;
                    foreach (DownloadRecord d in rows[i])
                    {
                        string key = d.User + "|" + d.Browser + "|" + d.TargetPath + "|" + (d.TimeUtc == null ? 0 : d.TimeUtc.Value.Ticks) + "|" + d.Url;
                        if (seen.Add(key) || pass == 0) result.Downloads.Add(d);
                    }
                }
            if (ctx.Token.IsCancellationRequested) result.Fail("Cancelled before every browser profile was read");
            result.Tables.Add(Overview(stores, rows, states));
            result.ElapsedMs = clock.ElapsedMilliseconds;
            return result;
        }

        private static UrlRules LoadRules(ScanContext ctx, CollectorResult result)
        {
            foreach (KeyValuePair<string, string> f in ctx.Rules)
            {
                if (!PathTools.FileNameOf(f.Key).Equals("cheats.json", StringComparison.OrdinalIgnoreCase)) continue;
                try { return new UrlRules(f.Value); }
                catch (FormatException ex) { result.Fail("cheats.json", ex); return new UrlRules("{}"); }
            }
            result.Fail("cheats.json was not loaded, so downloads were listed but not compared with known sites");
            return new UrlRules("{}");
        }

        private static DataTableResult Overview(List<BrowserStore> stores, List<DownloadRecord>[] rows, string[] states)
        {
            DataTableResult t = new DataTableResult
            {
                Id = "browser-profiles", Tab = "activity", Title = "Browser profiles",
                Note = "Every browser profile whose download history was looked for. Clearing history in the browser empties it. Private windows and portable browsers leave nothing here."
            };
            t.Columns.AddRange(new[] { "Browser", "Profile", "User", "Downloads", "Oldest", "Newest", "Result", "File" });
            for (int i = 0; i < stores.Count; i++)
            {
                DateTime? oldest = null, newest = null;
                foreach (DownloadRecord d in rows[i] ?? new List<DownloadRecord>())
                {
                    if (d.TimeUtc == null) continue;
                    if (oldest == null || d.TimeUtc < oldest) oldest = d.TimeUtc;
                    if (newest == null || d.TimeUtc > newest) newest = d.TimeUtc;
                }
                t.Rows.Add(new[] { stores[i].Browser, stores[i].Profile, stores[i].User, rows[i] == null ? "0" : rows[i].Count.ToString(), Day(oldest), Day(newest), states[i] ?? "cancelled", stores[i].Path });
            }
            return t;
        }
        private static string Day(DateTime? t) { return t == null ? "" : t.Value.ToString("yyyy-MM-dd HH:mm", System.Globalization.CultureInfo.InvariantCulture) + " UTC"; }

        private static string Read(BrowserStore store, ScanContext ctx, UrlRules rules, List<DownloadRecord> rows, CollectorResult result)
        {
            for (int attempt = 0; ; attempt++)
            {
                bool stable;
                string copy = SqliteCopy.Make(store.Path, ctx.WorkDir, ctx.Token, out stable);
                try
                {
                    rows.Clear();
                    string note;
                    using (SqliteDb db = new SqliteDb(copy, ctx.Token, 60000))
                        note = store.Firefox ? ReadFirefox(db, store, ctx, rules, rows) : ReadChromium(db, store, ctx, rules, rows);
                    if (note != null) { result.Fail(store.Browser + " " + store.Profile + " of " + store.User + ": " + note); return note; }
                    return stable ? "read" : "read while the browser was writing; the newest entries may be missing";
                }
                catch (SqliteException ex) { if (!ex.IsDamaged || attempt >= 2) throw; }   // most likely torn by a write during the copy
                finally { SqliteCopy.Delete(copy); }
            }
        }

        // ---- Chromium ------------------------------------------------------------------------------------------

        private static string ReadChromium(SqliteDb db, BrowserStore store, ScanContext ctx, UrlRules rules, List<DownloadRecord> rows)
        {
            HashSet<string> have = db.Columns("downloads");
            if (have.Count == 0) return "this database has no downloads table";
            HashSet<string> chainColumns = db.Columns("downloads_url_chains");

            Dictionary<long, List<string>> chains = new Dictionary<long, List<string>>();
            bool complete = true;
            if (chainColumns.Contains("id") && chainColumns.Contains("chain_index") && chainColumns.Contains("url"))
                complete = db.Query("SELECT id, url FROM downloads_url_chains ORDER BY id, chain_index", MaxRows * 4, delegate(SqliteRow r)
                {
                    List<string> l;
                    long id = r.Int("id");
                    if (!chains.TryGetValue(id, out l)) chains[id] = l = new List<string>();
                    string url = r.Text("url");
                    if (string.IsNullOrEmpty(url)) return;
                    if (l.Count < MaxChain) l.Add(url); else l[MaxChain - 1] = url;    // the last one is the file itself
                });

            // Columns came and went over the years, so ask only for those that exist.
            string[] wanted = { "id", "target_path", "current_path", "full_path", "url", "start_time", "end_time", "received_bytes", "state", "danger_type", "referrer", "tab_url", "tab_referrer_url", "hash", "mime_type" };
            StringBuilder sql = new StringBuilder("SELECT ");
            foreach (string c in wanted)
            {
                if (sql.Length > 7) sql.Append(", ");
                sql.Append(have.Contains(c) ? c : "NULL AS " + c);
            }
            sql.Append(" FROM downloads");

            complete &= db.Query(sql.ToString(), MaxRows, delegate(SqliteRow r)
            {
                DownloadFacts f = new DownloadFacts();
                List<string> chain;
                if (chains.TryGetValue(r.Int("id"), out chain)) f.Chain = chain;
                string old = r.Text("url");
                if (f.Chain.Count == 0 && !string.IsNullOrEmpty(old)) f.Chain.Add(old);
                f.Target = First(r.Text("target_path"), r.Text("full_path"), r.Text("current_path"));
                f.Mime = r.Text("mime_type");
                byte[] hash = r.Blob("hash");
                if (hash.Length == 32) f.Sha256 = BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
                int danger = r.IsNull("danger_type") ? 0 : (int)Math.Max(-1, Math.Min(1000, r.Int("danger_type")));
                f.Warning = Danger(danger);
                f.PasswordArchive = danger == 11 || danger == 21 || danger == 22;
                string referrer = r.Text("referrer"), tab = r.Text("tab_url");
                foreach (string page in new[] { referrer, tab, r.Text("tab_referrer_url") }) if (!string.IsNullOrEmpty(page) && !f.Pages.Contains(page)) f.Pages.Add(page);

                DateTime? started = ChromiumTime(r.Int("start_time")), ended = ChromiumTime(r.Int("end_time"));
                rows.Add(Build(store, ctx, rules, f, referrer, tab, ended ?? started, r.Int("received_bytes"), ChromiumState(r.IsNull("state") ? -1 : r.Int("state"))));
            });
            return complete ? null : "the history is too long and was read only in part";
        }

        /// <summary>Microseconds since 1601. Databases from before 2013 hold seconds since 1970.</summary>
        public static DateTime? ChromiumTime(long value)
        {
            if (value <= 0) return null;
            if (value < 100000000000L) return new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(value);
            return value > 265046774399000000L ? (DateTime?)null : DateTime.FromFileTimeUtc(value * 10);
        }

        // Numbers from components/history/core/browser/download_constants.h
        private static string ChromiumState(long state)
        {
            switch (state)
            {
                case 0: return "In progress";
                case 1: return "Complete";
                case 2: return "Cancelled";
                case 3: case 4: return "Interrupted";
                default: return "Unknown";
            }
        }

        private static string Danger(int type)
        {
            switch (type)
            {
                case 2: return "the browser marked the address as dangerous";
                case 3: return "the browser marked the file as malware";
                case 7: return "the browser marked the site as a malware host";
                case 8: return "the browser marked the file as potentially unwanted";
                case 16: return "opened although a deep scan found it dangerous";
                case 19: return "the browser marked the file as an account stealer";
                default: return null;     // 1 only means that the file type can be dangerous
            }
        }

        // ---- Firefox -------------------------------------------------------------------------------------------

        private sealed class GeckoItem
        {
            public string Url, Target, Meta, Referrer;
            public long Added;
        }

        private static string ReadFirefox(SqliteDb db, BrowserStore store, ScanContext ctx, UrlRules rules, List<DownloadRecord> rows)
        {
            foreach (string table in new[] { "moz_annos", "moz_anno_attributes", "moz_places" })
                if (db.Columns(table).Count == 0) return "this database has no " + table + " table";

            Dictionary<long, GeckoItem> items = new Dictionary<long, GeckoItem>();
            bool complete = db.Query("SELECT p.id AS id, p.url AS url, n.name AS name, a.content AS content, a.dateAdded AS added FROM moz_annos a " +
                "JOIN moz_anno_attributes n ON n.id = a.anno_attribute_id JOIN moz_places p ON p.id = a.place_id " +
                "WHERE n.name IN ('downloads/destinationFileURI', 'downloads/metaData')", MaxRows * 2, delegate(SqliteRow r)
            {
                GeckoItem g;
                long id = r.Int("id");
                if (!items.TryGetValue(id, out g)) items[id] = g = new GeckoItem { Url = r.Text("url") };
                if (r.Text("name") == "downloads/metaData") g.Meta = r.Text("content"); else g.Target = r.Text("content");
                g.Added = Math.Max(g.Added, r.Int("added"));
            });

            // Only visits that are downloads (type 7), and only the page each was started from.
            HashSet<string> visits = db.Columns("moz_historyvisits");
            if (visits.Contains("from_visit") && visits.Contains("visit_type"))
                db.Query("SELECT v.place_id AS id, r.url AS url FROM moz_historyvisits v JOIN moz_historyvisits f ON f.id = v.from_visit " +
                    "JOIN moz_places r ON r.id = f.place_id WHERE v.visit_type = 7 ORDER BY v.visit_date", MaxRows, delegate(SqliteRow r)
                {
                    GeckoItem g;
                    if (items.TryGetValue(r.Int("id"), out g)) g.Referrer = r.Text("url");
                });

            foreach (GeckoItem g in items.Values)
            {
                DownloadFacts f = new DownloadFacts { Target = FileUriToPath(g.Target) };
                if (!string.IsNullOrEmpty(g.Url)) f.Chain.Add(g.Url);
                if (!string.IsNullOrEmpty(g.Referrer)) f.Pages.Add(g.Referrer);
                object meta = null;
                try { if (g.Meta != null) meta = BrowserJson.Parse(g.Meta); }
                catch (FormatException) { }         // the rest of the entry is still good
                string verdict = BrowserJson.Str(meta, "reputationCheckVerdict");
                if (verdict == "Malware") f.Warning = "the browser marked the file as malware";
                else if (verdict == "PotentiallyUnwanted") f.Warning = "the browser marked the file as potentially unwanted";
                double end = BrowserJson.Num(meta, "endTime", 0), size = BrowserJson.Num(meta, "fileSize", 0);
                DateTime? time = UnixTime(end) ?? UnixTime(g.Added / 1000.0);
                rows.Add(Build(store, ctx, rules, f, g.Referrer, null, time, size > 0 && size < 9e18 ? (long)size : 0, GeckoState((int)BrowserJson.Num(meta, "state", -1), BrowserJson.Get(meta, "deleted") is bool && (bool)BrowserJson.Get(meta, "deleted"))));
            }
            return complete ? null : "the history is too long and was read only in part";
        }

        private static DateTime? UnixTime(double ms)
        {
            return ms > 0 && ms < 253402300799000.0 ? new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddMilliseconds(ms) : (DateTime?)null;
        }

        // Numbers from toolkit/components/downloads/DownloadHistory.sys.mjs
        private static string GeckoState(int state, bool deleted)
        {
            string s;
            switch (state)
            {
                case 1: s = "Complete"; break;
                case 2: s = "Failed"; break;
                case 3: s = "Cancelled"; break;
                case 4: s = "Paused"; break;
                case 6: case 8: case 9: s = "Blocked"; break;
                default: s = "Unknown"; break;
            }
            return deleted ? s + ", file deleted in the browser" : s;
        }

        /// <summary>file:///C:/a%20b.exe to C:\a b.exe. Returns null for anything that is not a file address.</summary>
        public static string FileUriToPath(string uri)
        {
            if (uri == null || !uri.StartsWith("file:", StringComparison.OrdinalIgnoreCase)) return null;
            string p = UrlAnalysis.Decode(uri.Substring(5)).Replace('/', '\\');
            int slashes = 0;
            while (slashes < p.Length && p[slashes] == '\\') slashes++;
            string rest = p.Substring(slashes);
            if (rest.Length >= 2 && rest[1] == ':') return rest;
            return rest.Length == 0 ? null : slashes == 2 ? "\\\\" + rest : "\\" + rest;
        }

        // ---- Shared --------------------------------------------------------------------------------------------

        private static string First(params string[] values)
        {
            foreach (string v in values) if (!string.IsNullOrEmpty(v)) return v;
            return null;
        }

        private static DownloadRecord Build(BrowserStore store, ScanContext ctx, UrlRules rules, DownloadFacts f, string referrer, string tab, DateTime? time, long bytes, string state)
        {
            DownloadRecord d = new DownloadRecord
            {
                Browser = store.Browser, Profile = store.Profile, User = store.User, TimeUtc = time, Bytes = Math.Max(0, bytes), State = state,
                TargetPath = f.Target == null ? null : ctx.Paths.Normalize(f.Target) ?? f.Target,
                Referrer = UrlAnalysis.Redact(referrer), TabUrl = UrlAnalysis.Redact(tab),
                Findings = UrlAnalysis.Analyze(f, rules)
            };
            foreach (string url in f.Chain) d.Chain.Add(UrlAnalysis.Redact(url));
            if (d.Chain.Count > 0) d.Url = d.Chain[d.Chain.Count - 1];
            return d;
        }
    }
}
