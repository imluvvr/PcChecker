// Program traces kept in the registry, for every user of the PC, plus Amcache.hve and the Windows 11 PCA text files.
// The parsers take IRegKey or byte[], so they work the same on live keys, on hive files, and in tests.
namespace PcCheck
{
    using System;
    using System.Collections.Generic;
    using System.Diagnostics;
    using System.Globalization;
    using System.IO;
    using System.Runtime.InteropServices;
    using System.Security.Principal;
    using System.Text;
    using System.Text.RegularExpressions;
    using System.Threading;
    using Microsoft.Win32;

    public static class RegistryArtifacts
    {
        private const string Explorer = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\";
        private const string AppCompat = "Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\";
        private const string Services = "SYSTEM\\CurrentControlSet\\Services\\";
        private static readonly Regex CommandExe = new Regex("^(.*?\\.(?:exe|dll|msi|bat|cmd|sys))(?=$|[\\s\",])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        public static void Run(ScanContext ctx, CollectorResult r)
        {
            // The quick machine-wide sources come first, so that a scan stopped early still has them.
            Step(r, "BAM", delegate { Moderators(ctx, r); });
            Step(r, "ShimCache", delegate { ShimCache(ctx, r); });
            Step(r, "PCA", delegate { Pca(ctx, r); });
            List<UserProfile> users = Users(ctx, r);
            int done = 0;
            foreach (UserProfile u in users)
            {
                ctx.Token.ThrowIfCancellationRequested();
                ctx.Report("Artifacts", "Registry of " + (u.Name ?? u.Sid), done++, users.Count);
                ScanUser(ctx, u, r);
            }
            ctx.Token.ThrowIfCancellationRequested();
            Step(r, "Amcache", delegate { Amcache(ctx, r); });
        }

        private static void Step(CollectorResult r, string name, Action work)
        {
            try { work(); }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex) { r.Fail(name, ex); }
        }

        // ---- users ----

        private static List<UserProfile> Users(ScanContext ctx, CollectorResult r)
        {
            if (ctx.Users != null && ctx.Users.Count > 0) return ctx.Users;
            List<UserProfile> list = new List<UserProfile>();
            try
            {
                using (IRegKey k = LiveRegKey.OpenRoot(RegistryHive.LocalMachine, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList"))
                {
                    if (k == null) throw new InvalidDataException("key not found");
                    foreach (string sid in k.SubKeyNames())
                    {
                        if (!IsPersonSid(sid)) continue;
                        using (IRegKey p = k.Open(sid))
                            foreach (RegValue v in p.Values())
                                if (v.Name.Equals("ProfileImagePath", StringComparison.OrdinalIgnoreCase) && v.IsText)
                                {
                                    string path = Environment.ExpandEnvironmentVariables(v.Text);
                                    list.Add(new UserProfile { Sid = sid, Path = path, Name = PathTools.FileNameOf(path) });
                                }
                    }
                }
            }
            catch (Exception ex) { r.Fail("User list", ex); }
            return list;
        }

        // Local and domain accounts, and Entra ID accounts.
        private static bool IsPersonSid(string sid)
        {
            return (sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) || sid.StartsWith("S-1-12-1-", StringComparison.OrdinalIgnoreCase))
                && !sid.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase) && !sid.EndsWith(".bak", StringComparison.OrdinalIgnoreCase);
        }

        private static string UserName(ScanContext ctx, string sid)
        {
            foreach (UserProfile u in ctx.Users)
                if (string.Equals(u.Sid, sid, StringComparison.OrdinalIgnoreCase)) return u.Name ?? sid;
            try { return new SecurityIdentifier(sid).Translate(typeof(NTAccount)).Value; }
            catch (Exception) { return sid; }   // deleted account, or a platform without account lookup
        }

        private static void ScanUser(ScanContext ctx, UserProfile u, CollectorResult r)
        {
            string who = u.Name ?? u.Sid;
            Step(r, "Registry of " + who, delegate
            {
                using (IRegKey live = string.IsNullOrEmpty(u.Sid) ? null : LiveRegKey.OpenRoot(RegistryHive.Users, u.Sid))
                {
                    if (live != null) { UserHive(ctx, u, live, r); return; }
                }
                if (string.IsNullOrEmpty(u.Path)) { r.Fail("Registry of " + who + ": profile folder unknown"); return; }
                UserHive(ctx, u, HiveFiles.Load(ctx, u.Path + "\\NTUSER.DAT", r).Root, r);
            });
            Step(r, "Class registry of " + who, delegate
            {
                using (IRegKey live = string.IsNullOrEmpty(u.Sid) ? null : LiveRegKey.OpenRoot(RegistryHive.Users, u.Sid + "_Classes"))
                {
                    if (live != null) { r.Evidence.AddRange(MuiCache(ctx, u, live)); return; }
                }
                if (string.IsNullOrEmpty(u.Path)) return;
                r.Evidence.AddRange(MuiCache(ctx, u, HiveFiles.Load(ctx, u.Path + "\\AppData\\Local\\Microsoft\\Windows\\UsrClass.dat", r).Root));
            });
        }

        public static void UserHive(ScanContext ctx, UserProfile u, IRegKey root, CollectorResult r)
        {
            string who = u.Name ?? u.Sid;
            Step(r, "UserAssist of " + who, delegate { r.Evidence.AddRange(UserAssist(ctx, u, root)); });
            Step(r, "FeatureUsage of " + who, delegate { r.Evidence.AddRange(FeatureUsage(ctx, u, root)); });
            Step(r, "RunMRU of " + who, delegate { r.Evidence.AddRange(RunMru(ctx, u, root)); });
            Step(r, "Compatibility Assistant of " + who, delegate { r.Evidence.AddRange(CompatibilityStore(ctx, u, root)); });
            Step(r, "Tracking setting of " + who, delegate
            {
                using (IRegKey k = root.Open(Explorer + "Advanced"))
                {
                    RegValue v = k == null ? null : Find(k, "Start_TrackProgs");
                    if (v != null && v.Dword == 0)
                        r.Facts.Add(new SystemFact("Tamper", "App launch tracking (" + who + ")", "Off", "info", "Start_TrackProgs is 0. This is a Windows privacy setting; with it off, UserAssist records few or no programs."));
                }
            });
        }

        // ---- shared helpers ----

        public static string Rot13(string s)
        {
            char[] c = s.ToCharArray();
            for (int i = 0; i < c.Length; i++)
            {
                if (c[i] >= 'a' && c[i] <= 'z') c[i] = (char)('a' + (c[i] - 'a' + 13) % 26);
                else if (c[i] >= 'A' && c[i] <= 'Z') c[i] = (char)('A' + (c[i] - 'A' + 13) % 26);
            }
            return new string(c);
        }

        /// <summary>The program at the start of a command line, quoted or not, or null.</summary>
        public static string ProgramOf(string command)
        {
            if (string.IsNullOrEmpty(command)) return null;
            string s = command.Trim();
            if (s.StartsWith("\"", StringComparison.Ordinal))
            {
                int end = s.IndexOf('"', 1);
                return end > 1 ? s.Substring(1, end - 1) : null;
            }
            Match m = CommandExe.Match(s);
            return m.Success ? m.Groups[1].Value : null;
        }

        /// <summary>
        /// Normalizes a path from another user's data. Known folders and %variables% resolve to the account running
        /// the scan, so a result inside that profile is moved to the profile the data came from.
        /// </summary>
        public static string NormalizeFor(ScanContext ctx, UserProfile u, string raw)
        {
            string p = ctx.Paths.Normalize(raw);
            if (p == null || u == null || string.IsNullOrEmpty(u.Path)) return p;
            if (raw.IndexOf('%') < 0 && raw.IndexOf('{') != 0) return p;
            string own = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (!string.IsNullOrEmpty(own) && p.StartsWith(own + "\\", StringComparison.OrdinalIgnoreCase)) return u.Path.TrimEnd('\\') + p.Substring(own.Length);
            return p;
        }

        private static bool HasRoot(string p) { return p != null && (p.StartsWith("\\\\", StringComparison.Ordinal) || p.Length > 2 && p[1] == ':' && p[2] == '\\'); }

        // path is the best known spelling; it counts as a full path only when it has a root.
        private static Evidence Entry(string source, string location, string raw, string decoded, string path, TimeKind kind, string user)
        {
            Evidence e = new Evidence();
            e.Source = source; e.Location = location; e.RawValue = raw; e.Kind = kind; e.User = user;
            if (decoded != null && decoded != raw) e.Decoded = decoded;
            if (HasRoot(path)) e.Path = path;
            string name = PathTools.FileNameOf((path ?? decoded ?? raw ?? "").TrimEnd('\\'));
            e.FileName = name.Length > 0 ? name : "(unnamed)";
            return e;
        }

        private static RegValue Find(IRegKey k, string name)
        {
            foreach (RegValue v in k.Values()) if (v.Name.Equals(name, StringComparison.OrdinalIgnoreCase)) return v;
            return null;
        }

        private static string UserOf(UserProfile u) { return u == null ? null : u.Name ?? u.Sid; }

        // ---- per-user artifacts ----

        public static List<Evidence> UserAssist(ScanContext ctx, UserProfile u, IRegKey root)
        {
            List<Evidence> list = new List<Evidence>();
            using (IRegKey ua = root.Open(Explorer + "UserAssist"))
            {
                if (ua == null) return list;
                bool plain = false;
                using (IRegKey settings = ua.Open("Settings"))
                {
                    RegValue v = settings == null ? null : Find(settings, "NoEncrypt");
                    plain = v != null && v.Dword == 1;
                }
                foreach (string guid in ua.SubKeyNames())
                {
                    using (IRegKey count = ua.Open(guid + "\\Count"))
                    {
                        if (count == null) continue;
                        foreach (RegValue v in count.Values()) list.Add(UserAssistEntry(ctx, u, count.Location, v, plain));
                    }
                }
            }
            return list;
        }

        private static Evidence UserAssistEntry(ScanContext ctx, UserProfile u, string location, RegValue v, bool plain)
        {
            string name = plain ? v.Name : Rot13(v.Name);
            Evidence e = Entry("UserAssist", location, v.Name, name, NormalizeFor(ctx, u, name) ?? name, TimeKind.Present, UserOf(u));
            string data = "; data " + ArtifactUtil.Hex(v.Data, 72);
            if (v.Data.Length != 72 || name.StartsWith("UEME_CTL", StringComparison.Ordinal))
            {
                e.Detail = "not a program entry" + data;
                return e;
            }
            int runs = BitConverter.ToInt32(v.Data, 4), focus = BitConverter.ToInt32(v.Data, 8);
            uint focusMs = BitConverter.ToUInt32(v.Data, 12);
            e.TimeUtc = ArtifactUtil.FileTime(BitConverter.ToInt64(v.Data, 60));
            e.RunCount = runs < 0 ? (int?)null : runs;
            if (runs > 0) e.Kind = TimeKind.Executed;
            e.Detail = "run count " + runs + ", focus count " + focus + ", focus time " + TimeSpan.FromMilliseconds(focusMs).ToString("d\\.hh\\:mm\\:ss", CultureInfo.InvariantCulture) + data;
            return e;
        }

        public static List<Evidence> FeatureUsage(ScanContext ctx, UserProfile u, IRegKey root)
        {
            List<Evidence> list = new List<Evidence>();
            string[,] keys = { { "AppSwitched", "switched to from the taskbar" }, { "AppLaunch", "started from a taskbar pin" }, { "ShowJumpView", "taskbar menu opened" } };
            for (int i = 0; i < keys.GetLength(0); i++)
                using (IRegKey k = root.Open(Explorer + "FeatureUsage\\" + keys[i, 0]))
                {
                    if (k == null) continue;
                    foreach (RegValue v in k.Values())
                    {
                        Evidence e = Entry("FeatureUsage", k.Location, v.Name, null, NormalizeFor(ctx, u, v.Name), TimeKind.Present, UserOf(u));
                        e.Detail = keys[i, 1] + " " + v.Display(32) + " times";
                        list.Add(e);
                    }
                }
            return list;
        }

        public static List<Evidence> RunMru(ScanContext ctx, UserProfile u, IRegKey root)
        {
            List<Evidence> list = new List<Evidence>();
            using (IRegKey k = root.Open(Explorer + "RunMRU"))
            {
                if (k == null) return list;
                RegValue order = Find(k, "MRUList");
                string sequence = order != null && order.IsText ? order.Text : "";
                foreach (RegValue v in k.Values())
                {
                    if (v.Name.Length != 1 || !v.IsText) continue;
                    string command = v.Text.EndsWith("\\1", StringComparison.Ordinal) ? v.Text.Substring(0, v.Text.Length - 2) : v.Text;
                    string program = ProgramOf(command);
                    Evidence e = Entry("RunMRU", k.Location, v.Text, command, program == null ? null : NormalizeFor(ctx, u, program) ?? program, TimeKind.Present, UserOf(u));
                            int rank = sequence.IndexOf(v.Name[0]);
                    e.Detail = "typed in the Run box, value " + v.Name + (rank >= 0 ? ", position " + (rank + 1) + " (1 is the newest)" : "");
                    if (rank == 0) e.TimeUtc = k.LastWriteUtc;    // the key is written when a command is added or moved to the top
                    list.Add(e);
                }
            }
            return list;
        }

        public static List<Evidence> CompatibilityStore(ScanContext ctx, UserProfile u, IRegKey root)
        {
            List<Evidence> list = new List<Evidence>();
            foreach (string sub in new[] { "Store", "Persisted" })
                using (IRegKey k = root.Open(AppCompat + sub))
                {
                    if (k == null) continue;
                    foreach (RegValue v in k.Values())
                    {
                        Evidence e = Entry("PCA", k.Location, v.Name, null, NormalizeFor(ctx, u, v.Name), TimeKind.Present, UserOf(u));
                        e.Detail = "in the Program Compatibility Assistant " + sub.ToLowerInvariant() + " list; data " + v.Display(128);
                        list.Add(e);
                    }
                }
            return list;
        }

        public static List<Evidence> MuiCache(ScanContext ctx, UserProfile u, IRegKey classes)
        {
            List<Evidence> list = new List<Evidence>();
            using (IRegKey k = classes.Open("Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache"))
            {
                if (k == null) return list;
                Dictionary<string, Evidence> byPath = new Dictionary<string, Evidence>(StringComparer.OrdinalIgnoreCase);
                foreach (RegValue v in k.Values())
                {
                    if (!v.IsText) continue;    // LangID
                    string path = v.Name, what = "name";
                    if (path.EndsWith(".FriendlyAppName", StringComparison.OrdinalIgnoreCase)) path = path.Substring(0, path.Length - 16);
                    else if (path.EndsWith(".ApplicationCompany", StringComparison.OrdinalIgnoreCase)) { path = path.Substring(0, path.Length - 19); what = "company"; }
                    Evidence e;
                    if (!byPath.TryGetValue(path, out e))
                    {
                        e = Entry("MuiCache", k.Location, v.Name, path, NormalizeFor(ctx, u, path), TimeKind.Present, UserOf(u));
                        byPath[path] = e;
                        list.Add(e);
                    }
                    else e.RawValue += " | " + v.Name;
                    e.Detail = (e.Detail == null ? "" : e.Detail + "; ") + what + ": " + v.Text;
                }
            }
            return list;
        }

        // ---- machine-wide artifacts ----

        private static void Moderators(ScanContext ctx, CollectorResult r)
        {
            foreach (string service in new[] { "bam", "dam" })
            {
                using (IRegKey k = LiveRegKey.OpenRoot(RegistryHive.LocalMachine, Services + service))
                {
                    if (k == null)
                    {
                        if (service == "bam") r.Facts.Add(new SystemFact("Tamper", "Background Activity Moderator", "Not present", "unknown", "The bam service key does not exist, so there is no BAM run history to read."));
                        continue;
                    }
                    if (service == "bam") { RegValue start = Find(k, "Start"); r.Facts.Add(BamFact(start == null ? null : start.Dword)); }
                    r.Evidence.AddRange(Moderator(ctx, service.ToUpperInvariant(), k));
                }
            }
        }

        public static SystemFact BamFact(uint? start)
        {
            if (!start.HasValue) return new SystemFact("Tamper", "Background Activity Moderator", "Unknown", "unknown", "The bam service has no Start value.");
            if (start.Value != 4) return new SystemFact("Tamper", "Background Activity Moderator", "On", "good", "Service start type " + start.Value + ".");
            SystemFact f = new SystemFact("Tamper", "Background Activity Moderator", "Disabled", "warn", "The bam service is set to disabled, so Windows no longer records the last run time of programs there.");
            f.Findings.Add(new Finding("ART_BAM_DISABLED", "HKLM\\" + Services + "bam Start = 4"));
            return f;
        }

        /// <summary>BAM or DAM entries under a service key: older builds use UserSettings, newer ones State\UserSettings.</summary>
        public static List<Evidence> Moderator(ScanContext ctx, string source, IRegKey service)
        {
            List<Evidence> list = new List<Evidence>();
            foreach (string sub in new[] { "State\\UserSettings", "UserSettings" })
                using (IRegKey settings = service.Open(sub))
                {
                    if (settings == null) continue;
                    foreach (string sid in settings.SubKeyNames())
                        using (IRegKey k = settings.Open(sid))
                        {
                            if (k == null) continue;
                            string user = UserName(ctx, sid);
                            foreach (RegValue v in k.Values())
                            {
                                if (v.Type != 3 || v.Data.Length < 8) continue;    // Version and SequenceNumber are numbers
                                Evidence e = Entry(source, k.Location, v.Name, null, ctx.Paths.Normalize(v.Name), TimeKind.Executed, user);
                                e.TimeUtc = ArtifactUtil.FileTime(BitConverter.ToInt64(v.Data, 0));
                                if (!e.TimeUtc.HasValue) e.Kind = TimeKind.Present;
                                e.Detail = "last run time kept by Windows; data " + ArtifactUtil.Hex(v.Data, 32);
                                list.Add(e);
                            }
                        }
                }
            return list;
        }

        private static void ShimCache(ScanContext ctx, CollectorResult r)
        {
            using (IRegKey k = LiveRegKey.OpenRoot(RegistryHive.LocalMachine, "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache"))
            {
                RegValue v = k == null ? null : Find(k, "AppCompatCache");
                if (v == null) { r.Fail("ShimCache: value not found"); return; }
                ParseShimCache(ctx.Paths, v.Data, k.Location, r);
            }
        }

        /// <summary>Windows 10 and 11 AppCompatCache: a header whose first field is its size, then "10ts" entries.</summary>
        public static void ParseShimCache(PathTools paths, byte[] d, string location, CollectorResult r)
        {
            long at = ArtifactUtil.U32(d, 0);
            if (at != 0x30 && at != 0x34) throw new InvalidDataException("unsupported ShimCache header size " + at);
            int index = 0;
            for (; ArtifactUtil.Has(d, at, 12); index++)
            {
                if (ArtifactUtil.U32(d, at) != 0x73743031) { r.Fail("ShimCache: unexpected data after entry " + index); break; }
                long size = ArtifactUtil.U32(d, at + 8), body = at + 12, next = body + size;
                if (!ArtifactUtil.Has(d, body, size) || size < 14) { r.Fail("ShimCache: entry " + index + " is cut short"); break; }
                int pathBytes = ArtifactUtil.U16(d, body);
                if (2 + pathBytes + 12 > size) { r.Fail("ShimCache: entry " + index + " has a bad path length"); at = next; continue; }
                string raw = ArtifactUtil.CutAtNull(ArtifactUtil.Utf16(d, body + 2, pathBytes));
                long rest = body + 2 + pathBytes;
                Evidence e = Entry("ShimCache", location, raw, null, paths.Normalize(raw), TimeKind.Modified, null);
                if (raw.IndexOf('\t') >= 0) e.FileName = raw.Replace('\t', ' ').Trim();    // packaged app identity, not a path
                e.TimeUtc = ArtifactUtil.FileTime(ArtifactUtil.I64(d, rest));
                long dataSize = Math.Min(ArtifactUtil.U32(d, rest + 8), next - rest - 12);
                byte[] data = new byte[Math.Min(dataSize, 256)];
                Buffer.BlockCopy(d, (int)(rest + 12), data, 0, data.Length);
                e.Detail = "entry " + index + " (0 is the newest); time is the file's modified time, not a run time" + (data.Length > 0 ? "; data " + ArtifactUtil.Hex(data, 64) : "");
                r.Evidence.Add(e);
                at = next;
            }
        }

        private static void Amcache(ScanContext ctx, CollectorResult r)
        {
            string file = ctx.Paths.WindowsDir + "\\appcompat\\Programs\\Amcache.hve";
            RegfHive hive = HiveFiles.Load(ctx, file, r);
            r.Evidence.AddRange(AmcacheFiles(ctx.Paths, hive.Root));
            r.Evidence.AddRange(AmcacheDrivers(ctx.Paths, hive.Root));
        }

        private static Dictionary<string, string> TextValues(IRegKey k)
        {
            Dictionary<string, string> d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (RegValue v in k.Values()) d[v.Name] = v.Display(64);
            return d;
        }

        private static string Get(Dictionary<string, string> d, string name) { string s; return d.TryGetValue(name, out s) && s.Length > 0 ? s : null; }

        // FileId and DriverId hold "0000" followed by a SHA-1.
        private static string Sha1Of(string id)
        { return id != null && id.Length == 44 && id.StartsWith("0000", StringComparison.Ordinal) ? id.Substring(4).ToLowerInvariant() : null; }

        private static void Note(StringBuilder sb, string label, string value)
        { if (!string.IsNullOrEmpty(value)) sb.Append(sb.Length == 0 ? "" : "; ").Append(label).Append(' ').Append(value); }

        public static List<Evidence> AmcacheFiles(PathTools paths, IRegKey root)
        {
            List<Evidence> list = new List<Evidence>();
            using (IRegKey all = root.Open("Root\\InventoryApplicationFile"))
            {
                if (all == null) return list;
                foreach (string name in all.SubKeyNames())
                    using (IRegKey k = all.Open(name))
                    {
                        if (k == null) continue;
                        Dictionary<string, string> v = TextValues(k);
                        string raw = Get(v, "LowerCaseLongPath") ?? Get(v, "Name") ?? name;
                        Evidence e = Entry("Amcache", k.Location, raw, null, paths.Normalize(raw), TimeKind.Present, null);
                        e.TimeUtc = k.LastWriteUtc;
                        StringBuilder sb = new StringBuilder();
                        Note(sb, "SHA1", Sha1Of(Get(v, "FileId")));
                        Note(sb, "size", Get(v, "Size"));
                        Note(sb, "publisher", Get(v, "Publisher"));
                        Note(sb, "product", Get(v, "ProductName"));
                        Note(sb, "version", Get(v, "Version") ?? Get(v, "BinFileVersion"));
                        Note(sb, "original name", Get(v, "OriginalFileName"));
                        Note(sb, "link date", Get(v, "LinkDate"));
                        sb.Append(sb.Length == 0 ? "" : "; ").Append("time is when Amcache last updated the entry");
                        e.Detail = sb.ToString();
                        list.Add(e);
                    }
            }
            return list;
        }

        public static List<Evidence> AmcacheDrivers(PathTools paths, IRegKey root)
        {
            List<Evidence> list = new List<Evidence>();
            using (IRegKey all = root.Open("Root\\InventoryDriverBinary"))
            {
                if (all == null) return list;
                foreach (string name in all.SubKeyNames())
                    using (IRegKey k = all.Open(name))
                    {
                        if (k == null) continue;
                        Dictionary<string, string> v = TextValues(k);
                        string path = paths.Normalize(name);
                        Evidence e = Entry("Amcache", k.Location, name, null, path ?? Get(v, "DriverName") ?? name, TimeKind.Present, null);
                        e.TimeUtc = k.LastWriteUtc;
                        StringBuilder sb = new StringBuilder("driver");
                        Note(sb, "SHA1", Sha1Of(Get(v, "DriverId")));
                        Note(sb, "company", Get(v, "DriverCompany"));
                        Note(sb, "product", Get(v, "Product"));
                        Note(sb, "version", Get(v, "DriverVersion"));
                        Note(sb, "service", Get(v, "Service"));
                        Note(sb, "DriverSigned", Get(v, "DriverSigned"));
                        Note(sb, "file written", Get(v, "DriverLastWriteTime"));
                        sb.Append(sb.Length == 0 ? "" : "; ").Append("time is when Amcache last updated the entry");
                        e.Detail = sb.ToString();
                        if (InUserFolder(path)) e.Findings.Add(new Finding("ART_DRIVER_USER_PATH", path));
                        list.Add(e);
                    }
            }
            return list;
        }

        /// <summary>Folders any program can write to, where installed drivers do not normally live.</summary>
        public static bool InUserFolder(string path)
        {
            if (path == null || path.Length < 4) return false;
            string p = path.Substring(2);
            return path[1] == ':' && (p.StartsWith("\\Users\\", StringComparison.OrdinalIgnoreCase) || p.StartsWith("\\Temp\\", StringComparison.OrdinalIgnoreCase) || p.StartsWith("\\Windows\\Temp\\", StringComparison.OrdinalIgnoreCase));
        }

        // ---- Program Compatibility Assistant text files (Windows 11 22H2 and later) ----

        private static void Pca(ScanContext ctx, CollectorResult r)
        {
            string dir = ctx.Paths.WindowsDir + "\\appcompat\\pca";
            if (!Directory.Exists(dir)) return;    // the folder does not exist before Windows 11 22H2
            foreach (string file in Directory.GetFiles(dir, "Pca*.txt"))
            {
                string name = Path.GetFileName(file);
                bool launch = name.Equals("PcaAppLaunchDic.txt", StringComparison.OrdinalIgnoreCase);
                if (!launch && !name.StartsWith("PcaGeneralDb", StringComparison.OrdinalIgnoreCase)) continue;
                Step(r, name, delegate
                {
                    byte[] data = ArtifactUtil.ReadShared(file, 32 * 1024 * 1024);
                    r.Evidence.AddRange(launch ? PcaLaunches(ctx, data, file) : PcaGeneral(ctx, data, file));
                });
            }
        }

        // Published descriptions disagree on the encoding of the launch dictionary, so it is detected.
        private static string[] PcaLines(byte[] data)
        {
            string text;
            if (data.Length >= 2 && data[0] == 0xFF && data[1] == 0xFE) text = Encoding.Unicode.GetString(data, 2, data.Length - 2);
            else if (data.Length >= 2 && data[0] != 0 && data[1] == 0) text = Encoding.Unicode.GetString(data);
            else if (data.Length >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF) text = Encoding.UTF8.GetString(data, 3, data.Length - 3);
            else text = Encoding.Default.GetString(data);
            return text.Split(new[] { '\r', '\n', '\0' }, StringSplitOptions.RemoveEmptyEntries);
        }

        private static DateTime? PcaTime(string s)
        {
            DateTime t;
            return DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out t) && t.Year > 1980 ? t : (DateTime?)null;
        }

        public static List<Evidence> PcaLaunches(ScanContext ctx, byte[] data, string file)
        {
            List<Evidence> list = new List<Evidence>();
            foreach (string line in PcaLines(data))
            {
                int bar = line.LastIndexOf('|');
                string raw = bar < 0 ? line : line.Substring(0, bar);
                Evidence e = Entry("PCA", file, line, null, PcaPath(ctx, raw) ?? raw, TimeKind.Present, null);
                    e.TimeUtc = bar < 0 ? null : PcaTime(line.Substring(bar + 1));
                if (e.TimeUtc.HasValue) e.Kind = TimeKind.Executed;
                e.Detail = "last started from Explorer, as recorded by the Program Compatibility Assistant";
                list.Add(e);
            }
            return list;
        }

        /// <summary>Fields: time, record type, path, description, vendor, version, program ID, message or exit code.</summary>
        public static List<Evidence> PcaGeneral(ScanContext ctx, byte[] data, string file)
        {
            List<Evidence> list = new List<Evidence>();
            foreach (string line in PcaLines(data))
            {
                string[] f = line.Split('|');
                if (f.Length < 3) continue;
                Evidence e = Entry("PCA", file, line, null, PcaPath(ctx, f[2]) ?? f[2], TimeKind.Present, null);
                    e.TimeUtc = PcaTime(f[0]);
                StringBuilder sb = new StringBuilder("compatibility record type " + f[1] + RecordType(f[1]));
                string[] labels = { "description", "vendor", "version", "program ID", "result" };
                for (int i = 3; i < f.Length && i < 8; i++) Note(sb, labels[i - 3], f[i]);
                e.Detail = sb.ToString();
                list.Add(e);
            }
            return list;
        }

        private static string RecordType(string t)
        { return t == "0" ? " (installer failed)" : t == "1" ? " (driver was blocked)" : t == "2" ? " (program ended with an error code)" : ""; }

        // These files belong to no user, so %USERPROFILE% is resolved by looking for the file, or stays unresolved.
        private static string PcaPath(ScanContext ctx, string raw)
        {
            const string profile = "%USERPROFILE%";
            if (!raw.StartsWith(profile, StringComparison.OrdinalIgnoreCase)) return ctx.Paths.Normalize(raw);
            string rest = raw.Substring(profile.Length), only = null; int known = 0;
            foreach (UserProfile u in ctx.Users)
            {
                if (string.IsNullOrEmpty(u.Path)) continue;
                known++; only = u.Path.TrimEnd('\\') + rest;
                if (File.Exists(only)) return ctx.Paths.Normalize(only);
            }
            return known == 1 ? ctx.Paths.Normalize(only) : null;
        }
    }

    /// <summary>Loads hive files, copying the ones Windows holds open through a volume snapshot.</summary>
    public static class HiveFiles
    {
        private const long MaxHive = 1024L * 1024 * 1024;

        public static RegfHive Load(ScanContext ctx, string file, CollectorResult r)
        {
            byte[] data;
            try { data = ArtifactUtil.ReadShared(file, MaxHive); }
            catch (IOException ex)
            {
                if (ex is FileNotFoundException || ex is DirectoryNotFoundException) throw;
                data = ReadLocked(ctx, file);
            }
            RegfHive hive = new RegfHive(data, file);
            if (hive.Dirty) r.Fail(file + ": the hive has unsaved changes in its log files, which are not read; the newest entries may be missing");
            return hive;
        }

        /// <summary>False when the time is up. The process is ended then, and also on a cancel, which throws.</summary>
        public static bool WaitOrKill(Process p, int milliseconds, CancellationToken token)
        {
            Stopwatch w = Stopwatch.StartNew();
            while (!p.WaitForExit(200))
            {
                if (!token.IsCancellationRequested && w.ElapsedMilliseconds < milliseconds) continue;
                try { p.Kill(); p.WaitForExit(2000); }
                catch (InvalidOperationException) { }                        // it ended by itself just now
                catch (System.ComponentModel.Win32Exception) { }
                token.ThrowIfCancellationRequested();
                return false;
            }
            return true;
        }

        private static byte[] ReadLocked(ScanContext ctx, string file)
        {
            if (string.IsNullOrEmpty(ctx.WorkDir)) throw new IOException("the file is in use and there is no work folder to copy it to");
            if (!ctx.IsAdmin) throw new IOException("the file is in use and copying it needs administrator rights");
            string copy = Path.Combine(ctx.WorkDir, Guid.NewGuid().ToString("N") + ".hve");
            try
            {
                ProcessStartInfo info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "esentutl.exe"));
                info.Arguments = "/y \"" + file + "\" /vss /d \"" + copy + "\"";
                info.UseShellExecute = false;
                info.CreateNoWindow = true;
                info.RedirectStandardOutput = true;
                using (Process p = Process.Start(info))
                {
                    p.OutputDataReceived += delegate { };    // drained so that the tool cannot block on a full pipe
                    p.BeginOutputReadLine();
                    if (!WaitOrKill(p, 120000, ctx.Token)) throw new IOException("esentutl took too long to copy the file");
                    if (p.ExitCode != 0 || !File.Exists(copy)) throw new IOException("the file is in use and esentutl could not copy it (exit code " + p.ExitCode + ")");
                }
                return ArtifactUtil.ReadShared(copy, MaxHive);
            }
            finally { try { File.Delete(copy); } catch (IOException) { } catch (UnauthorizedAccessException) { } }
        }
    }

    /// <summary>Asks Windows whether process creation (event 4688) is audited. Read-only.</summary>
    public static class AuditPolicy
    {
        private static readonly Guid ProcessCreation = new Guid("0CCE922B-69AE-11D9-BED3-505054503030");

        /// <summary>True or false, or null with the reason in error.</summary>
        public static bool? ProcessCreationAudited(out string error)
        {
            error = null;
            IntPtr buffer = IntPtr.Zero;
            try
            {
                EnableSecurityPrivilege();
                Guid[] ask = { ProcessCreation };
                if (!AuditQuerySystemPolicy(ask, 1, out buffer)) { error = new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()).Message; return null; }
                AuditPolicyInformation info = (AuditPolicyInformation)Marshal.PtrToStructure(buffer, typeof(AuditPolicyInformation));
                if (info.SubCategory != ProcessCreation) { error = "unexpected reply from Windows"; return null; }
                return (info.Setting & 1) != 0;    // POLICY_AUDIT_EVENT_SUCCESS
            }
            catch (Exception ex) { error = ex.Message; return null; }
            finally { if (buffer != IntPtr.Zero) AuditFree(buffer); }
        }

        // Affects only this process's own token. A failure shows up as access denied in the query.
        private static void EnableSecurityPrivilege()
        {
            IntPtr token;
            if (!OpenProcessToken(GetCurrentProcess(), 0x28, out token)) return;    // TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY
            try
            {
                TokenPrivilege tp = new TokenPrivilege();
                tp.Count = 1; tp.Attributes = 2;    // SE_PRIVILEGE_ENABLED
                if (LookupPrivilegeValue(null, "SeSecurityPrivilege", out tp.Luid)) AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
            }
            finally { CloseHandle(token); }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct AuditPolicyInformation { public Guid SubCategory; public uint Setting; public Guid Category; }
        [StructLayout(LayoutKind.Sequential, Pack = 4)]
        private struct TokenPrivilege { public uint Count; public long Luid; public uint Attributes; }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.U1)]
        private static extern bool AuditQuerySystemPolicy([In] Guid[] subCategories, uint count, out IntPtr policy);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern void AuditFree(IntPtr buffer);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr handle);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool LookupPrivilegeValue(string system, string name, out long luid);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool AdjustTokenPrivileges(IntPtr token, [MarshalAs(UnmanagedType.Bool)] bool disableAll, ref TokenPrivilege state, int size, IntPtr previous, IntPtr needed);
    }
}
