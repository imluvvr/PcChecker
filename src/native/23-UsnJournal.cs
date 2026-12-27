// NTFS change journal: deleted and renamed programs, deleted prefetch files, and signs that traces were cleared.
// Structures: winioctl.h (USN_JOURNAL_DATA_V0, READ_USN_JOURNAL_DATA_V0, USN_RECORD_V2).
// Also holds ArtifactsCollector, which runs every artifact scanner and judges the evidence-clearing signs.
namespace PcCheck
{
    using System;
    using System.Collections.Generic;
    using System.ComponentModel;
    using System.Diagnostics;
    using System.IO;
    using System.Runtime.InteropServices;
    using System.Text;
    using System.Text.RegularExpressions;
    using System.Threading;
    using System.Threading.Tasks;
    using Microsoft.Win32;
    using Microsoft.Win32.SafeHandles;

    public sealed class UsnRecord
    {
        public ulong File;
        public ulong Parent;
        public long Usn;
        public DateTime? TimeUtc;
        public uint Reason;
        public uint Attributes;
        public string Name;
        public bool IsDirectory { get { return (Attributes & 0x10) != 0; } }
    }

    public static class UsnParser
    {
        public const uint Delete = 0x200, RenameOld = 0x1000, RenameNew = 0x2000;

        /// <summary>Reads the version 2 records of one FSCTL_READ_USN_JOURNAL reply and returns the USN to continue from.</summary>
        public static long Parse(byte[] buffer, int length, List<UsnRecord> records)
        {
            if (length > buffer.Length) length = buffer.Length;
            if (length < 8) throw new InvalidDataException("journal reply is too short");
            long next = BitConverter.ToInt64(buffer, 0);
            int at = 8;
            while (length - at >= 60)
            {
                uint size = BitConverter.ToUInt32(buffer, at);
                if (size < 60 || size > length - at) break;
                if (BitConverter.ToUInt16(buffer, at + 4) == 2)
                {
                    int nameBytes = BitConverter.ToUInt16(buffer, at + 56), nameAt = BitConverter.ToUInt16(buffer, at + 58);
                    if (nameAt >= 60 && nameAt + nameBytes <= size)
                    {
                        UsnRecord r = new UsnRecord();
                        r.File = BitConverter.ToUInt64(buffer, at + 8);
                        r.Parent = BitConverter.ToUInt64(buffer, at + 16);
                        r.Usn = BitConverter.ToInt64(buffer, at + 24);
                        r.TimeUtc = ArtifactUtil.FileTime(BitConverter.ToInt64(buffer, at + 32));
                        r.Reason = BitConverter.ToUInt32(buffer, at + 40);
                        r.Attributes = BitConverter.ToUInt32(buffer, at + 52);
                        r.Name = Encoding.Unicode.GetString(buffer, at + nameAt, nameBytes & ~1);
                        records.Add(r);
                    }
                }
                at += (int)size;
            }
            return next;
        }
    }

    public sealed class UsnChange
    {
        public TimeKind Kind;
        public string Folder;      // null when the parent folder no longer exists
        public string Name;
        public string NewName;     // renames only
        public string NewFolder;
        public DateTime? TimeUtc;
        public int Times = 1;
        public string Path { get { return Folder == null ? null : Folder.TrimEnd('\\') + "\\" + Name; } }
    }

    /// <summary>Turns raw records into deletions and renames. Folder lookup is a delegate so that it can be tested.</summary>
    public sealed class UsnAnalyzer
    {
        private const int MaxPending = 400000;
        private readonly List<UsnRecord> _items = new List<UsnRecord>();
        private readonly Dictionary<ulong, KeyValuePair<ulong, string>> _goneFolders = new Dictionary<ulong, KeyValuePair<ulong, string>>();
        private readonly Dictionary<ulong, string> _folders = new Dictionary<ulong, string>();
        private readonly Func<ulong, string> _lookup;
        public bool Overflow { get; private set; }
        public int ServicingSkipped { get; private set; }
        public bool Cut { get; private set; }      // stopped before the oldest records

        public UsnAnalyzer(Func<ulong, string> lookup) { _lookup = lookup; }

        public void Add(IEnumerable<UsnRecord> records)
        {
            foreach (UsnRecord r in records)
            {
                if (r.IsDirectory)
                {
                    if ((r.Reason & UsnParser.Delete) != 0) _goneFolders[r.File] = new KeyValuePair<ulong, string>(r.Parent, r.Name);
                    continue;
                }
                bool rename = (r.Reason & (UsnParser.RenameOld | UsnParser.RenameNew)) != 0;
                // A rename's two halves are kept together: only one of them may have an executable's extension.
                if (!rename && !ArtifactUtil.IsExecutable(r.Name) && !IsPrefetch(r.Name)) continue;
                if (_items.Count >= MaxPending) { _items.RemoveRange(0, MaxPending / 4); Overflow = true; }
                _items.Add(r);
            }
        }

        private static bool IsPrefetch(string name) { return name.EndsWith(".pf", StringComparison.OrdinalIgnoreCase); }

        private string Folder(ulong id, int depth)
        {
            string path;
            if (_folders.TryGetValue(id, out path)) return path;
            path = _lookup(id);
            KeyValuePair<ulong, string> gone;
            if (path == null && depth < 64 && _goneFolders.TryGetValue(id, out gone))
            {
                string parent = Folder(gone.Key, depth + 1);
                if (parent != null) path = parent.TrimEnd('\\') + "\\" + gone.Value;
            }
            _folders[id] = path;
            return path;
        }

        /// <summary>Newest first. Repeats of the same change are merged and counted.</summary>
        public List<UsnChange> Changes(string windowsDir) { return Changes(windowsDir, null); }

        /// <param name="stop">Asked before each record, or null. Looking up folders takes time.</param>
        public List<UsnChange> Changes(string windowsDir, Func<bool> stop)
        {
            Cut = false;
            List<UsnChange> list = new List<UsnChange>();
            Dictionary<string, UsnChange> seen = new Dictionary<string, UsnChange>(StringComparer.OrdinalIgnoreCase);
            Dictionary<ulong, UsnRecord> newNames = new Dictionary<ulong, UsnRecord>();
            for (int i = _items.Count - 1; i >= 0; i--)    // newest first, so a new name is met before its old name
            {
                if (stop != null && stop()) { Cut = true; break; }
                UsnRecord r = _items[i];
                UsnChange c;
                if ((r.Reason & UsnParser.Delete) != 0)
                {
                    if (!ArtifactUtil.IsExecutable(r.Name) && !IsPrefetch(r.Name)) continue;
                    c = new UsnChange { Kind = TimeKind.Deleted };
                }
                else if ((r.Reason & UsnParser.RenameNew) != 0) { newNames[r.File] = r; continue; }
                else if ((r.Reason & UsnParser.RenameOld) != 0)
                {
                    UsnRecord to;
                    if (newNames.TryGetValue(r.File, out to)) newNames.Remove(r.File);
                    if (!ArtifactUtil.IsExecutable(r.Name) && (to == null || !ArtifactUtil.IsExecutable(to.Name))) continue;
                    c = new UsnChange { Kind = TimeKind.Modified };
                    if (to != null) { c.NewName = to.Name; c.NewFolder = Folder(to.Parent, 0); }
                }
                else continue;
                c.Name = r.Name; c.TimeUtc = r.TimeUtc; c.Folder = Folder(r.Parent, 0);
                if (IsServicing(c.Folder, windowsDir)) { ServicingSkipped++; continue; }
                // One delete or rename writes several records; each new reason adds one until the file is closed.
                string key = (int)c.Kind + "|" + (c.Folder ?? r.Parent.ToString("X")) + "|" + c.Name + "|" + c.NewFolder + "|" + c.NewName;
                UsnChange old;
                if (seen.TryGetValue(key, out old))
                {
                    if (old.TimeUtc.HasValue && c.TimeUtc.HasValue && (old.TimeUtc.Value - c.TimeUtc.Value).TotalSeconds > 2) old.Times++;
                    continue;
                }
                seen[key] = c;
                list.Add(c);
            }
            return list;
        }

        // Windows Update replaces thousands of files in these folders.
        private static bool IsServicing(string folder, string windowsDir)
        {
            if (folder == null) return false;
            foreach (string s in new[] { "\\WinSxS", "\\SoftwareDistribution", "\\servicing", "\\assembly", "\\Microsoft.NET", "\\CbsTemp" })
            {
                string root = windowsDir + s;
                if (folder.StartsWith(root, StringComparison.OrdinalIgnoreCase) && (folder.Length == root.Length || folder[root.Length] == '\\')) return true;
            }
            return false;
        }
    }

    public static class UsnJournal
    {
        private const int MaxPerVolume = 4000;
        private const uint FsctlQuery = 0x000900F4, FsctlRead = 0x000900BB;
        private const int NotActive = 1179, EntryDeleted = 1181;
        private static readonly Regex PrefetchName = new Regex("^(.+)-[0-9A-F]{8}\\.pf$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        public static void Run(ScanContext ctx, CollectorResult r)
        {
            if (!ctx.IsAdmin) { r.Fail("USN journal: needs administrator rights"); return; }
            foreach (DriveInfo d in DriveInfo.GetDrives())
            {
                ctx.Token.ThrowIfCancellationRequested();
                string drive = d.Name.TrimEnd('\\');
                try
                {
                    if (d.DriveType != DriveType.Fixed && d.DriveType != DriveType.Removable || !d.IsReady) continue;
                    string format = d.DriveFormat;
                    if (format == "ReFS") { r.Fail("USN journal of " + drive + ": ReFS volumes are not supported"); continue; }
                    if (format != "NTFS") continue;    // FAT and exFAT have no journal
                    ctx.Report("Artifacts", "Change journal of " + drive, 0, 0);
                    Volume(ctx, drive, r);
                }
                catch (OperationCanceledException) { throw; }
                catch (Exception ex) { r.Fail("USN journal of " + drive, ex); }
            }
        }

        private static void Volume(ScanContext ctx, string drive, CollectorResult r)
        {
            bool system = drive.Equals(ctx.Paths.SystemDrive, StringComparison.OrdinalIgnoreCase);
            using (SafeFileHandle h = CreateFile("\\\\.\\" + drive, 0x80000000, 7, IntPtr.Zero, 3, 0, IntPtr.Zero))
            {
                if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
                byte[] info = new byte[56];
                int got;
                if (!DeviceIoControl(h, FsctlQuery, null, 0, info, info.Length, out got, IntPtr.Zero))
                {
                    int code = Marshal.GetLastWin32Error();
                    if (code != NotActive) throw new Win32Exception(code);
                    r.Facts.Add(JournalFact(drive, system, null, null, -1, null, ctx.StartedUtc));
                    return;
                }
                long id = BitConverter.ToInt64(info, 0), first = BitConverter.ToInt64(info, 8), end = BitConverter.ToInt64(info, 16);

                byte[] buffer = new byte[1 << 20];
                bool restarted = false;
                List<UsnRecord> batch = new List<UsnRecord>();
                DateTime? oldest = null;
                if (Read(h, id, 0, 0xFFFFFFFF, buffer, out got)) { UsnParser.Parse(buffer, got, batch); if (batch.Count > 0) oldest = batch[0].TimeUtc; }
                r.Facts.Add(JournalFact(drive, system, ArtifactUtil.FileTime(id), oldest, end - first, ArtifactsCollector.InstallDateUtc(), ctx.StartedUtc));

                UsnAnalyzer analyzer = new UsnAnalyzer(delegate(ulong folder) { return FolderPath(h, folder, ctx.Paths); });
                long at = 0;
                while (at < end)
                {
                    if (ctx.Token.IsCancellationRequested) { r.Fail("USN journal of " + drive + ": stopped before the newest changes were read"); break; }
                    if (!Read(h, id, at, UsnParser.Delete | UsnParser.RenameOld | UsnParser.RenameNew, buffer, out got))
                    {
                        int code = Marshal.GetLastWin32Error();
                        if (code == EntryDeleted && at != 0 && !restarted) { restarted = true; r.Fail("USN journal of " + drive + ": old entries were overwritten while reading, so some changes are missing"); at = 0; continue; }
                        throw new Win32Exception(code);
                    }
                    batch.Clear();
                    long next = UsnParser.Parse(buffer, got, batch);
                    analyzer.Add(batch);
                    if (next <= at) break;
                    at = next;
                }

                Stopwatch late = null;
                List<UsnChange> changes = analyzer.Changes(ctx.Paths.WindowsDir, delegate
                {
                    if (!ctx.Token.IsCancellationRequested) return false;
                    if (late == null) late = Stopwatch.StartNew();
                    return late.ElapsedMilliseconds > 4000;
                });
                if (analyzer.Cut) r.Fail("USN journal of " + drive + ": stopped before the oldest changes were listed");
                if (analyzer.Overflow) r.Fail("USN journal of " + drive + ": too many changes to keep, the oldest were dropped");
                if (changes.Count > MaxPerVolume) r.Fail("USN journal of " + drive + ": showing the newest " + MaxPerVolume + " of " + changes.Count + " deleted or renamed programs");
                if (system) r.Facts.AddRange(PrefetchDeletions(changes, ctx.Paths.WindowsDir));
                for (int i = 0; i < changes.Count && i < MaxPerVolume; i++) r.Evidence.Add(ToEvidence(changes[i], drive, ctx));
                if (analyzer.ServicingSkipped > 0)
                    r.Facts.Add(new SystemFact("Tamper", "Change journal " + drive + " servicing records", analyzer.ServicingSkipped.ToString(), "info", "Records inside Windows Update and .NET servicing folders, left out of the list."));
            }
        }

        private static bool Read(SafeFileHandle h, long id, long start, uint mask, byte[] buffer, out int got)
        {
            byte[] ask = new byte[40];
            BitConverter.GetBytes(start).CopyTo(ask, 0);
            BitConverter.GetBytes(mask).CopyTo(ask, 8);
            BitConverter.GetBytes(id).CopyTo(ask, 32);
            return DeviceIoControl(h, FsctlRead, ask, ask.Length, buffer, buffer.Length, out got, IntPtr.Zero);
        }

        private static string FolderPath(SafeFileHandle volume, ulong id, PathTools paths)
        {
            FileIdDescriptor d = new FileIdDescriptor();
            d.Size = 24; d.Type = 0; d.Id = id;
            // FILE_READ_ATTRIBUTES; backup semantics is required to open a folder.
            using (SafeFileHandle h = OpenFileById(volume, ref d, 0x80, 7, IntPtr.Zero, 0x02000000))
            {
                if (h.IsInvalid) return null;
                StringBuilder sb = new StringBuilder(1024);
                uint n = GetFinalPathNameByHandle(h, sb, (uint)sb.Capacity, 0);
                if (n > sb.Capacity) { sb.Capacity = (int)n + 1; n = GetFinalPathNameByHandle(h, sb, (uint)sb.Capacity, 0); }
                if (n == 0 || n > sb.Capacity) return null;
                string p = sb.ToString();
                if (p.StartsWith("\\\\?\\", StringComparison.Ordinal) && p.Length == 7) return p.Substring(4, 2);    // the root folder
                return paths.Normalize(p);
            }
        }

        // ---- judgement ----

        /// <summary>bytes is negative when the journal is not active; created is null when its ID holds no plausible time.</summary>
        public static SystemFact JournalFact(string drive, bool system, DateTime? created, DateTime? oldest, long bytes, DateTime? installed, DateTime now)
        {
            string name = "Change journal " + drive;
            SystemFact f;
            if (bytes < 0)
            {
                f = new SystemFact("Tamper", name, "Off", system ? "warn" : "info", "This volume has no active change journal, so deleted files cannot be listed.");
                if (system) f.Findings.Add(new Finding("ART_USN_OFF", drive + " has no active change journal"));
                return f;
            }
            string history = oldest.HasValue ? "Oldest record " + ArtifactUtil.Stamp(oldest.Value) + ". " : "";
            string made = created.HasValue ? "Created " + ArtifactUtil.Stamp(created.Value) + " (taken from its ID). " : "";
            f = new SystemFact("Tamper", name, "On", "good", made + history + "Holds " + (bytes >> 20) + " MB of history.");
            if (system && created.HasValue && installed.HasValue && created.Value > now.AddDays(-7) && created.Value > installed.Value.AddDays(2))
            {
                f.State = "warn";
                f.Findings.Add(new Finding("ART_USN_RECREATED", drive + " journal created " + ArtifactUtil.Stamp(created.Value) + ", Windows installed " + ArtifactUtil.Stamp(installed.Value)));
            }
            return f;
        }

        /// <summary>Looks for many prefetch files deleted at once, which Windows' own trimming does not normally do.</summary>
        public static List<SystemFact> PrefetchDeletions(List<UsnChange> changes, string windowsDir)
        {
            List<SystemFact> facts = new List<SystemFact>();
            List<DateTime> times = new List<DateTime>();
            foreach (UsnChange c in changes)
                if (c.Kind == TimeKind.Deleted && c.TimeUtc.HasValue && c.Name.EndsWith(".pf", StringComparison.OrdinalIgnoreCase) && string.Equals(c.Folder, windowsDir + "\\Prefetch", StringComparison.OrdinalIgnoreCase)) times.Add(c.TimeUtc.Value);
            if (times.Count == 0) return facts;
            times.Sort();
            int best = 0, bestAt = 0;
            for (int a = 0, b = 0; b < times.Count; b++)
            {
                while ((times[b] - times[a]).TotalSeconds > 60) a++;
                if (b - a + 1 > best) { best = b - a + 1; bestAt = a; }
            }
            SystemFact f = new SystemFact("Tamper", "Prefetch files deleted", times.Count.ToString(), "info", "Most within one minute: " + best + ", at " + ArtifactUtil.Stamp(times[bestAt]) + ".");
            if (best >= 50)
            {
                f.State = "warn";
                f.Findings.Add(new Finding("ART_PREFETCH_CLEARED", best + " prefetch files deleted within one minute at " + ArtifactUtil.Stamp(times[bestAt])));
            }
            facts.Add(f);
            return facts;
        }

        public static Evidence ToEvidence(UsnChange c, string drive, ScanContext ctx)
        {
            Evidence e = new Evidence();
            e.Source = "USN";
            e.Location = "Change journal " + drive;
            e.RawValue = c.Path ?? c.Name;
            e.TimeUtc = c.TimeUtc;
            e.Kind = c.Kind;
            string times = c.Times > 1 ? " (" + c.Times + " times, newest shown)" : "";
            Match pf = c.Kind == TimeKind.Deleted ? PrefetchName.Match(c.Name) : Match.Empty;
            if (pf.Success && c.Folder != null && c.Folder.Equals(ctx.Paths.WindowsDir + "\\Prefetch", StringComparison.OrdinalIgnoreCase))
            {
                e.FileName = pf.Groups[1].Value;
                e.Detail = "prefetch file " + c.Name + " deleted" + times + "; this program had run on this PC before that time";
                return e;
            }
            e.FileName = c.Name;
            e.Path = c.Path;
            if (c.Kind == TimeKind.Deleted) e.Detail = "deleted" + times;
            else
            {
                string to = c.NewName == null ? "a name that is no longer recorded" : (c.NewFolder == null ? "" : c.NewFolder.TrimEnd('\\') + "\\") + c.NewName;
                bool bin = c.NewFolder != null && c.NewFolder.IndexOf(":\\$Recycle.Bin\\", StringComparison.OrdinalIgnoreCase) == 1;
                if (bin) e.Kind = TimeKind.Deleted;
                e.Detail = (bin ? "moved to the Recycle Bin as " : "renamed or moved to ") + to + times;
                // The final name is what a scan can meet on disk, for example a finished download.
                if (!ArtifactUtil.IsExecutable(c.Name)) { e.FileName = c.NewName; e.Path = c.NewFolder == null ? null : c.NewFolder.TrimEnd('\\') + "\\" + c.NewName; e.Detail = "renamed or moved from " + (c.Path ?? c.Name) + times; }
            }
            if (c.Folder == null) e.Detail += "; its folder no longer exists";
            foreach (UserProfile u in ctx.Users)
                if (e.Path != null && !string.IsNullOrEmpty(u.Path) && e.Path.StartsWith(u.Path.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase)) e.User = u.Name;
            return e;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FileIdDescriptor { public uint Size; public uint Type; public ulong Id; public ulong IdHigh; }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DeviceIoControl(SafeFileHandle device, uint code, [In] byte[] input, int inputSize, [Out] byte[] output, int outputSize, out int returned, IntPtr overlapped);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle OpenFileById(SafeFileHandle volume, ref FileIdDescriptor id, uint access, uint share, IntPtr security, uint flags);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandle(SafeFileHandle file, StringBuilder path, uint size, uint flags);
    }

    /// <summary>Runs every artifact scanner at once and merges the results.</summary>
    public static class ArtifactsCollector
    {
        private const int GraceMs = 10000;      // after a cancel; the launcher waits 20 s for the whole collector

        public static CollectorResult Run(ScanContext ctx)
        {
            return RunParts(ctx, new[] { "Prefetch", "Registry", "USN journal", "Prefetch settings" },
                new Action<ScanContext, CollectorResult>[] { PrefetchScanner.Run, RegistryArtifacts.Run, UsnJournal.Run, PrefetchState }, GraceMs);
        }

        /// <summary>
        /// Runs the parts side by side. Each writes to a result that is kept here, so what it found counts even when it
        /// is stopped, fails, or does not come back.
        /// </summary>
        public static CollectorResult RunParts(ScanContext ctx, string[] names, Action<ScanContext, CollectorResult>[] parts, int graceMs)
        {
            CollectorResult all = new CollectorResult("Artifacts");
            CollectorResult[] results = new CollectorResult[parts.Length];
            Task[] tasks = new Task[parts.Length];
            for (int i = 0; i < parts.Length; i++)
            {
                Action<ScanContext, CollectorResult> part = parts[i];
                CollectorResult own = results[i] = new CollectorResult(names[i]);
                tasks[i] = Task.Factory.StartNew(delegate { part(ctx, own); }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            }
            Stopwatch stopped = null;
            for (int i = 0; i < parts.Length; i++)
            {
                Task[] one = { tasks[i] };
                bool done;
                while (!(done = Task.WaitAny(one, stopped != null && stopped.ElapsedMilliseconds >= graceMs ? 0 : 200) == 0))
                {
                    if (stopped == null && ctx.Token.IsCancellationRequested) stopped = Stopwatch.StartNew();
                    if (stopped != null && stopped.ElapsedMilliseconds >= graceMs) break;
                }
                Merge(results[i], all);
                if (!done) { all.Fail(names[i] + ": did not end after the scan was stopped; only what it had found by then is shown"); continue; }
                Exception ex = tasks[i].Exception == null ? null : tasks[i].Exception.GetBaseException();
                if (ex is OperationCanceledException || tasks[i].IsCanceled) all.Fail(names[i] + ": stopped before it finished");
                else if (ex != null) all.Fail(names[i], ex);
            }
            return all;
        }

        // The part may still be adding to its lists. They only grow, so reading by index up to the count seen first is safe.
        private static void Merge(CollectorResult from, CollectorResult to)
        {
            for (int i = 0, n = from.Evidence.Count; i < n; i++) if (from.Evidence[i] != null) to.Evidence.Add(from.Evidence[i]);
            for (int i = 0, n = from.Facts.Count; i < n; i++) if (from.Facts[i] != null) to.Facts.Add(from.Facts[i]);
            string[] errors;
            lock (from.Errors) errors = from.Errors.ToArray();
            foreach (string e in errors) to.Fail(e);
        }

        /// <summary>When this Windows build was installed. A feature update counts as an install.</summary>
        public static DateTime? InstallDateUtc()
        {
            uint? s = Dword("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "InstallDate");
            return s.HasValue && s.Value != 0 ? new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(s.Value) : (DateTime?)null;
        }

        private static uint? Dword(string key, string name)
        {
            using (IRegKey k = LiveRegKey.OpenRoot(RegistryHive.LocalMachine, key))
            {
                if (k == null) return null;
                foreach (RegValue v in k.Values()) if (v.Name.Equals(name, StringComparison.OrdinalIgnoreCase)) return v.Dword;
                return null;
            }
        }

        private static void PrefetchState(ScanContext ctx, CollectorResult r)
        {
            uint? enabled = Dword("SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PrefetchParameters", "EnablePrefetcher");
            uint? service = Dword("SYSTEM\\CurrentControlSet\\Services\\SysMain", "Start");
            r.Facts.Add(PrefetchSetting(enabled, service));
            DirectoryInfo dir = new DirectoryInfo(ctx.Paths.WindowsDir + "\\Prefetch");
            if (!dir.Exists) return;
            try
            {
                int count = 0; DateTime? oldest = null;
                foreach (FileInfo f in dir.GetFiles("*.pf")) { count++; if (!oldest.HasValue || f.CreationTimeUtc < oldest.Value) oldest = f.CreationTimeUtc; }
                r.Facts.Add(PrefetchFolder(count, oldest, InstallDateUtc(), ctx.StartedUtc, enabled != 0 && enabled != 2 && service != 4));
            }
            catch (UnauthorizedAccessException) { }    // already reported by the prefetch scanner
        }

        /// <summary>EnablePrefetcher: 0 off, 1 programs, 2 boot only, 3 both. SysMain start type 4 is disabled.</summary>
        public static SystemFact PrefetchSetting(uint? enabled, uint? service)
        {
            string detail = "EnablePrefetcher = " + (enabled.HasValue ? enabled.Value.ToString() : "not set") + ", SysMain start type = " + (service.HasValue ? service.Value.ToString() : "not found") + ".";
            if (enabled == 0 || enabled == 2 || service == 4)
            {
                SystemFact off = new SystemFact("Tamper", "Prefetch", "Off", "warn", detail + " Windows does not record program starts in the Prefetch folder.");
                off.Findings.Add(new Finding("ART_PREFETCH_OFF", detail));
                return off;
            }
            if (!enabled.HasValue || !service.HasValue) return new SystemFact("Tamper", "Prefetch", "Unknown", "unknown", detail);
            return new SystemFact("Tamper", "Prefetch", "On", "good", detail);
        }

        /// <summary>A long-used Windows with an empty folder, or with no file older than a few days, has had it emptied.</summary>
        public static SystemFact PrefetchFolder(int count, DateTime? oldest, DateTime? installed, DateTime now, bool recording)
        {
            SystemFact f = new SystemFact("Tamper", "Prefetch folder", count + " files", "info", oldest.HasValue ? "Oldest file created " + ArtifactUtil.Stamp(oldest.Value) + "." : "The folder holds no prefetch files.");
            if (!recording || !installed.HasValue || installed.Value > now.AddDays(-14)) return f;
            string why = null;
            if (count == 0) why = "no prefetch files although recording is on";
            // Near 1,024 files Windows removes old ones itself, so the age of the oldest says nothing.
            else if (count < 900 && oldest.HasValue && oldest.Value > now.AddDays(-3)) why = "the oldest of " + count + " files was created " + ArtifactUtil.Stamp(oldest.Value);
            if (why == null) return f;
            f.State = "warn";
            f.Findings.Add(new Finding("ART_PREFETCH_CLEARED", why + "; Windows was installed " + ArtifactUtil.Stamp(installed.Value)));
            return f;
        }
    }
}
