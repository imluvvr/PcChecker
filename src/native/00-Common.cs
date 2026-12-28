// Shared data model and path handling. Every other native file and collector builds on these types.
// Rules for all files in src/native: C# 5 only, .NET Framework 4.7.2 API surface, and `using`
// directives INSIDE the namespace block, because the launcher concatenates the files before compiling.
namespace PcCheck
{
    using System;
    using System.Collections.Concurrent;
    using System.Collections.Generic;
    using System.IO;
    using System.Runtime.InteropServices;
    using System.Text;
    using System.Threading;

    /// <summary>Confirmed is reachable only through a rule marked definitive, never by adding up weak signals.</summary>
    public enum Tier { Clean = 0, Low = 1, Medium = 2, High = 3, Confirmed = 4 }

    /// <summary>What a timestamp proves. Only Executed counts as proof that something ran.</summary>
    public enum TimeKind { None = 0, Executed = 1, Present = 2, Modified = 3, Downloaded = 4, Installed = 5, Deleted = 6, Detected = 7, Connected = 8 }

    public enum SigState { NotChecked = 0, Valid = 1, Catalog = 2, Unsigned = 3, Invalid = 4, Untrusted = 5, Error = 6 }

    public sealed class Finding
    {
        public string RuleId;
        public string Detail;
        public Finding() { }
        public Finding(string ruleId, string detail) { RuleId = ruleId; Detail = detail; }
    }

    /// <summary>One artifact that refers to an executable (prefetch entry, registry value, event, journal record...).</summary>
    public sealed class Evidence
    {
        public string Source;      // Prefetch, BAM, UserAssist, ShimCache, Amcache, MuiCache, FeatureUsage, RunMRU, PCA, Event4688, Defender, USN, Download...
        public string Location;    // registry key, .pf file, log name...
        public string RawValue;    // exactly as stored
        public string Decoded;     // after ROT13 / GUID expansion, when different from RawValue
        public string Path;        // normalized full path; null when only a file name is known
        public string FileName;    // always set
        public DateTime? TimeUtc;
        public TimeKind Kind;
        public int? RunCount;
        public string User;
        public string Detail;
        public List<DateTime> AllTimesUtc = new List<DateTime>();  // prefetch keeps up to eight
        public List<Finding> Findings = new List<Finding>();
    }

    public sealed class FileRecord
    {
        public string Path;        // normalized
        public string Name;
        public string Ext;         // lower case, with dot
        public bool Exists;
        public long Size;
        public DateTime? CreatedUtc;
        public DateTime? ModifiedUtc;
        public SigState Signature;
        public string Publisher;   // signer common name
        public string Sha256;      // lower-case hex, null when not hashed
        public string Company;
        public string Product;
        public string Description;
        public string OriginalName;
        public string FileVersion;
        public string Zone;        // Zone.Identifier HostUrl or ReferrerUrl
        public bool Hidden;
        public List<Finding> Findings = new List<Finding>();
        public List<Evidence> Evidence = new List<Evidence>();
        public DateTime? LastRunUtc;
        public string LastRunSource;
        public int RunCount;
        public int Score;
        public Tier Tier;
    }

    public sealed class DeviceRecord
    {
        public string Name;
        public string InstanceId;
        public string Bus;         // PCI, USB, DISPLAY...
        public string Class;
        public string Vendor;
        public string Status;
        public bool Present;
        public string Driver;
        public DateTime? LastSeenUtc;
        public List<KeyValuePair<string, string>> Props = new List<KeyValuePair<string, string>>();
        public List<Finding> Findings = new List<Finding>();
        public int Score;
        public Tier Tier;
        public void Set(string key, object value) { if (value != null) Props.Add(new KeyValuePair<string, string>(key, value.ToString())); }
    }

    public sealed class DownloadRecord
    {
        public string Browser;
        public string Profile;
        public string User;
        public string TargetPath;
        public string Url;
        public string Referrer;
        public string TabUrl;
        public DateTime? TimeUtc;
        public long Bytes;
        public string State;
        public List<string> Chain = new List<string>();
        public List<Finding> Findings = new List<Finding>();
        public int Score;
        public Tier Tier;
    }

    /// <summary>A single system setting. State is one of: good, warn, bad, info, unknown.</summary>
    public sealed class SystemFact
    {
        public string Group;       // Security, Firmware, Virtualization, Hardware, OS, Tamper
        public string Name;
        public string Value;
        public string State;
        public string Detail;      // how it was determined, or why it could not be
        public List<Finding> Findings = new List<Finding>();
        public int Score;          // set by the engine
        public Tier Tier;
        public SystemFact() { }
        public SystemFact(string group, string name, string value, string state, string detail)
        { Group = group; Name = name; Value = value; State = state; Detail = detail; }
    }

    /// <summary>Generic table for anything without its own type (ports, adapters, game accounts, services).</summary>
    public sealed class DataTableResult
    {
        public string Id;
        public string Tab;         // system, hardware, activity
        public string Title;
        public string Note;
        public List<string> Columns = new List<string>();
        public List<string[]> Rows = new List<string[]>();
    }

    /// <summary>What a collector returns. A failed or partial source must say so in Errors; silence means "looked and found nothing".</summary>
    public sealed class CollectorResult
    {
        public string Name;
        public string Status = "ok";   // ok, partial, failed, skipped
        public long ElapsedMs;
        public bool CutShort;          // stopped at its time limit, so part of its source was never read
        public List<string> Errors = new List<string>();
        public List<FileRecord> Files = new List<FileRecord>();
        public List<Evidence> Evidence = new List<Evidence>();
        public List<DeviceRecord> Devices = new List<DeviceRecord>();
        public List<DownloadRecord> Downloads = new List<DownloadRecord>();
        public List<SystemFact> Facts = new List<SystemFact>();
        public List<DataTableResult> Tables = new List<DataTableResult>();
        public CollectorResult() { }
        public CollectorResult(string name) { Name = name; }
        public void Fail(string what, Exception ex) { Fail(what + ": " + (ex == null ? "unknown error" : ex.Message)); }
        public void Fail(string message) { lock (Errors) { Errors.Add(message); if (Status == "ok") Status = "partial"; } }
    }

    public sealed class Progress
    {
        public string Text;
        public long Done;
        public long Total;   // 0 when unknown
    }

    public sealed class UserProfile
    {
        public string Sid;
        public string Name;
        public string Path;
        public bool HiveLoaded;
    }

    public sealed class ScanContext
    {
        public bool IsAdmin;
        public string Game = "None";
        public string WorkDir;
        public DateTime StartedUtc = DateTime.UtcNow;
        public DateTime BootUtc = DateTime.UtcNow;
        public bool ScanFiles = true;
        public bool ScanBrowsers = true;
        public bool DeepSignatures;    // also verify signatures inside WinSxS and other servicing stores
        public int Threads = Math.Max(2, Environment.ProcessorCount);
        public CancellationToken Token = CancellationToken.None;
        public List<UserProfile> Users = new List<UserProfile>();
        public Dictionary<string, string> Rules = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase); // file name -> JSON text
        public ConcurrentDictionary<string, Progress> Progress = new ConcurrentDictionary<string, Progress>();
        public PathTools Paths = new PathTools();
        public void Report(string collector, string text, long done, long total)
        { Progress[collector] = new Progress { Text = text, Done = done, Total = total }; }
    }

    /// <summary>Turns the many ways Windows artifacts spell a path into one drive-letter form.</summary>
    public sealed class PathTools
    {
        private readonly List<KeyValuePair<string, string>> _devices = new List<KeyValuePair<string, string>>();
        private readonly Dictionary<string, string> _bySerial = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _byGuid = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, string> _known = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        public string SystemDrive = "C:";
        public string WindowsDir = "C:\\Windows";

        public void AddDevice(string device, string drive) { _devices.Add(new KeyValuePair<string, string>(device.TrimEnd('\\'), drive.TrimEnd('\\'))); }
        /// <summary>Drives that share a volume serial number, as a cloned disk does. Prefetch paths are ambiguous for them.</summary>
        public readonly List<string> SharedSerials = new List<string>();

        public void AddSerial(uint serial, string drive)
        {
            string key = serial.ToString("X8"), d = drive.TrimEnd('\\'), old;
            if (_bySerial.TryGetValue(key, out old) && !string.Equals(old, d, StringComparison.OrdinalIgnoreCase))
            {
                SharedSerials.Add((old ?? "another drive") + " and " + d);
                // Prefetch is written by the running Windows, so its own drive wins. Between two others there is no telling.
                if (string.Equals(old, SystemDrive, StringComparison.OrdinalIgnoreCase)) return;
                if (!string.Equals(d, SystemDrive, StringComparison.OrdinalIgnoreCase)) d = null;
            }
            _bySerial[key] = d;
        }
        public void AddVolumeGuid(string guid, string drive) { _byGuid[guid.Trim('{', '}')] = drive.TrimEnd('\\'); }
        public void AddKnownFolder(string guid, string path) { _known[guid.Trim('{', '}')] = path.TrimEnd('\\'); }

        /// <summary>Loads the volume maps of the running machine. Safe to skip in tests.</summary>
        public void LoadFromSystem()
        {
            string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (!string.IsNullOrEmpty(win)) { WindowsDir = win; SystemDrive = win.Substring(0, 2); }
            uint oldMode;
            bool quiet = SetThreadErrorMode(1, out oldMode);     // SEM_FAILCRITICALERRORS: no "insert a disk" box for an empty drive
            try { foreach (string root in Environment.GetLogicalDrives()) LoadDrive(root); }
            finally { if (quiet) SetThreadErrorMode(oldMode, out oldMode); }
        }

        private void LoadDrive(string root)
        {
            string drive = root.TrimEnd('\\');
            StringBuilder sb = new StringBuilder(1024);
            if (QueryDosDevice(drive, sb, sb.Capacity) != 0) AddDevice(sb.ToString(), drive);
            uint type = GetDriveType(root);
            if (type != 2 && type != 3 && type != 6) return;     // removable, fixed, RAM; a network drive could block for a minute
            uint serial, max, flags;
            if (GetVolumeInformation(root, null, 0, out serial, out max, out flags, null, 0)) AddSerial(serial, drive);
            StringBuilder vol = new StringBuilder(64);
            if (GetVolumeNameForVolumeMountPoint(root, vol, vol.Capacity))
            {
                string v = vol.ToString(); int a = v.IndexOf('{'), b = v.IndexOf('}');
                if (a >= 0 && b > a) AddVolumeGuid(v.Substring(a + 1, b - a - 1), drive);
            }
        }

        public string DriveForSerial(string hex8) { string d; return hex8 != null && _bySerial.TryGetValue(hex8, out d) ? d : null; }

        /// <summary>Returns a drive-letter path, or null when the text is not a resolvable full path.</summary>
        public string Normalize(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return null;
            string p = raw.Trim().Trim('\0', '"').Replace('/', '\\');
            if (p.StartsWith("\\\\?\\", StringComparison.Ordinal) || p.StartsWith("\\??\\", StringComparison.Ordinal) || p.StartsWith("\\\\.\\", StringComparison.Ordinal)) p = p.Substring(4);
            if (p.StartsWith("UNC\\", StringComparison.OrdinalIgnoreCase)) p = "\\\\" + p.Substring(4);
            if (p.StartsWith("SYSVOL\\", StringComparison.OrdinalIgnoreCase)) p = SystemDrive + p.Substring(6);
            else if (p.StartsWith("\\SystemRoot\\", StringComparison.OrdinalIgnoreCase)) p = WindowsDir + p.Substring(11);
            else if (p.StartsWith("System32\\", StringComparison.OrdinalIgnoreCase)) p = WindowsDir + "\\" + p;

            if (p.StartsWith("{", StringComparison.Ordinal))               // UserAssist: {KnownFolderGuid}\rest
            {
                int e = p.IndexOf('}');
                if (e < 0) return null;
                string folder = KnownFolder(p.Substring(1, e - 1));
                if (folder == null) return null;
                p = folder + p.Substring(e + 1);
            }
            else if (p.StartsWith("Volume{", StringComparison.OrdinalIgnoreCase) || p.StartsWith("\\VOLUME{", StringComparison.OrdinalIgnoreCase))
            {
                int a = p.IndexOf('{'), e = p.IndexOf('}');
                if (e < 0) return null;
                string id = p.Substring(a + 1, e - a - 1), drive;
                if (!_byGuid.TryGetValue(id, out drive))                   // prefetch: VOLUME{creationtime-serial}
                {
                    int dash = id.LastIndexOf('-');
                    drive = dash > 0 ? DriveForSerial(id.Substring(dash + 1).PadLeft(8, '0')) : null;
                }
                if (drive == null) return null;
                p = drive + p.Substring(e + 1);
            }
            else if (p.StartsWith("\\Device\\", StringComparison.OrdinalIgnoreCase))
            {
                string hit = null;
                foreach (KeyValuePair<string, string> d in _devices)
                    if (p.Length > d.Key.Length && p[d.Key.Length] == '\\' && p.StartsWith(d.Key, StringComparison.OrdinalIgnoreCase)) { hit = d.Value + p.Substring(d.Key.Length); break; }
                if (hit == null) return null;
                p = hit;
            }
            if (p.IndexOf('%') >= 0) p = Environment.ExpandEnvironmentVariables(p);
            bool unc = p.StartsWith("\\\\", StringComparison.Ordinal);
            if (!unc && !(p.Length > 3 && p[1] == ':' && p[2] == '\\' && char.IsLetter(p[0]))) return null;
            string prefix = unc ? "\\\\" : "";
            p = prefix + Collapse(p.Substring(prefix.Length));
            return unc ? p : char.ToUpperInvariant(p[0]) + p.Substring(1);
        }

        private static string Collapse(string p)
        {
            if (p.IndexOf("\\.", StringComparison.Ordinal) < 0 && p.IndexOf("\\\\", StringComparison.Ordinal) < 0) return p;
            List<string> parts = new List<string>();
            foreach (string s in p.Split('\\'))
            {
                if (s.Length == 0 || s == ".") continue;
                if (s == "..") { if (parts.Count > 1) parts.RemoveAt(parts.Count - 1); continue; }
                parts.Add(s);
            }
            return string.Join("\\", parts.ToArray());
        }

        public static string FileNameOf(string path)
        {
            if (string.IsNullOrEmpty(path)) return "";
            int i = path.LastIndexOfAny(new[] { '\\', '/' });
            return i < 0 ? path : path.Substring(i + 1);
        }

        private string KnownFolder(string guid)
        {
            string cached;
            if (_known.TryGetValue(guid, out cached)) return cached;
            Guid g; string result = null;
            if (Guid.TryParse(guid, out g))
            {
                IntPtr ptr = IntPtr.Zero;
                try { if (SHGetKnownFolderPath(ref g, 0x4000, IntPtr.Zero, out ptr) == 0) result = Marshal.PtrToStringUni(ptr); }
                catch (DllNotFoundException) { }
                finally { if (ptr != IntPtr.Zero) Marshal.FreeCoTaskMem(ptr); }
            }
            if (result != null) _known[guid] = result;
            return result;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetThreadErrorMode(uint mode, out uint old);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        private static extern uint GetDriveType(string root);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint QueryDosDevice(string name, StringBuilder target, int max);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetVolumeInformation(string root, StringBuilder name, int nameLen, out uint serial, out uint maxLen, out uint flags, StringBuilder fs, int fsLen);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetVolumeNameForVolumeMountPoint(string mount, StringBuilder name, int len);
        [DllImport("shell32.dll")]
        private static extern int SHGetKnownFolderPath(ref Guid id, uint flags, IntPtr token, out IntPtr path);
    }
}
