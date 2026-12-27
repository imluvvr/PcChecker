// Devices: PCI, USB, input and displays, present and past, with the checks for DMA boards.
// Reading Windows happens in DeviceReader; every rule works on plain RawDevice, IfRow and byte[] data.
namespace PcCheck
{
    using System;
    using System.Collections.Generic;
    using System.Diagnostics;
    using System.Globalization;
    using System.IO;
    using System.Runtime.InteropServices;
    using System.Text;
    using System.Text.RegularExpressions;
    using Microsoft.Win32;
    using Microsoft.Win32.SafeHandles;

    /// <summary>pci.json: names and check tables.</summary>
    public sealed class PciData
    {
        public string Date = "";
        private readonly Dictionary<string, object> _root;
        private readonly string _vendors, _pnp;
        private readonly Dictionary<string, object> _devices;
        private readonly HashSet<string> _own, _bus;
        private readonly Dictionary<string, HashSet<string>> _oui = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _expected = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, HashSet<string>> _fromMac = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        private readonly List<Kind> _kinds = new List<Kind>();
        public readonly Regex FpgaGeneric;
        public readonly string[] Brands;

        private sealed class Kind { public Regex Match; public string[] Base; public string Not; public string What; }

        public PciData(string json)
        {
            _root = (Dictionary<string, object>)HwJson.Parse(json);
            Date = Text("date"); _vendors = Text("vendors"); _pnp = Text("pnp"); _devices = Map("devices");
            _own = Words(Text("ownSilicon")); _bus = Words(Text("busDriverVendors"));
            foreach (KeyValuePair<string, object> e in Map("chipOuis")) _oui[e.Key] = Words((string)e.Value);
            foreach (KeyValuePair<string, object> e in Map("serialFromMac")) _fromMac[e.Key] = Words((string)e.Value);
            foreach (KeyValuePair<string, object> c in Map("expectedClass"))
                foreach (KeyValuePair<string, object> v in (Dictionary<string, object>)c.Value)
                    foreach (string d in ((string)v.Value).Split(' ')) _expected[v.Key + ":" + d] = c.Key;
            foreach (object o in (List<object>)_root["kinds"])
            {
                Dictionary<string, object> k = (Dictionary<string, object>)o; object b, n;
                _kinds.Add(new Kind { Match = new Regex((string)k["match"], RegexOptions.IgnoreCase | RegexOptions.CultureInvariant), What = (string)k["what"],
                    Base = k.TryGetValue("base", out b) ? ((string)b).Split(' ') : null, Not = k.TryGetValue("not", out n) ? (string)n : null });
            }
            FpgaGeneric = new Regex(Text("fpgaGeneric"), RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
            Brands = Text("brands").Split(' ');
        }

        private string Text(string k) { object o; return _root.TryGetValue(k, out o) && o is string ? (string)o : ""; }
        private Dictionary<string, object> Map(string k) { object o; return _root.TryGetValue(k, out o) && o is Dictionary<string, object> ? (Dictionary<string, object>)o : new Dictionary<string, object>(); }
        private static HashSet<string> Words(string s) { return new HashSet<string>(s.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries), StringComparer.OrdinalIgnoreCase); }
        private static string Find(string packed, string code)
        {
            if (packed == null || string.IsNullOrEmpty(code)) return null;
            int i = packed.IndexOf("|" + code + " ", StringComparison.OrdinalIgnoreCase);
            if (i < 0) return null;
            int s = i + code.Length + 2, e = packed.IndexOf('|', s);
            return e < 0 ? packed.Substring(s) : packed.Substring(s, e - s);
        }
        public string Lookup(string map, string key) { object o; return key != null && Map(map).TryGetValue(key, out o) ? (string)o : null; }

        public string Vendor(string id) { return Find(_vendors, id); }
        public string Device(string v, string d) { object o; return v != null && _devices.TryGetValue(v, out o) ? Find((string)o, d) : null; }
        public string Pnp(string code) { return Find(_pnp, code); }
        public bool OwnSilicon(string v) { return v != null && _own.Contains(v); }
        public bool BusDriver(string v) { return v != null && _bus.Contains(v); }
        public string ExpectedClass(string v, string d) { string c; return _expected.TryGetValue(v + ":" + d, out c) ? c : null; }
        public bool SerialFromMac(string v, string d) { HashSet<string> s; return _fromMac.TryGetValue(v, out s) && s.Contains(d); }
        /// <summary>The chip maker that owns this address prefix, or null. Board makers use their own, which says nothing.</summary>
        public string ChipOuiOwner(string oui) { foreach (KeyValuePair<string, HashSet<string>> e in _oui) if (e.Value.Contains(oui)) return e.Key; return null; }
        public bool KnowsChipOui(string v) { return _oui.ContainsKey(v); }

        /// <summary>What the device's name says it is, when that contradicts the PCI base class; otherwise null.</summary>
        public string NameContradicts(string name, string baseClass)
        {
            foreach (Kind k in _kinds)
            {
                if (!k.Match.IsMatch(name)) continue;
                bool ok = k.Base != null ? Array.IndexOf(k.Base, baseClass) >= 0 : k.Not != baseClass;
                return ok ? null : k.What;
            }
            return null;
        }
        public bool DriverClassFits(string windowsClass, string baseClass)
        { string l = Lookup("driverClasses", windowsClass); return l == null || Array.IndexOf(l.Split(' '), baseClass) >= 0; }

        public int[] Link(string v, string d)
        {
            object o; if (!Map("links").TryGetValue(v + ":" + d, out o)) return null;
            List<object> l = (List<object>)o; return new[] { (int)(double)l[0], (int)(double)l[1] };
        }
        /// <summary>1 when the subsystem is the published default as well, 2 when only vendor and device match, 0 for no match.</summary>
        public int DefaultFirmware(string v, string d, string sub, out string name)
        {
            name = null; int best = 0; object o;
            if (!_root.TryGetValue("defaults", out o)) return 0;
            foreach (object e in (List<object>)o)
            {
                Dictionary<string, object> f = (Dictionary<string, object>)e;
                if (!Same(f["vendor"], v) || !Same(f["device"], d)) continue;
                name = (string)f["name"];
                if (Same(f["subsystem"], sub)) return 1;
                best = 2;
            }
            return best;
        }
        private static bool Same(object a, string b) { return string.Equals((string)a, b, StringComparison.OrdinalIgnoreCase); }
    }

    /// <summary>One device node with the properties that were read, keyed by short names.</summary>
    public sealed class RawDevice
    {
        public string InstanceId;
        public bool Present;
        public int? Problem;                 // CM_PROB_ code, 0 for none
        public Dictionary<string, object> P = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
        public Guid? NetGuid;                // NetCfgInstanceId of the driver key
        public string NetAddressOverride;    // NetworkAddress of the driver key
        public string DriverFile;
        public byte[] Edid;
        public bool EdidOverride;

        public string Str(string k) { object o; return P.TryGetValue(k, out o) ? o as string : null; }
        public uint? Num(string k) { object o; return P.TryGetValue(k, out o) && o is uint ? (uint?)(uint)o : null; }
        public bool? Flag(string k) { object o; return P.TryGetValue(k, out o) && o is bool ? (bool?)(bool)o : null; }
        public DateTime? Date(string k) { object o; return P.TryGetValue(k, out o) && o is DateTime ? (DateTime?)(DateTime)o : null; }
        public string[] List(string k) { object o; return P.TryGetValue(k, out o) && o is string[] ? (string[])o : new string[0]; }
    }

    /// <summary>The IDs inside a PCI instance ID.</summary>
    public sealed class PciId
    {
        public string Vendor, Device, Subsystem, Revision;   // lower-case hex
        public string Serial;                                // 16 upper-case hex digits, high dword first
        public string Function;                              // the two digits Windows adds after the serial number
        private static readonly Regex Ids = new Regex(@"^PCI[P]?\\VEN_([0-9A-F]{4})&DEV_([0-9A-F]{4})(?:&SUBSYS_([0-9A-F]{8}))?(?:&REV_([0-9A-F]{2}))?\\(.*)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        public static PciId Parse(string instanceId)
        {
            Match m = Ids.Match(instanceId ?? "");
            if (!m.Success) return null;
            PciId p = new PciId { Vendor = Low(m.Groups[1]), Device = Low(m.Groups[2]), Subsystem = Low(m.Groups[3]), Revision = Low(m.Groups[4]) };
            // Without a serial number the last part looks like 4&1a2b3c4d&0&00E0. With one it is 16 digits of serial and 2 more.
            string last = m.Groups[5].Value;
            if (last.Length == 18 && Regex.IsMatch(last, "^[0-9A-Fa-f]{18}$"))
            {
                string s = last.Substring(0, 16).ToUpperInvariant();
                if (s != "0000000000000000" && s != "FFFFFFFFFFFFFFFF") { p.Serial = s; p.Function = last.Substring(16).ToUpperInvariant(); }
            }
            return p;
        }
        private static string Low(Group g) { return g.Success ? g.Value.ToLowerInvariant() : null; }
        public string SerialText { get { return Serial == null ? null : Regex.Replace(Serial, "(..)(?!$)", "$1-"); } }
    }

    /// <summary>The fields used from MIB_IF_ROW2.</summary>
    public sealed class IfRow
    {
        public const int Size = 1352;
        public Guid Guid;
        public string Alias, Description;
        public byte[] Mac, Permanent;
        public uint Type, Oper, Admin, Media;
        public bool Hardware, Filter;
        public ulong Speed, InBytes, OutBytes;

        /// <summary>MIB_IF_TABLE2: a count, then rows from offset 8 because of 8-byte alignment.</summary>
        public static List<IfRow> ParseTable(byte[] b, int count)
        {
            List<IfRow> l = new List<IfRow>();
            for (int i = 0; i < count; i++)
            {
                long at = 8 + (long)Size * i;
                if (at + Size > b.Length) break;
                l.Add(Parse(b, (int)at));
            }
            return l;
        }
        private static IfRow Parse(byte[] b, int o)
        {
            byte[] g = new byte[16]; Buffer.BlockCopy(b, o + 12, g, 0, 16);
            int len = (int)Math.Min(32, BitConverter.ToUInt32(b, o + 1056));
            IfRow r = new IfRow { Guid = new Guid(g), Alias = Wide(b, o + 28, 514), Description = Wide(b, o + 542, 514), Mac = new byte[len], Permanent = new byte[len],
                Type = BitConverter.ToUInt32(b, o + 1128), Oper = BitConverter.ToUInt32(b, o + 1156), Admin = BitConverter.ToUInt32(b, o + 1160), Media = BitConverter.ToUInt32(b, o + 1164),
                Hardware = (b[o + 1152] & 1) != 0, Filter = (b[o + 1152] & 2) != 0,
                Speed = BitConverter.ToUInt64(b, o + 1192), InBytes = BitConverter.ToUInt64(b, o + 1208), OutBytes = BitConverter.ToUInt64(b, o + 1280) };
            Buffer.BlockCopy(b, o + 1060, r.Mac, 0, len); Buffer.BlockCopy(b, o + 1092, r.Permanent, 0, len);
            return r;
        }
        private static string Wide(byte[] b, int o, int bytes)
        {
            string s = Encoding.Unicode.GetString(b, o, bytes); int z = s.IndexOf('\0');
            return z < 0 ? s : s.Substring(0, z);
        }
        public bool Connected { get { return Oper == 1 && Media == 1; } }        // IfOperStatusUp, MediaConnectStateConnected
        public static string MacText(byte[] m) { return m == null || m.Length == 0 ? "none" : BitConverter.ToString(m); }
        public static bool Empty(byte[] m) { if (m != null) foreach (byte x in m) if (x != 0) return false; return true; }
    }

    public sealed class EdidInfo
    {
        public bool HeaderOk, ChecksumOk, Complete;
        public string Maker, Name, SerialText;
        public int Product, Week, Year, Version, Revision, Extensions, Width, Height;
        public uint SerialNumber;
        public string HardwareId { get { return Maker + Product.ToString("X4"); } }
        public bool HasSerial { get { return !string.IsNullOrEmpty(SerialText) || SerialNumber != 0 && SerialNumber != 0x01010101 && SerialNumber != 0xFFFFFFFF; } }

        /// <summary>VESA E-EDID layout. Returns null when there is not even one full block.</summary>
        public static EdidInfo Parse(byte[] b)
        {
            if (b == null || b.Length < 128) return null;
            EdidInfo e = new EdidInfo { HeaderOk = b[0] == 0 && b[7] == 0, ChecksumOk = true };
            for (int i = 1; i < 7; i++) if (b[i] != 0xFF) e.HeaderOk = false;
            int id = b[8] << 8 | b[9];
            e.Maker = new string(new[] { Letter(id >> 10), Letter(id >> 5), Letter(id) });
            e.Product = b[10] | b[11] << 8;
            e.SerialNumber = BitConverter.ToUInt32(b, 12);
            e.Week = b[16]; e.Year = 1990 + b[17]; e.Version = b[18]; e.Revision = b[19]; e.Extensions = b[126];
            e.Complete = b.Length >= 128 * (1 + e.Extensions);
            for (int blk = 0; blk <= e.Extensions && (blk + 1) * 128 <= b.Length; blk++)
            {
                byte sum = 0; for (int i = 0; i < 128; i++) sum += b[blk * 128 + i];
                if (sum != 0) e.ChecksumOk = false;
            }
            for (int d = 54; d <= 108; d += 18)
            {
                if (b[d] != 0 || b[d + 1] != 0)
                {
                    if (e.Width == 0) { e.Width = b[d + 2] | (b[d + 4] & 0xF0) << 4; e.Height = b[d + 5] | (b[d + 7] & 0xF0) << 4; }
                    continue;
                }
                if (b[d + 3] == 0xFC) e.Name = Text(b, d + 5);
                else if (b[d + 3] == 0xFF) e.SerialText = Text(b, d + 5);
            }
            return e;
        }
        private static char Letter(int v) { v &= 31; return v >= 1 && v <= 26 ? (char)('A' + v - 1) : '?'; }
        private static string Text(byte[] b, int o)
        {
            StringBuilder s = new StringBuilder();
            for (int i = 0; i < 13 && b[o + i] != 0x0A && b[o + i] != 0; i++) s.Append(b[o + i] >= 32 && b[o + i] < 127 ? (char)b[o + i] : '?');
            return s.ToString().Trim();
        }
    }

    /// <summary>Turns raw data into records with findings. Nothing here calls Windows.</summary>
    public static class DeviceRules
    {
        private static readonly string[] DeviceTypes = { "PCI", "PCI-X", "PCIe endpoint", "PCIe legacy endpoint", "PCIe integrated endpoint", "PCIe treated as PCI",
            "PCI bridge", "PCI-X bridge", "PCIe root port", "PCIe switch upstream port", "PCIe switch downstream port", "PCIe to PCI-X bridge", "PCI-X to PCIe bridge", "PCIe bridge treated as PCI", "PCIe event collector" };
        private static readonly string[] Speeds = { null, "2.5 GT/s", "5 GT/s", "8 GT/s", "16 GT/s", "32 GT/s", "64 GT/s" };
        private static readonly TimeSpan IdleLimit = TimeSpan.FromMinutes(60);

        public static List<DeviceRecord> Evaluate(IList<RawDevice> raw, IList<IfRow> ifs, PciData data, DateTime bootUtc, DateTime nowUtc, bool vm)
        {
            List<DeviceRecord> l = new List<DeviceRecord>();
            Dictionary<string, List<KeyValuePair<PciId, DeviceRecord>>> serials = new Dictionary<string, List<KeyValuePair<PciId, DeviceRecord>>>();
            Dictionary<string, DeviceRecord> monitors = new Dictionary<string, DeviceRecord>();
            foreach (RawDevice d in raw)
            {
                DeviceRecord r = Base(d);
                l.Add(r);
                PciId id = PciId.Parse(d.InstanceId);
                if (id != null)
                {
                    Pci(r, d, id, ifs, data, bootUtc, nowUtc, vm);
                    if (id.Serial != null && data.Lookup("constantSerials", id.Serial) == null)
                    {
                        List<KeyValuePair<PciId, DeviceRecord>> s;
                        if (!serials.TryGetValue(id.Serial, out s)) serials[id.Serial] = s = new List<KeyValuePair<PciId, DeviceRecord>>();
                        s.Add(new KeyValuePair<PciId, DeviceRecord>(id, r));
                    }
                }
                else if (r.Bus == "DISPLAY") Display(r, d, data, nowUtc, monitors);
                else Usb(r, d, data);
                Times(r, d);
            }
            // A serial number belongs to one device. Under two vendor IDs, one of the identities was made up.
            foreach (KeyValuePair<string, List<KeyValuePair<PciId, DeviceRecord>>> s in serials)
                foreach (KeyValuePair<PciId, DeviceRecord> a in s.Value)
                    foreach (KeyValuePair<PciId, DeviceRecord> b in s.Value)
                        if (a.Key.Vendor != b.Key.Vendor)
                        {
                            Add(a.Value, "DEV_SERIAL_REUSED", "Serial number " + a.Key.SerialText + " also belongs to " + b.Value.Name + " (" + b.Key.Vendor.ToUpperInvariant() + ":" + b.Key.Device.ToUpperInvariant() + (b.Value.Present ? ", connected)" : ", connected in the past)"));
                            break;
                        }
            return l;
        }

        private static void Add(DeviceRecord r, string rule, string detail) { r.Findings.Add(new Finding(rule, detail)); }
        private static string Hex(uint? v, int digits) { return v == null ? null : v.Value.ToString("x" + digits, CultureInfo.InvariantCulture); }
        private static string Time(DateTime? d) { return d == null ? null : d.Value.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + " UTC"; }
        private static string At(string[] names, uint? v) { return v == null ? null : v.Value < names.Length && names[v.Value] != null ? names[v.Value] : "value " + v.Value; }

        private static DeviceRecord Base(RawDevice d)
        {
            int slash = d.InstanceId.IndexOf('\\');
            DeviceRecord r = new DeviceRecord { InstanceId = d.InstanceId, Present = d.Present, Bus = slash > 0 ? d.InstanceId.Substring(0, slash).ToUpperInvariant() : "", Class = d.Str("Class") ?? "" };
            r.Name = d.Str("FriendlyName") ?? d.Str("DeviceDesc") ?? d.Str("BusDesc") ?? d.InstanceId;
            r.Vendor = d.Str("Manufacturer");
            r.Status = !d.Present ? "Not connected" : d.Problem == null ? "Unknown" : d.Problem == 0 ? "Working" : ProblemText(d.Problem.Value);
            r.Driver = SystemSecurity.Join(", ", d.Str("Service"), d.Str("DriverProvider"), d.Str("DriverVersion"));
            r.LastSeenUtc = d.Present ? null : d.Date("LastRemoval") ?? d.Date("LastArrival");
            return r;
        }
        private static void Times(DeviceRecord r, RawDevice d)
        {
            r.Set("Reported name", d.Str("BusDesc"));
            r.Set("Driver file", d.DriverFile); r.Set("Driver INF", d.Str("DriverInf")); r.Set("Driver date", d.Date("DriverDate") == null ? null : d.Date("DriverDate").Value.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture));
            r.Set("Location", d.Str("Location")); string[] lp = d.List("LocationPaths"); if (lp.Length > 0) r.Set("Location path", lp[0]);
            r.Set("Connected through", d.Str("Parent"));
            r.Set("First installed", Time(d.Date("FirstInstall"))); r.Set("Installed", Time(d.Date("Install")));
            r.Set("Last connected", Time(d.Date("LastArrival"))); r.Set("Last removed", Time(d.Date("LastRemoval")));
        }

        public static string ProblemText(int p)
        {
            switch (p)
            {
                case 10: return "Cannot start (code 10)";
                case 22: return "Disabled (code 22)";
                case 28: return "No driver installed (code 28)";
                case 43: return "Stopped after reporting a problem (code 43)";
                case 45: return "Not connected (code 45)";
                case 52: return "Driver signature not accepted (code 52)";
                default: return "Problem code " + p;
            }
        }

        public static string ClassCode(RawDevice d)
        {
            uint? b = d.Num("BaseClass"), s = d.Num("SubClass"), p = d.Num("ProgIf");
            if (b != null && s != null) return Hex(b, 2) + Hex(s, 2) + (p == null ? "" : Hex(p, 2));
            string best = null;
            foreach (string k in new[] { "HardwareIds", "CompatibleIds" })
                foreach (string h in d.List(k))
                {
                    Match m = Regex.Match(h, "&CC_([0-9A-F]{4,6})", RegexOptions.IgnoreCase);
                    if (m.Success && (best == null || m.Groups[1].Length > best.Length)) best = m.Groups[1].Value.ToLowerInvariant();
                }
            return best;
        }

        private static void Pci(DeviceRecord r, RawDevice d, PciId id, IList<IfRow> ifs, PciData data, DateTime bootUtc, DateTime nowUtc, bool vm)
        {
            string vendor = data.Vendor(id.Vendor), name = data.Device(id.Vendor, id.Device), cc = ClassCode(d), cls = cc == null ? null : cc.Substring(0, 2);
            r.Vendor = vendor ?? r.Vendor;
            string svc = d.Str("Service");
            bool passedThrough = d.InstanceId.StartsWith("PCIP\\", StringComparison.OrdinalIgnoreCase) || string.Equals(svc, "pciip", StringComparison.OrdinalIgnoreCase);
            r.Set("PCI ID", (id.Vendor + ":" + id.Device).ToUpperInvariant()); r.Set("Name in PCI ID list", name);
            r.Set("Subsystem", id.Subsystem == null ? null : id.Subsystem.Substring(4).ToUpperInvariant() + ":" + id.Subsystem.Substring(0, 4).ToUpperInvariant() + (data.Vendor(id.Subsystem.Substring(4)) == null ? "" : " (" + data.Vendor(id.Subsystem.Substring(4)) + ")"));
            r.Set("Revision", id.Revision); r.Set("Class code", cc); r.Set("Serial number", id.SerialText);
            PciProps(r, d);

            // --- identity
            string fw; int def = data.DefaultFirmware(id.Vendor, id.Device, id.Subsystem, out fw);
            string fpga = data.Lookup("fpgaVendors", id.Vendor);
            if (def == 1) Add(r, "DEV_PCILEECH_DEFAULT", "Vendor, device and subsystem are the published defaults of " + fw);
            else if (def == 2) Add(r, "DEV_PCILEECH_ID", "Vendor and device are the published defaults of " + fw + ", the subsystem is not");
            else if (fpga != null)
            {
                if (name != null && !data.FpgaGeneric.IsMatch(name)) Add(r, "DEV_FPGA_PRODUCT", name + ", listed under " + fpga);
                else Add(r, "DEV_FPGA_VENDOR", "Vendor ID of " + fpga + ", device " + id.Device.ToUpperInvariant() + (name == null ? "" : " (" + name + ")"));
            }
            if (vendor == null && fpga == null) Add(r, "DEV_VENDOR_UNKNOWN", "Vendor ID " + id.Vendor.ToUpperInvariant() + " is not in the list of " + data.Date);
            Serial(r, id, data, fpga);

            // --- class code
            if (cc != null)
            {
                string want = data.ExpectedClass(id.Vendor, id.Device), says = name != null && data.OwnSilicon(id.Vendor) ? data.NameContradicts(name, cls) : null;
                if (want != null && want != cc.Substring(0, 4)) Add(r, "DEV_CLASS_MISMATCH", (name ?? id.Device.ToUpperInvariant()) + " has class " + want + ", but this device reports " + cc);
                else if (want == null && says != null) Add(r, "DEV_CLASS_MISMATCH", name + " is a " + says + ", but this device reports class " + cc);
                if (d.Present && !passedThrough && !string.IsNullOrEmpty(svc) && r.Class.Length > 0)
                {
                    bool otherDriver = cls == "02" && !Is(r.Class, "Net") && !Is(r.Class, "Bluetooth") && !Is(r.Class, "InfiniBand") && !data.BusDriver(id.Vendor);
                    if (otherDriver || !data.DriverClassFits(r.Class, cls)) Add(r, "DEV_DRIVER_MISMATCH", "Class code " + cc + ", but Windows runs it as " + r.Class + " with " + svc);
                }
            }

            // --- link: only claims above the chip's own limit, since slower and narrower links are normal
            int[] max = data.Link(id.Vendor, id.Device); uint? ls = d.Num("MaxLinkSpeed"), lw = d.Num("MaxLinkWidth");
            if (max != null && (ls > max[0] || lw > max[1]))
                Add(r, "DEV_LINK_IMPOSSIBLE", "Reports up to " + At(Speeds, ls) + " x" + lw + ", but " + (name ?? "this chip") + " is limited to " + Speeds[max[0]] + " x" + max[1]);

            if (cls == "02" && d.Present && !vm && !passedThrough && def != 1) Nic(r, d, id, ifs, data, bootUtc, nowUtc);
            else if (cls != "02" && cls != "06" && d.Present && (d.Problem == 10 || d.Problem == 43)) Add(r, "DEV_PCI_PROBLEM", ProblemText(d.Problem.Value));
        }

        private static bool Is(string a, string b) { return string.Equals(a, b, StringComparison.OrdinalIgnoreCase); }

        private static void Serial(DeviceRecord r, PciId id, PciData data, string fpga)
        {
            if (id.Serial == null) return;
            string exact = data.Lookup("fpgaSerials", id.Serial);
            string brand = data.Lookup("fpgaOuis", id.Serial.Substring(0, 6));
            // Xilinx' example core puts its prefix in the low 24 bits of the serial number instead of the high ones.
            if (brand == null && data.Lookup("fpgaOuis", id.Serial.Substring(10)) == "Xilinx") brand = "Xilinx";
            if (fpga == null && (exact != null || brand != null))
            {
                bool strong = data.OwnSilicon(id.Vendor) && !(id.Vendor == "8086" && brand == "Altera");      // Intel owned Altera
                Add(r, strong ? "DEV_FPGA_SERIAL_CLONE" : "DEV_FPGA_SERIAL", "Serial number " + id.SerialText + ": " + (exact ?? "address prefix of " + brand));
            }
            else if (fpga != null && exact != null) Add(r, "DEV_FPGA_SERIAL", "Serial number " + id.SerialText + ": " + exact);
            string owner = data.Lookup("constantSerials", id.Serial);
            if (owner != null && !Is(owner, id.Vendor)) Add(r, "DEV_SERIAL_FOREIGN", "Serial number " + id.SerialText + " is the fixed one of " + data.Vendor(owner) + " chips");
        }

        /// <summary>
        /// Intel I210 datasheet 9.5.2.2: MAC 00-A0-C9-23-45-67 gives serial 00-A0-C9-FF-FF-23-45-67. Ports of one card share
        /// the serial of the first port and count their addresses up, hence the tolerance. Returns null when consistent.
        /// </summary>
        public static string SerialMacProblem(string serial, byte[] mac)
        {
            if (serial == null || mac == null || mac.Length != 6 || IfRow.Empty(mac)) return null;
            string m = BitConverter.ToString(mac).Replace("-", "");
            if (serial.Substring(6, 4) != "FFFF") return "The serial number does not have the FF-FF in the middle that this chip puts there";
            if (serial.Substring(0, 6) != m.Substring(0, 6)) return "The serial number starts with " + serial.Substring(0, 6) + ", the network address with " + m.Substring(0, 6);
            int a = int.Parse(serial.Substring(10), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture), b = int.Parse(m.Substring(6), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
            return Math.Abs(a - b) > 16 ? "The serial number ends in " + serial.Substring(10) + ", the network address in " + m.Substring(6) : null;
        }

        private static void Nic(DeviceRecord r, RawDevice d, PciId id, IList<IfRow> ifs, PciData data, DateTime bootUtc, DateTime nowUtc)
        {
            if (d.Problem == 22) return;                                                                // disabled by the user
            if (d.Problem == 28 || string.IsNullOrEmpty(d.Str("Service"))) { Add(r, "DEV_NIC_NO_DRIVER", "Network device without a driver" + (d.Problem > 0 ? ", code " + d.Problem : "")); return; }
            if (d.Problem > 0) { Add(r, "DEV_NIC_PROBLEM", ProblemText(d.Problem.Value)); return; }
            if (!Is(r.Class, "Net") || ifs == null) return;

            IfRow i = null;
            if (d.NetGuid != null) foreach (IfRow x in ifs) if (x.Guid == d.NetGuid.Value) { i = x; break; }
            if (i == null) { Add(r, "DEV_NIC_NO_INTERFACE", "A driver is loaded, but Windows has no network interface for it"); return; }

            r.Set("Interface", i.Alias); r.Set("Link", i.Connected ? "Up, " + SpeedText(i.Speed) : "Down");
            r.Set("Network address", IfRow.MacText(i.Mac)); r.Set("Permanent address", IfRow.Empty(i.Permanent) ? "none" : IfRow.MacText(i.Permanent));
            r.Set("Received since start", SystemSecurity.Bytes((long)Math.Min(i.InBytes, long.MaxValue))); r.Set("Sent since start", SystemSecurity.Bytes((long)Math.Min(i.OutBytes, long.MaxValue)));

            DateTime since = bootUtc; DateTime? arr = d.Date("LastArrival");
            if (arr != null && arr.Value > since) since = arr.Value;
            if (i.Connected && nowUtc - since > IdleLimit)
            {
                if (i.InBytes == 0 && i.OutBytes == 0) Add(r, "DEV_NIC_IDLE_LINK", "Link is up, but no byte went in or out in " + SystemSecurity.Span(nowUtc - since));
                else if (i.InBytes == 0) Add(r, "DEV_NIC_NO_RECEIVE", "Link is up, but nothing was received in " + SystemSecurity.Span(nowUtc - since));
            }

            bool ethernet = i.Type == 6;
            if (ethernet || i.Type == 71)
            {
                if (IfRow.Empty(i.Permanent)) { Add(r, "DEV_MAC_MISSING", "The driver reports no permanent address"); return; }
                if (i.Permanent.Length != 6) return;
                string oui = BitConverter.ToString(i.Permanent, 0, 3).Replace("-", ""), brand = data.Lookup("fpgaOuis", oui), chip = data.ChipOuiOwner(oui);
                if (brand != null) Add(r, "DEV_FPGA_MAC", "Permanent address " + IfRow.MacText(i.Permanent) + " has the prefix of " + brand);
                else if ((i.Permanent[0] & 2) != 0) Add(r, "DEV_MAC_LOCAL", "Permanent address " + IfRow.MacText(i.Permanent) + " is locally administered");
                else if (chip != null && !Is(chip, id.Vendor) && data.KnowsChipOui(id.Vendor)) Add(r, "DEV_MAC_OUI", "Permanent address " + IfRow.MacText(i.Permanent) + " has the prefix of " + data.Vendor(chip) + " on a chip of " + data.Vendor(id.Vendor));
                if (ethernet && !IfRow.Empty(i.Mac) && IfRow.MacText(i.Mac) != IfRow.MacText(i.Permanent))
                    Add(r, "DEV_MAC_CHANGED", "Uses " + IfRow.MacText(i.Mac) + " instead of " + IfRow.MacText(i.Permanent) + (d.NetAddressOverride == null ? "" : ", set in the adapter's settings"));
                if (ethernet && id.Serial != null && data.SerialFromMac(id.Vendor, id.Device))
                {
                    string bad = SerialMacProblem(id.Serial, i.Permanent);
                    if (bad != null) Add(r, "DEV_INTEL_SERIAL", bad);
                }
            }
        }

        public static string SpeedText(ulong bps)
        {
            if (bps == 0 || bps == ulong.MaxValue) return "speed unknown";
            return bps >= 1000000000 ? (bps / 1e9).ToString("0.#", CultureInfo.InvariantCulture) + " Gbit/s" : (bps / 1e6).ToString("0.#", CultureInfo.InvariantCulture) + " Mbit/s";
        }

        private static void PciProps(DeviceRecord r, RawDevice d)
        {
            r.Set("Device type", At(DeviceTypes, d.Num("DeviceType")));
            uint? cs = d.Num("CurrentLinkSpeed"), cw = d.Num("CurrentLinkWidth"), ms = d.Num("MaxLinkSpeed"), mw = d.Num("MaxLinkWidth");
            if (cs != null && cw != null) r.Set("Link now", At(Speeds, cs) + " x" + cw);
            if (ms != null && mw != null) r.Set("Link maximum", At(Speeds, ms) + " x" + mw);
            Payload(r, d, "Payload size now", "CurrentPayload"); Payload(r, d, "Payload size maximum", "MaxPayload"); Payload(r, d, "Read request maximum", "MaxReadRequest");
            uint? sv = d.Num("SpecVersion"); r.Set("PCIe capability version", sv == null ? null : sv == 1 ? "1.0" : sv == 2 ? "1.1 or later" : "value " + sv);
            uint? iv = d.Num("InterruptSupport");
            if (iv != null)
            {
                string s = SystemSecurity.Join(", ", (iv & 1) != 0 ? "line" : null, (iv & 2) != 0 ? "MSI" : null, (iv & 4) != 0 ? "MSI-X" : null);
                r.Set("Interrupts", (s ?? "none") + (d.Num("InterruptMessages") == null ? "" : ", up to " + d.Num("InterruptMessages") + " messages"));
            }
            uint? bar = d.Num("BarTypes");
            if (bar != null) r.Set("Memory and I/O ranges", (bar & 255) + " I/O, " + (bar >> 8 & 255) + " memory, " + (bar >> 16 & 255) + " prefetchable 32-bit, " + (bar >> 24 & 255) + " prefetchable 64-bit");
            YesNo(r, d, "Advanced Error Reporting", "Aer"); r.Set("Firmware error handling", d.Num("FirmwareErrors") ?? (object)d.Flag("FirmwareErrors"));
            r.Set("ACS", At(new[] { "present", "not needed", "missing" }, d.Num("Acs"))); r.Set("ACS up the tree", At(new[] { "not supported", "single function", "no peer to peer", "supported" }, d.Num("AcsUp")));
            r.Set("ACS capability register", d.Num("AcsRegister") == null ? null : "0x" + Hex(d.Num("AcsRegister"), 4));
            YesNo(r, d, "ARI", "Ari"); YesNo(r, d, "ATS", "Ats"); YesNo(r, d, "Atomic operations", "Atomics");
            r.Set("SR-IOV", At(new[] { "supported", "ACS missing", "no driver support", "no bus resources", "no memory space" }, d.Num("Sriov")));
            YesNo(r, d, "Needs reserved memory", "ReservedMemory"); YesNo(r, d, "Wake from S0", "S0Wake");
            foreach (string k in new[] { "UncorrectableMask", "UncorrectableSeverity", "CorrectableMask", "EcrcErrors", "ErrorReporting", "RootErrorReporting" })
                if (d.Num(k) != null) r.Set("Error register " + k, "0x" + Hex(d.Num(k), 8));
            r.Set("Slot label", SystemSecurity.Join(" ", d.Num("LabelId") == null ? null : "#" + d.Num("LabelId"), d.Str("Label")));
        }
        private static void Payload(DeviceRecord r, RawDevice d, string label, string key)
        { uint? v = d.Num(key); if (v != null) r.Set(label, v <= 5 ? (128 << (int)v.Value) + " bytes" : "value " + v); }
        private static void YesNo(DeviceRecord r, RawDevice d, string label, string key)
        { bool? b = d.Flag(key); uint? n = d.Num(key); if (b == null && n != null) b = n != 0; if (b != null) r.Set(label, b.Value ? "yes" : "no"); }

        // ---- USB and input ---------------------------------------------------------------------------------------

        private static readonly Regex UsbIds = new Regex(@"^(\w+)\\VID_([0-9A-F]{4})[&+]PID_([0-9A-F]{4})([^\\]*)\\(.*)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        private static void Usb(DeviceRecord r, RawDevice d, PciData data)
        {
            Match m = UsbIds.Match(d.InstanceId);
            if (!m.Success) return;
            string v = m.Groups[2].Value.ToLowerInvariant(), id = v + ":" + m.Groups[3].Value.ToLowerInvariant(), inst = m.Groups[5].Value;
            r.Set("USB ID", id.ToUpperInvariant());
            if (Is(m.Groups[1].Value, "USB") && inst.IndexOf('&') < 0) r.Set("Serial number", inst);
            string past = d.Present ? "" : ", connected in the past";
            string fifo = data.Lookup("usbFifo", id), ser = data.Lookup("usbSerial", id), board = data.Lookup("usbBoardIds", id) ?? data.Lookup("usbBoards", v);
            bool input = Is(r.Class, "Mouse") || Is(r.Class, "Keyboard");
            if (fifo != null) Add(r, "DEV_USB3_FIFO", fifo + past);
            else if (board != null && input) Add(r, "DEV_BOARD_INPUT", board + " board acting as " + r.Class.ToLowerInvariant() + past);
            else if (board != null) Add(r, "DEV_BOARD", board + past);
            else if (ser != null) Add(r, "DEV_USB_SERIAL", ser + past);
        }

        // ---- displays --------------------------------------------------------------------------------------------

        private static void Display(DeviceRecord r, RawDevice d, PciData data, DateTime nowUtc, Dictionary<string, DeviceRecord> seen)
        {
            if (d.EdidOverride) Add(r, "DEV_EDID_OVERRIDE", "The registry replaces what the monitor reports");
            EdidInfo e = EdidInfo.Parse(d.Edid);
            if (e == null) { r.Set("EDID", d.Edid == null ? "none stored" : "too short, " + d.Edid.Length + " bytes"); return; }
            string maker = data.Pnp(e.Maker);
            r.Vendor = maker ?? r.Vendor;
            if (!string.IsNullOrEmpty(e.Name)) r.Name = e.Name;
            r.Set("Maker code", e.Maker + (maker == null ? "" : " (" + maker + ")")); r.Set("Product code", e.Product.ToString("X4"));
            r.Set("Serial number", SystemSecurity.Join(" / ", e.SerialText, e.SerialNumber == 0 ? null : e.SerialNumber.ToString(CultureInfo.InvariantCulture)) ?? "none");
            bool dated = e.Year > 1990;
            r.Set("Made", !dated ? "not stated" : e.Week == 255 ? "model year " + e.Year : e.Week >= 1 && e.Week <= 54 ? "week " + e.Week + " of " + e.Year : e.Year.ToString(CultureInfo.InvariantCulture));
            if (e.Width > 0) r.Set("Preferred mode", e.Width + " x " + e.Height);
            r.Set("EDID version", e.Version + "." + e.Revision + ", " + e.Extensions + " extension block(s)" + (e.Complete ? "" : ", not all stored"));

            if (!e.HeaderOk || !e.ChecksumOk) Add(r, "DEV_EDID_CHECKSUM", !e.HeaderOk ? "The fixed header is wrong" : "A block checksum is wrong");
            if (maker == null) Add(r, "DEV_EDID_VENDOR", "Maker code " + e.Maker + " is not registered or widely seen");
            if (!e.HasSerial) Add(r, "DEV_EDID_NO_SERIAL", "No serial number");
            if (e.Year > nowUtc.Year + 1 || e.Week > 54 && e.Week < 255) Add(r, "DEV_EDID_DATE", "Week " + e.Week + " of " + e.Year);
            string[] parts = d.InstanceId.Split('\\');
            if (parts.Length > 1 && Regex.IsMatch(parts[1], "^[A-Z@]{3}[0-9A-F]{4}$", RegexOptions.IgnoreCase) && !Is(parts[1], e.HardwareId)) Add(r, "DEV_EDID_ID_MISMATCH", "Windows lists it as " + parts[1] + ", the EDID says " + e.HardwareId);
            string brand = Brand(e.Name, data.Brands);
            if (brand != null && maker != null && Brand(maker, data.Brands) != null && Brand(maker, data.Brands) != brand) Add(r, "DEV_EDID_NAME", "Named " + e.Name + ", made by " + maker);
            if (d.Present && e.HasSerial)
            {
                string key = e.HardwareId + "|" + e.SerialNumber + "|" + e.SerialText; DeviceRecord other;
                if (seen.TryGetValue(key, out other)) Add(r, "DEV_EDID_DUPLICATE", "Same model and serial number as " + other.InstanceId);
                else seen[key] = r;
            }
        }
        private static string Brand(string text, string[] brands)
        { if (text != null) foreach (string b in brands) if (Regex.IsMatch(text, @"\b" + b + @"\b", RegexOptions.IgnoreCase)) return b; return null; }

        public static DataTableResult Adapters(IList<IfRow> ifs)
        {
            DataTableResult t = new DataTableResult { Id = "net-adapters", Tab = "hardware", Title = "Network adapters", Note = "Traffic is counted since the adapter was last started. An Ethernet port without a cable shows down and zero, which is normal." };
            t.Columns.AddRange(new[] { "Name", "Adapter", "Kind", "Link", "Address", "Permanent address", "Received", "Sent" });
            foreach (IfRow i in ifs)
            {
                if (i.Filter || i.Type == 24) continue;                                                // filter drivers, loopback
                t.Rows.Add(new[] { i.Alias, i.Description, (i.Type == 6 ? "Ethernet" : i.Type == 71 ? "Wi-Fi" : i.Type == 131 ? "Tunnel" : "Type " + i.Type) + (i.Hardware ? "" : ", virtual"),
                    i.Connected ? "Up, " + SpeedText(i.Speed) : i.Admin == 2 ? "Disabled" : "Down", IfRow.MacText(i.Mac), IfRow.Empty(i.Permanent) ? "none" : IfRow.MacText(i.Permanent),
                    SystemSecurity.Bytes((long)Math.Min(i.InBytes, long.MaxValue)), SystemSecurity.Bytes((long)Math.Min(i.OutBytes, long.MaxValue)) });
            }
            return t;
        }
    }

    public static class PciDevices
    {
        public static CollectorResult Run(ScanContext ctx)
        {
            CollectorResult r = new CollectorResult("Devices");
            Stopwatch sw = Stopwatch.StartNew();
            string json;
            if (!ctx.Rules.TryGetValue("pci.json", out json)) { r.Fail("pci.json is missing, so devices were not checked"); r.Status = "failed"; return r; }
            PciData data = new PciData(json);
            List<IfRow> ifs = null;
            try { ifs = DeviceReader.Interfaces(); r.Tables.Add(DeviceRules.Adapters(ifs)); }
            catch (Exception ex) { r.Fail("Network interfaces", ex); }
            List<RawDevice> raw = DeviceReader.Read(r, ctx);
            bool vm = SystemSecurity.IsVirtualMachine(SystemSecurity.BiosValue("SystemManufacturer"), SystemSecurity.BiosValue("SystemProductName"));
            r.Devices.AddRange(DeviceRules.Evaluate(raw, ifs, data, ctx.BootUtc, DateTime.UtcNow, vm));
            if (raw.Count == 0 && !ctx.Token.IsCancellationRequested) r.Fail("Windows returned no devices");
            ctx.Report("Devices", "done", raw.Count, raw.Count);
            r.ElapsedMs = sw.ElapsedMilliseconds;
            return r;
        }
    }

    public static class DeviceReader
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct Key { public Guid Fmt; public uint Pid; }
        private sealed class Prop { public string Name; public Key Id; public bool Pci; }

        // devpkey.h and pciprop.h of the Windows SDK
        private const string Dev = "a45c254e-df1c-4efd-8020-67d146a850e0", Status = "4340a6c5-93fa-4706-972c-7b648008a5a7", Ext = "540b947e-8b40-45bc-a8a2-6a0b894cbda2",
                             Dates = "83da6326-97a6-4088-9453-a1923f573b29", Drv = "a8b865dd-2e3d-4094-ad97-e593a70c75d6", PciKey = "3ab22e31-8264-4b4e-9af5-a8d2d8e33e62";
        private static readonly List<Prop> Props = new List<Prop>();
        private static readonly Key ClassKey = new Key { Fmt = new Guid(Dev), Pid = 9 }, IsPresentKey = new Key { Fmt = new Guid(Ext), Pid = 5 };

        private static void P(string fmt, params object[] pairs)
        { for (int i = 0; i < pairs.Length; i += 2) Props.Add(new Prop { Name = (string)pairs[i + 1], Id = new Key { Fmt = new Guid(fmt), Pid = (uint)(int)pairs[i] }, Pci = fmt == PciKey }); }

        static DeviceReader()
        {
            P(Dev, 2, "DeviceDesc", 3, "HardwareIds", 4, "CompatibleIds", 6, "Service", 9, "Class", 11, "DriverKey", 13, "Manufacturer", 14, "FriendlyName", 15, "Location", 37, "LocationPaths");
            P(Status, 8, "Parent"); P(Ext, 4, "BusDesc");
            P(Dates, 100, "Install", 101, "FirstInstall", 102, "LastArrival", 103, "LastRemoval");
            P(Drv, 2, "DriverDate", 3, "DriverVersion", 5, "DriverInf", 9, "DriverProvider");
            P(PciKey, 1, "DeviceType", 2, "SpeedAndMode", 3, "BaseClass", 4, "SubClass", 5, "ProgIf", 6, "CurrentPayload", 7, "MaxPayload", 8, "MaxReadRequest", 9, "CurrentLinkSpeed", 10, "CurrentLinkWidth",
                11, "MaxLinkSpeed", 12, "MaxLinkWidth", 13, "SpecVersion", 14, "InterruptSupport", 15, "InterruptMessages", 16, "BarTypes", 17, "Aer", 18, "FirmwareErrors", 19, "UncorrectableMask", 20, "UncorrectableSeverity",
                21, "CorrectableMask", 22, "EcrcErrors", 23, "ErrorReporting", 24, "RootErrorReporting", 25, "S0Wake", 26, "Sriov", 27, "LabelId", 28, "Label", 29, "Acs", 30, "Ari", 31, "AcsUp", 32, "AcsRegister", 33, "Ats", 34, "ReservedMemory", 35, "Atomics");
        }

        /// <summary>Decodes a DEVPROPTYPE value from devpropdef.h; null for empty, damaged or unused types.</summary>
        public static object Decode(uint type, byte[] b, int len)
        {
            if (b == null || len <= 0 || len > b.Length) return null;
            switch (type)
            {
                case 0x03: return (uint)b[0];
                case 0x05: return len >= 2 ? (object)(uint)BitConverter.ToUInt16(b, 0) : null;
                case 0x06: case 0x07: case 0x17: case 0x18: return len >= 4 ? (object)BitConverter.ToUInt32(b, 0) : null;
                case 0x0D: if (len < 16) return null; byte[] g = new byte[16]; Buffer.BlockCopy(b, 0, g, 0, 16); return new Guid(g);
                case 0x10:
                    if (len < 8) return null;
                    long t = BitConverter.ToInt64(b, 0);
                    return t <= 0 || t > 2650467743999999999L ? null : (object)DateTime.FromFileTimeUtc(t);
                case 0x11: return b[0] != 0;
                case 0x12: string s = Encoding.Unicode.GetString(b, 0, len & ~1); int z = s.IndexOf('\0'); if (z >= 0) s = s.Substring(0, z); return s.Trim().Length == 0 ? null : s.Trim();
                case 0x2012: return Encoding.Unicode.GetString(b, 0, len & ~1).Split(new[] { '\0' }, StringSplitOptions.RemoveEmptyEntries);
                default: return null;
            }
        }

        /// <summary>Which nodes are worth a row. Hubs, storage volumes and software devices are not.</summary>
        public static bool Wanted(string id, string cls)
        {
            string u = id.ToUpperInvariant(); bool input = cls != null && (cls.Equals("Mouse", StringComparison.OrdinalIgnoreCase) || cls.Equals("Keyboard", StringComparison.OrdinalIgnoreCase));
            if (u.StartsWith("PCI\\", StringComparison.Ordinal) || u.StartsWith("PCIP\\", StringComparison.Ordinal) || u.StartsWith("DISPLAY\\", StringComparison.Ordinal)) return true;
            if (u.StartsWith("USB\\", StringComparison.Ordinal)) return u.StartsWith("USB\\VID_", StringComparison.Ordinal) && (u.IndexOf("&MI_", StringComparison.Ordinal) < 0 || string.Equals(cls, "Ports", StringComparison.OrdinalIgnoreCase) || string.Equals(cls, "Net", StringComparison.OrdinalIgnoreCase));
            return input && (u.StartsWith("HID\\", StringComparison.Ordinal) || u.StartsWith("ACPI\\", StringComparison.Ordinal));
        }

        /// <summary>True after a cancel. The devices read so far are still judged.</summary>
        public static bool Stopped(CollectorResult r, ScanContext ctx, uint done)
        {
            if (!ctx.Token.IsCancellationRequested) return false;
            r.Fail("Device list: stopped after " + done + " entries; devices are missing");
            return true;
        }

        public static List<RawDevice> Read(CollectorResult r, ScanContext ctx)
        {
            List<RawDevice> l = new List<RawDevice>();
            using (DevInfo set = SetupDiGetClassDevsW(IntPtr.Zero, null, IntPtr.Zero, 4))                // DIGCF_ALLCLASSES, without DIGCF_PRESENT
            {
                if (set.IsInvalid) { r.Fail("Device list: error " + Marshal.GetLastWin32Error()); return l; }
                byte[] buf = new byte[4096];
                for (uint i = 0; ; i++)
                {
                    if (Stopped(r, ctx, i)) break;
                    DevInfoData dd = new DevInfoData(); dd.Size = (uint)Marshal.SizeOf(typeof(DevInfoData));
                    if (!SetupDiEnumDeviceInfo(set, i, ref dd))
                    {
                        int err = Marshal.GetLastWin32Error();
                        if (err != 259) r.Fail("Device list ended early: error " + err);                   // ERROR_NO_MORE_ITEMS
                        break;
                    }
                    if (i % 50 == 0) ctx.Report("Devices", "reading devices", i, 0);
                    string id = null;
                    try
                    {
                        StringBuilder sb = new StringBuilder(512); int need;
                        if (!SetupDiGetDeviceInstanceIdW(set, ref dd, sb, sb.Capacity, out need)) { r.Fail("Instance ID of device " + i + ": error " + Marshal.GetLastWin32Error()); continue; }
                        id = sb.ToString();
                        if (!Wanted(id, Get(set, ref dd, ClassKey, ref buf) as string)) continue;
                        RawDevice d = new RawDevice { InstanceId = id };
                        bool pci = id.StartsWith("PCI", StringComparison.OrdinalIgnoreCase);
                        foreach (Prop p in Props)
                        {
                            if (p.Pci && !pci) continue;
                            object v = Get(set, ref dd, p.Id, ref buf);
                            if (v != null) d.P[p.Name] = v;
                        }
                        uint st, prob; int cr = CM_Get_DevNode_Status(out st, out prob, dd.DevInst, 0);
                        bool? here = Get(set, ref dd, IsPresentKey, ref buf) as bool?;
                        d.Present = here ?? cr == 0;
                        if (cr == 0) d.Problem = (st & 0x400) != 0 ? (int)prob : 0;                       // DN_HAS_PROBLEM
                        Registry(d);
                        l.Add(d);
                    }
                    catch (Exception ex) { r.Fail("Device " + (id ?? i.ToString(CultureInfo.InvariantCulture)), ex); }
                }
            }
            return l;
        }

        private static object Get(DevInfo set, ref DevInfoData dd, Key key, ref byte[] buf)
        {
            uint type, need;
            if (!SetupDiGetDevicePropertyW(set, ref dd, ref key, out type, buf, (uint)buf.Length, out need, 0))
            {
                if (Marshal.GetLastWin32Error() != 122 || need > 1 << 20) return null;                    // ERROR_INSUFFICIENT_BUFFER
                buf = new byte[need];
                if (!SetupDiGetDevicePropertyW(set, ref dd, ref key, out type, buf, (uint)buf.Length, out need, 0)) return null;
            }
            return Decode(type, buf, (int)Math.Min(need, (uint)buf.Length));
        }

        private static void Registry(RawDevice d)
        {
            string drv = d.Str("DriverKey"), svc = d.Str("Service");
            if (drv != null && string.Equals(d.Str("Class"), "Net", StringComparison.OrdinalIgnoreCase))
            {
                string key = @"SYSTEM\CurrentControlSet\Control\Class\" + drv; Guid g;
                if (Guid.TryParse(SystemSecurity.RegStr(Microsoft.Win32.Registry.LocalMachine, key, "NetCfgInstanceId"), out g)) d.NetGuid = g;
                d.NetAddressOverride = SystemSecurity.RegStr(Microsoft.Win32.Registry.LocalMachine, key, "NetworkAddress");
            }
            if (svc != null) d.DriverFile = SystemSecurity.RegStr(Microsoft.Win32.Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Services\" + svc, "ImagePath");
            if (!d.InstanceId.StartsWith("DISPLAY\\", StringComparison.OrdinalIgnoreCase)) return;
            using (RegistryKey k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\" + d.InstanceId + @"\Device Parameters"))
            {
                if (k == null) return;
                d.Edid = k.GetValue("EDID") as byte[];
                using (RegistryKey o = k.OpenSubKey("EDID_OVERRIDE")) d.EdidOverride = o != null && o.ValueCount > 0;
            }
        }

        public static List<IfRow> Interfaces()
        {
            IntPtr p = IntPtr.Zero;
            try
            {
                int e = GetIfTable2(out p);
                if (e != 0) throw new System.ComponentModel.Win32Exception(e);
                int n = Marshal.ReadInt32(p);
                if (n < 0 || n > 100000) throw new InvalidDataException("GetIfTable2 returned " + n + " rows");
                byte[] b = new byte[8 + n * IfRow.Size];
                Marshal.Copy(p, b, 0, b.Length);
                return IfRow.ParseTable(b, n);
            }
            finally { if (p != IntPtr.Zero) FreeMibTable(p); }
        }

        private sealed class DevInfo : SafeHandleZeroOrMinusOneIsInvalid
        {
            private DevInfo() : base(true) { }
            protected override bool ReleaseHandle() { return SetupDiDestroyDeviceInfoList(handle); }
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct DevInfoData { public uint Size; public Guid Class; public uint DevInst; public IntPtr Reserved; }

        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
        private static extern DevInfo SetupDiGetClassDevsW(IntPtr classGuid, string enumerator, IntPtr parent, uint flags);
        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetupDiEnumDeviceInfo(DevInfo set, uint index, ref DevInfoData data);
        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetupDiGetDeviceInstanceIdW(DevInfo set, ref DevInfoData data, StringBuilder id, int size, out int required);
        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetupDiGetDevicePropertyW(DevInfo set, ref DevInfoData data, ref Key key, out uint type, [Out] byte[] buffer, uint size, out uint required, uint flags);
        [DllImport("setupapi.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetupDiDestroyDeviceInfoList(IntPtr set);
        [DllImport("cfgmgr32.dll")]
        private static extern int CM_Get_DevNode_Status(out uint status, out uint problem, uint devInst, uint flags);
        [DllImport("iphlpapi.dll")]
        private static extern int GetIfTable2(out IntPtr table);
        [DllImport("iphlpapi.dll")]
        private static extern void FreeMibTable(IntPtr table);
    }
}
