// System facts: hardware summary, firmware and kernel security state, driver list, signs of tampering.
// Decisions sit in methods that take plain values or byte arrays, so they can be tested without Windows.
namespace PcCheck
{
    using System;
    using System.Collections;
    using System.Collections.Generic;
    using System.Diagnostics;
    using System.Globalization;
    using System.IO;
    using System.Runtime.InteropServices;
    using System.Security.Cryptography;
    using System.Security.Cryptography.X509Certificates;
    using System.Text;
    using System.Threading.Tasks;
    using Microsoft.Win32;
    using System.Security;

    /// <summary>Small JSON reader for the rule files. Objects become Dictionary, arrays List, numbers double.</summary>
    public sealed class HwJson
    {
        private const int MaxDepth = 64;
        private readonly string _s;
        private int _i;
        private HwJson(string s) { _s = s; }

        public static object Parse(string text)
        {
            if (text == null) throw new ArgumentNullException("text");
            HwJson p = new HwJson(text.TrimStart('\uFEFF'));
            object v = p.Value(0);
            p.Space();
            if (p._i != p._s.Length) throw new FormatException("JSON: text after the end at " + p._i);
            return v;
        }

        private FormatException Bad() { return new FormatException("JSON: unexpected text at " + _i); }
        private void Space() { while (_i < _s.Length && (_s[_i] == ' ' || _s[_i] == '\t' || _s[_i] == '\r' || _s[_i] == '\n')) _i++; }
        private char Peek() { Space(); if (_i >= _s.Length) throw Bad(); return _s[_i]; }

        private object Value(int depth)
        {
            if (depth > MaxDepth) throw new FormatException("JSON: nested too deep");
            char c = Peek();
            if (c == '{')
            {
                Dictionary<string, object> o = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
                _i++;
                if (Peek() == '}') { _i++; return o; }
                while (true)
                {
                    if (Peek() != '"') throw Bad();
                    string k = Str();
                    if (Peek() != ':') throw Bad();
                    _i++;
                    o[k] = Value(depth + 1);
                    char n = Peek(); _i++;
                    if (n == '}') return o;
                    if (n != ',') throw Bad();
                }
            }
            if (c == '[')
            {
                List<object> a = new List<object>();
                _i++;
                if (Peek() == ']') { _i++; return a; }
                while (true)
                {
                    a.Add(Value(depth + 1));
                    char n = Peek(); _i++;
                    if (n == ']') return a;
                    if (n != ',') throw Bad();
                }
            }
            if (c == '"') return Str();
            if (Word("true")) return true;
            if (Word("false")) return false;
            if (Word("null")) return null;
            int st = _i;
            while (_i < _s.Length && "+-.eE0123456789".IndexOf(_s[_i]) >= 0) _i++;
            double d;
            if (_i == st || !double.TryParse(_s.Substring(st, _i - st), NumberStyles.Float, CultureInfo.InvariantCulture, out d)) throw Bad();
            return d;
        }

        private bool Word(string w)
        {
            if (string.CompareOrdinal(_s, _i, w, 0, w.Length) != 0) return false;
            _i += w.Length; return true;
        }

        private string Str()
        {
            _i++;
            int end = _i;
            while (end < _s.Length && _s[end] != '"' && _s[end] != '\\') end++;
            if (end < _s.Length && _s[end] == '"') { string fast = _s.Substring(_i, end - _i); _i = end + 1; return fast; }
            StringBuilder b = new StringBuilder();
            while (true)
            {
                if (_i >= _s.Length) throw Bad();
                char c = _s[_i++];
                if (c == '"') return b.ToString();
                if (c != '\\') { b.Append(c); continue; }
                if (_i >= _s.Length) throw Bad();
                c = _s[_i++];
                switch (c)
                {
                    case 'n': b.Append('\n'); break;
                    case 't': b.Append('\t'); break;
                    case 'r': b.Append('\r'); break;
                    case 'b': b.Append('\b'); break;
                    case 'f': b.Append('\f'); break;
                    case 'u':
                        int u;
                        if (_i + 4 > _s.Length || !int.TryParse(_s.Substring(_i, 4), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out u)) throw Bad();
                        b.Append((char)u); _i += 4; break;
                    case '"': case '\\': case '/': b.Append(c); break;
                    default: throw Bad();
                }
            }
        }
    }

    /// <summary>CIM results handed over by System.ps1, as plain values. A class that failed keeps its error text.</summary>
    public sealed class WmiBag
    {
        private readonly Dictionary<string, List<IDictionary>> _rows = new Dictionary<string, List<IDictionary>>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _errors = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        public void Add(string cls, IDictionary row)
        {
            List<IDictionary> l;
            if (!_rows.TryGetValue(cls, out l)) _rows[cls] = l = new List<IDictionary>();
            if (row != null) l.Add(row);
        }
        public void Fail(string cls, string message) { _errors[cls] = string.IsNullOrEmpty(message) ? "unknown error" : message.Trim(); }
        public string Error(string cls) { string e; return _errors.TryGetValue(cls, out e) ? e : null; }
        public ICollection<KeyValuePair<string, string>> Errors { get { return _errors; } }
        public List<IDictionary> All(string cls) { List<IDictionary> l; return _rows.TryGetValue(cls, out l) ? l : new List<IDictionary>(); }
        public IDictionary First(string cls) { List<IDictionary> l = All(cls); return l.Count > 0 ? l[0] : null; }

        // Values stored by a script can still be wrapped in a PSObject, which this file cannot reference.
        private static object Unwrap(object o)
        {
            if (o == null || o.GetType().FullName != "System.Management.Automation.PSObject") return o;
            return o.GetType().GetProperty("BaseObject").GetValue(o, null);
        }
        public static object Raw(IDictionary r, string name) { return r == null || !r.Contains(name) ? null : Unwrap(r[name]); }
        public static string Str(IDictionary r, string name)
        {
            object o = Raw(r, name);
            string s = o == null ? null : Convert.ToString(o, CultureInfo.InvariantCulture).Trim();
            return string.IsNullOrEmpty(s) ? null : s;
        }
        public static bool? Bool(IDictionary r, string name) { object o = Raw(r, name); return o is bool ? (bool?)(bool)o : null; }
        public static long? Num(IDictionary r, string name)
        {
            object o = Raw(r, name);
            if (o == null || o is bool || o is DateTime) return null;
            try { return Convert.ToInt64(o, CultureInfo.InvariantCulture); }
            catch (FormatException) { return null; }
            catch (OverflowException) { return null; }
            catch (InvalidCastException) { return null; }
        }
        public static DateTime? Date(IDictionary r, string name) { object o = Raw(r, name); return o is DateTime ? (DateTime?)((DateTime)o).ToUniversalTime() : null; }
        public static List<string> List(IDictionary r, string name)
        {
            List<string> l = new List<string>();
            object o = Raw(r, name);
            if (o == null) return l;
            IEnumerable e = o as IEnumerable;
            if (e == null || o is string) { l.Add(Convert.ToString(o, CultureInfo.InvariantCulture)); return l; }
            foreach (object x in e) { object u = Unwrap(x); if (u != null) l.Add(Convert.ToString(u, CultureInfo.InvariantCulture)); }
            return l;
        }
    }

    public sealed class IommuInfo
    {
        public string Table;       // DMAR or IVRS
        public bool Valid;
        public string Error;
        public bool InterruptRemapping;
        public bool OptIn;         // firmware tells the OS that it supports DMA protection from boot
        public int Units;          // remapping hardware units
        public int AddressWidth;
        public byte Flags;
    }

    public sealed class KnownDriver { public string[] Names; public string Note; public bool Mapper; }

    public static class SystemSecurity
    {
        // ---- constants from the Windows SDK, ntexapi.h (phnt) and the ACPI, VT-d and AMD IOMMU specifications
        private const int SystemModuleInformation = 11, SystemKernelDebuggerInformation = 35, SystemCodeIntegrityInformation = 103,
                          SystemSecureBootInformation = 145, SystemDmaGuardPolicyInformation = 202;
        private const int StatusInfoLengthMismatch = unchecked((int)0xC0000004);
        private const uint AcpiProvider = 0x41435049;                 // 'ACPI'
        private const int PfVirtFirmwareEnabled = 21;

        private static readonly string[] ServiceNames = {
            null, "Credential Guard", "Memory Integrity (HVCI)", "System Guard Secure Launch", "SMM Firmware Measurement",
            "Kernel-mode Hardware-enforced Stack Protection", "Kernel-mode Hardware-enforced Stack Protection (audit mode)",
            "Hypervisor-Enforced Paging Translation" };
        private static readonly string[] PropertyNames = {
            null, "hypervisor support", "Secure Boot", "DMA protection", "Secure Memory Overwrite", "NX protections", "SMM mitigations", "MBEC/GMET", "APIC virtualization" };

        public static CollectorResult Run(ScanContext ctx, WmiBag wmi)
        {
            CollectorResult r = new CollectorResult("System");
            Stopwatch sw = Stopwatch.StartNew();
            if (wmi == null) wmi = new WmiBag();
            foreach (KeyValuePair<string, string> e in wmi.Errors)
                if (!e.Key.StartsWith("MSFT_Mp", StringComparison.OrdinalIgnoreCase) || !DefenderStopped(e.Value))     // a state of the PC; Defender() reports it
                    r.Fail("WMI " + e.Key + ": " + e.Value);
            bool vm = false;
            Step(r, "Computer model", delegate
            {
                vm = IsVirtualMachine(WmiBag.Str(wmi.First("Win32_ComputerSystem"), "Manufacturer") ?? BiosValue("SystemManufacturer"),
                                      WmiBag.Str(wmi.First("Win32_ComputerSystem"), "Model") ?? BiosValue("SystemProductName"));
            });
            IommuInfo iommu = null;
            Step(r, "Hardware", delegate { Hardware(r, wmi); });
            Step(r, "Operating system", delegate { OperatingSystem(r, ctx, wmi); });
            ctx.Report("System", "firmware and kernel security", 1, 4);
            Step(r, "Firmware", delegate { iommu = Firmware(r, wmi, vm); });
            Step(r, "Virtualization", delegate
            {
                IDictionary cpu = wmi.First("Win32_Processor");
                bool? fw = WmiBag.Bool(cpu, "VirtualizationFirmwareEnabled");
                if (fw == null) fw = IsProcessorFeaturePresent(PfVirtFirmwareEnabled);
                r.Facts.Add(VirtualizationFact(CpuVendor(cpu), WmiBag.Bool(wmi.First("Win32_ComputerSystem"), "HypervisorPresent"), fw, vm));
                if (vm)
                {
                    SystemFact f = new SystemFact("Virtualization", "Virtual machine", "Yes", "warn", "The computer maker or model named by the firmware is a virtual machine product.");
                    f.Findings.Add(new Finding("SYS_VIRTUAL_MACHINE", WmiBag.Str(wmi.First("Win32_ComputerSystem"), "Manufacturer") + " " + WmiBag.Str(wmi.First("Win32_ComputerSystem"), "Model")));
                    r.Facts.Add(f);
                }
            });
            Step(r, "Device Guard", delegate { DeviceGuard(r, wmi); });
            Step(r, "Boot options", delegate { BootOptions(r); });
            ctx.Report("System", "Defender and tampering", 2, 4);
            Step(r, "Defender", delegate { Defender(r, wmi, ctx.IsAdmin, ctx.IsAdmin && wmi.First("MSFT_MpPreference") == null ? DefenderPreferenceFromRegistry() : null); });
            Step(r, "Tampering", delegate { Tampering(r); });
            Step(r, "Root certificates", delegate { RootCertificates(r, ctx); });
            ctx.Report("System", "kernel drivers", 3, 4);
            Step(r, "Drivers", delegate { Drivers(r, ctx); });
            ctx.Report("System", "done", 4, 4);
            r.ElapsedMs = sw.ElapsedMilliseconds;
            return r;
        }

        private static void Step(CollectorResult r, string what, Action a)
        {
            try { a(); }
            catch (OperationCanceledException) { r.Fail(what + ": stopped before it finished"); }     // the other facts stay
            catch (Exception ex) { r.Fail(what, ex); }
        }

        private static SystemFact Fact(CollectorResult r, string group, string name, string value, string state, string detail)
        {
            SystemFact f = new SystemFact(group, name, value, state, detail);
            r.Facts.Add(f);
            return f;
        }

        // ---- hardware and OS -----------------------------------------------------------------------------------

        private static void Hardware(CollectorResult r, WmiBag wmi)
        {
            IDictionary cs = wmi.First("Win32_ComputerSystem"), bb = wmi.First("Win32_BaseBoard"), cpu = wmi.First("Win32_Processor");
            HwFact(r, "Computer", Join(" ", WmiBag.Str(cs, "Manufacturer") ?? BiosValue("SystemManufacturer"), WmiBag.Str(cs, "Model") ?? BiosValue("SystemProductName")), "Win32_ComputerSystem");
            HwFact(r, "Motherboard", Join(" ", WmiBag.Str(bb, "Manufacturer") ?? BiosValue("BaseBoardManufacturer"), WmiBag.Str(bb, "Product") ?? BiosValue("BaseBoardProduct"), WmiBag.Str(bb, "Version")),
                   WmiBag.Str(bb, "SerialNumber") == null ? "Win32_BaseBoard" : "Serial number " + WmiBag.Str(bb, "SerialNumber"));
            HwFact(r, "Processor", WmiBag.Str(cpu, "Name") ?? RegStr(Registry.LocalMachine, @"HARDWARE\DESCRIPTION\System\CentralProcessor\0", "ProcessorNameString"),
                   cpu == null ? "registry" : WmiBag.Str(cpu, "NumberOfCores") + " cores, " + WmiBag.Str(cpu, "NumberOfLogicalProcessors") + " threads");

            long total = 0; List<string> mods = new List<string>();
            foreach (IDictionary m in wmi.All("Win32_PhysicalMemory"))
            {
                long cap = WmiBag.Num(m, "Capacity") ?? 0; total += cap;
                mods.Add(Join(" ", WmiBag.Str(m, "DeviceLocator") + ":", Bytes(cap), WmiBag.Str(m, "Manufacturer"), WmiBag.Str(m, "PartNumber"),
                              WmiBag.Num(m, "ConfiguredClockSpeed") > 0 ? WmiBag.Num(m, "ConfiguredClockSpeed") + " MT/s" : null));
            }
            if (total == 0) total = WmiBag.Num(cs, "TotalPhysicalMemory") ?? 0;
            HwFact(r, "Memory", total > 0 ? Bytes(total) : null, string.Join("; ", mods.ToArray()));
            foreach (IDictionary g in wmi.All("Win32_VideoController"))
                HwFact(r, "Graphics", WmiBag.Str(g, "Name"), Join(", ", Prefix("driver ", WmiBag.Str(g, "DriverVersion")), WmiBag.Str(g, "PNPDeviceID")));
            foreach (IDictionary d in wmi.All("Win32_DiskDrive"))
                HwFact(r, "Disk", Join(" ", WmiBag.Str(d, "Model"), WmiBag.Num(d, "Size") > 0 ? "(" + Bytes((long)WmiBag.Num(d, "Size")) + ")" : null),
                       Join(", ", WmiBag.Str(d, "InterfaceType"), Prefix("serial ", WmiBag.Str(d, "SerialNumber")), Prefix("firmware ", WmiBag.Str(d, "FirmwareRevision"))));
        }

        private static void HwFact(CollectorResult r, string name, string value, string detail)
        { Fact(r, "Hardware", name, value ?? "Unknown", value == null ? "unknown" : "info", detail); }

        private static void OperatingSystem(CollectorResult r, ScanContext ctx, WmiBag wmi)
        {
            const string cv = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
            string build = RegStr(Registry.LocalMachine, cv, "CurrentBuild"), ubr = RegStr(Registry.LocalMachine, cv, "UBR");
            string name = WmiBag.Str(wmi.First("Win32_OperatingSystem"), "Caption") ?? RegStr(Registry.LocalMachine, cv, "ProductName");
            Fact(r, "OS", "Windows", Join(" ", name, RegStr(Registry.LocalMachine, cv, "DisplayVersion") ?? RegStr(Registry.LocalMachine, cv, "ReleaseId"), build == null ? null : "(build " + build + (ubr == null ? "" : "." + ubr) + ")") ?? "Unknown",
                 build == null ? "unknown" : "info", "Registry CurrentVersion");

            DateTime? inst = null;
            long secs;
            if (long.TryParse(RegStr(Registry.LocalMachine, cv, "InstallDate"), out secs) && secs > 0) inst = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(secs);
            if (inst == null) inst = WmiBag.Date(wmi.First("Win32_OperatingSystem"), "InstallDate");
            r.Facts.Add(InstallFact(inst, DateTime.UtcNow));

            TimeSpan up = TimeSpan.FromMilliseconds(GetTickCount64());
            Fact(r, "OS", "Uptime", Span(up), "info", "Started " + DateTime.UtcNow.Subtract(up).ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + " UTC. With Fast Startup, shutting down does not reset this; only a restart does.");
        }

        public static SystemFact InstallFact(DateTime? inst, DateTime now)
        {
            if (inst == null) return new SystemFact("OS", "Installed", "Unknown", "unknown", "No install date in the registry or WMI.");
            double days = (now - inst.Value).TotalDays;
            SystemFact f = new SystemFact("OS", "Installed", inst.Value.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + " UTC", "info",
                "A feature update also resets this date, so it is the last install or upgrade.");
            if (days >= 0 && days < 3)
            {
                f.State = "warn";
                f.Findings.Add(new Finding("SYS_RECENT_INSTALL", "Installed or upgraded " + Span(now - inst.Value) + " before this scan"));
            }
            return f;
        }

        // ---- firmware ------------------------------------------------------------------------------------------

        private static IommuInfo Firmware(CollectorResult r, WmiBag wmi, bool vm)
        {
            IDictionary bios = wmi.First("Win32_BIOS");
            DateTime? bd = WmiBag.Date(bios, "ReleaseDate");
            string ver = WmiBag.Str(bios, "SMBIOSBIOSVersion") ?? BiosValue("BIOSVersion");
            Fact(r, "Firmware", "BIOS", Join(" ", WmiBag.Str(bios, "Manufacturer") ?? BiosValue("BIOSVendor"), ver) ?? "Unknown", ver == null ? "unknown" : "info",
                 "Released " + (bd == null ? BiosValue("BIOSReleaseDate") ?? "unknown" : bd.Value.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)));

            uint type; bool uefi = false, typeKnown = GetFirmwareType(out type);
            if (typeKnown) uefi = type == 2;
            Fact(r, "Firmware", "Boot mode", !typeKnown ? "Unknown" : uefi ? "UEFI" : type == 1 ? "Legacy BIOS" : "Unknown", typeKnown && type != 0 ? "info" : "unknown", "GetFirmwareType");

            byte[] sb; int st = Query(SystemSecureBootInformation, 2, out sb);
            r.Facts.Add(SecureBootFact(st == 0 ? sb : null, RegStr(Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled"), typeKnown && type == 1));

            r.Facts.Add(TpmFact(wmi.First("Win32_Tpm")));

            IommuInfo info = null; string err = null;
            List<string> tables = AcpiTables(out err);
            if (tables != null)
            {
                if (tables.Contains("DMAR")) info = ParseDmar(ReadAcpi("DMAR"));
                else if (tables.Contains("IVRS")) info = ParseIvrs(ReadAcpi("IVRS"));
            }
            r.Facts.Add(IommuFact(info, tables != null, err, vm, CpuVendor(wmi.First("Win32_Processor"))));

            byte[] dg; st = Query(SystemDmaGuardPolicyInformation, 1, out dg);
            r.Facts.Add(KernelDmaFact(st == 0 ? (bool?)(dg[0] != 0) : null, st));
            return info;
        }

        public static SystemFact SecureBootFact(byte[] info, string registry, bool legacy)
        {
            SystemFact f = new SystemFact("Firmware", "Secure Boot", "Unknown", "unknown", null);
            if (info != null && info.Length >= 2)
            {
                bool on = info[0] != 0;
                f.Value = on ? "On" : info[1] != 0 ? "Off" : "Off, not supported in this boot mode";
                f.State = on ? "good" : "warn";
                f.Detail = "Reported by the kernel.";
            }
            else if (registry == "1" || registry == "0")
            {
                f.Value = registry == "1" ? "On" : "Off"; f.State = registry == "1" ? "good" : "warn";
                f.Detail = "From the registry copy, because the kernel query failed.";
            }
            else if (legacy) { f.Value = "Off, legacy BIOS boot"; f.State = "warn"; f.Detail = "Secure Boot needs UEFI."; }
            else f.Detail = "The kernel query failed and the registry has no value.";
            if (f.State == "warn") f.Findings.Add(new Finding("SYS_SECUREBOOT_OFF", f.Value));
            return f;
        }

        private static SystemFact TpmFact(IDictionary wmi)
        {
            SystemFact f = new SystemFact("Firmware", "TPM", "Unknown", "unknown", null);
            string spec = WmiBag.Str(wmi, "SpecVersion");
            string extra = wmi == null ? "" : " Enabled: " + (WmiBag.Str(wmi, "IsEnabled_InitialValue") ?? "unknown") + ", activated: " + (WmiBag.Str(wmi, "IsActivated_InitialValue") ?? "unknown") + ", maker: " + (WmiBag.Str(wmi, "ManufacturerIdTxt") ?? "unknown") + ".";
            try
            {
                TpmDeviceInfo d = new TpmDeviceInfo();
                uint rc = Tbsi_GetDeviceInfo((uint)Marshal.SizeOf(typeof(TpmDeviceInfo)), ref d);
                if (rc == 0) { f.Value = "On, version " + (d.TpmVersion == 2 ? "2.0" : d.TpmVersion == 1 ? "1.2" : "unknown"); f.State = "good"; f.Detail = "TPM Base Services." + extra; return f; }
                if (rc == 0x8028400F) { f.Value = "Not found or turned off"; f.State = "warn"; f.Detail = "TPM Base Services reports no TPM. It may be off in the BIOS."; f.Findings.Add(new Finding("SYS_TPM_OFF", "No TPM is visible to Windows")); return f; }
                f.Detail = "TPM Base Services failed with 0x" + rc.ToString("X8") + ".";
            }
            catch (DllNotFoundException) { f.Detail = "TPM Base Services is missing."; }
            catch (EntryPointNotFoundException) { f.Detail = "TPM Base Services is too old."; }
            if (spec != null) { f.Value = "Present, version " + spec.Split(',')[0]; f.State = "good"; f.Detail = "Win32_Tpm." + extra; }
            return f;
        }

        private static bool ValidAcpi(byte[] t, string sig, int min, IommuInfo i)
        {
            i.Table = sig;
            if (t == null || t.Length < min) { i.Error = "the table is too short"; return false; }
            if (Encoding.ASCII.GetString(t, 0, 4) != sig) { i.Error = "the table has the wrong signature"; return false; }
            uint len = BitConverter.ToUInt32(t, 4);
            if (len < min || len > t.Length) { i.Error = "the table length is wrong"; return false; }
            byte sum = 0; for (int k = 0; k < len; k++) sum += t[k];
            if (sum != 0) { i.Error = "the table checksum is wrong"; return false; }
            i.Valid = true;
            return true;
        }

        /// <summary>Intel VT-d specification, "DMA Remapping Reporting Structure": width at 36, flags at 37, structures from 48.</summary>
        public static IommuInfo ParseDmar(byte[] t)
        {
            IommuInfo i = new IommuInfo();
            if (!ValidAcpi(t, "DMAR", 48, i)) return i;
            i.AddressWidth = t[36] + 1; i.Flags = t[37];
            i.InterruptRemapping = (t[37] & 1) != 0;
            i.OptIn = (t[37] & 4) != 0;                               // DMA_CTRL_PLATFORM_OPT_IN_FLAG
            int end = (int)BitConverter.ToUInt32(t, 4);
            for (int p = 48; p + 4 <= end;)
            {
                int type = BitConverter.ToUInt16(t, p), len = BitConverter.ToUInt16(t, p + 2);
                if (len < 4 || p + len > end) break;
                if (type == 0) i.Units++;                             // DRHD
                p += len;
            }
            return i;
        }

        /// <summary>AMD IOMMU specification, IVRS: IVinfo at 36 (bit 1 is the DMA remapping opt-in), blocks from 48.</summary>
        public static IommuInfo ParseIvrs(byte[] t)
        {
            IommuInfo i = new IommuInfo();
            if (!ValidAcpi(t, "IVRS", 48, i)) return i;
            uint iv = BitConverter.ToUInt32(t, 36);
            i.Flags = (byte)iv; i.OptIn = (iv & 2) != 0; i.AddressWidth = (int)((iv >> 8) & 0x7F);
            int end = (int)BitConverter.ToUInt32(t, 4);
            HashSet<int> units = new HashSet<int>();
            for (int p = 48; p + 4 <= end;)
            {
                int type = t[p], len = BitConverter.ToUInt16(t, p + 2);
                if (len < 4 || p + len > end) break;
                // The same IOMMU appears once per block format (10h, 11h, 40h), so count by its device ID.
                if ((type == 0x10 || type == 0x11 || type == 0x40) && len >= 6) units.Add(BitConverter.ToUInt16(t, p + 4));
                p += len;
            }
            i.Units = units.Count;
            return i;
        }

        public static SystemFact IommuFact(IommuInfo i, bool listed, string err, bool vm, string vendor)
        {
            string label = vendor == "Intel" ? "IOMMU (VT-d)" : vendor == "AMD" ? "IOMMU (AMD-Vi)" : "IOMMU";
            SystemFact f = new SystemFact("Firmware", label, "Unknown", "unknown", null);
            if (vm) { f.Detail = "This is a virtual machine, so the host's IOMMU cannot be seen."; return f; }
            if (!listed) { f.Detail = "The firmware table list could not be read: " + (err ?? "unknown error"); return f; }
            if (i == null)
            {
                if (vendor != "Intel" && vendor != "AMD") { f.Detail = "This check only knows the Intel and AMD tables."; return f; }
                f.Value = "Off or not supported"; f.State = "warn";
                f.Detail = "The firmware publishes no " + (vendor == "Intel" ? "DMAR" : "IVRS") + " table, so Windows has no IOMMU to use against DMA devices.";
                f.Findings.Add(new Finding("SYS_IOMMU_OFF", "No " + (vendor == "Intel" ? "DMAR" : "IVRS") + " table"));
                return f;
            }
            if (!i.Valid) { f.Detail = "The " + i.Table + " table is there but could not be read: " + i.Error + "."; return f; }
            f.Value = "On in firmware"; f.State = "good";
            f.Detail = i.Table + " table with " + i.Units + " unit(s). DMA protection opt-in bit: " + (i.OptIn ? "set" : "not set") +
                       (i.Table == "DMAR" ? ". Interrupt remapping: " + (i.InterruptRemapping ? "yes" : "no") : "") +
                       ". This shows what the firmware offers. Kernel DMA Protection shows whether Windows uses it to block devices.";
            return f;
        }

        public static SystemFact KernelDmaFact(bool? on, int status)
        {
            if (on == null) return new SystemFact("Firmware", "Kernel DMA Protection", "Unknown", "unknown", "The kernel query failed with 0x" + status.ToString("X8") + ".");
            SystemFact f = new SystemFact("Firmware", "Kernel DMA Protection", on.Value ? "On" : "Off", on.Value ? "good" : "info",
                on.Value ? "Windows confines DMA from devices on external ports whose drivers do not support remapping. It does not vouch for cards in internal slots."
                         : "The same value msinfo32 shows. Many desktops do not support it, so off is common and is not a sign of cheating.");
            return f;
        }

        // ---- virtualization ------------------------------------------------------------------------------------

        public static string CpuVendorName(string id)
        {
            if (id == null) return null;
            if (id.IndexOf("AMD", StringComparison.OrdinalIgnoreCase) >= 0) return "AMD";
            if (id.IndexOf("Intel", StringComparison.OrdinalIgnoreCase) >= 0) return "Intel";
            return null;
        }
        private static string CpuVendor(IDictionary cpu)
        { return CpuVendorName(WmiBag.Str(cpu, "Manufacturer") ?? RegStr(Registry.LocalMachine, @"HARDWARE\DESCRIPTION\System\CentralProcessor\0", "VendorIdentifier")); }

        public static bool IsVirtualMachine(string maker, string model)
        {
            string m = (maker ?? "") + "|" + (model ?? "");
            foreach (string s in new[] { "VMware", "VirtualBox", "innotek", "QEMU", "KVM", "Xen", "Parallels", "Bochs", "|Virtual Machine" })
                if (m.IndexOf(s, StringComparison.OrdinalIgnoreCase) >= 0) return true;
            return false;
        }

        /// <summary>The firmware flag reads false while a hypervisor owns the feature, so a running hypervisor on real hardware proves it is on.</summary>
        public static SystemFact VirtualizationFact(string vendor, bool? hypervisor, bool? firmware, bool vm)
        {
            string label = vendor == "AMD" ? "SVM (AMD-V)" : vendor == "Intel" ? "VT-x" : "CPU virtualization";
            SystemFact f = new SystemFact("Virtualization", label, "Unknown", "unknown", null);
            if (vm) f.Detail = "This is a virtual machine, so the setting of the real computer cannot be seen.";
            else if (hypervisor == true) { f.Value = "On"; f.State = "info"; f.Detail = "A hypervisor is running, which needs it. The firmware flag is not used, because it reads off while a hypervisor runs."; }
            else if (firmware == true) { f.Value = "On"; f.State = "info"; f.Detail = "The processor reports it enabled in firmware. No hypervisor is running."; }
            else if (hypervisor == false && firmware == false) { f.Value = "Off"; f.State = "info"; f.Detail = "The processor reports it disabled in firmware, and no hypervisor is running."; }
            else f.Detail = firmware == false ? "The firmware flag reads off, but whether a hypervisor is running is unknown, so the flag cannot be trusted." : "Windows did not report the firmware flag.";
            return f;
        }

        // ---- VBS, HVCI, boot options ---------------------------------------------------------------------------

        public static string Decode(List<string> codes, string[] names)
        {
            List<string> l = new List<string>();
            foreach (string c in codes)
            {
                int n;
                if (!int.TryParse(c, out n) || n == 0) continue;
                l.Add(n > 0 && n < names.Length ? names[n] : "unknown service " + n);
            }
            return l.Count == 0 ? "None" : string.Join(", ", l.ToArray());
        }

        private static void DeviceGuard(CollectorResult r, WmiBag wmi)
        {
            byte[] ci; int st = Query(SystemCodeIntegrityInformation, 8, out ci, 8);
            uint? opts = st == 0 ? (uint?)BitConverter.ToUInt32(ci, 4) : null;
            DeviceGuardFacts(r, wmi.First("Win32_DeviceGuard"), opts, st);
            bool hvci = opts != null && (opts.Value & 0x400) != 0 && (opts.Value & 0x800) == 0;
            int build; int.TryParse(RegStr(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuild"), out build);
            r.Facts.Add(BlocklistFact(RegStr(Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Control\CI\Config", "VulnerableDriverBlocklistEnable"), hvci, build));
        }

        /// <summary>ci is CodeIntegrityOptions of SYSTEM_CODEINTEGRITY_INFORMATION; null when the query failed with status.</summary>
        public static void DeviceGuardFacts(CollectorResult r, IDictionary dg, uint? ci, int status)
        {
            string vbs = WmiBag.Str(dg, "VirtualizationBasedSecurityStatus");
            string avail = Decode(WmiBag.List(dg, "AvailableSecurityProperties"), PropertyNames);
            Fact(r, "Security", "Virtualization-based security", vbs == "2" ? "Running" : vbs == "1" ? "Enabled but not running" : vbs == "0" ? "Off" : "Unknown",
                 vbs == "2" ? "good" : vbs == null ? "unknown" : "info", dg == null ? "Win32_DeviceGuard could not be read." : "Available: " + avail + ".");

            List<string> conf = WmiBag.List(dg, "SecurityServicesConfigured"), run = WmiBag.List(dg, "SecurityServicesRunning");
            bool? running = ci != null ? (bool?)((ci.Value & 0x400) != 0) : dg != null ? (bool?)run.Contains("2") : null;
            bool audit = ci != null && (ci.Value & 0x800) != 0;
            string cfg = dg == null ? "unknown" : conf.Contains("2") ? "yes" : "no";
            SystemFact h = Fact(r, "Security", "Memory Integrity (HVCI)",
                 running == null ? "Unknown" : running.Value ? (audit ? "Running in audit mode only" : "Running") : cfg == "yes" ? "Turned on but not running" : "Off",
                 running == null ? "unknown" : running.Value && !audit ? "good" : "info",
                 "Configured: " + cfg + ". Running: " + (running == null ? "unknown" : running.Value ? "yes" : "no") + (ci != null ? ", from the kernel's code integrity state." : ", from Win32_DeviceGuard."));
            if (running == false && cfg == "yes") { h.State = "warn"; h.Detail += " A restart may be pending, or a driver or BIOS setting prevents it."; }

            if (dg != null)
            {
                Fact(r, "Security", "Credential Guard", run.Contains("1") ? "Running" : conf.Contains("1") ? "Configured, not running" : "Off", run.Contains("1") ? "good" : "info", "Win32_DeviceGuard");
                Fact(r, "Security", "VBS services", "Running: " + Decode(run, ServiceNames), "info", "Configured: " + Decode(conf, ServiceNames) + ".");
            }

            if (ci == null) { Fact(r, "Security", "Driver signature enforcement", "Unknown", "unknown", "The kernel query failed with 0x" + status.ToString("X8") + "."); return; }
            bool enabled = (ci.Value & 1) != 0, test = (ci.Value & 2) != 0, dbg = (ci.Value & 0x80) != 0;
            SystemFact d = Fact(r, "Security", "Driver signature enforcement", enabled ? "On" : "Off", enabled ? "good" : "bad", "CodeIntegrityOptions 0x" + ci.Value.ToString("X") + (dbg ? ", debug mode" : ""));
            if (!enabled) d.Findings.Add(new Finding("SYS_DSE_OFF", "Code integrity is not enforced in the running kernel"));
            SystemFact t = Fact(r, "Security", "Test signing", test ? "On" : "Off", test ? "bad" : "good", "Kernel code integrity state");
            if (test) t.Findings.Add(new Finding("SYS_TESTSIGNING", "The kernel accepts test-signed drivers"));
        }

        public static SystemFact BlocklistFact(string registry, bool hvciRunning, int build)
        {
            SystemFact f = new SystemFact("Security", "Vulnerable driver blocklist", "Unknown", "unknown", null);
            if (hvciRunning) { f.Value = "On"; f.State = "good"; f.Detail = "Memory Integrity is running and enforces it" + (registry == "0" ? ", although the registry switch is off." : "."); }
            else if (registry == "1") { f.Value = "On"; f.State = "good"; f.Detail = "Registry switch VulnerableDriverBlocklistEnable is 1."; }
            else if (registry == "0")
            {
                f.Value = "Off"; f.State = "warn"; f.Detail = "Registry switch VulnerableDriverBlocklistEnable is 0.";
                f.Findings.Add(new Finding("SYS_BLOCKLIST_OFF", "VulnerableDriverBlocklistEnable = 0"));
            }
            else f.Detail = "The registry switch is not set. " + (build >= 22621 ? "On this Windows version the default is on." : "On this Windows version the default is off unless Memory Integrity runs.");
            return f;
        }

        private static void BootOptions(CollectorResult r)
        {
            byte[] kd; int st = Query(SystemKernelDebuggerInformation, 2, out kd);
            string opts = RegStr(Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Control", "SystemStartOptions") ?? "";
            r.Facts.Add(DebugFact(st == 0 ? kd : null, st));
            r.Facts.Add(StartOptionsFact(opts));
            string dm = RegStr(Registry.LocalMachine, @"SOFTWARE\Policies\Microsoft\Windows\Installer", "DisableMSI");
            string ae = RegStr(Registry.LocalMachine, @"SOFTWARE\Policies\Microsoft\Windows\Installer", "AlwaysInstallElevated");
            Fact(r, "OS", "Windows Installer policy", dm == "2" ? "Installer disabled" : dm == "1" ? "Only managed apps may install" : ae == "1" ? "Packages always install elevated" : "Default", dm == "2" || dm == "1" || ae == "1" ? "warn" : "info",
                 "DisableMSI = " + (dm ?? "not set") + ", AlwaysInstallElevated = " + (ae ?? "not set"));
        }

        public static SystemFact DebugFact(byte[] info, int status)
        {
            if (info == null || info.Length < 2) return new SystemFact("Security", "Kernel debugging", "Unknown", "unknown", "The kernel query failed with 0x" + status.ToString("X8") + ".");
            bool on = info[0] != 0, attached = info[1] == 0;
            SystemFact f = new SystemFact("Security", "Kernel debugging", on ? (attached ? "On, debugger attached" : "On") : "Off", on ? "bad" : "good", "Kernel debugger state");
            if (on) f.Findings.Add(new Finding("SYS_KERNEL_DEBUG", f.Value));
            return f;
        }

        public static SystemFact StartOptionsFact(string opts)
        {
            SystemFact f = new SystemFact("OS", "Boot options", string.IsNullOrEmpty(opts) ? "None" : opts.Trim(), "info", "Options this Windows session was started with");
            foreach (string o in (opts ?? "").ToUpperInvariant().Split(' '))
                if (o == "TESTSIGNING" || o == "DEBUG" || o.StartsWith("DEBUG=", StringComparison.Ordinal) || o == "NOINTEGRITYCHECKS" || o.StartsWith("DISABLE_INTEGRITY_CHECKS", StringComparison.Ordinal) || o.StartsWith("SAFEBOOT", StringComparison.Ordinal))
                {
                    f.State = "warn";
                    if (o == "NOINTEGRITYCHECKS" || o.StartsWith("DISABLE_", StringComparison.Ordinal)) f.Findings.Add(new Finding("SYS_DSE_OFF", "Boot option " + o));
                }
            return f;
        }

        // ---- Defender ------------------------------------------------------------------------------------------

        /// <summary>0x800106BA: the Microsoft Defender service is not running, because another antivirus took over or it was switched off.</summary>
        public static bool DefenderStopped(string error) { return error != null && error.IndexOf("800106ba", StringComparison.OrdinalIgnoreCase) >= 0; }

        /// <summary>Defender's exclusions and allowed threats as the registry holds them, in the shape of MSFT_MpPreference; null when unreadable.</summary>
        public static IDictionary DefenderPreferenceFromRegistry()
        {
            const string own = @"SOFTWARE\Microsoft\Windows Defender", policy = @"SOFTWARE\Policies\Microsoft\Windows Defender";
            try
            {
                // Without this key "no exclusions" cannot be told from "not looked".
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey(own + @"\Exclusions")) if (k == null) return null;
                Hashtable p = new Hashtable();
                foreach (string[] kind in new[] { new[] { "ExclusionPath", "Paths" }, new[] { "ExclusionProcess", "Processes" }, new[] { "ExclusionExtension", "Extensions" }, new[] { "ExclusionIpAddress", "IpAddresses" } })
                {
                    List<string> names = new List<string>();
                    foreach (string root in new[] { own, policy })
                        using (RegistryKey k = Registry.LocalMachine.OpenSubKey(root + @"\Exclusions\" + kind[1]))
                            if (k != null) foreach (string n in k.GetValueNames()) if (n.Length > 0 && !names.Contains(n)) names.Add(n);
                    p[kind[0]] = names.ToArray();
                }
                List<string> ids = new List<string>(), actions = new List<string>();
                foreach (string root in new[] { own, policy })
                    using (RegistryKey k = Registry.LocalMachine.OpenSubKey(root + @"\Threats\ThreatIDDefaultAction"))
                        if (k != null) foreach (string n in k.GetValueNames()) if (n.Length > 0) { ids.Add(n); actions.Add(Convert.ToString(k.GetValue(n), CultureInfo.InvariantCulture)); }
                p["ThreatIDDefaultAction_Ids"] = ids.ToArray();
                p["ThreatIDDefaultAction_Actions"] = actions.ToArray();
                return p;
            }
            catch (SecurityException) { return null; }
            catch (UnauthorizedAccessException) { return null; }
            catch (System.IO.IOException) { return null; }
        }

        public static void Defender(CollectorResult r, WmiBag wmi, bool admin, IDictionary registry = null)
        {
            List<string> others = new List<string>();
            foreach (IDictionary a in wmi.All("AntiVirusProduct"))
            {
                string n = WmiBag.Str(a, "displayName");
                if (n != null && n.IndexOf("Defender", StringComparison.OrdinalIgnoreCase) < 0 && !others.Contains(n)) others.Add(n);
            }
            string with = others.Count == 0 ? "" : " Other antivirus registered: " + string.Join(", ", others.ToArray()) + ".";
            bool stopped = DefenderStopped(wmi.Error("MSFT_MpComputerStatus")) || DefenderStopped(wmi.Error("MSFT_MpPreference"));
            bool alone = others.Count == 0 && wmi.Error("AntiVirusProduct") == null;      // unknown is not "none": Windows Server has no such list
            IDictionary s = wmi.First("MSFT_MpComputerStatus");
            bool? rt = WmiBag.Bool(s, "RealTimeProtectionEnabled"), tp = WmiBag.Bool(s, "IsTamperProtected");
            if (s == null && stopped)
            {
                SystemFact f = Fact(r, "Security", "Defender real-time protection", "Off", others.Count > 0 ? "info" : alone ? "bad" : "warn",
                    "The Microsoft Defender service is not running (error 0x800106ba)." + (others.Count > 0 ? with + " Windows normally stops Defender then." :
                    alone ? " No other antivirus is registered." : " Whether another antivirus is installed could not be checked."));
                if (alone) f.Findings.Add(new Finding("SYS_DEFENDER_OFF", "The Defender service is not running and no other antivirus is registered"));
            }
            else if (s == null) Fact(r, "Security", "Defender real-time protection", "Unknown", "unknown", "Defender did not answer: " + (wmi.Error("MSFT_MpComputerStatus") ?? "no data") + "." + with);
            else
            {
                SystemFact f = Fact(r, "Security", "Defender real-time protection", rt == null ? "Unknown" : rt.Value ? "On" : "Off", rt == null ? "unknown" : rt.Value ? "good" : others.Count > 0 ? "info" : "bad",
                    "Mode: " + (WmiBag.Str(s, "AMRunningMode") ?? "unknown") + ". Signatures updated " + Day(WmiBag.Date(s, "AntivirusSignatureLastUpdated")) + "." + with);
                if (rt == false && alone) f.Findings.Add(new Finding("SYS_DEFENDER_OFF", "Real-time protection is off and no other antivirus is registered"));
                Fact(r, "Security", "Defender tamper protection", tp == null ? "Unknown" : tp.Value ? "On" : "Off", tp == null ? "unknown" : tp.Value ? "good" : "info", "MSFT_MpComputerStatus");
            }

            IDictionary p = wmi.First("MSFT_MpPreference");
            string from = "MSFT_MpPreference";
            if (p == null && registry != null) { p = registry; from = "Read from the registry, because Defender did not answer."; }
            List<string[]> ex = new List<string[]>();
            foreach (string kind in new[] { "ExclusionPath", "ExclusionProcess", "ExclusionExtension", "ExclusionIpAddress" })
                foreach (string v in WmiBag.List(p, kind)) ex.Add(new[] { kind.Substring(9), v });
            bool hidden = false;
            foreach (string[] e in ex) if (e[1].StartsWith("N/A:", StringComparison.OrdinalIgnoreCase)) hidden = true;
            if (p == null || hidden || !admin)
            {
                Fact(r, "Tamper", "Defender exclusions", "Unknown", "unknown", p == null ? "Defender did not answer: " + (wmi.Error("MSFT_MpPreference") ?? "no data") : "Windows only shows them to an administrator.");
                if (p == null && stopped && admin) r.Fail("Defender exclusions: Defender is not running and the registry could not be read");
                return;
            }

            SystemFact x = Fact(r, "Tamper", "Defender exclusions", ex.Count == 0 ? "None" : ex.Count + " set", ex.Count == 0 ? "good" : "warn", ex.Count == 0 ? from : "Listed in the table of Defender exclusions." + (p == registry ? " " + from : ""));
            if (ex.Count > 0)
            {
                DataTableResult t = new DataTableResult { Id = "defender-exclusions", Tab = "system", Title = "Defender exclusions", Note = stopped ? "Set in Defender, which is not running now." : "Files matching these are not scanned." };
                t.Columns.AddRange(new[] { "Kind", "Value", "Scope" });
                foreach (string[] e in ex)
                {
                    bool broad = IsBroadExclusion(e[0], e[1]);
                    t.Rows.Add(new[] { e[0], e[1], broad ? "Very wide" : "" });
                    x.Findings.Add(new Finding(broad ? "SYS_DEFENDER_BROAD_EXCLUSION" : "SYS_DEFENDER_EXCLUSION", e[0] + ": " + e[1]));
                }
                r.Tables.Add(t);
            }

            List<string> ids = WmiBag.List(p, "ThreatIDDefaultAction_Ids"), acts = WmiBag.List(p, "ThreatIDDefaultAction_Actions"), allowed = new List<string>();
            for (int i = 0; i < ids.Count && i < acts.Count; i++) if (acts[i] == "6") allowed.Add(ids[i]);   // 6 = Allow
            SystemFact al = Fact(r, "Tamper", "Threats allowed in Defender", allowed.Count == 0 ? "None" : allowed.Count.ToString(CultureInfo.InvariantCulture), allowed.Count == 0 ? "good" : "warn", allowed.Count == 0 ? from : "Threat IDs " + string.Join(", ", allowed.ToArray()));
            if (allowed.Count > 0) al.Findings.Add(new Finding("SYS_DEFENDER_ALLOWED_THREAT", al.Detail));
        }

        public static bool IsBroadExclusion(string kind, string value)
        {
            string v = (value ?? "").Trim().Trim('"').TrimEnd('*').TrimEnd('\\');
            if (kind == "Extension") { v = v.TrimStart('*', '.').ToLowerInvariant(); return v == "" || v == "exe" || v == "dll" || v == "sys" || v == "bat" || v == "cmd" || v == "msi" || v == "ps1"; }
            if (kind != "Path") return false;
            string u = v.ToUpperInvariant();
            if (u.Length <= 2) return true;                                              // whole drive or everything
            string rest = u.Length > 3 && u[1] == ':' ? u.Substring(3) : u;
            if (rest == "USERS" || rest == "WINDOWS" || rest == "PROGRAM FILES" || rest == "PROGRAM FILES (X86)" || rest == "PROGRAMDATA") return true;
            string[] parts = rest.Split('\\');
            if (parts.Length == 2 && parts[0] == "USERS") return true;
            return parts.Length == 3 && parts[0] == "USERS" && (parts[2] == "DOWNLOADS" || parts[2] == "APPDATA" || parts[2] == "DESKTOP");
        }

        // ---- signs that history was switched off -----------------------------------------------------------------

        private static void Tampering(CollectorResult r)
        {
            // Prefetch and the Background Activity Moderator belong to the artifact scanners.
            ServiceFact(r, "EventLog", "Windows Event Log service", "SYS_EVENTLOG_OFF", "events are not recorded");
            ServiceFact(r, "PcaSvc", "Program Compatibility Assistant", "SYS_HISTORY_SERVICE_OFF", "its launch history is not kept");
        }

        private static void ServiceFact(CollectorResult r, string svc, string name, string rule, string effect)
        {
            string key = @"SYSTEM\CurrentControlSet\Services\" + svc, start = RegStr(Registry.LocalMachine, key, "Start");
            SystemFact f = Fact(r, "Tamper", name, start == null ? "Not installed" : start == "4" ? "Disabled" : "Enabled", start == null ? "unknown" : start == "4" ? "warn" : "good", "Start = " + (start ?? "missing"));
            if (start == "4") f.Findings.Add(new Finding(rule, svc + " is disabled, so " + effect));
        }

        // ---- root certificates ---------------------------------------------------------------------------------

        private static void RootCertificates(CollectorResult r, ScanContext ctx)
        {
            HashSet<string> windows = null;
            string json;
            try { if (ctx.Rules.TryGetValue("rules.SYS_.json", out json)) windows = WindowsRoots(json); }
            catch (FormatException ex) { r.Fail("rules.SYS_.json", ex); }
            byte[] ctl;                                                // Microsoft's list of the roots Windows trusts, as Windows last fetched it
            using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\SystemCertificates\AuthRoot\AutoUpdate")) ctl = k == null ? null : k.GetValue("EncodedCtl") as byte[];
            RootCertificateFacts(r, ReadStore(r, "Root", StoreLocation.LocalMachine), ReadStore(r, "Root", StoreLocation.CurrentUser), ReadStore(r, "AuthRoot", StoreLocation.LocalMachine), ctl, windows);
        }

        private static X509Certificate2Collection ReadStore(CollectorResult r, string name, StoreLocation where)
        {
            X509Store s = new X509Store(name, where);
            try { s.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly); return s.Certificates; }
            catch (Exception ex) { r.Fail("Certificate store " + where + "\\" + name, ex); return null; }
            finally { s.Close(); }
        }

        /// <summary>SHA-1 thumbprints of the roots that Windows itself installs, from "windowsRoots" in rules.SYS_.json; null when missing.</summary>
        public static HashSet<string> WindowsRoots(string json)
        {
            Dictionary<string, object> root = HwJson.Parse(json) as Dictionary<string, object>, list;
            object o;
            if (root == null || !root.TryGetValue("windowsRoots", out o) || (list = o as Dictionary<string, object>) == null || list.Count == 0) return null;
            return new HashSet<string>(list.Keys, StringComparer.OrdinalIgnoreCase);
        }

        private static bool Contains(byte[] data, byte[] part)
        {
            for (int i = 0; data != null && i <= data.Length - part.Length; i++)
            {
                int k = 0;
                while (k < part.Length && data[i + k] == part[k]) k++;
                if (k == part.Length) return true;
            }
            return false;
        }

        /// <summary>Lists roots that come neither with Windows nor from Microsoft's root program. A null collection could not be read.</summary>
        public static void RootCertificateFacts(CollectorResult r, X509Certificate2Collection machine, X509Certificate2Collection user, X509Certificate2Collection thirdParty, byte[] ctl, HashSet<string> windows)
        {
            const string name = "Added root certificates";
            if (machine != null && machine.Count == 0) machine = null;      // Windows always has some, so an empty list was not really read
            if (windows == null || thirdParty == null || (machine == null && user == null))
            {
                Fact(r, "Security", name, "Unknown", "unknown", windows == null ? "The list of Windows' own root certificates is missing." : "Windows' certificate stores could not be read, so added certificates cannot be told from its own.");
                return;
            }
            HashSet<string> known = new HashSet<string>(windows, StringComparer.OrdinalIgnoreCase);
            foreach (X509Certificate2 c in thirdParty) known.Add(c.Thumbprint);
            DataTableResult t = new DataTableResult { Id = "root-certificates", Tab = "system", Title = "Added root certificates",
                Note = "Trusted root certificates that neither come with Windows nor are on Microsoft's list. A file signed with a self-made certificate looks validly signed on this PC while its root is here. The user store is the one of the account that ran the scan." };
            t.Columns.AddRange(new[] { "Subject", "Store", "Thumbprint", "Valid from (UTC)", "Valid until (UTC)" });
            List<string> subjects = new List<string>();
            for (int i = 0; i < 2; i++)
                foreach (X509Certificate2 c in (i == 0 ? machine : user) ?? new X509Certificate2Collection())
                {
                    if (!known.Add(c.Thumbprint) || Contains(ctl, c.GetCertHash())) continue;     // the user store also shows those of the machine
                    string subject = Trim(c.Subject) ?? "(no name)";
                    if (subject.Length > 200) subject = subject.Substring(0, 200) + "...";
                    if (subjects.Count < 5) subjects.Add(subject);
                    t.Rows.Add(new[] { subject, i == 0 ? "This PC" : "User", c.Thumbprint, Day(c.NotBefore.ToUniversalTime()), Day(c.NotAfter.ToUniversalTime()) });
                }
            string part = machine == null ? " The store of this PC could not be read." : user == null ? " The store of the user could not be read." : "";
            if (t.Rows.Count == 0)
            {
                Fact(r, "Security", name, part.Length > 0 ? "Unknown" : "None", part.Length > 0 ? "unknown" : "good", "Every trusted root certificate found comes with Windows or is on Microsoft's list." + part);
                return;
            }
            SystemFact f = Fact(r, "Security", name, t.Rows.Count.ToString(CultureInfo.InvariantCulture), "warn", "Listed in the table of added root certificates." + part);
            f.Findings.Add(new Finding("SYS_ROOT_CUSTOM", string.Join("; ", subjects.ToArray()) + (t.Rows.Count > subjects.Count ? "; and " + (t.Rows.Count - subjects.Count) + " more" : "")));
            r.Tables.Add(t);
        }

        // ---- kernel drivers ------------------------------------------------------------------------------------

        private sealed class Drv
        {
            public string Name, Service, Path, Start, Company, Signer, Version, Sha256, Raw;
            public bool Loaded, Registered, Exists, Inspected;
        }

        /// <summary>RTL_PROCESS_MODULES on x64: a count, then 296-byte entries whose ANSI path starts at 40.</summary>
        public static List<string> ParseModules(byte[] b)
        {
            List<string> l = new List<string>();
            if (b == null || b.Length < 8) return l;
            uint n = BitConverter.ToUInt32(b, 0);
            for (uint i = 0; i < n; i++)
            {
                long at = 8 + 296L * i;
                if (at + 296 > b.Length) break;
                int s = (int)at + 40, e = s;
                while (e < s + 256 && b[e] != 0) e++;
                if (e > s) l.Add(Encoding.Default.GetString(b, s, e - s));
            }
            return l;
        }

        /// <summary>
        /// Kernel paths that PathTools leaves alone: from the root of the system drive, or relative. The kernel puts \SystemRoot\
        /// before a relative driver path, so "Temp\x.sys" is C:\Windows\Temp\x.sys.
        /// </summary>
        public static string DriverPath(PathTools paths, string raw)
        {
            if (string.IsNullOrEmpty(raw)) return null;
            string p = paths.Normalize(raw);
            if (p == null && raw.Length > 1 && raw[0] == '\\' && raw[1] != '\\' && raw[1] != '?' && !raw.StartsWith("\\Device\\", StringComparison.OrdinalIgnoreCase)) p = paths.Normalize(paths.SystemDrive + raw);
            if (p != null) return p;
            string rel = raw.Trim().Trim('\0', '"').Replace('/', '\\');
            return rel.Length > 0 && rel.IndexOfAny(new[] { ':', '{', '%' }) < 0 && rel[0] != '\\' ? paths.Normalize(paths.WindowsDir.TrimEnd('\\') + "\\" + rel) : null;
        }

        public static bool IsOddDriverPath(PathTools paths, string path)
        {
            if (path == null) return false;
            string w = paths.WindowsDir.TrimEnd('\\') + "\\", d = paths.SystemDrive + "\\";
            if (path.StartsWith(w + "Temp\\", StringComparison.OrdinalIgnoreCase)) return true;
            foreach (string ok in new[] { w, d + "Program Files\\", d + "Program Files (x86)\\", d + "ProgramData\\Microsoft\\Windows Defender\\" })
                if (path.StartsWith(ok, StringComparison.OrdinalIgnoreCase)) return false;
            foreach (string bad in new[] { "\\Users\\", "\\Temp\\", "\\AppData\\", "\\$Recycle.Bin\\" })
                if (path.IndexOf(bad, StringComparison.OrdinalIgnoreCase) >= 0) return true;
            return false;
        }

        public static void LoadKnownDrivers(string json, Dictionary<string, KnownDriver> byHash, Dictionary<string, KnownDriver> byName)
        {
            Dictionary<string, object> root = HwJson.Parse(json) as Dictionary<string, object>;
            object o;
            if (root == null || !root.TryGetValue("drivers", out o) || !(o is List<object>)) return;
            foreach (object e in (List<object>)o)
            {
                Dictionary<string, object> d = (Dictionary<string, object>)e;
                KnownDriver k = new KnownDriver { Note = (string)d["note"], Mapper = (bool)d["mapper"] };
                List<string> names = new List<string>();
                foreach (object n in (List<object>)d["names"]) { names.Add((string)n); byName[(string)n] = k; }
                k.Names = names.ToArray();
                foreach (object h in (List<object>)d["sha256"]) byHash[(string)h] = k;
            }
        }

        private static void Drivers(CollectorResult r, ScanContext ctx)
        {
            Dictionary<string, KnownDriver> byHash = new Dictionary<string, KnownDriver>(StringComparer.OrdinalIgnoreCase), byName = new Dictionary<string, KnownDriver>(StringComparer.OrdinalIgnoreCase);
            string json;
            if (ctx.Rules.TryGetValue("pci.json", out json)) LoadKnownDrivers(json, byHash, byName);
            else r.Fail("pci.json is missing, so drivers were not compared with the list of abused drivers");

            Dictionary<string, Drv> all = new Dictionary<string, Drv>(StringComparer.OrdinalIgnoreCase);
            byte[] mods; int st = QueryModules(out mods);
            if (st != 0) r.Fail("Loaded driver list: the kernel query failed with 0x" + st.ToString("X8"));
            else foreach (string raw in ParseModules(mods))
                {
                    string p = DriverPath(ctx.Paths, raw);
                    Drv d = Get(all, p ?? raw); d.Loaded = true; d.Raw = raw; d.Path = p; d.Name = PathTools.FileNameOf(p ?? raw);
                }
            using (RegistryKey sk = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services"))
            {
                if (sk == null) r.Fail("The service list could not be opened");
                else foreach (string s in sk.GetSubKeyNames())
                    {
                        try
                        {
                            using (RegistryKey k = sk.OpenSubKey(s))
                            {
                                object type = k == null ? null : k.GetValue("Type");
                                if (!(type is int) || ((int)type & 3) == 0 || (int)type > 15) continue;     // 1 kernel driver, 2 file system driver
                                string img = Convert.ToString(k.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames), CultureInfo.InvariantCulture);
                                if (string.IsNullOrEmpty(img)) img = "System32\\drivers\\" + s + ".sys";
                                string p = DriverPath(ctx.Paths, img);
                                Drv d = Get(all, p ?? img);
                                d.Registered = true; d.Service = d.Service == null ? s : d.Service + ", " + s; if (d.Raw == null) d.Raw = img;
                                d.Path = p; d.Name = PathTools.FileNameOf(p ?? img); d.Start = StartName(k.GetValue("Start"));
                            }
                        }
                        catch (System.Security.SecurityException ex) { r.Fail("Service " + s, ex); }
                        catch (UnauthorizedAccessException ex) { r.Fail("Service " + s, ex); }
                        catch (IOException ex) { r.Fail("Service " + s, ex); }
                    }
            }

            List<Drv> list = new List<Drv>(all.Values);
            ParallelOptions po = new ParallelOptions { MaxDegreeOfParallelism = Math.Min(4, Math.Max(1, ctx.Threads)), CancellationToken = ctx.Token };
            try
            {
                Parallel.ForEach(list, po, delegate(Drv d)
                {
                    try { Inspect(d, byName); }
                    catch (Exception ex) { if (d.Exists) r.Fail("Driver " + d.Path, ex); }
                    d.Inspected = true;
                });
            }
            catch (OperationCanceledException)
            {
                int left = 0;
                foreach (Drv d in list) if (!d.Inspected) left++;
                r.Fail("Kernel drivers: stopped before " + left + " of " + list.Count + " driver files were checked");
            }
            list.Sort(delegate(Drv a, Drv b) { int c = b.Loaded.CompareTo(a.Loaded); return c != 0 ? c : string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase); });

            DataTableResult t = new DataTableResult { Id = "drivers", Tab = "system", Title = "Kernel drivers",
                Note = "Loaded drivers first, then registered ones. The signer is the name in the file's own signature and is not verified here; most Windows drivers are signed through a catalog and show none." };
            t.Columns.AddRange(new[] { "Name", "State", "Start", "Company", "Signer", "Version", "Path", "SHA-256", "Note" });
            foreach (Drv d in list)
            {
                KnownDriver k = null; bool exact = d.Sha256 != null && byHash.TryGetValue(d.Sha256, out k);
                if (!exact) byName.TryGetValue(d.Name ?? "", out k);
                string note = "";
                if (k != null)
                {
                    note = k.Note + (exact ? " (known vulnerable build)" : " (name only)");
                    SystemFact f = Fact(r, "Tamper", "Driver " + d.Name, d.Loaded ? "Loaded" : d.Exists || !d.Inspected ? "Registered, not loaded" : "Registered, file missing", exact ? "warn" : "info", note + ". " + (d.Path ?? d.Raw));
                    if (exact) f.Findings.Add(new Finding(k.Mapper ? "SYS_MAPPER_DRIVER" : "SYS_VULN_DRIVER", d.Name + ": " + k.Note + ", SHA-256 " + d.Sha256));
                    else if (k.Mapper) f.Findings.Add(new Finding("SYS_MAPPER_DRIVER_NAME", d.Name + ": " + k.Note));
                }
                if (IsOddDriverPath(ctx.Paths, d.Path))
                {
                    note = Join("; ", note.Length == 0 ? null : note, "unusual folder");
                    Fact(r, "Tamper", "Driver " + d.Name, d.Loaded ? "Loaded from an unusual folder" : "Registered in an unusual folder", "warn", d.Path).Findings.Add(new Finding("SYS_DRIVER_ODD_PATH", d.Path));
                }
                // dump_*.sys are in-memory copies of the storage stack for crash dumps and never have a file.
                if (d.Loaded && d.Path != null && d.Inspected && !d.Exists && !d.Name.StartsWith("dump_", StringComparison.OrdinalIgnoreCase))
                {
                    note = Join("; ", note.Length == 0 ? null : note, "file is gone");
                    Fact(r, "Tamper", "Driver " + d.Name, "Loaded, but its file is gone", "warn", d.Path).Findings.Add(new Finding("SYS_DRIVER_FILE_GONE", d.Path));
                }
                if (!d.Inspected) note = Join("; ", note.Length == 0 ? null : note, "file not checked");
                t.Rows.Add(new[] { d.Name ?? "", d.Loaded ? "Loaded" : "Registered", d.Start ?? "", d.Company ?? "", d.Signer ?? "", d.Version ?? "", d.Path ?? d.Raw ?? "", d.Sha256 ?? "", note });
            }
            r.Tables.Add(t);
        }

        private static Drv Get(Dictionary<string, Drv> all, string key) { Drv d; if (!all.TryGetValue(key, out d)) all[key] = d = new Drv(); return d; }

        private static string StartName(object v)
        {
            if (!(v is int)) return null;
            switch ((int)v) { case 0: return "Boot"; case 1: return "System"; case 2: return "Automatic"; case 3: return "On demand"; case 4: return "Disabled"; default: return v.ToString(); }
        }

        private static void Inspect(Drv d, Dictionary<string, KnownDriver> byName)
        {
            if (d.Path == null) return;
            d.Exists = File.Exists(d.Path);
            if (!d.Exists) return;
            FileVersionInfo v = FileVersionInfo.GetVersionInfo(d.Path);
            d.Company = Trim(v.CompanyName); d.Version = Trim(v.FileVersion);
            if (d.Company != null && d.Company.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase) && !byName.ContainsKey(d.Name)) return;
            using (FileStream fs = new FileStream(d.Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16))
            using (SHA256CryptoServiceProvider sha = new SHA256CryptoServiceProvider())
                d.Sha256 = BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "").ToLowerInvariant();
            try { using (X509Certificate2 c = new X509Certificate2(X509Certificate.CreateFromSignedFile(d.Path))) d.Signer = c.GetNameInfo(X509NameType.SimpleName, false); }
            catch (CryptographicException) { }                        // no embedded signature
        }

        // ---- helpers -------------------------------------------------------------------------------------------

        internal static string Trim(string s) { return string.IsNullOrWhiteSpace(s) ? null : s.Trim(); }
        private static string Prefix(string p, string s) { return s == null ? null : p + s; }
        private static string Day(DateTime? d) { return d == null ? "unknown" : d.Value.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture); }
        internal static string Join(string sep, params string[] parts)
        {
            List<string> l = new List<string>();
            foreach (string p in parts) if (!string.IsNullOrWhiteSpace(p)) l.Add(p.Trim());
            return l.Count == 0 ? null : string.Join(sep, l.ToArray());
        }
        public static string Bytes(long n)
        {
            string[] u = { "B", "KB", "MB", "GB", "TB", "PB" }; double d = n; int i = 0;
            while (d >= 1024 && i < u.Length - 1) { d /= 1024; i++; }
            return d.ToString(i == 0 ? "0" : "0.#", CultureInfo.InvariantCulture) + " " + u[i];
        }
        public static string Span(TimeSpan t)
        {
            if (t.TotalDays >= 1) return (int)t.TotalDays + " d " + t.Hours + " h";
            return t.TotalHours >= 1 ? t.Hours + " h " + t.Minutes + " min" : Math.Max(0, t.Minutes) + " min";
        }
        internal static string RegStr(RegistryKey root, string key, string value)
        {
            using (RegistryKey k = root.OpenSubKey(key))
            {
                object v = k == null ? null : k.GetValue(value);
                return v == null ? null : Trim(Convert.ToString(v, CultureInfo.InvariantCulture));
            }
        }
        internal static string BiosValue(string name)
        {
            try { return RegStr(Registry.LocalMachine, @"HARDWARE\DESCRIPTION\System\BIOS", name); }
            catch (System.Security.SecurityException) { return null; }
            catch (UnauthorizedAccessException) { return null; }
            catch (IOException) { return null; }
        }

        private static int Query(int cls, int size, out byte[] data) { return Query(cls, size, out data, 0); }
        // lengthField: some classes want their own size in the first ULONG.
        private static int Query(int cls, int size, out byte[] data, uint lengthField)
        {
            data = new byte[size]; uint got;
            if (lengthField != 0) Buffer.BlockCopy(BitConverter.GetBytes(lengthField), 0, data, 0, 4);
            return NtQuerySystemInformation(cls, data, (uint)size, out got);
        }
        private static int QueryModules(out byte[] data)
        {
            uint size = 1 << 18, got; int st = StatusInfoLengthMismatch; data = null;
            for (int i = 0; i < 6 && st == StatusInfoLengthMismatch; i++)
            {
                data = new byte[size];
                st = NtQuerySystemInformation(SystemModuleInformation, data, size, out got);
                size = Math.Min(Math.Max(size * 2, got + 4096), 1 << 26);
            }
            return st;
        }

        private static List<string> AcpiTables(out string err)
        {
            err = null;
            uint n = EnumSystemFirmwareTables(AcpiProvider, null, 0);
            if (n == 0 || n > 1 << 20) { err = "error " + Marshal.GetLastWin32Error(); return null; }
            byte[] b = new byte[n]; uint got = EnumSystemFirmwareTables(AcpiProvider, b, n);
            if (got == 0 || got > n) { err = "error " + Marshal.GetLastWin32Error(); return null; }
            List<string> l = new List<string>();
            for (int i = 0; i + 4 <= got; i += 4) l.Add(Encoding.ASCII.GetString(b, i, 4));
            return l;
        }
        private static byte[] ReadAcpi(string sig)
        {
            uint id = BitConverter.ToUInt32(Encoding.ASCII.GetBytes(sig), 0);       // the four characters in memory order
            uint n = GetSystemFirmwareTable(AcpiProvider, id, null, 0);
            if (n == 0 || n > 1 << 24) return null;
            byte[] b = new byte[n]; uint got = GetSystemFirmwareTable(AcpiProvider, id, b, n);
            return got == 0 || got > n ? null : b;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct TpmDeviceInfo { public uint StructVersion, TpmVersion, TpmInterfaceType, TpmImpRevision; }

        [DllImport("ntdll.dll")]
        private static extern int NtQuerySystemInformation(int cls, [In, Out] byte[] info, uint length, out uint returned);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint EnumSystemFirmwareTables(uint provider, [Out] byte[] buffer, uint size);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint GetSystemFirmwareTable(uint provider, uint table, [Out] byte[] buffer, uint size);
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFirmwareType(out uint type);
        [DllImport("kernel32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool IsProcessorFeaturePresent(int feature);
        [DllImport("kernel32.dll")]
        private static extern ulong GetTickCount64();
        [DllImport("tbs.dll")]
        private static extern uint Tbsi_GetDeviceInfo(uint size, ref TpmDeviceInfo info);
    }
}
