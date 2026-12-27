// Authenticode verification: embedded signature first, then the system catalogs. No UI, no network, no revocation.
namespace PcCheck
{
    using System;
    using System.Collections.Concurrent;
    using System.ComponentModel;
    using System.IO;
    using System.Runtime.InteropServices;
    using System.Security.Cryptography;
    using System.Text;
    using System.Threading;
    using Microsoft.Win32.SafeHandles;

    public sealed class TrustResult
    {
        public SigState State = SigState.NotChecked;
        public string Publisher;       // set for untrusted signatures too: a name is only proven when State is Valid or Catalog
        public int Code;               // HRESULT of the deciding WinVerifyTrust call
        public string Catalog;
        public bool? MicrosoftRoot;    // only tested when the signer calls itself Microsoft
        public string Detail;
        public bool Trusted { get { return State == SigState.Valid || State == SigState.Catalog; } }
    }

    /// <summary>Holds the catalog contexts of one worker thread. Not thread-safe; create one per thread.</summary>
    public sealed class TrustVerifier : IDisposable
    {
        private static readonly Guid GenericVerifyV2 = new Guid("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");
        private static readonly Guid DriverActionVerify = new Guid("F750E6C3-38EE-11D1-85E5-00C04FC295EE");

        // Thousands of system files share a few catalogs, so the catalog's own signature is checked once.
        private readonly ConcurrentDictionary<string, TrustResult> _catalogs;
        private readonly string _windows;
        private IntPtr _cat256, _cat1;
        private bool _opened;

        public TrustVerifier(string windowsDir, ConcurrentDictionary<string, TrustResult> catalogCache)
        {
            _windows = windowsDir.TrimEnd('\\') + "\\";
            _catalogs = catalogCache;
        }

        public string CatalogProblem { get; private set; }

        /// <param name="path">Path in \\?\ form.</param>
        /// <param name="file">Open handle with read access, so the bytes checked are the bytes parsed.</param>
        /// <param name="embedded">False when the file cannot hold a signature (scripts, a PE without a certificate table).</param>
        public TrustResult Verify(string path, SafeFileHandle file, bool embedded, bool catalog)
        {
            TrustResult best = new TrustResult { State = SigState.Unsigned, Code = unchecked((int)0x800B0100) };
            if (embedded) best = VerifyEmbedded(path, file);
            if (best.Trusted || !catalog) return best;
            TrustResult cat = VerifyCatalog(path, file);
            if (cat == null) return best;
            // A failed catalog lookup must not turn "could not check" into "unsigned".
            return cat.Trusted || best.State == SigState.Unsigned ? cat : best;
        }

        private TrustResult VerifyEmbedded(string path, SafeFileHandle file)
        {
            // The MSI provider opens the file itself as structured storage and does not take \\?\ paths.
            bool msi = path.EndsWith(".msi", StringComparison.OrdinalIgnoreCase);
            string plain = path.StartsWith("\\\\?\\", StringComparison.Ordinal) ? path.Substring(4) : path;
            bool useHandle = !msi || plain.Length >= 260;
            WINTRUST_FILE_INFO info = new WINTRUST_FILE_INFO();
            info.cbStruct = Marshal.SizeOf(typeof(WINTRUST_FILE_INFO));
            info.pcwszFilePath = useHandle ? path : plain;
            info.hFile = useHandle ? file.DangerousGetHandle() : IntPtr.Zero;
            info.pgKnownSubject = IntPtr.Zero;
            IntPtr p = Marshal.AllocHGlobal(info.cbStruct);
            bool built = false;
            try
            {
                Marshal.StructureToPtr(info, p, false);
                built = true;
                TrustResult r = Call(1, p);
                GC.KeepAlive(file);
                return r;
            }
            finally
            {
                if (built) Marshal.DestroyStructure(p, typeof(WINTRUST_FILE_INFO));
                Marshal.FreeHGlobal(p);
            }
        }

        private void OpenContexts()
        {
            if (_opened) return;
            _opened = true;
            Guid g = DriverActionVerify;
            if (!CryptCATAdminAcquireContext2(out _cat256, ref g, "SHA256", IntPtr.Zero, 0)) { _cat256 = IntPtr.Zero; CatalogProblem = "SHA256 catalogs: " + LastError(); }
            if (!CryptCATAdminAcquireContext2(out _cat1, ref g, "SHA1", IntPtr.Zero, 0)) { _cat1 = IntPtr.Zero; CatalogProblem = "SHA1 catalogs: " + LastError(); }
        }

        /// <summary>Null when no catalog lists the file.</summary>
        private TrustResult VerifyCatalog(string path, SafeFileHandle file)
        {
            OpenContexts();
            if (_cat256 == IntPtr.Zero && _cat1 == IntPtr.Zero) return new TrustResult { State = SigState.Error, Detail = CatalogProblem };
            TrustResult first = null;
            foreach (IntPtr admin in new[] { _cat256, _cat1 })
            {
                if (admin == IntPtr.Zero) continue;
                byte[] hash = new byte[64];
                int size = hash.Length;
                if (!CryptCATAdminCalcHashFromFileHandle2(admin, file, ref size, hash, 0)) return new TrustResult { State = SigState.Error, Detail = "catalog hash: " + LastError() };
                Array.Resize(ref hash, size);
                IntPtr context = IntPtr.Zero;
                try
                {
                    for (int i = 0; i < 8; i++)
                    {
                        context = CryptCATAdminEnumCatalogFromHash(admin, hash, size, 0, ref context);    // also frees the previous one
                        if (context == IntPtr.Zero) break;
                        CATALOG_INFO ci = new CATALOG_INFO();
                        ci.cbStruct = Marshal.SizeOf(typeof(CATALOG_INFO));
                        if (!CryptCATCatalogInfoFromContext(context, ref ci, 0)) continue;
                        TrustResult r = CheckMember(ci.wszCatalogFile, path, file, hash, admin);
                        if (r.Trusted) return r;
                        if (first == null) first = r;
                    }
                }
                finally { if (context != IntPtr.Zero) CryptCATAdminReleaseCatalogContext(admin, context, 0); }
            }
            return first;
        }

        private TrustResult CheckMember(string catalog, string path, SafeFileHandle file, byte[] hash, IntPtr admin)
        {
            // Inside the Windows folder the catalog database's own hash match is accepted once the catalog has verified.
            bool system = path.Length > 4 + _windows.Length && string.Compare(path, 4, _windows, 0, _windows.Length, StringComparison.OrdinalIgnoreCase) == 0;
            TrustResult cached;
            if (system && _catalogs.TryGetValue(catalog, out cached)) return cached;

            string tag = Hex(hash, true);
            GCHandle pin = GCHandle.Alloc(hash, GCHandleType.Pinned);
            IntPtr p = IntPtr.Zero;
            bool built = false;
            try
            {
                WINTRUST_CATALOG_INFO info = new WINTRUST_CATALOG_INFO();
                info.cbStruct = Marshal.SizeOf(typeof(WINTRUST_CATALOG_INFO));
                info.dwCatalogVersion = 0;
                info.pcwszCatalogFilePath = catalog;
                info.pcwszMemberTag = tag;
                info.pcwszMemberFilePath = path;
                info.hMemberFile = file.DangerousGetHandle();
                info.pbCalculatedFileHash = pin.AddrOfPinnedObject();
                info.cbCalculatedFileHash = hash.Length;
                info.pcCatalogContext = IntPtr.Zero;
                info.hCatAdmin = admin;
                p = Marshal.AllocHGlobal(info.cbStruct);
                Marshal.StructureToPtr(info, p, false);
                built = true;
                TrustResult r = Call(2, p);
                GC.KeepAlive(file);
                if (r.State == SigState.Valid) r.State = SigState.Catalog;
                r.Catalog = catalog;
                if (system && r.Trusted) _catalogs[catalog] = r;
                return r;
            }
            finally
            {
                if (built) Marshal.DestroyStructure(p, typeof(WINTRUST_CATALOG_INFO));
                if (p != IntPtr.Zero) Marshal.FreeHGlobal(p);
                pin.Free();
            }
        }

        private static TrustResult Call(int choice, IntPtr subject)
        {
            WINTRUST_DATA d = new WINTRUST_DATA();
            d.cbStruct = Marshal.SizeOf(typeof(WINTRUST_DATA));
            d.pPolicyCallbackData = IntPtr.Zero;
            d.pSIPClientData = IntPtr.Zero;
            d.dwUIChoice = 2;                                      // WTD_UI_NONE
            d.fdwRevocationChecks = 0;                             // WTD_REVOKE_NONE
            d.dwUnionChoice = choice;                              // 1 file, 2 catalog
            d.pUnion = subject;
            d.dwStateAction = 1;                                   // WTD_STATEACTION_VERIFY
            d.hWVTStateData = IntPtr.Zero;
            d.pwszURLReference = IntPtr.Zero;
            d.dwProvFlags = 0x10 | 0x1000;                         // REVOCATION_CHECK_NONE | CACHE_ONLY_URL_RETRIEVAL
            d.dwUIContext = 0;
            d.pSignatureSettings = IntPtr.Zero;
            IntPtr noWindow = new IntPtr(-1);
            Guid action = GenericVerifyV2;
            TrustResult r = new TrustResult();
            try
            {
                r.Code = WinVerifyTrust(noWindow, ref action, ref d);
                r.State = StateFromCode(r.Code);
                if (r.State != SigState.Unsigned) ReadSigner(d.hWVTStateData, r);
                if (!r.Trusted) r.Detail = Describe(r.Code);
                else if (r.MicrosoftRoot == false)                 // trusted only through a root somebody installed on this PC
                {
                    r.State = SigState.Untrusted;
                    r.Detail = "the signer calls itself " + r.Publisher + ", but the certificate chain does not end in a known Microsoft root";
                }
            }
            finally
            {
                d.dwStateAction = 2;                               // WTD_STATEACTION_CLOSE
                WinVerifyTrust(noWindow, ref action, ref d);
            }
            return r;
        }

        private static void ReadSigner(IntPtr state, TrustResult r)
        {
            if (state == IntPtr.Zero) return;
            IntPtr prov = WTHelperProvDataFromStateData(state);
            IntPtr signer = prov == IntPtr.Zero ? IntPtr.Zero : WTHelperGetProvSignerFromChain(prov, 0, false, 0);
            if (signer == IntPtr.Zero) return;
            IntPtr provCert = WTHelperGetProvCertFromChain(signer, 0);
            IntPtr cert = provCert == IntPtr.Zero ? IntPtr.Zero : Marshal.ReadIntPtr(provCert, IntPtr.Size);   // CRYPT_PROVIDER_CERT.pCert
            if (cert == IntPtr.Zero) return;
            r.Publisher = CertName(cert, 3, "2.5.4.3") ?? CertName(cert, 4, null);
            CRYPT_PROVIDER_SGNR s = (CRYPT_PROVIDER_SGNR)Marshal.PtrToStructure(signer, typeof(CRYPT_PROVIDER_SGNR));
            if (s.cbStruct < Marshal.SizeOf(typeof(CRYPT_PROVIDER_SGNR)) || s.pChainContext == IntPtr.Zero) return;
            // WinVerifyTrust can be set to accept test roots, so its yes is compared with the chain's own error status.
            int chain = Marshal.ReadInt32(s.pChainContext, 4);              // CERT_CHAIN_CONTEXT.TrustStatus.dwErrorStatus
            if (r.State == SigState.Valid && (chain & 0x04010024) != 0)     // EXPLICIT_DISTRUST, PARTIAL_CHAIN, UNTRUSTED_ROOT, REVOKED
            {
                r.State = SigState.Untrusted;
                r.Code = unchecked((int)((chain & 0x04000000) != 0 ? 0x800B0111 : (chain & 4) != 0 ? 0x800B010C : (chain & 0x20) != 0 ? 0x800B0109 : 0x800B010A));
            }
            if (r.Publisher == null || !r.Publisher.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase)) return;
            bool? classic = PolicyAccepts(s.pChainContext, 0), application = PolicyAccepts(s.pChainContext, 0x20000);
            if (classic == true || application == true || IsNewerMicrosoftRoot(signer, s.csCertChain)) r.MicrosoftRoot = true;
            else if (classic == false && application == false) r.MicrosoftRoot = false;
        }

        // SHA-256 of roots on Microsoft's PKI page that the policy check is not documented to know:
        // Identity Verification Root 2020 and ECC Product Root 2018.
        private static readonly string[] NewerRoots =
        {
            "5367f20c7ade0e2bca790915056d086b720c33c1fa2a2661acf787e3292e1270",
            "caca93b9d23d2b6fa76e8b8471931e0df3ec6f63af3cdbb936c41954a1872326"
        };

        private static bool IsNewerMicrosoftRoot(IntPtr signer, int chainLength)
        {
            if (chainLength < 1 || chainLength > 32) return false;
            IntPtr last = WTHelperGetProvCertFromChain(signer, chainLength - 1);
            IntPtr cert = last == IntPtr.Zero ? IntPtr.Zero : Marshal.ReadIntPtr(last, IntPtr.Size);
            if (cert == IntPtr.Zero) return false;
            IntPtr encoded = Marshal.ReadIntPtr(cert, IntPtr.Size);             // CERT_CONTEXT: dwCertEncodingType, pbCertEncoded, cbCertEncoded
            int size = Marshal.ReadInt32(cert, 2 * IntPtr.Size);
            if (encoded == IntPtr.Zero || size <= 0 || size > 1048576) return false;
            byte[] raw = new byte[size];
            Marshal.Copy(encoded, raw, 0, size);
            return Array.IndexOf(NewerRoots, Sha256(new ArraySource(raw), new byte[4096], CancellationToken.None)) >= 0;
        }

        /// <summary>CERT_CHAIN_POLICY_MICROSOFT_ROOT compares the root's key, so a self-made "Microsoft" root fails.</summary>
        private static bool? PolicyAccepts(IntPtr chain, int flags)
        {
            CERT_CHAIN_POLICY_PARA para = new CERT_CHAIN_POLICY_PARA();
            para.cbSize = Marshal.SizeOf(typeof(CERT_CHAIN_POLICY_PARA));
            para.dwFlags = flags;
            para.pvExtraPolicyPara = IntPtr.Zero;
            CERT_CHAIN_POLICY_STATUS status = new CERT_CHAIN_POLICY_STATUS();
            status.cbSize = Marshal.SizeOf(typeof(CERT_CHAIN_POLICY_STATUS));
            if (!CertVerifyCertificateChainPolicy(new IntPtr(7), chain, ref para, ref status)) return null;
            return status.dwError == 0;
        }

        private static string CertName(IntPtr cert, int type, string oid)
        {
            IntPtr o = oid == null ? IntPtr.Zero : Marshal.StringToHGlobalAnsi(oid);
            try
            {
                StringBuilder sb = new StringBuilder(512);
                if (CertGetNameString(cert, type, 0, o, sb, sb.Capacity) <= 1) return null;
                string s = PeInfo.Clean(sb.ToString(), 256);
                return s.Length == 0 ? null : s;
            }
            finally { if (o != IntPtr.Zero) Marshal.FreeHGlobal(o); }
        }

        public static SigState StateFromCode(int code)
        {
            switch (unchecked((uint)code))
            {
                case 0: return SigState.Valid;
                case 0x800B0100:                                   // TRUST_E_NOSIGNATURE
                case 0x800B0001:                                   // TRUST_E_PROVIDER_UNKNOWN
                case 0x800B0003: return SigState.Unsigned;         // TRUST_E_SUBJECT_FORM_UNKNOWN
                case 0x80096010:                                   // TRUST_E_BAD_DIGEST
                case 0x80096004: return SigState.Invalid;          // TRUST_E_CERT_SIGNATURE
                case 0x800B0004:                                   // TRUST_E_SUBJECT_NOT_TRUSTED
                case 0x800B0101:                                   // CERT_E_EXPIRED
                case 0x800B0109:                                   // CERT_E_UNTRUSTEDROOT
                case 0x800B010A:                                   // CERT_E_CHAINING
                case 0x800B010C:                                   // CERT_E_REVOKED
                case 0x800B010D:                                   // CERT_E_UNTRUSTEDTESTROOT
                case 0x800B0110:                                   // CERT_E_WRONG_USAGE
                case 0x800B0111:                                   // TRUST_E_EXPLICIT_DISTRUST
                case 0x80092026: return SigState.Untrusted;        // CRYPT_E_SECURITY_SETTINGS
                default: return SigState.Error;
            }
        }

        public static string Describe(int code)
        {
            switch (unchecked((uint)code))
            {
                case 0x800B0100: return "no signature";
                case 0x80096010: return "the file was changed after it was signed";
                case 0x80096004: return "the certificate signature does not verify";
                case 0x800B0101: return "the certificate expired and there is no valid timestamp";
                case 0x800B0109: return "the certificate chain ends in a root this PC does not trust or has not downloaded yet";
                case 0x800B010A: return "the certificate chain could not be built without network access";
                case 0x800B010C: return "the certificate was revoked";
                case 0x800B010D: return "signed with a test certificate";
                case 0x800B0111: return "the certificate is explicitly distrusted";
                default: return "WinVerifyTrust returned 0x" + code.ToString("X8");
            }
        }

        /// <summary>Component store, update and assembly caches: huge, writable only by the system, and duplicates of checked files.</summary>
        public static bool IsServicingStore(string path, string windowsDir)
        {
            string w = windowsDir.TrimEnd('\\') + "\\";
            if (path == null || !path.StartsWith(w, StringComparison.OrdinalIgnoreCase)) return false;
            foreach (string s in new[] { "WinSxS\\", "servicing\\", "assembly\\", "Microsoft.NET\\assembly\\", "SoftwareDistribution\\", "Installer\\$PatchCache$\\" })
                if (path.Length > w.Length + s.Length && string.Compare(path, w.Length, s, 0, s.Length, StringComparison.OrdinalIgnoreCase) == 0) return true;
            return false;
        }

        public static string Sha256(ByteSource source, byte[] buffer, CancellationToken token)
        {
            using (SHA256CryptoServiceProvider sha = new SHA256CryptoServiceProvider())    // uses the CPU's SHA instructions, unlike SHA256Managed
            {
                long at = 0, length = source.Length;
                while (at < length)
                {
                    token.ThrowIfCancellationRequested();
                    int n = source.Read(at, buffer, 0, buffer.Length);
                    if (n <= 0) throw new IOException("the file ended early while hashing");
                    sha.TransformBlock(buffer, 0, n, null, 0);
                    at += n;
                }
                sha.TransformFinalBlock(new byte[0], 0, 0);
                return Hex(sha.Hash, false);
            }
        }

        public static string Hex(byte[] data, bool upper)
        {
            string digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
            char[] c = new char[data.Length * 2];
            for (int i = 0; i < data.Length; i++) { c[i * 2] = digits[data[i] >> 4]; c[i * 2 + 1] = digits[data[i] & 15]; }
            return new string(c);
        }

        private static string LastError() { return new Win32Exception(Marshal.GetLastWin32Error()).Message; }

        public void Dispose()
        {
            if (_cat256 != IntPtr.Zero) { CryptCATAdminReleaseContext(_cat256, 0); _cat256 = IntPtr.Zero; }
            if (_cat1 != IntPtr.Zero) { CryptCATAdminReleaseContext(_cat1, 0); _cat1 = IntPtr.Zero; }
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_FILE_INFO
        {
            public int cbStruct;
            [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
            public IntPtr hFile, pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_CATALOG_INFO
        {
            public int cbStruct, dwCatalogVersion;
            [MarshalAs(UnmanagedType.LPWStr)] public string pcwszCatalogFilePath;
            [MarshalAs(UnmanagedType.LPWStr)] public string pcwszMemberTag;
            [MarshalAs(UnmanagedType.LPWStr)] public string pcwszMemberFilePath;
            public IntPtr hMemberFile, pbCalculatedFileHash;
            public int cbCalculatedFileHash;
            public IntPtr pcCatalogContext, hCatAdmin;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WINTRUST_DATA
        {
            public int cbStruct;
            public IntPtr pPolicyCallbackData, pSIPClientData;
            public int dwUIChoice, fdwRevocationChecks, dwUnionChoice;
            public IntPtr pUnion;
            public int dwStateAction;
            public IntPtr hWVTStateData, pwszURLReference;
            public int dwProvFlags, dwUIContext;
            public IntPtr pSignatureSettings;
        }

#pragma warning disable 0649, 0169   // filled in by the operating system
        [StructLayout(LayoutKind.Sequential)]
        private struct CRYPT_PROVIDER_SGNR
        {
            public int cbStruct;
            public System.Runtime.InteropServices.ComTypes.FILETIME sftVerifyAsOf;
            public int csCertChain;
            public IntPtr pasCertChain;
            public int dwSignerType;
            public IntPtr psSigner;
            public int dwError, csCounterSigners;
            public IntPtr pasCounterSigners, pChainContext;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct CERT_CHAIN_POLICY_STATUS { public int cbSize, dwError, lChainIndex, lElementIndex; public IntPtr pvExtraPolicyStatus; }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct CATALOG_INFO { public int cbStruct; [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string wszCatalogFile; }
#pragma warning restore 0649, 0169

        [StructLayout(LayoutKind.Sequential)]
        private struct CERT_CHAIN_POLICY_PARA { public int cbSize, dwFlags; public IntPtr pvExtraPolicyPara; }

        [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = false)]
        private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WINTRUST_DATA data);
        [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = false)]
        private static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);
        [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = false)]
        private static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr prov, int signer, [MarshalAs(UnmanagedType.Bool)] bool counter, int counterIndex);
        [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = false)]
        private static extern IntPtr WTHelperGetProvCertFromChain(IntPtr signer, int cert);
        [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptCATAdminAcquireContext2(out IntPtr admin, ref Guid subsystem, string algorithm, IntPtr policy, int flags);
        [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptCATAdminReleaseContext(IntPtr admin, int flags);
        [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr admin, SafeFileHandle file, ref int size, [Out] byte[] hash, int flags);
        [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr admin, byte[] hash, int size, int flags, ref IntPtr previous);
        [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptCATCatalogInfoFromContext(IntPtr context, ref CATALOG_INFO info, int flags);
        [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr admin, IntPtr context, int flags);
        [DllImport("crypt32.dll", EntryPoint = "CertGetNameStringW", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern int CertGetNameString(IntPtr cert, int type, int flags, IntPtr typePara, StringBuilder name, int size);
        [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CertVerifyCertificateChainPolicy(IntPtr policy, IntPtr chain, ref CERT_CHAIN_POLICY_PARA para, ref CERT_CHAIN_POLICY_STATUS status);
    }
}
