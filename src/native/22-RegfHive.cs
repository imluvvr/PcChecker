// Read-only registry access that works the same for live keys and for hive files (regf) of users who are not logged on.
// Hive layout: libyal libregf documentation, format version 1.3 and later.
namespace PcCheck
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Runtime.InteropServices;
    using System.Text;
    using Microsoft.Win32;
    using Microsoft.Win32.SafeHandles;

    public sealed class RegValue
    {
        public string Name;     // "" for the default value
        public uint Type;       // REG_* number
        public byte[] Data;

        public bool IsText { get { return Type == 1 || Type == 2; } }
        public string Text { get { return ArtifactUtil.CutAtNull(Encoding.Unicode.GetString(Data, 0, Data.Length & ~1)); } }
        public uint? Dword { get { return Type == 4 && Data.Length >= 4 ? BitConverter.ToUInt32(Data, 0) : (uint?)null; } }

        /// <summary>The value as shown in the report.</summary>
        public string Display(int maxBytes)
        {
            if (IsText) return Text;
            if (Dword.HasValue) return Dword.Value.ToString();
            if (Type == 11 && Data.Length >= 8) return BitConverter.ToUInt64(Data, 0).ToString();
            if (Type == 7) return Encoding.Unicode.GetString(Data, 0, Data.Length & ~1).TrimEnd('\0').Replace("\0", " | ");
            return ArtifactUtil.Hex(Data, maxBytes);
        }
    }

    /// <summary>One open key. Open returns null when the subkey does not exist.</summary>
    public interface IRegKey : IDisposable
    {
        string Location { get; }
        DateTime? LastWriteUtc { get; }
        List<string> SubKeyNames();
        IRegKey Open(string relativePath);
        List<RegValue> Values();
    }

    public sealed class LiveRegKey : IRegKey
    {
        private readonly RegistryKey _key;
        public LiveRegKey(RegistryKey key) { _key = key; }

        public static IRegKey OpenRoot(RegistryHive hive, string path)
        {
            using (RegistryKey root = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64))
            {
                RegistryKey k = root.OpenSubKey(path, false);
                return k == null ? null : new LiveRegKey(k);
            }
        }

        public string Location { get { return _key.Name; } }

        public DateTime? LastWriteUtc
        {
            get
            {
                long time;
                int rc = RegQueryInfoKey(_key.Handle, null, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out time);
                return rc == 0 ? ArtifactUtil.FileTime(time) : null;
            }
        }

        public List<string> SubKeyNames() { return new List<string>(_key.GetSubKeyNames()); }
        public IRegKey Open(string relativePath)
        {
            RegistryKey k = _key.OpenSubKey(relativePath, false);
            return k == null ? null : new LiveRegKey(k);
        }

        public List<RegValue> Values()
        {
            List<RegValue> list = new List<RegValue>();
            foreach (string name in _key.GetValueNames())
            {
                RegValue v = Read(name);
                if (v != null) list.Add(v);
            }
            return list;
        }

        // Raw bytes on purpose: RegistryKey.GetValue rejects or reshapes malformed data.
        private RegValue Read(string name)
        {
            uint type; int size = 0;
            int rc = RegQueryValueEx(_key.Handle, name, IntPtr.Zero, out type, null, ref size);
            for (int attempt = 0; attempt < 3 && (rc == 0 || rc == ErrorMoreData); attempt++)
            {
                byte[] data = new byte[size];
                rc = RegQueryValueEx(_key.Handle, name, IntPtr.Zero, out type, data, ref size);
                if (rc != 0) continue;
                if (size < data.Length) Array.Resize(ref data, size);
                return new RegValue { Name = name, Type = type, Data = data };
            }
            return null;
        }

        public void Dispose() { _key.Dispose(); }

        private const int ErrorMoreData = 234;
        [DllImport("advapi32.dll", EntryPoint = "RegQueryValueExW", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int RegQueryValueEx(SafeRegistryHandle key, string name, IntPtr reserved, out uint type, [Out] byte[] data, ref int size);
        [DllImport("advapi32.dll", EntryPoint = "RegQueryInfoKeyW", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int RegQueryInfoKey(SafeRegistryHandle key, StringBuilder cls, IntPtr clsLen, IntPtr reserved, IntPtr subKeys, IntPtr maxSubKey, IntPtr maxClass, IntPtr values, IntPtr maxName, IntPtr maxValue, IntPtr security, out long lastWrite);
    }

    /// <summary>A registry hive file held in memory. Transaction logs are not replayed; Dirty says when that matters.</summary>
    public sealed class RegfHive
    {
        private const int BinsStart = 4096;
        private const int MaxNames = 1000000;
        private readonly byte[] _data;
        private readonly uint _root;
        private readonly uint _minor;

        public string Label;
        /// <summary>The last changes may exist only in the .LOG1/.LOG2 files, so recent entries can be missing.</summary>
        public bool Dirty { get; private set; }

        public RegfHive(byte[] data, string label)
        {
            if (!ArtifactUtil.Has(data, 0, BinsStart) || ArtifactUtil.U32(data, 0) != 0x66676572) throw new InvalidDataException("not a registry hive");
            uint major = ArtifactUtil.U32(data, 20);
            _minor = ArtifactUtil.U32(data, 24);
            if (major != 1 || _minor < 3 || _minor > 6) throw new InvalidDataException("unsupported hive version " + major + "." + _minor);
            _data = data;
            _root = ArtifactUtil.U32(data, 36);
            Label = label;
            uint sum = 0;
            for (int i = 0; i < 508; i += 4) sum ^= BitConverter.ToUInt32(data, i);
            if (sum == 0xFFFFFFFF) sum = 0xFFFFFFFE; else if (sum == 0) sum = 1;
            Dirty = ArtifactUtil.U32(data, 4) != ArtifactUtil.U32(data, 8) || sum != ArtifactUtil.U32(data, 508);
        }

        public IRegKey Root { get { return new Key(this, _root, Label); } }

        // Returns the position of a cell's content and its size, after checking both.
        private int Cell(uint offset, out int size)
        {
            long at = BinsStart + (long)offset;
            if (offset == 0xFFFFFFFF || !ArtifactUtil.Has(_data, at, 4)) throw new InvalidDataException("cell offset outside the hive");
            long len = Math.Abs((long)BitConverter.ToInt32(_data, (int)at)) - 4;
            if (len < 0 || !ArtifactUtil.Has(_data, at + 4, len)) throw new InvalidDataException("cell size outside the hive");
            size = (int)len;
            return (int)at + 4;
        }

        private string Name(int at, int length, bool ascii)
        {
            if (!ArtifactUtil.Has(_data, at, length)) throw new InvalidDataException("name outside the hive");
            return ascii ? Encoding.GetEncoding(28591).GetString(_data, at, length) : Encoding.Unicode.GetString(_data, at, length & ~1);
        }

        private int KeyCell(uint offset)
        {
            int size, at = Cell(offset, out size);
            if (size < 76 || _data[at] != 'n' || _data[at + 1] != 'k') throw new InvalidDataException("not a key cell");
            return at;
        }

        private void CollectKeys(uint list, List<uint> keys, int depth)
        {
            int size, at = Cell(list, out size);
            if (size < 4) return;
            int count = BitConverter.ToUInt16(_data, at + 2);
            char a = (char)_data[at], b = (char)_data[at + 1];
            int step = a == 'l' && (b == 'f' || b == 'h') ? 8 : 4;
            if (!(a == 'l' && (b == 'f' || b == 'h' || b == 'i')) && !(a == 'r' && b == 'i')) throw new InvalidDataException("unknown subkey list");
            count = Math.Min(count, (size - 4) / step);
            for (int i = 0; i < count && keys.Count < MaxNames; i++)
            {
                uint target = BitConverter.ToUInt32(_data, at + 4 + i * step);
                if (a == 'r') { if (depth < 3) CollectKeys(target, keys, depth + 1); }
                else keys.Add(target);
            }
        }

        private byte[] ValueData(uint rawSize, int dataField)
        {
            if ((rawSize & 0x80000000) != 0)
            {
                byte[] inline = new byte[Math.Min(4, rawSize & 0x7FFFFFFF)];
                Buffer.BlockCopy(_data, dataField, inline, 0, inline.Length);
                return inline;
            }
            if (rawSize == 0) return new byte[0];
            if (rawSize > _data.Length) throw new InvalidDataException("value size outside the hive");
            byte[] data = new byte[rawSize];
            int size, at = Cell(BitConverter.ToUInt32(_data, dataField), out size);
            if (rawSize > 16344 && _minor > 3 && size >= 8 && _data[at] == 'd' && _data[at + 1] == 'b')
            {
                int segments = BitConverter.ToUInt16(_data, at + 2), listSize, done = 0;
                int list = Cell(BitConverter.ToUInt32(_data, at + 4), out listSize);
                for (int i = 0; i < segments && done < data.Length; i++)
                {
                    if ((i + 1) * 4 > listSize) break;
                    int segSize, seg = Cell(BitConverter.ToUInt32(_data, list + i * 4), out segSize);
                    int n = Math.Min(Math.Min(segSize, 16344), data.Length - done);
                    Buffer.BlockCopy(_data, seg, data, done, n);
                    done += n;
                }
                if (done < data.Length) Array.Resize(ref data, done);
                return data;
            }
            int copy = Math.Min(size, data.Length);
            Buffer.BlockCopy(_data, at, data, 0, copy);
            if (copy < data.Length) Array.Resize(ref data, copy);
            return data;
        }

        private sealed class Key : IRegKey
        {
            private readonly RegfHive _hive;
            private readonly int _at;
            private readonly string _location;

            public Key(RegfHive hive, uint offset, string location) { _hive = hive; _at = hive.KeyCell(offset); _location = location; }

            public string Location { get { return _location; } }
            public DateTime? LastWriteUtc { get { return ArtifactUtil.FileTime(BitConverter.ToInt64(_hive._data, _at + 4)); } }
            public void Dispose() { }

            private static string NameOf(RegfHive h, int at)
            { return h.Name(at + 76, BitConverter.ToUInt16(h._data, at + 72), (BitConverter.ToUInt16(h._data, at + 2) & 0x20) != 0); }

            // Damaged entries are skipped so that one bad cell does not hide its siblings.
            private IEnumerable<KeyValuePair<string, uint>> Children()
            {
                List<uint> offsets = new List<uint>();
                if (BitConverter.ToUInt32(_hive._data, _at + 20) != 0)
                {
                    try { _hive.CollectKeys(BitConverter.ToUInt32(_hive._data, _at + 28), offsets, 0); }
                    catch (InvalidDataException) { }
                }
                foreach (uint o in offsets)
                {
                    string name;
                    try { name = NameOf(_hive, _hive.KeyCell(o)); }
                    catch (InvalidDataException) { continue; }
                    yield return new KeyValuePair<string, uint>(name, o);
                }
            }

            public List<string> SubKeyNames()
            {
                List<string> names = new List<string>();
                foreach (KeyValuePair<string, uint> c in Children()) names.Add(c.Key);
                return names;
            }

            public IRegKey Open(string relativePath)
            {
                Key k = this;
                foreach (string part in relativePath.Split('\\'))
                {
                    if (part.Length == 0) continue;
                    Key next = null;
                    foreach (KeyValuePair<string, uint> c in k.Children())
                        if (c.Key.Equals(part, StringComparison.OrdinalIgnoreCase)) { next = new Key(_hive, c.Value, k._location + "\\" + c.Key); break; }
                    if (next == null) return null;
                    k = next;
                }
                return k;
            }

            public List<RegValue> Values()
            {
                List<RegValue> list = new List<RegValue>();
                byte[] d = _hive._data;
                uint count = BitConverter.ToUInt32(d, _at + 36);
                if (count == 0) return list;
                int size, at;
                try { at = _hive.Cell(BitConverter.ToUInt32(d, _at + 40), out size); }
                catch (InvalidDataException) { return list; }
                count = Math.Min(count, (uint)(size / 4));
                for (int i = 0; i < count; i++)
                {
                    try
                    {
                        int vs, v = _hive.Cell(BitConverter.ToUInt32(d, at + i * 4), out vs);
                        if (vs < 20 || d[v] != 'v' || d[v + 1] != 'k') continue;
                        RegValue r = new RegValue();
                        r.Name = _hive.Name(v + 20, BitConverter.ToUInt16(d, v + 2), (BitConverter.ToUInt16(d, v + 16) & 1) != 0);
                        r.Type = BitConverter.ToUInt32(d, v + 12);
                        r.Data = _hive.ValueData(BitConverter.ToUInt32(d, v + 4), v + 8);
                        list.Add(r);
                    }
                    catch (InvalidDataException) { }
                }
                return list;
            }
        }
    }
}
