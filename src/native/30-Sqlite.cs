// Read-only access to browser databases through winsqlite3.dll, which ships with Windows 10 and later.
namespace PcCheck
{
    using System;
    using System.Collections.Generic;
    using System.Diagnostics;
    using System.IO;
    using System.Runtime.InteropServices;
    using System.Text;
    using System.Threading;
    using Microsoft.Win32.SafeHandles;

    public sealed class SqliteException : Exception
    {
        public int Code;
        public SqliteException(int code, string message) : base(message) { Code = code; }
        /// <summary>SQLITE_CORRUPT or SQLITE_NOTADB: what a copy torn by a concurrent write looks like.</summary>
        public bool IsDamaged { get { return (Code & 0xFF) == 11 || (Code & 0xFF) == 26; } }
    }

    internal static class SqliteNative
    {
        private const string Dll = "winsqlite3.dll";
        internal const int Row = 100, Done = 101, Interrupt = 9;
        internal const int OpenReadWrite = 0x2, OpenNoMutex = 0x8000;
        internal const int LimitLength = 0, LimitAttached = 7;

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        internal delegate int ProgressCallback(IntPtr context);

        // winsqlite3 exports are __stdcall, unlike the public sqlite3.dll builds.
        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
        internal static extern int sqlite3_open_v2(byte[] utf8Path, out SqliteDbHandle db, int flags, IntPtr vfs);
        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
        internal static extern int sqlite3_close_v2(IntPtr db);
        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
        internal static extern int sqlite3_busy_timeout(SqliteDbHandle db, int ms);
        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
        internal static extern int sqlite3_limit(SqliteDbHandle db, int id, int value);
        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
        internal static extern int sqlite3_extended_errcode(SqliteDbHandle db);
        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
        internal static extern IntPtr sqlite3_errmsg16(SqliteDbHandle db);
        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
        internal static extern void sqlite3_progress_handler(SqliteDbHandle db, int instructions, ProgressCallback callback, IntPtr context);
        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, ExactSpelling = true, CharSet = CharSet.Unicode)]
        internal static extern int sqlite3_prepare16_v2(SqliteDbHandle db, [MarshalAs(UnmanagedType.LPWStr)] string sql, int bytes, out SqliteStatementHandle statement, IntPtr tail);
        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
        internal static extern int sqlite3_step(SqliteStatementHandle statement);
        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
        internal static extern int sqlite3_finalize(IntPtr statement);
        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
        internal static extern int sqlite3_column_count(SqliteStatementHandle statement);
        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
        internal static extern IntPtr sqlite3_column_name16(SqliteStatementHandle statement, int column);
        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
        internal static extern int sqlite3_column_type(SqliteStatementHandle statement, int column);
        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
        internal static extern long sqlite3_column_int64(SqliteStatementHandle statement, int column);
        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
        internal static extern IntPtr sqlite3_column_text16(SqliteStatementHandle statement, int column);
        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
        internal static extern int sqlite3_column_bytes16(SqliteStatementHandle statement, int column);
        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
        internal static extern IntPtr sqlite3_column_blob(SqliteStatementHandle statement, int column);
        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
        internal static extern int sqlite3_column_bytes(SqliteStatementHandle statement, int column);
        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
        internal static extern IntPtr sqlite3_libversion();
    }

    internal sealed class SqliteDbHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        private SqliteDbHandle() : base(true) { }
        protected override bool ReleaseHandle() { return SqliteNative.sqlite3_close_v2(handle) == 0; }
    }

    internal sealed class SqliteStatementHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        private SqliteStatementHandle() : base(true) { }
        // finalize repeats the error of the last step, so its result says nothing about the release.
        protected override bool ReleaseHandle() { SqliteNative.sqlite3_finalize(handle); return true; }
    }

    /// <summary>The current row of a query. Valid only inside the callback it is passed to.</summary>
    public sealed class SqliteRow
    {
        private const int MaxChars = 65536;
        private readonly SqliteStatementHandle _statement;
        private readonly Dictionary<string, int> _columns = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        internal SqliteRow(SqliteStatementHandle statement)
        {
            _statement = statement;
            int count = SqliteNative.sqlite3_column_count(statement);
            for (int i = 0; i < count; i++)
            {
                string name = Marshal.PtrToStringUni(SqliteNative.sqlite3_column_name16(statement, i));
                if (name != null) _columns[name] = i;
            }
        }

        private int Column(string name)
        {
            int i;
            if (!_columns.TryGetValue(name, out i)) throw new ArgumentException("The query has no column " + name);
            return i;
        }

        public bool IsNull(string name) { return SqliteNative.sqlite3_column_type(_statement, Column(name)) == 5; }
        public long Int(string name) { return SqliteNative.sqlite3_column_int64(_statement, Column(name)); }

        public string Text(string name)
        {
            int i = Column(name);
            IntPtr p = SqliteNative.sqlite3_column_text16(_statement, i);
            if (p == IntPtr.Zero) return null;
            int chars = SqliteNative.sqlite3_column_bytes16(_statement, i) / 2;   // only defined after column_text16
            return Marshal.PtrToStringUni(p, Math.Min(chars, MaxChars));
        }

        public byte[] Blob(string name)
        {
            int i = Column(name);
            IntPtr p = SqliteNative.sqlite3_column_blob(_statement, i);
            int size = SqliteNative.sqlite3_column_bytes(_statement, i);
            if (p == IntPtr.Zero || size <= 0) return new byte[0];
            byte[] data = new byte[Math.Min(size, MaxChars)];
            Marshal.Copy(p, data, 0, data.Length);
            return data;
        }
    }

    /// <summary>Opens a private copy of a database. Never pass the path of a live file: recovery writes to it.</summary>
    public sealed class SqliteDb : IDisposable
    {
        private readonly SqliteDbHandle _db;
        private readonly SqliteNative.ProgressCallback _progress;   // held so the callback outlives the native reference
        private readonly CancellationToken _token;
        private readonly Stopwatch _clock = Stopwatch.StartNew();
        private readonly int _maxMs;

        public SqliteDb(string path, CancellationToken token, int maxMs)
        {
            _token = token;
            _maxMs = maxMs;
            int rc = SqliteNative.sqlite3_open_v2(Encoding.UTF8.GetBytes(path + "\0"), out _db, SqliteNative.OpenReadWrite | SqliteNative.OpenNoMutex, IntPtr.Zero);
            try
            {
                if (rc != 0) throw Error(rc);
                // A hostile file can hold endless views or triggers, so every statement can be stopped.
                _progress = Continue;
                SqliteNative.sqlite3_progress_handler(_db, 20000, _progress, IntPtr.Zero);
                SqliteNative.sqlite3_busy_timeout(_db, 2000);
                SqliteNative.sqlite3_limit(_db, SqliteNative.LimitLength, 16 * 1024 * 1024);
                SqliteNative.sqlite3_limit(_db, SqliteNative.LimitAttached, 0);
                Execute("PRAGMA trusted_schema=OFF");
                Execute("PRAGMA cell_size_check=ON");
            }
            catch { Dispose(); throw; }
        }

        public static string Version { get { return Marshal.PtrToStringAnsi(SqliteNative.sqlite3_libversion()); } }

        private int Continue(IntPtr context) { return _token.IsCancellationRequested || _clock.ElapsedMilliseconds > _maxMs ? 1 : 0; }

        private SqliteException Error(int rc)
        {
            string message = "SQLite error " + rc;
            if (_db != null && !_db.IsInvalid)
            {
                int code = SqliteNative.sqlite3_extended_errcode(_db);
                if (code != 0) rc = code;
                string text = Marshal.PtrToStringUni(SqliteNative.sqlite3_errmsg16(_db));
                message = "SQLite error " + rc + (string.IsNullOrEmpty(text) ? "" : ": " + text);
            }
            if ((rc & 0xFF) == SqliteNative.Interrupt) message = _token.IsCancellationRequested ? "cancelled" : "reading took too long and was stopped";
            return new SqliteException(rc, message);
        }

        private void Execute(string sql) { Query(sql, 1000, delegate { }); }

        /// <summary>Runs one statement. Returns false when maxRows was reached and rows were left out.</summary>
        public bool Query(string sql, int maxRows, Action<SqliteRow> onRow)
        {
            SqliteStatementHandle statement = null;
            try
            {
                int rc = SqliteNative.sqlite3_prepare16_v2(_db, sql, -1, out statement, IntPtr.Zero);
                if (rc != 0) throw Error(rc);
                SqliteRow row = new SqliteRow(statement);
                for (int n = 0; ; n++)
                {
                    rc = SqliteNative.sqlite3_step(statement);
                    if (rc == SqliteNative.Done) return true;
                    if (rc != SqliteNative.Row) throw Error(rc);
                    _token.ThrowIfCancellationRequested();
                    if (n >= maxRows) return false;
                    onRow(row);
                }
            }
            finally { if (statement != null) statement.Dispose(); }
        }

        /// <summary>Column names of a real table; empty when there is none. A view of that name does not count.</summary>
        public HashSet<string> Columns(string table)
        {
            HashSet<string> names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (char c in table) if (!(char.IsLetterOrDigit(c) || c == '_')) throw new ArgumentException("Bad table name");
            bool real = false;
            Query("SELECT 1 AS n FROM sqlite_master WHERE type='table' AND name='" + table + "'", 1, delegate { real = true; });
            if (real) Query("PRAGMA table_info(" + table + ")", 5000, delegate(SqliteRow r) { names.Add(r.Text("name") ?? ""); });
            return names;
        }

        public void Dispose() { if (_db != null) _db.Dispose(); }
    }

    /// <summary>Private copies of databases that a running browser may be writing to.</summary>
    public static class SqliteCopy
    {
        private static readonly string[] Parts = { "", "-wal", "-journal" };
        private static int _next;

        /// <summary>Copies the database with its log files. The caller deletes the copy with Delete.</summary>
        public static string Make(string source, string workDir, CancellationToken token, out bool stable)
        {
            string target = Path.Combine(workDir, "browser" + Interlocked.Increment(ref _next).ToString("D4") + ".db");
            stable = false;
            try
            {
                for (int attempt = 0; attempt < 4 && !stable; attempt++)
                {
                    if (attempt > 0) token.WaitHandle.WaitOne(150 * attempt);
                    token.ThrowIfCancellationRequested();
                    string before = State(source);
                    foreach (string part in Parts)
                    {
                        File.Delete(target + part);
                        if (part.Length == 0 || File.Exists(source + part)) CopyShared(source + part, target + part, part.Length > 0, token);
                    }
                    stable = before == State(source);
                }
                return target;
            }
            catch { Delete(target); throw; }
        }

        public static void Delete(string copy)
        {
            foreach (string suffix in new[] { "", "-wal", "-shm", "-journal" })
            {
                try { File.Delete(copy + suffix); }
                catch (IOException) { }                    // the launcher removes the whole work folder afterwards
                catch (UnauthorizedAccessException) { }
            }
        }

        private static void CopyShared(string from, string to, bool optional, CancellationToken token)
        {
            FileStream input;
            try { input = new FileStream(from, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.SequentialScan); }
            catch (FileNotFoundException) { if (optional) return; throw; }
            using (input)
            using (FileStream output = new FileStream(to, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                byte[] buffer = new byte[1 << 18];
                int n;
                while ((n = input.Read(buffer, 0, buffer.Length)) > 0) { token.ThrowIfCancellationRequested(); output.Write(buffer, 0, n); }
            }
        }

        // The first 100 bytes hold SQLite's change counter, and the salts of a WAL, so any commit shows up here.
        private static string State(string source)
        {
            StringBuilder state = new StringBuilder();
            foreach (string part in Parts)
            {
                try
                {
                    using (FileStream f = new FileStream(source + part, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    {
                        byte[] head = new byte[100];
                        int n = f.Read(head, 0, head.Length);
                        state.Append(f.Length).Append('/').Append(File.GetLastWriteTimeUtc(source + part).Ticks).Append('/').Append(Convert.ToBase64String(head, 0, n)).Append('|');
                    }
                }
                catch (FileNotFoundException) { state.Append("none|"); }
            }
            return state.ToString();
        }
    }
}
