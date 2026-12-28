// One run of the check. The app carries PcCheck.ps1 and everything it loads; they are unpacked to a folder that only
// administrators can write and run by a hidden Windows PowerShell, which reports its progress on "@@pc " lines (-Events).
// C# 5 only, so that the compiler that ships with Windows can build it.
namespace PcCheckApp
{
    using System;
    using System.Collections.Generic;
    using System.Diagnostics;
    using System.IO;
    using System.Reflection;
    using System.Security.AccessControl;
    using System.Security.Principal;
    using System.Text;
    using System.Threading;
    using System.Web.Script.Serialization;

    internal sealed class Scan
    {
        private const string Prefix = "@@pc ";
        private readonly StringBuilder _log = new StringBuilder();
        private Process _process;
        private string _folder;

        /// <summary>One status line, decoded. Raised on a background thread.</summary>
        public event Action<Dictionary<string, object>> Status;
        /// <summary>PowerShell has ended and everything it wrote has arrived. Raised on a background thread.</summary>
        public event Action<int> Ended;

#if SELFTEST
        internal static string TestArguments = "";
#endif

        /// <summary>Everything PowerShell wrote, for "Copy details".</summary>
        public string Log { get { lock (_log) return _log.ToString(); } }

        private string StopFile { get { return Path.Combine(_folder, "stop"); } }

        public void Start(string game)
        {
            _folder = Unpack();
            ProcessStartInfo start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"));
            start.Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"" + Path.Combine(_folder, "PcCheck.ps1") +
                              "\" -Unattended -NoOpen -Events -CancelFile \"" + StopFile + "\" -Game \"" + game + "\"";
#if SELFTEST
            start.Arguments += TestArguments;
#endif
            start.UseShellExecute = false;
            start.CreateNoWindow = true;
            start.RedirectStandardOutput = true;
            start.RedirectStandardError = true;
            _process = new Process { StartInfo = start };
            _process.OutputDataReceived += delegate(object s, DataReceivedEventArgs e) { Line(e.Data); };
            _process.ErrorDataReceived += delegate(object s, DataReceivedEventArgs e) { Line(e.Data); };
            _process.Start();
            _process.BeginOutputReadLine();
            _process.BeginErrorReadLine();

            Thread wait = new Thread(delegate()
            {
                _process.WaitForExit();     // without a time limit this also waits for the last lines
                int code = _process.ExitCode;
                Remove(_folder);
                if (Ended != null) Ended(code);
            });
            wait.IsBackground = true;
            wait.Start();
        }

        /// <summary>Asks the scan to stop, and ends it by force when it has not done so after a while.</summary>
        public void Stop()
        {
            Process process = _process;
            if (process == null) return;
            try { File.WriteAllText(StopFile, ""); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            ThreadPool.QueueUserWorkItem(delegate
            {
                if (process.WaitForExit(20000)) return;
                try { process.Kill(); }
                catch (InvalidOperationException) { }
                catch (System.ComponentModel.Win32Exception) { }
            });
        }

        private void Line(string text)
        {
            if (text == null) return;
            if (!text.StartsWith(Prefix, StringComparison.Ordinal))
            {
                lock (_log) if (_log.Length < 200000) _log.AppendLine(text);
                return;
            }
            Dictionary<string, object> data = null;
            try { data = new JavaScriptSerializer().DeserializeObject(text.Substring(Prefix.Length)) as Dictionary<string, object>; }
            catch (ArgumentException) { }
            catch (InvalidOperationException) { }
            if (data != null && Status != null) Status(data);
        }

        private static string Unpack()
        {
            string root = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            foreach (string old in Directory.GetDirectories(root, "PcCheckApp-*"))
                if (Directory.GetCreationTimeUtc(old) < DateTime.UtcNow.AddDays(-1)) Remove(old);

            // These files run with administrator rights, so nobody else may change them between unpacking and running.
            SecurityIdentifier admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            DirectorySecurity only = new DirectorySecurity();
            only.SetAccessRuleProtection(true, false);
            foreach (SecurityIdentifier who in new[] { admins, new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null) })
                only.AddAccessRule(new FileSystemAccessRule(who, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None, AccessControlType.Allow));
            only.SetOwner(admins);
            string folder = Path.Combine(root, "PcCheckApp-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(folder, only);

            Assembly self = Assembly.GetExecutingAssembly();
            foreach (string name in self.GetManifestResourceNames())
            {
                if (name == "Window.xaml") continue;
                string target = Path.Combine(folder, name.Replace('/', '\\'));
                Directory.CreateDirectory(Path.GetDirectoryName(target));
                using (Stream from = self.GetManifestResourceStream(name))
                using (FileStream to = File.Create(target)) from.CopyTo(to);
            }
            return folder;
        }

        private static void Remove(string folder)
        {
            try { Directory.Delete(folder, true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }
}
