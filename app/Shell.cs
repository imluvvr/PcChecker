// The window: start, working, result, and "could not finish". C# 5 only (see Scan.cs).
[assembly: System.Reflection.AssemblyTitle("PC Check")]
[assembly: System.Reflection.AssemblyProduct("PC Check")]
[assembly: System.Reflection.AssemblyDescription("Checks a Windows PC for game cheats, with the owner's consent")]
[assembly: System.Reflection.AssemblyVersion("2.0.1.0")]
[assembly: System.Runtime.Versioning.TargetFramework(".NETFramework,Version=v4.7.2")]

namespace PcCheckApp
{
    using System;
    using System.Collections.Generic;
    using System.ComponentModel;
    using System.Diagnostics;
    using System.IO;
    using System.Reflection;
    using System.Windows;
    using System.Windows.Controls;
    using System.Windows.Markup;
    using System.Windows.Media;
    using System.Windows.Threading;

    public static class Program
    {
        [STAThread]
        public static int Main(string[] args)
        {
            Application app = new Application();
            app.DispatcherUnhandledException += delegate(object s, DispatcherUnhandledExceptionEventArgs e)
            {
                e.Handled = true;
                MessageBox.Show("Something went wrong:\n\n" + e.Exception.Message, "PC Check", MessageBoxButton.OK, MessageBoxImage.Error);
                app.Shutdown(1);
            };
            Shell shell = new Shell();
#if SELFTEST
            if (args.Length == 2 && args[0] == "--auto") SelfTest.Attach(shell, args[1]);
#endif
            return app.Run(shell.Window);
        }
    }

    internal sealed partial class Shell
    {
        private sealed class Step
        {
            public string Name, Label;
            public double Weight, Part;
            public string State;
            public TextBlock Icon, Text;
            public Step(string name, string label, double weight) { Name = name; Label = label; Weight = weight; }
        }

        private static readonly string[] GameNames = { "None", "Rainbow Six Siege", "Counter Strike", "Call of Duty: Black Ops 6", "Fortnite", "FiveM",
                                                       "Escape from Tarkov", "Marvel Rivals", "Valorant", "Apex Legends" };

        // The names are the collectors of PcCheck.ps1; the weights are roughly how long each takes.
        private readonly Step[] _steps =
        {
            new Step("Files", "Looking through your programs", 55), new Step("Artifacts", "Checking what has been run", 12),
            new Step("Events", "Reading Windows records", 8), new Step("Browsers", "Checking your downloads", 8),
            new Step("System", "Checking security settings", 5), new Step("Devices", "Checking your hardware", 4),
            new Step("Network", "Checking network connections", 2), new Step("Games", "Looking for game accounts", 1),
            new Step("Report", "Writing your report", 0)
        };

        public readonly Window Window;
        public string Screen { get; private set; }
        public string ReportFile { get; private set; }
        public string Error { get; private set; }
        public int Tier { get; private set; }
        public string Log { get { return _scan == null ? "" : _scan.Log; } }
        public int Percent { get { return (int)Find<ProgressBar>("Bar").Value; } }

        private readonly DispatcherTimer _clock = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        private readonly Stopwatch _elapsed = new Stopwatch();
        private Scan _scan;
        private bool _stopping, _closeWhenStopped;
        private List<string> _notChecked;
        private string _game = "None";

        public Shell()
        {
            using (Stream xaml = Assembly.GetExecutingAssembly().GetManifestResourceStream("Window.xaml")) Window = (Window)XamlReader.Load(xaml);
            Window.Height = Math.Min(Window.Height, SystemParameters.WorkArea.Height - 8);
            Screen = "Welcome";

            foreach (string game in GameNames)
            {
                RadioButton chip = new RadioButton { Content = game == "None" ? "Not sure / any" : game, Tag = game, GroupName = "game", IsChecked = game == "None" };
                chip.Style = (Style)Window.Resources["Chip"];
                chip.Checked += delegate(object s, RoutedEventArgs e) { _game = (string)((RadioButton)s).Tag; };
                Find<WrapPanel>("Games").Children.Add(chip);
            }
            foreach (Step step in _steps)
            {
                DockPanel row = new DockPanel { Margin = new Thickness(0, 2, 0, 2) };
                step.Icon = new TextBlock { Width = 30, FontSize = 17, FontWeight = FontWeights.Bold, FontFamily = new FontFamily("Segoe UI Symbol") };
                step.Text = new TextBlock { FontSize = 16, Text = step.Label };
                row.Children.Add(step.Icon);
                row.Children.Add(step.Text);
                Find<StackPanel>("Steps").Children.Add(row);
            }

            Click("Start", delegate { StartScan(); });
            Click("Retry", delegate { StartScan(); });
            Click("Stop", delegate { Show("Confirm", true); });
            Click("Keep", delegate { Show("Confirm", false); _closeWhenStopped = false; });
            Click("ConfirmStop", delegate { StopScan(); });
            Click("ShowFile", delegate { Explorer("/select,\"" + ReportFile + "\""); });
            Click("OpenReport", delegate { Explorer("\"" + ReportFile + "\""); });
            Click("Close", delegate { Window.Close(); });
            Click("CloseFailed", delegate { Window.Close(); });
            Click("Copy", delegate { CopyDetails(); });

            _clock.Tick += delegate { Elapsed(); };
            Window.Closing += Closing;
        }

        private T Find<T>(string name) where T : class { return (T)Window.FindName(name); }

        private void Click(string name, Action action) { Find<Button>(name).Click += delegate { action(); }; }

        private void Show(string name, bool visible) { Find<FrameworkElement>(name).Visibility = visible ? Visibility.Visible : Visibility.Collapsed; }

        private void Go(string screen)
        {
            Screen = screen;
            foreach (string s in new[] { "Welcome", "Working", "Result", "Failed" }) Show(s, s == screen);
            Show("Confirm", false);
            string first = screen == "Welcome" ? "Start" : screen == "Result" ? "ShowFile" : screen == "Failed" ? "Retry" : null;
            if (first != null) Find<Button>(first).Focus();
        }

        public bool Scanning { get { return Screen == "Working"; } }

        public void StartScan()
        {
            ResetWorking();
            Go("Working");
            _elapsed.Restart();
            _clock.Start();
            Scan scan = new Scan();
            scan.Status += delegate(Dictionary<string, object> data) { Window.Dispatcher.BeginInvoke(new Action(delegate { if (_scan == scan) Apply(data); })); };
            scan.Ended += delegate(int code) { Window.Dispatcher.BeginInvoke(new Action(delegate { if (_scan == scan) Ended(code); })); };
            _scan = scan;
            try { scan.Start(_game); }
            catch (Exception ex)
            {
                _clock.Stop();
                Fail(ex.Message);
            }
        }

        private void ResetWorking()
        {
            _stopping = false;
            ReportFile = null;
            Error = null;
            _notChecked = new List<string>();
            foreach (Step step in _steps) { step.Part = 0; step.Text.Text = step.Label; Mark(step, "waiting"); }
            Find<TextBlock>("Now").Text = "Getting ready...";
            Find<Button>("Stop").IsEnabled = true;
            Find<ProgressBar>("Bar").Value = 0;
            SetBar(1);
            Find<TextBlock>("Elapsed").Text = "";
        }

        private void StopScan()
        {
            Show("Confirm", false);
            if (_scan == null) return;
            _stopping = true;
            Find<TextBlock>("Now").Text = "Stopping...";
            Find<Button>("Stop").IsEnabled = false;
            _scan.Stop();
        }

        private void Closing(object sender, CancelEventArgs e)
        {
            if (!Scanning) return;
            e.Cancel = true;            // closes when the scan has stopped and cleaned up
            _closeWhenStopped = true;
            if (!_stopping) Show("Confirm", true);
        }

        private void Elapsed()
        {
            TimeSpan t = _elapsed.Elapsed;
            Find<TextBlock>("Elapsed").Text = "Time so far: " + (t.TotalMinutes >= 1 ? (int)t.TotalMinutes + " min " : "") + t.Seconds + " sec";
        }

        private static string Text(Dictionary<string, object> data, string key)
        {
            object value;
            return data != null && data.TryGetValue(key, out value) && value != null ? Convert.ToString(value) : null;
        }

        private static long Number(Dictionary<string, object> data, string key)
        {
            object value;
            return data != null && data.TryGetValue(key, out value) && value != null ? Convert.ToInt64(value) : 0;
        }

        private void Apply(Dictionary<string, object> data)
        {
            object value;
            if (data.TryGetValue("jobs", out value) && value is object[])
            {
                foreach (object o in (object[])value)
                {
                    Dictionary<string, object> job = o as Dictionary<string, object>;
                    Step step = Array.Find(_steps, x => x.Name == Text(job, "name"));
                    if (step == null) continue;
                    long done = Number(job, "done"), total = Number(job, "total");
                    step.Part = total > 0 ? Math.Max(0, Math.Min(1, (double)done / total)) : 0;
                    Mark(step, Text(job, "state"));
                    // The file check takes by far the longest, so it shows its count: a number that moves says "not stuck".
                    step.Text.Text = step.Name != "Files" || step.State != "running" || done <= 0 ? step.Label :
                                     total > 0 ? step.Label + "  (" + done.ToString("N0") + " of " + total.ToString("N0") + ")" :
                                                 step.Label + "  (" + done.ToString("N0") + " folders so far)";
                }
                Progress();
            }
            if (Text(data, "stage") == "report")
            {
                Mark(_steps[_steps.Length - 1], "running");
                SetBar(94);
                if (!_stopping) Find<TextBlock>("Now").Text = _steps[_steps.Length - 1].Label;
            }
            if (data.ContainsKey("error")) Error = Text(data, "error");
            if (data.TryGetValue("done", out value) && value is Dictionary<string, object>)
            {
                Dictionary<string, object> done = (Dictionary<string, object>)value;
                ReportFile = Text(done, "file");
                Tier = Convert.ToInt32(done["tier"]);
                object gaps;
                if (done.TryGetValue("notChecked", out gaps) && gaps is object[])
                    foreach (object g in (object[])gaps) _notChecked.Add(Convert.ToString(g));
            }
        }

        private void Mark(Step step, string state)
        {
            step.State = state;
            string icon = "\u25CB", colour = "#7D86A8", text = "#8F98B8";                          // waiting
            if (state == "running") { icon = "\u25CF"; colour = "#6FA0FF"; text = "#FFFFFF"; }
            else if (state == "ok" || state == "partial") { icon = "\u2713"; colour = "#54D6A0"; text = "#D7DDF2"; }
            else if (state == "failed") { icon = "!"; colour = "#F5B942"; text = "#D7DDF2"; }
            else if (state == "skipped") { icon = "\u2013"; }
            step.Icon.Text = icon;
            step.Icon.Foreground = Brush(colour);
            step.Text.Foreground = Brush(text);
        }

        private static Brush Brush(string colour) { return (Brush)new BrushConverter().ConvertFromString(colour); }

        private void Progress()
        {
            double done = 0, all = 0;
            Step current = null;
            foreach (Step step in _steps)
            {
                all += step.Weight;
                if (step.State == "running")
                {
                    // A part without a known end creeps a little, so the bar does not look stuck.
                    done += step.Weight * (step.Part > 0 ? step.Part : Math.Min(0.1, _elapsed.Elapsed.TotalSeconds / 600));
                    if (current == null) current = step;
                }
                else if (step.State != "waiting") done += step.Weight;
            }
            SetBar(5 + 87 * done / all);
            if (current != null && !_stopping) Find<TextBlock>("Now").Text = current.Label;
        }

        // The bar never goes back.
        private void SetBar(double value)
        {
            ProgressBar bar = Find<ProgressBar>("Bar");
            bar.Value = Math.Max(bar.Value, value);
            Find<TextBlock>("Percent").Text = (int)bar.Value + "%";
        }

        private void Ended(int code)
        {
            _clock.Stop();
            _elapsed.Stop();
            if (ReportFile != null) ShowResult(Tier, _notChecked);      // a report that exists is shown, even after a late stop
            else if (_stopping) Go("Welcome");
            else Fail(Error ?? LastLines() ?? "PowerShell ended with code " + code + " and said nothing.");
            if (_closeWhenStopped)
            {
                _closeWhenStopped = false;
                if (ReportFile == null) Window.Close();
            }
        }

        private string LastLines()
        {
            List<string> lines = new List<string>();
            foreach (string line in Log.Split('\n'))
                if (line.Trim().Length > 0) lines.Add(line.Trim());
            if (lines.Count == 0) return null;
            return string.Join("\n", lines.GetRange(Math.Max(0, lines.Count - 4), Math.Min(4, lines.Count)).ToArray());
        }

        private void ShowResult(int tier, List<string> notChecked)
        {
            bool gaps = notChecked.Count > 0;
            string mark = "\u2713", colour = "#54D6A0", headline, explain;
            switch (tier)
            {
                case 4: mark = "!"; colour = "#FF8A8A"; headline = "Known cheat software or hardware was found"; explain = "The report shows exactly what was found, and where."; break;
                case 3: mark = "!"; colour = "#FF8A8A"; headline = "Strong signs of cheating software were found"; explain = "This is not proof. Someone should read the report before deciding anything."; break;
                case 2: mark = "!"; colour = "#F5B942"; headline = "Some things need a closer look"; explain = "This does not mean anyone cheated. Someone should read the report."; break;
                case 1: headline = "Nothing serious was found"; explain = "A few small things are listed in the report. They are usually harmless."; break;
                default:
                    if (gaps) { mark = "?"; colour = "#F5B942"; headline = "Nothing was found, but not everything could be checked"; explain = "So this is not a clean result."; }
                    else { headline = "Nothing suspicious was found"; explain = "No sign of cheats in what was checked."; }
                    break;
            }
            Find<Border>("Mark").Background = Brush(colour);
            Find<TextBlock>("MarkText").Text = mark;
            Find<TextBlock>("Headline").Text = headline;
            Find<TextBlock>("Explain").Text = explain;
            Show("Gaps", gaps);
            List<string> plain = new List<string>();
            foreach (string s in notChecked)
            {
                int detail = s.IndexOf(" (", StringComparison.Ordinal);       // the technical reason is in the report
                plain.Add(detail > 0 ? s.Substring(0, detail) : s);
            }
            Find<TextBlock>("GapsText").Text = "Could not be checked: " + string.Join(", ", plain.ToArray()) + ".";
            Go("Result");
            Window.Activate();
        }

        private void Fail(string why)
        {
            Error = why;
            Find<TextBlock>("Why").Text = why;
            Go("Failed");
        }

        private static void Explorer(string argument)
        {
            // Through Explorer, so that the browser does not run with administrator rights.
            try { Process.Start(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"), argument); }
            catch (Win32Exception ex) { MessageBox.Show("Windows could not open it:\n" + ex.Message, "PC Check"); }
        }

        private void CopyDetails()
        {
            string details = "PC Check 2.0.1\r\n" + Environment.OSVersion.VersionString + "\r\n\r\n" + Error + "\r\n\r\n" + Log;
            try
            {
                Clipboard.SetText(details);
                Find<Button>("Copy").Content = "Copied";
            }
            catch (System.Runtime.InteropServices.ExternalException) { Find<Button>("Copy").Content = "Could not copy, press again"; }
        }
    }
}
