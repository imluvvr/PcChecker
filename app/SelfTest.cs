// Only in the test build (tools/Build-App.ps1 -SelfTest), never in the app people get. "--auto <folder>" shows every screen
// with sample data, then runs a real check through the buttons and stops a second one, saving pictures on the way.
// The check leaves out the file search, which takes most of an hour on a build server; the command line scan covers it.
#if SELFTEST
namespace PcCheckApp
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Threading.Tasks;
    using System.Windows;
    using System.Windows.Controls;
    using System.Windows.Media;
    using System.Windows.Media.Imaging;

    internal static class SelfTest
    {
        public static void Attach(Shell shell, string folder)
        {
            bool started = false;
            shell.Window.ContentRendered += async delegate
            {
                if (started) return;
                started = true;
                List<string> said = new List<string>();
                int code = 1;
                try
                {
                    Directory.CreateDirectory(folder);
                    Scan.TestArguments = " -SkipFiles";
                    await Picture(shell, folder, "1-welcome");
                    await shell.Gallery(name => Picture(shell, folder, name));

                    Click(shell, "Start");
                    await Until(() => !shell.Scanning || shell.Percent > 10, 5 * 60);
                    await Picture(shell, folder, "real-working");
                    await Until(() => !shell.Scanning, 25 * 60);
                    await Picture(shell, folder, "real-result");
                    said.Add("screen=" + shell.Screen);
                    said.Add("tier=" + shell.Tier);
                    said.Add("error=" + shell.Error);
                    said.Add("report=" + shell.ReportFile);
                    File.WriteAllText(Path.Combine(folder, "powershell-output.txt"), shell.Log);
                    bool ran = shell.Screen == "Result" && shell.ReportFile != null && File.Exists(shell.ReportFile);
                    if (ran) File.Copy(shell.ReportFile, Path.Combine(folder, "report.html"), true);

                    // A second check, stopped through the buttons.
                    shell.StartScan();
                    await Until(() => !shell.Scanning || shell.Percent > 5, 5 * 60);
                    Click(shell, "Stop");
                    await Picture(shell, folder, "real-stop-question");
                    Click(shell, "ConfirmStop");
                    await Until(() => !shell.Scanning, 60);
                    said.Add("after stop=" + shell.Screen);
                    code = ran && shell.Screen == "Welcome" ? 0 : 1;
                }
                catch (Exception ex) { said.Add("self test failed: " + ex); }
                File.WriteAllLines(Path.Combine(folder, "selftest.txt"), said.ToArray());
                Application.Current.Shutdown(code);
            };
        }

        private static void Click(Shell shell, string name)
        {
            Button button = (Button)shell.Window.FindName(name);
            button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        }

        private static async Task Until(Func<bool> done, int seconds)
        {
            for (int i = 0; i < seconds * 2 && !done(); i++) await Task.Delay(500);
            if (!done()) throw new TimeoutException("waited " + seconds + " seconds");
        }

        private static async Task Picture(Shell shell, string folder, string name)
        {
            await Task.Delay(400);
            FrameworkElement root = (FrameworkElement)shell.Window.Content;
            root.UpdateLayout();
            RenderTargetBitmap bitmap = new RenderTargetBitmap((int)root.ActualWidth, (int)root.ActualHeight, 96, 96, PixelFormats.Pbgra32);
            bitmap.Render(root);
            PngBitmapEncoder png = new PngBitmapEncoder();
            png.Frames.Add(BitmapFrame.Create(bitmap));
            using (FileStream file = File.Create(Path.Combine(folder, name + ".png"))) png.Save(file);
        }
    }

    internal sealed partial class Shell
    {
        /// <summary>Every screen with made-up data.</summary>
        public async Task Gallery(Func<string, Task> picture)
        {
            ResetWorking();
            Go("Working");
            string[] states = { "ok", "ok", "running", "ok", "failed", "running", "skipped", "waiting", "waiting" };
            for (int i = 0; i < _steps.Length; i++) Mark(_steps[i], states[i]);
            _steps[0].Text.Text = _steps[0].Label + "  (" + 40034.ToString("N0") + " folders so far)";
            SetBar(63);
            Find<TextBlock>("Now").Text = _steps[2].Label;
            Find<TextBlock>("Elapsed").Text = "Time so far: 3 min 12 sec";
            await picture("2-working");
            Show("Confirm", true);
            await picture("3-stop-question");

            List<string> none = new List<string>(), some = new List<string> { "program files on the disks (turned off)", "connected hardware (failed)" };
            ShowResult(0, none); await picture("4-result-clean");
            ShowResult(0, some); await picture("5-result-incomplete");
            ShowResult(1, none); await picture("6-result-low");
            ShowResult(2, none); await picture("7-result-medium");
            ShowResult(3, some); await picture("8-result-high");
            ShowResult(4, none); await picture("9-result-confirmed");
            Fail("src/collectors/Files.ps1 is not the file that manifest.json describes, so nothing was run.");
            await picture("10-failed");
            Go("Welcome");
        }
    }
}
#endif
