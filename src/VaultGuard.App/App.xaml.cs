using System.Drawing;
using System.Windows;
using System.Windows.Threading;
using Forms = System.Windows.Forms;

namespace VaultGuard.App;

public partial class App : Application
{
    Mutex? _single;
    Forms.NotifyIcon? _tray;
    MainWindow? _window;

    public UserFolders Folders { get; private set; } = null!;
    public Settings Settings { get; private set; } = null!;
    public ActivityLog Log { get; private set; } = null!;
    public GuardEngine Engine { get; private set; } = null!;
    public WriteWatch Writes { get; private set; } = null!;
    public JsonLog<FileWrite> WriteLog { get; private set; } = null!;
    public static new App Current => (App)Application.Current;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        string? Arg(string name) { int i = Array.IndexOf(e.Args, name); return i >= 0 && i + 1 < e.Args.Length ? e.Args[i + 1] : null; }

        string? home = Arg("--home");
        _single = new Mutex(true, @"Local\VaultGuard" + (home is null ? "" : ".test"), out bool first);
        if (!first) { MessageBox.Show("VaultGuard is already running. Look for its shield near the clock.", "VaultGuard"); Shutdown(); return; }

        DispatcherUnhandledException += (_, x) => { MessageBox.Show(x.Exception.Message, "VaultGuard ran into a problem"); x.Handled = true; };

        Folders = home is null ? UserFolders.Real() : UserFolders.At(home);
        Settings = VaultGuard.Settings.Load(Folders);
        Log = new ActivityLog(Folders.Data);
        Engine = new GuardEngine(Folders, Settings, Log);
        WriteLog = new JsonLog<FileWrite>(Folders.Data, "writes.jsonl");
        Writes = new WriteWatch(Folders, Settings, Engine, WriteLog);

        Look.FollowWindows();
        _window = new MainWindow();
        Engine.Activity += x => Dispatcher.BeginInvoke(() => _window.OnActivity(x));
        Engine.Problem += x => Dispatcher.BeginInvoke(() => _window.OnProblem(x));
        Engine.Start();
        Writes.Added += x => Dispatcher.BeginInvoke(() => _window.OnWrite(x));
        Writes.Problem += x => Dispatcher.BeginInvoke(() => _window.OnProblem(x));
        Writes.Start(); // after the engine, so it knows the vault files

        MakeTray();
        if (!e.Args.Contains("--tray")) _window.Show();
        _window.StartWatching();
        if (Arg("--screenshots") is { } folder) _ = _window.SaveScreenshots(folder);
    }

    void MakeTray()
    {
        var bitmap = new Bitmap(32, 32);
        using (var g = Graphics.FromImage(bitmap))
        {
            g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
            using var brush = new SolidBrush(Color.FromArgb(31, 43, 224));
            g.FillPolygon(brush, [new(16, 1), new(29, 6), new(28, 18), new(16, 31), new(4, 18), new(3, 6)]);
            using var pen = new Pen(Color.White, 3.5f);
            g.DrawLines(pen, [new PointF(10, 15), new(15, 20), new(23, 10)]);
        }
        var menu = new Forms.ContextMenuStrip();
        menu.Items.Add("Open VaultGuard", null, (_, _) => Open());
        menu.Items.Add("Exit and stop protecting", null, (_, _) => Quit());
        _tray = new Forms.NotifyIcon { Icon = Icon.FromHandle(bitmap.GetHicon()), Text = "VaultGuard", Visible = true, ContextMenuStrip = menu };
        _tray.DoubleClick += (_, _) => Open();
    }

    void Open() { _window!.Show(); _window.WindowState = WindowState.Normal; _window.Activate(); }

    public void Quit()
    {
        if (!_window!.SettleFrozen()) return;
        if (_tray != null) _tray.Visible = false;
        Writes.Dispose();
        Engine.Dispose();
        Shutdown();
    }

    protected override void OnSessionEnding(SessionEndingCancelEventArgs e) { Writes.Dispose(); Engine.Dispose(); base.OnSessionEnding(e); }
}
