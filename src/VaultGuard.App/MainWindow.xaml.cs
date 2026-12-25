using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Data;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Microsoft.Win32;

namespace VaultGuard.App;

public sealed class VaultRow(Vault vault, int modeIndex, string detail) : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;
    public Vault Vault => vault;
    public string Name => vault.Name;
    public int ModeIndex { get; private set; } = modeIndex;
    public string Detail { get; private set; } = detail;
    public void Change(int mode, string text) { (ModeIndex, Detail) = (mode, text); PropertyChanged?.Invoke(this, new(null)); }
}
public sealed record HeroVault(string Name, bool Blocked, string State);
public sealed record HelpStep(string Title, string Detail) { public bool Done { get; set; } }
public sealed record StartupRow(StartupEntry Entry, bool Disabled, string Notes)
{
    public string Name => Entry.Name;
    public string Command => Entry.Command;
    public string Action => Disabled ? "Switch back on" : "Switch off";
}
public sealed record ScanRow(string Name, string Chip, bool Warns, string Notes, string Path, string Action, ScanResult? Result, QuarantinedFile? Item);

public partial class MainWindow : Window
{
    const string AutoRun = @"Software\Microsoft\Windows\CurrentVersion\Run";
    static App Host => App.Current;
    const int MostWrites = 2000, HomeRows = 5;
    readonly ObservableCollection<ActivityEvent> _activity = [], _alerts = [], _frozen = [];
    readonly ObservableCollection<FileWrite> _writes = [], _latest = [];
    readonly ICollectionView _shownWrites;
    readonly ClipboardJudge _clipboard = new();
    readonly BrowserWatch _browsers = new();
    readonly StartupMonitor _startup;
    readonly Quarantine _quarantine;
    readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(2) };
    int _ticks, _folderTicks;
    bool _checking;

    public MainWindow()
    {
        InitializeComponent();
        _startup = new(Host.Settings, Host.Folders.Data);
        _quarantine = new(Host.Folders.Data);
        foreach (var e in Host.Log.Recent(200))
        {
            _activity.Insert(0, e);
            if (e.Severity != Severity.Info && DateTime.Now - e.Time < TimeSpan.FromDays(1)) _alerts.Insert(0, e);
        }
        while (_alerts.Count > HomeRows) _alerts.RemoveAt(_alerts.Count - 1);
        foreach (var w in Host.WriteLog.Recent(500)) { w.State = WriteState.Done; _writes.Insert(0, w); }
        foreach (var w in _writes.Take(HomeRows)) _latest.Add(w);
        _shownWrites = CollectionViewSource.GetDefaultView(_writes);
        _shownWrites.Filter = o => o is FileWrite w && (OnlyNow.IsChecked != true || w.State != WriteState.Done) && w.Matches(WriteSearch.Text.Trim());
        WriteList.ItemsSource = _shownWrites;
        RecentWrites.ItemsSource = _latest;
        ActivityList.ItemsSource = _activity;
        RecentAlerts.ItemsSource = _alerts;
        FrozenList.ItemsSource = _frozen;
        HelpList.ItemsSource = new[]
        {
            new HelpStep("1. Disconnect this computer from the internet", "Unplug the cable or switch off Wi-Fi."),
            new HelpStep("2. Change your email password first", "On a clean device, then sign out of all sessions. Your email can reset everything else."),
            new HelpStep("3. Move your crypto to a new wallet", "Create one with a new seed phrase on a clean device and move your funds there. Changing the old wallet's password isn't enough."),
            new HelpStep("4. Sign out everywhere and change passwords", "Bank, exchanges, Discord, Steam and social accounts. Signing out matters, because stolen cookies can work without a password."),
            new HelpStep("5. Turn on two-step sign-in", "Use an app or security key where you can."),
            new HelpStep("6. Tell your bank", "If cards or bank logins were saved in the browser."),
            new HelpStep("7. Run a full scan and a Microsoft Defender Offline scan", "The safest fix is to reinstall Windows."),
        };
        OnHelpStep(this, new());
        var s = Host.Settings;
        (SetWrites.IsChecked, SetAppData.IsChecked) = (s.WatchWrites, s.WatchAppData);
        (SetFreeze.IsChecked, SetClipboard.IsChecked, SetBrowser.IsChecked, SetStartup.IsChecked, SetDecoys.IsChecked) =
            (s.FreezeOnTheftPattern, s.ClipboardGuard, s.BrowserGuard, s.StartupMonitor, s.DecoysOn);
        using (var run = Registry.CurrentUser.OpenSubKey(AutoRun)) SetAutoStart.IsChecked = run?.GetValue("VaultGuard") != null;
        Closing += OnClosingToTray;
    }

    // ---- Live updates ----

    public void StartWatching()
    {
        var source = HwndSource.FromHwnd(new WindowInteropHelper(this).EnsureHandle());
        source!.AddHook(OnMessage);
        AddClipboardFormatListener(source.Handle);
        _timer.Tick += async (_, _) => await Tick();
        _timer.Start();
        RefreshHome();
        HeroDial.Spin();
    }

    async Task Tick()
    {
        RefreshHome();
        if (OnlyNow.IsChecked == true && WriteList.IsVisible && WriteList.SelectedItem is null) _shownWrites.Refresh();
        if (_checking) return;
        _checking = true;
        try
        {
            if (++_folderTicks % 15 == 0) await Task.Run(Host.Writes.Refresh); // new vault files, folders that came or went
            bool startup = Host.Settings.StartupMonitor && _ticks++ % 8 == 0, browsers = Host.Settings.BrowserGuard;
            var (events, entries) = await Task.Run(() => (browsers ? _browsers.Check() : [], startup ? _startup.FindNew().Select(e => (e, StartupMonitor.Signs(e))).ToList() : []));
            foreach (var e in events) { Host.Log.Add(e); OnActivity(e); }
            foreach (var (entry, signs) in entries)
                AlertWindow.Raise(new("startup|" + entry.Key, signs.Count > 1, "New program starts with Windows", $"{entry.Name} was added to startup. That's normal if you just installed it.",
                    entry.Command + "\n" + string.Join("; ", signs), entry.NeedsAdmin ? [] : [new("Switch it off", () => _startup.Disable(entry))]));
        }
        finally { _checking = false; }
    }

    public void OnActivity(ActivityEvent e)
    {
        _activity.Insert(0, e);
        while (_activity.Count > 500) _activity.RemoveAt(_activity.Count - 1);
        if (e.Severity == Severity.Info) return;
        _alerts.Insert(0, e);
        while (_alerts.Count > HomeRows) _alerts.RemoveAt(_alerts.Count - 1);
        if (e.Outcome == Outcome.Frozen && !_frozen.Any(f => f.Pid == e.Pid && f.Created == e.Created)) _frozen.Add(e);
        RefreshHome();
        if (e.Outcome is Outcome.AllowedOwner) return;

        string did = e.Outcome switch
        {
            Outcome.Frozen => "VaultGuard froze it. Decide what happens next.",
            Outcome.GotIn => "It opened the file before VaultGuard could stop it. If you don't know this program, end it and open \"I was hacked\".",
            Outcome.Refused => "VaultGuard refused. The program is still running.",
            _ => "It wasn't stopped, because this is watch only."
        };
        var buttons = new List<AlertButton>();
        if (e.Pid != 0) buttons.Add(new("End program", () => End(e)));
        if (e.Outcome == Outcome.Frozen) buttons.Add(new("Let it continue", () => Continue(e)));
        if (e.VaultId.Length > 0 && e.ProgramPath.Length > 0 && e.Severity != Severity.Critical)
        {
            buttons.Add(new("Allow for 10 minutes", () => Host.Engine.Trust(e.ProgramPath, e.VaultId, false)));
            buttons.Add(new("Always allow", () =>
            {
                if (!Host.Engine.Trust(e.ProgramPath, e.VaultId, true))
                    MessageBox.Show($"{e.Program} runs scripts from anyone, so it was allowed for 10 minutes only.", "VaultGuard");
            }));
        }
        string details = string.Join("\n", new[] { e.ProgramPath, "Publisher: " + e.Signer, e.StartedBy.Length > 0 ? "Started by: " + e.StartedBy : "", e.ReasonText }.Where(x => x.Length > 0));
        AlertWindow.Raise(new($"{e.ProgramPath}|{(e.Severity == Severity.Critical ? "pattern" : e.VaultId)}|{e.Outcome}", e.Severity == Severity.Critical,
            e.Severity == Severity.Critical ? (e.ReasonText.StartsWith("Reached") || e.ReasonText.StartsWith("Opened a decoy") ? $"{e.Program} acts like a password stealer" : $"{e.Program} may have read {e.VaultName}") : $"{e.Program} tried to open {e.VaultName}", did, details, [.. buttons]));
    }

    public void OnWrite(FileWrite w)
    {
        _writes.Insert(0, w);
        while (_writes.Count > MostWrites) _writes.RemoveAt(_writes.Count - 1);
        _latest.Insert(0, w);
        while (_latest.Count > HomeRows) _latest.RemoveAt(_latest.Count - 1);
        RefreshWrites();
    }

    void RefreshWrites()
    {
        var roots = Host.Writes.Roots;
        WritesDetail.Text = !Host.Settings.WatchWrites ? "Switched off. You can turn it on in Settings."
            : $"Which program wrote which file, newest first. Watching {string.Join(", ", roots.Select(Path.GetFileName))} and your vault files."
              + (Host.Writes.Missed > 0 ? " So much changed at once that some writes are missing." : "");
        WriteSearchHint.Visibility = WriteSearch.Text.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
        WritesEmpty.Visibility = _shownWrites.IsEmpty ? Visibility.Visible : Visibility.Collapsed;
        WritesEmpty.Text = _writes.Count == 0 ? "No writes seen yet. New ones appear here by themselves." : "No writes match.";
        NoWrites.Visibility = _latest.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        NoWrites.Text = Host.Settings.WatchWrites ? "None seen yet." : "Switched off in Settings.";
    }

    void OnFilterWrites(object s, RoutedEventArgs e) { if (!IsInitialized) return; _shownWrites.Refresh(); RefreshWrites(); }
    void OnSeeWrites(object s, RoutedEventArgs e) => Tabs.SelectedIndex = 1;
    void OnSeeWho(object s, RoutedEventArgs e) => (Tabs.SelectedIndex, VaultTabs.SelectedIndex) = (2, 1);

    /// <summary>Two cards side by side, or below each other in a narrow window.</summary>
    void OnTwoColumns(object s, SizeChangedEventArgs e)
    {
        var grid = (Grid)s;
        bool narrow = e.NewSize.Width < 700;
        Grid.SetColumn(grid.Children[1], narrow ? 0 : 2);
        Grid.SetRow(grid.Children[1], narrow ? 1 : 0);
        grid.ColumnDefinitions[1].Width = new(narrow ? 0 : 20);
        grid.ColumnDefinitions[2].Width = narrow ? new(0) : new(1, GridUnitType.Star);
    }

    void OnHelpStep(object s, RoutedEventArgs e)
    {
        var steps = HelpList.Items.Cast<HelpStep>().ToList();
        HelpDone.Text = $"{steps.Count(x => x.Done)} of {steps.Count} done";
    }
    void OnClearWrites(object s, RoutedEventArgs e)
    {
        if (MessageBox.Show("Clear the list of file writes? The files themselves stay as they are.", "VaultGuard", MessageBoxButton.YesNo) != MessageBoxResult.Yes) return;
        Host.WriteLog.Clear();
        _writes.Clear();
        _latest.Clear();
        RefreshWrites();
    }
    void OnShowFile(object s, RoutedEventArgs e) => ShowInExplorer(Item<FileWrite>(s).File);
    void OnShowProgram(object s, RoutedEventArgs e) => ShowInExplorer(Item<FileWrite>(s).ProgramPath);

    static void ShowInExplorer(string path)
    {
        if (!File.Exists(path)) { MessageBox.Show(path.Length == 0 ? "VaultGuard doesn't know which program it was." : "It isn't there any more:\n" + path, "VaultGuard"); return; }
        Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{path}\""))?.Dispose();
    }

    public void OnProblem(string message) => StatusDetail.ToolTip = "Last problem: " + message;

    void RefreshHome()
    {
        var found = Host.Engine.Vaults.Where(v => Host.Engine.Coverage(v.Id).Total > 0).ToList();
        int blocking = found.Count(v => Host.Settings.ModeOf(v.Id) == VaultMode.Block);
        Status.Text = found.Count == 0 ? "No vaults found yet" : blocking == 0 ? "Watching only, not blocking"
            : $"Strangers are blocked from {(blocking == found.Count ? (blocking == 1 ? "your vault" : $"all {blocking} vaults") : $"{blocking} of {found.Count} vaults")}";
        var hero = found.Select(v => (v.Name, Mode: Host.Settings.ModeOf(v.Id)))
            .Select(v => new HeroVault(v.Name, v.Mode == VaultMode.Block, v.Mode switch { VaultMode.Block => "blocked", VaultMode.Watch => "watched only", _ => "off" })).ToList();
        if (HeroVaults.ItemsSource is not List<HeroVault> old || !old.SequenceEqual(hero))
        {
            HeroVaults.ItemsSource = hero;
            HeroDial.Sections = string.Concat(hero.Select(h => h.Blocked ? 'B' : 'W'));
        }
        var (guarded, total) = found.Aggregate((0, 0), (a, v) => { var c = Host.Engine.Coverage(v.Id); return (a.Item1 + c.Guarded, a.Item2 + c.Total); });
        StatusDetail.Text = found.Count == 0 ? "VaultGuard didn't find a browser, wallet or messenger it knows. You can add your own files under Vaults."
            : $"{guarded} of {total} files are guarded right now. Files an app has open can't be guarded until it closes them.";
        WatchAll.Visibility = blocking > 0 ? Visibility.Visible : Visibility.Collapsed;
        BlockAll.Visibility = blocking < found.Count(v => !v.SharedByTools) ? Visibility.Visible : Visibility.Collapsed;
        NoActivity.Visibility = _activity.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        RefreshWrites();
        var open = found.Where(v => !v.SharedByTools && Host.Settings.ModeOf(v.Id) != VaultMode.Block).ToList();
        BlockAll.Content = open.Count == 1 ? "Block strangers from " + open[0].Name : "Turn on blocking";
        NoAlerts.Visibility = _alerts.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    // ---- Frozen programs ----

    void End(ActivityEvent e)
    {
        if (!Programs.End(e.Pid, e.Created) && Programs.PathOf(e.Pid) == e.ProgramPath) throw new InvalidOperationException("Windows didn't allow VaultGuard to end this program.");
        Forget(e);
    }
    void Continue(ActivityEvent e) { Host.Engine.LetContinue(e.Pid, e.Created); Forget(e); }
    void Forget(ActivityEvent e)
    {
        foreach (var f in _frozen.Where(f => f.Pid == e.Pid && f.Created == e.Created).ToList()) _frozen.Remove(f);
        RefreshHome();
    }
    void OnEndFrozen(object s, RoutedEventArgs e) => End(Item<ActivityEvent>(s));
    void OnContinueFrozen(object s, RoutedEventArgs e) => Continue(Item<ActivityEvent>(s));

    public bool SettleFrozen()
    {
        if (_frozen.Count == 0) return true;
        var answer = MessageBox.Show($"{_frozen.Count} program(s) are still frozen. End them before closing?\n\nYes ends them. No lets them continue.", "VaultGuard", MessageBoxButton.YesNoCancel);
        if (answer == MessageBoxResult.Cancel) return false;
        foreach (var f in _frozen.ToList()) if (answer == MessageBoxResult.Yes) End(f); else Continue(f);
        return true;
    }

    void OnClosingToTray(object? s, CancelEventArgs e) { e.Cancel = true; Hide(); }

    // ---- Pages ----

    static T Item<T>(object sender) => (T)((FrameworkElement)sender).DataContext;

    void OnTab(object s, SelectionChangedEventArgs e) { if (e.OriginalSource is TabControl && IsInitialized) LoadTab(); }

    async void LoadTab()
    {
        string? page = (Tabs.SelectedItem as TabItem)?.Header as string;
        if (page == "Vaults") page = (VaultTabs.SelectedItem as TabItem)?.Header as string;
        if (page == "Checkup") page = (CheckTabs.SelectedItem as TabItem)?.Header as string;
        switch (page)
        {
            case "Protected apps": LoadVaults(); break;
            case "Startup": await LoadStartup(); break;
            case "Scan": if (ScanList.ItemsSource is null) LoadQuarantine(); break;
            case "Windows settings": HealthList.ItemsSource = await Task.Run(HealthCheck.Run); break;
            case "Settings":
                ShowHelper();
                FolderList.ItemsSource = Host.Settings.WriteFolders.ToList();
                lock (Host.Settings.Trust) TrustList.ItemsSource = Host.Settings.Trust.Where(t => t.ExpiresUtc is null || t.ExpiresUtc > DateTime.UtcNow).ToList();
                NoTrust.Visibility = TrustList.Items.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
                break;
        }
    }

    void LoadVaults() => VaultList.ItemsSource = Host.Engine.Vaults.Where(v => !v.IsDecoy || Host.Settings.DecoysOn).Select(v =>
        {
            var mode = Host.Settings.ModeOf(v.Id);
            return (Host.Engine.Coverage(v.Id).Total, mode, Row: new VaultRow(v, (int)mode, VaultDetail(v)));
        })
        .Where(x => x.Total > 0 || x.mode == VaultMode.Off || ShowAll.IsChecked == true).Select(x => x.Row).ToList();

    static string VaultDetail(Vault v)
    {
        var (guarded, total) = Host.Engine.Coverage(v.Id);
        return v.Category + " · " + (Host.Settings.ModeOf(v.Id) == VaultMode.Off ? "Not watched" : total == 0 ? "Not found on this computer" : $"{guarded} of {total} files guarded right now");
    }

    void OnShowAll(object s, RoutedEventArgs e) => LoadVaults();

    void OnMode(object s, SelectionChangedEventArgs e)
    {
        var box = (Selector)s;
        if (!box.IsLoaded || box.DataContext is not VaultRow row) return;
        if (box.SelectedIndex < 0) { box.SelectedIndex = row.ModeIndex; return; } // one of the three is always chosen
        var mode = (VaultMode)box.SelectedIndex;
        if (mode == Host.Settings.ModeOf(row.Vault.Id)) return;
        if (mode == VaultMode.Block && row.Vault.SharedByTools && MessageBox.Show(
                $"Git, ssh and cloud tools read {row.Vault.Name}. Blocking stops them until you allow each one. Block anyway?", "VaultGuard", MessageBoxButton.YesNo) != MessageBoxResult.Yes)
        {
            box.SelectedIndex = (int)Host.Settings.ModeOf(row.Vault.Id);
            return;
        }
        Host.Settings.Modes[row.Vault.Id] = mode;
        Host.Settings.Save();
        row.Change((int)mode, VaultDetail(row.Vault));
        RefreshHome();
    }

    void SetAll(VaultMode mode)
    {
        foreach (var v in Host.Engine.Vaults.Where(v => !v.SharedByTools && Host.Engine.Coverage(v.Id).Total > 0)) Host.Settings.Modes[v.Id] = mode;
        Host.Settings.Save();
        RefreshHome();
    }
    void OnBlockAll(object s, RoutedEventArgs e) => SetAll(VaultMode.Block);
    void OnWatchAll(object s, RoutedEventArgs e) => SetAll(VaultMode.Watch);

    void OnAddFile(object s, RoutedEventArgs e) { var d = new OpenFileDialog { Title = "Choose a file to guard" }; if (d.ShowDialog(this) == true) AddVault(d.FileName); }
    void OnAddFolder(object s, RoutedEventArgs e) { var d = new OpenFolderDialog { Title = "Choose a folder to guard" }; if (d.ShowDialog(this) == true) AddVault(d.FolderName); }
    void AddVault(string path)
    {
        var program = new OpenFileDialog { Title = "Which program may open it? Cancel for none", Filter = "Programs|*.exe" };
        var vault = new CustomVault { Name = Path.GetFileName(path), PathToGuard = path };
        if (program.ShowDialog(this) == true) vault.AllowedPrograms.Add(program.FileName);
        Host.Settings.CustomVaults.Add(vault);
        Host.Settings.Save();
        Host.Engine.Refresh();
        LoadVaults();
    }

    async Task LoadStartup() => StartupList.ItemsSource = await Task.Run(() =>
        Host.Settings.DisabledStartup.Select(d => new StartupRow(d, true, "Switched off by you"))
            .Concat(StartupMonitor.List().Select(x => new StartupRow(x, false, string.Join("; ", StartupMonitor.Signs(x))))).ToList());

    async void OnStartup(object s, RoutedEventArgs e)
    {
        var row = Item<StartupRow>(s);
        try { if (row.Disabled) _startup.Restore(row.Entry); else _startup.Disable(row.Entry); }
        catch (Exception x) when (x is System.Security.SecurityException or UnauthorizedAccessException) { MessageBox.Show("This one was added for all users, so changing it needs administrator rights. Use Task Manager's Startup page.", "VaultGuard"); }
        catch (Exception x) when (x is IOException or InvalidOperationException or ArgumentException) { MessageBox.Show(x.Message, "VaultGuard"); }
        await LoadStartup();
    }

    void LoadQuarantine() => ShowScan([.. _quarantine.List().Select(q => new ScanRow(Path.GetFileName(q.OriginalPath), "In quarantine", false, q.Why, q.OriginalPath, "Put it back", null, q))]);
    void ShowScan(List<ScanRow> rows)
    {
        ScanList.ItemsSource = rows;
        ScanCard.Visibility = rows.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    void OnScanDownloads(object s, RoutedEventArgs e)
    {
        string dir = Path.Combine(Host.Folders.Profile, "Downloads");
        ScanFiles(Directory.Exists(dir) ? Directory.EnumerateFiles(dir, "*", new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 3, IgnoreInaccessible = true }).Take(1000).ToList() : []);
    }
    void OnScanPick(object s, RoutedEventArgs e) { var d = new OpenFileDialog { Multiselect = true }; if (d.ShowDialog(this) == true) ScanFiles([.. d.FileNames]); }

    async void ScanFiles(List<string> files)
    {
        ScanDownloads.IsEnabled = ScanPick.IsEnabled = false;
        try
        {
            var progress = new Progress<int>(n => ScanStatus.Text = $"Scanning {n} of {files.Count}…");
            var results = await Task.Run(() =>
            {
                using var scanner = new Scanner();
                return files.Select((f, i) => { ((IProgress<int>)progress).Report(i + 1); return scanner.Scan(f); }).ToList();
            });
            await Dispatcher.Yield(DispatcherPriority.Background);
            int bad = results.Count(r => r.Verdict == Verdict.Malware), look = results.Count(r => r.Verdict == Verdict.LookCloser), skipped = results.Count(r => r.Verdict == Verdict.NotScanned);
            ScanStatus.Text = $"{files.Count} files: {bad} malware, {look} to look at, {skipped} not scanned";
            ShowScan([.. results.Where(r => r.Verdict != Verdict.NothingFound).OrderBy(r => r.Verdict == Verdict.Malware ? 0 : r.Verdict == Verdict.LookCloser ? 1 : 2)
                .Select(r => new ScanRow(Path.GetFileName(r.File), r.VerdictText, r.Verdict != Verdict.NotScanned, r.NotesText, r.File, "Quarantine", r, null))]);
        }
        finally { ScanDownloads.IsEnabled = ScanPick.IsEnabled = true; }
    }

    void OnScanAction(object s, RoutedEventArgs e)
    {
        var row = Item<ScanRow>(s);
        try
        {
            if (row.Item != null)
            {
                if (MessageBox.Show($"Put {row.Path} back? Only do this if you're sure it's safe.", "VaultGuard", MessageBoxButton.YesNo) != MessageBoxResult.Yes) return;
                _quarantine.Restore(row.Item);
            }
            else if (row.Result != null) _quarantine.Add(row.Result.File, row.Result.VerdictText + ": " + row.Notes);
            LoadQuarantine();
        }
        catch (Exception x) when (x is IOException or UnauthorizedAccessException or InvalidOperationException) { MessageBox.Show(x.Message, "VaultGuard"); }
    }

    // ---- Settings ----

    void OnSetting(object s, RoutedEventArgs e)
    {
        var set = Host.Settings;
        (set.FreezeOnTheftPattern, set.ClipboardGuard, set.BrowserGuard, set.StartupMonitor) =
            (SetFreeze.IsChecked == true, SetClipboard.IsChecked == true, SetBrowser.IsChecked == true, SetStartup.IsChecked == true);
        set.Save();
    }

    async void OnWriteSetting(object s, RoutedEventArgs e)
    {
        (Host.Settings.WatchWrites, Host.Settings.WatchAppData) = (SetWrites.IsChecked == true, SetAppData.IsChecked == true);
        await ApplyWriteSettings();
    }
    async void OnAddWriteFolder(object s, RoutedEventArgs e)
    {
        var d = new OpenFolderDialog { Title = "Choose a folder to watch" };
        if (d.ShowDialog(this) != true || Host.Settings.WriteFolders.Contains(d.FolderName, StringComparer.OrdinalIgnoreCase)) return;
        Host.Settings.WriteFolders = [.. Host.Settings.WriteFolders, d.FolderName];
        await ApplyWriteSettings();
    }
    async void OnRemoveFolder(object s, RoutedEventArgs e)
    {
        string folder = Item<string>(s);
        Host.Settings.WriteFolders = [.. Host.Settings.WriteFolders.Where(f => f != folder)];
        await ApplyWriteSettings();
    }
    async Task ApplyWriteSettings()
    {
        Host.Settings.Save();
        await Task.Run(Host.Writes.Refresh);
        LoadTab();
        RefreshWrites();
    }

    void OnDecoys(object s, RoutedEventArgs e)
    {
        Host.Settings.DecoysOn = SetDecoys.IsChecked == true;
        Host.Settings.Save();
        if (Host.Settings.DecoysOn) Decoys.Create(Host.Folders);
        Host.Engine.Refresh(); // stops guarding them first when switched off
        if (!Host.Settings.DecoysOn) Decoys.Remove(Host.Folders);
    }

    void ShowHelper()
    {
        bool on = WriterHelper.Installed;
        SetHelper.IsChecked = on;
        SetHelper.IsEnabled = on || File.Exists(WriterHelper.Shipped);
        HelperText.Text = !SetHelper.IsEnabled ? "Comes with the download, not with this build"
            : !on ? "Adds a small Windows service that starts with Windows. Windows asks for your permission."
            : WriterHelper.Outdated ? "A newer version is ready. Switch this off and on again."
            : Host.Helper.Connected ? "Working. It sees names of programs and files, never what is in them."
            : "Not answering yet. Switch it off and on again if this stays.";
    }

    async void OnHelper(object s, RoutedEventArgs e)
    {
        bool on = SetHelper.IsChecked == true;
        SetHelper.IsEnabled = false;
        HelperText.Text = "Waiting for Windows…";
        string? problem = await Task.Run(() => WriterHelper.Switch(on));
        for (int i = 0; on && problem is null && !Host.Helper.Connected && i < 50; i++) await Task.Delay(100);
        ShowHelper();
        if (problem is { Length: > 0 }) HelperText.Text = "That didn't work: " + problem;
    }

    void OnAutoStart(object s, RoutedEventArgs e)
    {
        using var run = Registry.CurrentUser.CreateSubKey(AutoRun);
        if (SetAutoStart.IsChecked == true) run.SetValue("VaultGuard", $"\"{Environment.ProcessPath}\" --tray"); else run.DeleteValue("VaultGuard", false);
    }

    void OnUntrust(object s, RoutedEventArgs e)
    {
        lock (Host.Settings.Trust) Host.Settings.Trust.Remove(Item<TrustRule>(s));
        Host.Settings.Save();
        LoadTab();
    }

    // ---- Clipboard ----

    [DllImport("user32")] static extern bool AddClipboardFormatListener(IntPtr window);
    [DllImport("user32")] static extern bool GetLastInputInfo(ref LastInput info);
    [StructLayout(LayoutKind.Sequential)] struct LastInput { public uint Size, Tick; }

    IntPtr OnMessage(IntPtr window, int message, IntPtr w, IntPtr l, ref bool handled)
    {
        if (message == 0x031D && Host.Settings.ClipboardGuard) Dispatcher.BeginInvoke(OnClipboard, DispatcherPriority.Background);
        return 0;
    }

    void OnClipboard()
    {
        string text;
        try { text = Clipboard.ContainsText() ? Clipboard.GetText() : ""; }
        catch (COMException) { return; } // another program has the clipboard open; the next change is checked
        var input = new LastInput { Size = 8 };
        GetLastInputInfo(ref input);
        if (_clipboard.Changed(text, DateTime.UtcNow, TimeSpan.FromMilliseconds(unchecked((uint)Environment.TickCount - input.Tick))) is not { } warning) return;
        AlertWindow.Raise(new("clipboard|" + warning.Title + text.GetHashCode(), true, warning.Title, warning.Message, "",
            warning.Original is { } old ? [new("Put my address back", () => { _clipboard.Expect(old); Clipboard.SetText(old); })] : [new("Clear the clipboard", Clipboard.Clear)]));
    }

    // ---- Used by the online tests to show what each page looks like ----

    public async Task SaveScreenshots(string folder)
    {
        Directory.CreateDirectory(folder);
        int n = 0;
        bool dark = false;
        void Save(Window window, string name)
        {
            var what = (FrameworkElement)window.Content;
            var image = new RenderTargetBitmap((int)what.ActualWidth, (int)what.ActualHeight, 96, 96, PixelFormats.Pbgra32);
            var back = new DrawingVisual(); // the window's own background isn't part of the picture
            using (var draw = back.RenderOpen()) draw.DrawRectangle(new SolidColorBrush(dark ? Color.FromRgb(10, 12, 22) : Colors.White), null, new Rect(0, 0, what.ActualWidth, what.ActualHeight));
            image.Render(back);
            image.Render(what);
            var png = new PngBitmapEncoder();
            png.Frames.Add(BitmapFrame.Create(image));
            using var file = File.Create(Path.Combine(folder, $"{n++:00} {name}.png"));
            png.Save(file);
        }
        async Task Pages(string suffix)
        {
            foreach (TabItem tab in Tabs.Items)
            {
                Tabs.SelectedItem = tab;
                TabControl? inner = (string)tab.Header switch { "Vaults" => VaultTabs, "Checkup" => CheckTabs, _ => null };
                foreach (TabItem? part in inner?.Items.Cast<TabItem?>() ?? [null])
                {
                    if (part != null) inner!.SelectedItem = part;
                    await Task.Delay(900);
                    Save(this, (part ?? tab).Header + suffix);
                }
                if ((string)tab.Header != "File writes") continue;
                WriteList.SelectedItem = _writes.FirstOrDefault(w => w.Known);
                await Task.Delay(500);
                Save(this, "File writes, details" + suffix);
                WriteList.SelectedItem = null;
            }
        }
        void SaveScreen(string name)
        {
            using var bitmap = new System.Drawing.Bitmap((int)SystemParameters.PrimaryScreenWidth, (int)SystemParameters.PrimaryScreenHeight);
            using (var g = System.Drawing.Graphics.FromImage(bitmap)) g.CopyFromScreen(0, 0, 0, 0, bitmap.Size);
            bitmap.Save(Path.Combine(folder, $"{n++:00} {name}.png"));
        }
        await Task.Delay(4000); // time to see some live writes
        (Left, Top) = (0, 0);
        await Task.Delay(300);
        SaveScreen("Whole screen");
        await Pages("");
        AlertWindow.Raise(new("sample", true, "free-game.exe acts like a password stealer", "VaultGuard froze it. Decide what happens next.",
            "C:\\SandboxTest\\Downloads\\free-game\\free-game.exe\nPublisher: Not signed", [new("End program", () => { }), new("Let it continue", () => { })]));
        await Task.Delay(900);
        SaveScreen("Whole screen with alert");
        if (AlertWindow.Open is { } alert) { Save(alert, "Alert"); alert.Close(); }
#pragma warning disable WPF0001 // choosing dark in code is marked as experimental
        App.Current.ThemeMode = ThemeMode.Dark;
#pragma warning restore WPF0001
        Look.Apply(dark = true);
        await Pages(", dark");
        (Width, Height, Tabs.SelectedIndex) = (920, 720, 0);
        await Pages(", small and dark");
        Host.Quit();
    }
}
