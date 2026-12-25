using System.Collections.Concurrent;
using System.ComponentModel;
using System.Text.Json.Serialization;
using Microsoft.Win32.SafeHandles;

namespace VaultGuard;

/// <summary>Asks Windows which programs have a file open. Asking disturbs nobody.</summary>
public static unsafe class OpenFiles
{
    /// <returns>The programs' numbers without our own, and the file's size, or -1 if it can't be asked.</returns>
    public static (List<int> Pids, long Size) Of(string path)
    {
        const uint ReadAttributes = 0x80, ShareAll = 7, OpenExisting = 3, NoRecall = 0x00200000;
        using SafeFileHandle h = Native.CreateFileW(path, ReadAttributes, ShareAll, 0, OpenExisting, NoRecall, 0);
        if (h.IsInvalid) return ([], -1);
        uint* info = stackalloc uint[13]; // BY_HANDLE_FILE_INFORMATION
        long size = Native.GetFileInformationByHandle(h, info) ? ((long)info[8] << 32) | info[9] : -1;
        long* status = stackalloc long[2];
        long* list = stackalloc long[65]; // count, then process numbers
        if (Native.NtQueryInformationFile(h, status, list, 65 * 8, 47) != 0) return ([], size);
        var pids = new List<int>();
        for (int i = 0; i < Math.Min(64, *(int*)list); i++) if (list[i + 1] != Environment.ProcessId) pids.Add((int)list[i + 1]);
        return (pids, size);
    }
}

public enum WriteState { Writing, Open, Done }

/// <summary>One program writing one file. The same row is updated while the writing goes on.</summary>
public sealed class FileWrite : INotifyPropertyChanged
{
    public string File { get; set; } = "";
    public string Program { get; set; } = "";
    public string ProgramPath { get; set; } = "";
    public string Publisher { get; set; } = "";
    public string StartedBy { get; set; } = "";
    public string VaultName { get; set; } = "";
    public string RenamedFrom { get; set; } = "";
    public int Pid { get; set; }
    public DateTime Started { get; set; } = DateTime.Now;
    public DateTime Last { get; set; } = DateTime.Now;
    public long Size { get; set; } = -1;
    public bool New { get; set; }
    public bool Gone { get; set; }
    public WriteState State { get; set; } = WriteState.Done;

    [JsonIgnore] public bool Known => Program.Length > 0;
    [JsonIgnore] public string FileName => Path.GetFileName(File);
    [JsonIgnore] public string Folder => VaultName.Length > 0 ? VaultName : Path.GetDirectoryName(File) ?? "";
    [JsonIgnore] public string ProgramText => Known ? Program : "Unknown program";
    [JsonIgnore] public string PublisherText => Known ? Publisher : "Closed the file before it could be seen";
    [JsonIgnore] public string When => Text.When(Last);
    [JsonIgnore] public string SizeText => Gone ? "Deleted since" : Size < 0 ? "" : Text.Size(Size);
    [JsonIgnore] public string StateText => State switch
    {
        WriteState.Writing => "Writing now",
        WriteState.Open => "Still open",
        _ => New ? "Created" : RenamedFrom.Length > 0 ? "Renamed" : "Changed"
    };
    [JsonIgnore] public string Details => string.Join("\n", new[]
    {
        "File: " + File,
        RenamedFrom.Length > 0 ? "Earlier name: " + Path.GetFileName(RenamedFrom) : "",
        ProgramPath.Length > 0 ? "Program: " + ProgramPath : "",
        StartedBy.Length > 0 ? "Started by: " + StartedBy : "",
        Last - Started > TimeSpan.FromSeconds(1) ? $"Written from {Started:HH:mm:ss} to {Last:HH:mm:ss}" : ""
    }.Where(x => x.Length > 0));

    public bool Matches(string search) => search.Length == 0 ||
        File.Contains(search, StringComparison.OrdinalIgnoreCase) || ProgramText.Contains(search, StringComparison.OrdinalIgnoreCase) ||
        VaultName.Contains(search, StringComparison.OrdinalIgnoreCase) || Publisher.Contains(search, StringComparison.OrdinalIgnoreCase);

    public event PropertyChangedEventHandler? PropertyChanged;
    public void Notify() => PropertyChanged?.Invoke(this, new(null));
}

public static class Text
{
    public static string When(DateTime t) => t.Date == DateTime.Today ? t.ToString("HH:mm:ss") : t.ToString("d MMM HH:mm");
    public static string Size(long bytes) => bytes switch
    {
        < 1000 => $"{bytes} bytes",
        < 1000_000 => $"{bytes / 1000.0:0.#} KB",
        < 1000_000_000 => $"{bytes / 1000_000.0:0.#} MB",
        _ => $"{bytes / 1000_000_000.0:0.##} GB"
    };
}

/// <summary>
/// Shows which program writes which file. Windows reports that a file changed but not by whom, so a moment later we
/// look who has it open. A program that has already closed the file stays unknown; we never guess.
/// </summary>
public sealed class WriteWatch : IDisposable
{
    sealed record Seen(bool Created, string Path, string? OldPath, DateTime Time, List<(int Pid, string Path)> Programs, long Size);

    static readonly TimeSpan SameWrite = TimeSpan.FromSeconds(10), StillWriting = TimeSpan.FromSeconds(3), Settle = TimeSpan.FromMilliseconds(250);
    // These open files right after somebody else changes them, only to read.
    static readonly HashSet<string> Readers = new(StringComparer.OrdinalIgnoreCase)
        { "SearchIndexer.exe", "SearchProtocolHost.exe", "SearchFilterHost.exe", "MsMpEng.exe", "MpDefenderCoreService.exe", "NisSrv.exe" };

    readonly UserFolders _folders;
    readonly Settings _settings;
    readonly GuardEngine? _engine;
    readonly JsonLog<FileWrite> _log;
    readonly Lock _watchLock = new();
    readonly Dictionary<string, FileSystemWatcher> _watchers = new(StringComparer.OrdinalIgnoreCase);
    readonly BlockingCollection<(bool Created, string Path, string? OldPath, DateTime Time)> _changes = new(100_000);
    readonly HashSet<string> _waiting = new(StringComparer.OrdinalIgnoreCase); // files in _changes
    readonly BlockingCollection<Seen> _queue = new(100_000);
    readonly Dictionary<string, FileWrite> _live = new(StringComparer.OrdinalIgnoreCase);
    readonly List<FileWrite> _finished = []; // not saved yet
    readonly CancellationTokenSource _stop = new();
    Thread? _thread, _looker;
    volatile string[] _roots = [];
    int _missed;

    /// <summary>A new row. Later changes arrive through the row itself.</summary>
    public event Action<FileWrite>? Added;
    public event Action<string>? Problem;
    public IReadOnlyList<string> Roots => _roots;
    /// <summary>How often so much changed at once that Windows dropped some reports.</summary>
    public int Missed => _missed;

    public WriteWatch(UserFolders folders, Settings settings, GuardEngine? engine, JsonLog<FileWrite> log)
    {
        _folders = folders; _settings = settings; _engine = engine; _log = log;
    }

    public void Start()
    {
        Refresh();
        _thread = new Thread(Work) { IsBackground = true, Name = "VaultGuard file writes" };
        _thread.Start();
        _looker = new Thread(Look) { IsBackground = true, Name = "VaultGuard who writes", Priority = ThreadPriority.AboveNormal };
        _looker.Start();
    }

    /// <summary>Watches the folders that are wanted now. Call it again after a setting changes.</summary>
    public void Refresh()
    {
        var wanted = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase); // folder, with subfolders
        if (_settings.WatchWrites)
        {
            var roots = _folders.Personal.Concat(_settings.WriteFolders).ToList();
            if (_settings.WatchAppData) roots.AddRange([_folders.Local, _folders.Roaming]);
            foreach (var r in roots.Where(Directory.Exists)) wanted.TryAdd(r.TrimEnd('\\'), true);
            foreach (var r in wanted.Keys.ToList())
                if (wanted.Keys.Any(other => ProgramIdentity.Under(r, other))) wanted.Remove(r);
            _roots = [.. wanted.Keys];
            foreach (var dir in (_engine?.GuardedFiles ?? []).Select(f => Path.GetDirectoryName(f.File)!).Distinct(StringComparer.OrdinalIgnoreCase))
                if (Directory.Exists(dir) && !_roots.Any(r => r.Equals(dir, StringComparison.OrdinalIgnoreCase) || ProgramIdentity.Under(dir, r))) wanted.TryAdd(dir, false);
        }
        else _roots = [];

        lock (_watchLock)
        {
            foreach (var (dir, w) in _watchers.ToList())
                if (!wanted.TryGetValue(dir, out bool deep) || w.IncludeSubdirectories != deep || !w.EnableRaisingEvents) { w.Dispose(); _watchers.Remove(dir); }
            if (_stop.IsCancellationRequested) return;
            foreach (var (dir, deep) in wanted)
            {
                if (_watchers.ContainsKey(dir)) continue;
                try
                {
                    var w = new FileSystemWatcher(dir)
                    {
                        IncludeSubdirectories = deep, InternalBufferSize = 256 << 10,
                        NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size
                    };
                    bool vaultOnly = !deep;
                    w.Created += (_, e) => OnChange(true, e.FullPath, null, vaultOnly);
                    w.Changed += (_, e) => OnChange(false, e.FullPath, null, vaultOnly);
                    w.Renamed += (_, e) => OnChange(false, e.FullPath, e.OldFullPath, vaultOnly);
                    w.Error += (_, _) => Interlocked.Increment(ref _missed); // the watcher keeps going by itself
                    w.EnableRaisingEvents = true;
                    _watchers[dir] = w;
                }
                catch (Exception e) when (e is IOException or ArgumentException or UnauthorizedAccessException) { Problem?.Invoke($"Can't watch {dir}: {e.Message}"); }
            }
        }
    }

    // Windows holds only so many reports, so take them off its hands at once.
    void OnChange(bool created, string path, string? oldPath, bool vaultOnly)
    {
        if (ProgramIdentity.Under(path, _folders.Data) || (vaultOnly && _engine?.VaultOf(path) is null)) return;
        lock (_waiting)
        {
            // Windows reports each write several times. One look covers them all, except across a change of name.
            if (oldPath != null) { _waiting.Remove(oldPath); _waiting.Remove(path); }
            else if (!_waiting.Add(path)) return;
            if (_changes.TryAdd((created, path, oldPath, DateTime.Now))) return;
            _waiting.Remove(path);
        }
        Interlocked.Increment(ref _missed);
    }

    /// <summary>
    /// Asking who has a file open means opening it for an instant. If a program is just replacing or renaming that file,
    /// its save fails. So wait until a quick save is over, and never ask about a file that was renamed or replaced:
    /// nobody is writing it any more.
    /// </summary>
    void Look()
    {
        var waiting = new Dictionary<string, (bool Created, DateTime Time)>(StringComparer.OrdinalIgnoreCase);
        var due = new Queue<(string Path, DateTime Time)>();
        // Files that were just renamed or replaced, or that keep being saved in one go, and until when to leave them alone.
        var leave = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        var closed = new Dictionary<string, (int Times, DateTime Last)>(StringComparer.OrdinalIgnoreCase);
        try
        {
            while (!_stop.IsCancellationRequested)
            {
                int wait = due.TryPeek(out var next) ? (int)Math.Clamp((next.Time + Settle - DateTime.Now).TotalMilliseconds, 0, 250) : 250;
                if (_changes.TryTake(out var c, wait, _stop.Token))
                {
                    lock (_waiting) _waiting.Remove(c.Path);
                    if (c.OldPath != null)
                    {
                        bool created = waiting.Remove(c.OldPath, out var before) && before.Created;
                        waiting.Remove(c.Path);
                        if (leave.Count > 5000) foreach (var old in leave.Where(x => x.Value < DateTime.Now).Select(x => x.Key).ToList()) leave.Remove(old);
                        leave[c.Path] = c.Time.AddSeconds(1);
                        // Windows gives a file this name for an instant while a program replaces it. The new one follows at once.
                        if (System.IO.Enumeration.FileSystemName.MatchesSimpleExpression("*~RF*.TMP", c.Path)) { leave[c.OldPath] = c.Time.AddSeconds(1); continue; }
                        Pass(new(created, c.Path, c.OldPath, c.Time, [], Listing(c.Path).Size));
                    }
                    else if (leave.TryGetValue(c.Path, out var until) && c.Time < until) Pass(new(c.Created, c.Path, null, c.Time, [], Listing(c.Path).Size));
                    else if (waiting.TryAdd(c.Path, (c.Created, c.Time))) due.Enqueue((c.Path, c.Time));
                }
                while (due.TryPeek(out next) && DateTime.Now - next.Time >= Settle)
                {
                    due.Dequeue();
                    // Renamed in the meantime, or waiting again since a later change.
                    if (!waiting.TryGetValue(next.Path, out var w) || w.Time != next.Time) continue;
                    waiting.Remove(next.Path);
                    var (pids, size) = OpenFiles.Of(next.Path);
                    // A program that keeps saving in one go is never seen, and asking again and again only gets in its way.
                    if (pids.Count > 0) closed.Remove(next.Path);
                    else
                    {
                        if (closed.Count > 5000) closed.Clear();
                        int times = closed.TryGetValue(next.Path, out var k) && DateTime.Now - k.Last < TimeSpan.FromSeconds(10) ? k.Times + 1 : 1;
                        closed[next.Path] = (times, DateTime.Now);
                        if (times >= 3) leave[next.Path] = DateTime.Now.AddSeconds(5);
                    }
                    Pass(new(w.Created, next.Path, null, w.Time, [.. pids.Where(p => p > 4).Select(p => (p, Programs.PathOf(p)))], size));
                }
            }
        }
        catch (OperationCanceledException) { }
    }

    void Pass(Seen seen) { if (!_queue.TryAdd(seen)) Interlocked.Increment(ref _missed); }

    /// <summary>What the folder says about a file. Unlike asking the file itself, this can't get in anybody's way.</summary>
    static (bool Exists, bool Folder, long Size) Listing(string path)
    {
        try
        {
            foreach (var e in new DirectoryInfo(Path.GetDirectoryName(path)!).EnumerateFileSystemInfos(Path.GetFileName(path)))
                if (e.Name.Equals(Path.GetFileName(path), StringComparison.OrdinalIgnoreCase)) return (true, e is DirectoryInfo, e is FileInfo f ? f.Length : -1);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException) { }
        return (false, false, -1);
    }

    void Work()
    {
        var nextLook = DateTime.UtcNow;
        while (!_stop.IsCancellationRequested)
        {
            try
            {
                if (_queue.TryTake(out var seen, 250)) Handle(seen);
                if (DateTime.UtcNow < nextLook) continue;
                nextLook = DateTime.UtcNow.AddSeconds(1);
                LookAgain(false);
            }
            catch (Exception e) { Problem?.Invoke("File writes: " + e.Message); }
        }
        try { LookAgain(true); } catch (IOException) { }
    }

    void Handle(Seen s)
    {
        if (Listing(s.Path).Folder) return;
        // Programs often write a temporary file and then give it its real name. Keep that as one row.
        if (s.OldPath != null && _live.Remove(s.OldPath, out var moved))
        {
            if (_live.Remove(s.Path, out var replaced)) Finish(replaced);
            _live[s.Path] = moved;
            moved.RenamedFrom = s.OldPath;
            moved.File = s.Path;
            Touch(moved, s);
            return;
        }

        var vault = _engine?.VaultOf(s.Path);
        var writers = s.Programs.Where(p => !Readers.Contains(Path.GetFileName(p.Path))).DistinctBy(p => p.Pid).ToList();
        // A vault file only opens for a program the guard has just identified.
        if (writers.Count == 0 && vault != null && _engine!.LastIn(s.Path) is { } known) writers = [(known.Pid, known.FilePath)];

        _live.TryGetValue(s.Path, out var row);
        bool same = row != null && s.Time - row.Last < SameWrite + StillWriting &&
            (!row.Known || writers.Count == 0 || writers.Any(w => w.Pid == row.Pid));
        if (!same)
        {
            if (row != null) Finish(row);
            row = new FileWrite { File = s.Path, Started = s.Time, New = s.Created, VaultName = vault ?? "", RenamedFrom = s.OldPath ?? "" };
            _live[s.Path] = row;
        }
        if (!row!.Known && writers.Count > 0) Name(row, writers);
        Touch(row, s);
        if (!same) Added?.Invoke(row);
    }

    static void Name(FileWrite row, List<(int Pid, string Path)> writers)
    {
        var processes = OpenerFinder.Processes();
        var all = writers.Select(w =>
        {
            var who = ProgramIdentity.Of(w.Pid, processes);
            // It may have ended since; its path was noted while it still ran.
            return who.FilePath.Length > 0 || w.Path.Length == 0 ? who : who with { FilePath = w.Path, Name = Path.GetFileName(w.Path), Signature = Signatures.Check(w.Path) };
        }).DistinctBy(w => w.Name + w.FilePath).ToList();
        row.Pid = writers[0].Pid;
        // Several programs have it open and we can't tell which one writes, so say so.
        row.Program = string.Join(" or ", all.Select(w => w.Name));
        row.Publisher = string.Join(" or ", all.Select(w => w.FilePath.Length > 0 ? w.Signature.Text : "Runs with higher rights").Distinct());
        row.ProgramPath = string.Join(" or ", all.Select(w => w.FilePath).Where(p => p.Length > 0));
        row.StartedBy = all.Count == 1 ? all[0].StartedBy : "";
    }

    static void Touch(FileWrite row, Seen s)
    {
        row.Last = s.Time;
        if (s.Size >= 0) row.Size = s.Size;
        row.State = s.Programs.Any(p => p.Pid == row.Pid) ? WriteState.Writing : WriteState.Done;
        row.Notify();
    }

    /// <summary>Windows doesn't report every write to a file that stays open, so look at those again.</summary>
    void LookAgain(bool closing)
    {
        var now = DateTime.Now;
        foreach (var row in _live.Values.ToList())
        {
            if (row.State != WriteState.Done)
            {
                var (pids, size) = OpenFiles.Of(row.File);
                if (size >= 0 && size != row.Size) { row.Size = size; row.Last = now; }
                row.State = !pids.Contains(row.Pid) ? WriteState.Done : now - row.Last < StillWriting ? WriteState.Writing : WriteState.Open;
                row.Notify();
            }
            if (closing || (row.State == WriteState.Done && now - row.Last > SameWrite)) { _live.Remove(row.File); Finish(row); }
        }
        if (_finished.Count == 0) return;
        _log.Add(_finished);
        _finished.Clear();
    }

    void Finish(FileWrite row)
    {
        row.State = WriteState.Done;
        row.Gone = !Listing(row.File).Exists;
        row.Notify();
        _finished.Add(row);
    }

    public void Dispose()
    {
        _stop.Cancel();
        lock (_watchLock) { foreach (var w in _watchers.Values) w.Dispose(); _watchers.Clear(); }
        _looker?.Join(1000);
        _thread?.Join(3000);
    }
}
