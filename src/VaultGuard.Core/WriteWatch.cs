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
    /// <summary>How the program was found.</summary>
    public string How { get; set; } = "";
    /// <summary>The program was seen without the file. Whatever happens to the file later may be somebody else's work.</summary>
    [JsonIgnore] internal DateTime ClosedAt { get; set; }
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
        How.Length > 0 ? "How it was found: " + How : "",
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
/// With the optional service (<see cref="WriterHelper"/>) we know, and don't have to look.
/// </summary>
public sealed class WriteWatch : IDisposable
{
    sealed record Seen(bool Created, string Path, string? OldPath, DateTime Time, List<(int Pid, string Path)> Programs, long Size, bool Closed = false, bool Unsure = false, bool Told = false)
    {
        public DateTime Looked { get; } = DateTime.Now;
    }

    static readonly TimeSpan SameWrite = TimeSpan.FromSeconds(10), StillWriting = TimeSpan.FromSeconds(3), Settle = TimeSpan.FromMilliseconds(250), Told = TimeSpan.FromSeconds(3), AtOnce = TimeSpan.FromSeconds(1);
    const string LetIn = "the guard had just let it in";
    // These open files right after somebody else changes them, only to read.
    static readonly HashSet<string> Readers = new(StringComparer.OrdinalIgnoreCase)
        { "SearchIndexer.exe", "SearchProtocolHost.exe", "SearchFilterHost.exe", "MsMpEng.exe", "MpDefenderCoreService.exe", "NisSrv.exe" };

    readonly UserFolders _folders;
    readonly Settings _settings;
    readonly GuardEngine? _engine;
    readonly WriterHelper? _helper;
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

    public WriteWatch(UserFolders folders, Settings settings, GuardEngine? engine, JsonLog<FileWrite> log, WriterHelper? helper = null)
    {
        _folders = folders; _settings = settings; _engine = engine; _log = log; _helper = helper;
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
        var waiting = new Dictionary<string, (bool Created, DateTime Time, string? OldPath)>(StringComparer.OrdinalIgnoreCase);
        var due = new Queue<(string Path, DateTime Time, DateTime At)>();
        // Files that were just renamed or replaced, or that keep being saved in one go, and until when to leave them alone.
        var leave = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        var closed = new Dictionary<string, (int Times, DateTime Last)>(StringComparer.OrdinalIgnoreCase);
        try
        {
            while (!_stop.IsCancellationRequested)
            {
                int wait = due.TryPeek(out var next) ? (int)Math.Clamp((next.At - DateTime.Now).TotalMilliseconds, 0, 250) : 250;
                if (_changes.TryTake(out var c, wait, _stop.Token))
                {
                    lock (_waiting) _waiting.Remove(c.Path);
                    bool told = _helper?.Connected == true; // then the service says who it was, and nobody has to ask
                    if (c.OldPath != null)
                    {
                        bool created = waiting.Remove(c.OldPath, out var before) && before.Created;
                        waiting.Remove(c.Path);
                        if (leave.Count > 5000) foreach (var old in leave.Where(x => x.Value < DateTime.Now).Select(x => x.Key).ToList()) leave.Remove(old);
                        leave[c.Path] = c.Time.AddSeconds(1);
                        // Windows gives a file this name for an instant while a program replaces it. The new one follows at once.
                        if (System.IO.Enumeration.FileSystemName.MatchesSimpleExpression("*~RF*.TMP", c.Path)) { leave[c.OldPath] = c.Time.AddSeconds(1); continue; }
                        if (told) { waiting[c.Path] = (created, c.Time, c.OldPath); due.Enqueue((c.Path, c.Time, DateTime.Now + Settle)); }
                        else Pass(new(created, c.Path, c.OldPath, c.Time, [], Listing(c.Path).Size));
                    }
                    else if (!told && leave.TryGetValue(c.Path, out var until) && c.Time < until) Pass(new(c.Created, c.Path, null, c.Time, [], Listing(c.Path).Size));
                    else if (waiting.TryAdd(c.Path, (c.Created, c.Time, null))) due.Enqueue((c.Path, c.Time, DateTime.Now + Settle));
                }
                while (due.TryPeek(out next) && DateTime.Now >= next.At)
                {
                    due.Dequeue();
                    // Renamed in the meantime, or waiting again since a later change.
                    if (!waiting.TryGetValue(next.Path, out var w) || w.Time != next.Time) continue;
                    if (_helper?.Connected == true)
                    {
                        var by = _helper.LastWriter(next.Path, w.Time);
                        if (by is null && DateTime.Now - w.Time < Told) { due.Enqueue((next.Path, next.Time, DateTime.Now + Settle)); continue; }
                        // Now and then even Windows doesn't say, for example when a program writes through memory. Only then look, as without the service.
                        if (by != null || w.OldPath != null || (leave.TryGetValue(next.Path, out var quiet) && DateTime.Now < quiet))
                        {
                            waiting.Remove(next.Path);
                            Pass(new(w.Created, next.Path, w.OldPath, w.Time, by is null ? [] : [(by.Pid, by.Program)], Listing(next.Path).Size, by?.Open != true, !_helper.Knows(w.Time), by != null));
                            continue;
                        }
                    }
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
                    Pass(new(w.Created, next.Path, w.OldPath, w.Time, [.. pids.Where(p => p > 4).Select(p => (p, Programs.PathOf(p)))], size));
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
            moved.ClosedAt = default;
            Touch(moved, s);
            return;
        }

        var vault = _engine?.VaultOf(s.Path);
        var writers = s.Programs.Where(p => !Readers.Contains(Path.GetFileName(p.Path))).DistinctBy(p => p.Pid).ToList();
        string how = s.Told ? "Windows reported it" : "it had the file open when VaultGuard looked";
        // A vault file only opens for a program the guard has just identified.
        if (writers.Count == 0 && vault != null && _engine!.LastIn(s.Path) is { } known) (writers, how) = ([(known.Pid, known.FilePath)], LetIn);

        _live.TryGetValue(s.Path, out var row);
        // Is this still the same program writing? If nobody was seen, only the end of a write that was seen counts, never
        // a change after that program had closed the file. And a program seen now didn't make the unknown change before.
        bool same = row != null && s.Time - row.Last < SameWrite + StillWriting && (writers.Count > 0
            ? row.Known ? writers.Any(w => w.Pid == row.Pid) : s.Time - row.Last < AtOnce
            : !row.Known || (!s.Unsure && (row.State != WriteState.Done || s.Time < row.ClosedAt + Settle)));
        if (!same)
        {
            if (row != null) Finish(row);
            row = new FileWrite { File = s.Path, Started = s.Time, New = s.Created, VaultName = vault ?? "", RenamedFrom = s.OldPath ?? "" };
            _live[s.Path] = row;
        }
        if (!row!.Known && writers.Count > 0) Name(row, writers, how);
        Touch(row, s);
        if (!same) Added?.Invoke(row);
    }

    static void Name(FileWrite row, List<(int Pid, string Path)> writers, string how)
    {
        row.How = how;
        var processes = OpenerFinder.Processes();
        var all = writers.Select(w =>
        {
            var who = ProgramIdentity.Of(w.Pid, processes);
            // It may have ended since, and another program may have its number now; its path was noted while it still ran.
            return w.Path.Length == 0 || who.FilePath.Equals(w.Path, StringComparison.OrdinalIgnoreCase) ? who : who with { StartedBy = "", FilePath = w.Path, Name = Path.GetFileName(w.Path), Signature = Signatures.Check(w.Path) };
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
        bool seen = s.Programs.Any(p => p.Pid == row.Pid), open = row.State != WriteState.Done;
        row.State = seen && !s.Closed ? WriteState.Writing : WriteState.Done;
        if (row.State == WriteState.Done && (open || seen || row.ClosedAt == default)) row.ClosedAt = s.Looked;
        row.Notify();
    }

    /// <summary>Windows doesn't report every write to a file that stays open, so look at those again.</summary>
    void LookAgain(bool closing)
    {
        var now = DateTime.Now;
        foreach (var row in _live.Values.ToList())
        {
            // An app may replace its vault file before the guard has noted who it let in.
            if (!row.Known && row.VaultName.Length > 0 && now - row.Last < StillWriting && _engine!.LastIn(row.File) is { } late)
            {
                Name(row, [(late.Pid, late.FilePath)], LetIn);
                row.Notify();
            }
            if (row.State != WriteState.Done)
            {
                var (pids, size) = OpenFiles.Of(row.File);
                if (size >= 0 && size != row.Size) { row.Size = size; row.Last = now; }
                row.State = !pids.Contains(row.Pid) ? WriteState.Done : now - row.Last < StillWriting ? WriteState.Writing : WriteState.Open;
                if (row.State == WriteState.Done) row.ClosedAt = now;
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
