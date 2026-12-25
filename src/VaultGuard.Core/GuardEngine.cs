using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Enumeration;

namespace VaultGuard;

/// <summary>Keeps a gate on every vault file and decides who gets through.</summary>
public sealed class GuardEngine : IDisposable
{
    static readonly TimeSpan PatternWindow = TimeSpan.FromSeconds(60);
    const int PatternVaults = 3;

    readonly UserFolders _folders;
    readonly Settings _settings;
    readonly ActivityLog _log;
    readonly GateKind _kind;
    readonly ConcurrentDictionary<string, FileGate> _gates = new(StringComparer.OrdinalIgnoreCase);
    readonly BlockingCollection<FileGate> _queue = [];
    readonly CancellationTokenSource _stop = new();
    readonly List<Thread> _threads = [];
    readonly Dictionary<(int, long), Dictionary<string, DateTime>> _touched = [];
    readonly Dictionary<string, DateTime> _lastLogged = [];
    volatile List<Vault> _vaults = [];

    public event Action<ActivityEvent>? Activity;
    /// <summary>Raised when the engine itself has a problem, so protection never fails silently.</summary>
    public event Action<string>? Problem;

    public GuardEngine(UserFolders folders, Settings settings, ActivityLog log, GateKind kind = GateKind.Lease)
    {
        _folders = folders; _settings = settings; _log = log; _kind = kind;
    }

    public IReadOnlyList<Vault> Vaults => _vaults;
    public (int Guarded, int Total) Coverage(string vaultId)
    {
        var mine = _gates.Values.Where(g => g.Vault.Id == vaultId).ToList();
        return (mine.Count(g => g.State is GateState.Armed or GateState.Waiting), mine.Count);
    }

    public void Start()
    {
        Refresh();
        for (int i = 0; i < 4; i++) Run($"Decide {i}", DecideLoop, ThreadPriority.AboveNormal);
        Run("Maintain", MaintainLoop, ThreadPriority.Normal);
    }

    void Run(string name, Action body, ThreadPriority priority)
    {
        var t = new Thread(() => body()) { IsBackground = true, Name = "VaultGuard " + name, Priority = priority };
        _threads.Add(t);
        t.Start();
    }

    /// <summary>Finds new vault files and drops ones that are gone or switched off.</summary>
    public void Refresh()
    {
        var vaults = VaultCatalog.Build(_folders, _settings);
        var wanted = new Dictionary<string, Vault>(StringComparer.OrdinalIgnoreCase);
        foreach (var v in vaults)
            if (_settings.ModeOf(v.Id) != VaultMode.Off)
                foreach (var file in v.FindFiles()) wanted.TryAdd(file, v);

        foreach (var (file, gate) in _gates)
            if (!wanted.ContainsKey(file) && _gates.TryRemove(file, out _)) gate.Dispose();
        foreach (var (file, vault) in wanted)
            if (!_gates.ContainsKey(file))
            {
                var gate = new FileGate(file, vault, _kind, Enqueue);
                if (_gates.TryAdd(file, gate)) gate.TryArm(); else gate.Dispose();
            }
        _vaults = vaults;
    }

    void Enqueue(FileGate gate)
    {
        try { _queue.Add(gate); } catch (InvalidOperationException) { gate.Release(TimeSpan.Zero); }
    }

    void MaintainLoop()
    {
        var nextRefresh = DateTime.UtcNow + TimeSpan.FromSeconds(5);
        while (!_stop.Token.WaitHandle.WaitOne(50))
        {
            try
            {
                var now = DateTime.UtcNow;
                foreach (var g in _gates.Values)
                {
                    if (g.State == GateState.Idle && now >= g.NextTry && !g.TryArm())
                        g.NextTry = now + TimeSpan.FromMilliseconds(Math.Min(2000, 100 * (1 + g.FailedTries)));
                    // Never leave a program hanging because a decision got stuck.
                    else if (g.State == GateState.Waiting && now - g.WaitingSince > TimeSpan.FromSeconds(3))
                    {
                        Problem?.Invoke($"A decision about {Path.GetFileName(g.FilePath)} took too long");
                        if (_settings.ModeOf(g.Vault.Id) == VaultMode.Block && !OwnerRunning(g.Vault, OpenerFinder.Processes())) g.Refuse();
                        else g.Release(TimeSpan.FromMilliseconds(200));
                    }
                }
                if (now >= nextRefresh) { Refresh(); nextRefresh = now + TimeSpan.FromSeconds(5); }
            }
            catch (Exception e) { Problem?.Invoke("Maintenance: " + e.Message); }
        }
    }

    void DecideLoop()
    {
        try
        {
            foreach (var gate in _queue.GetConsumingEnumerable(_stop.Token))
            {
                try { Decide(gate); }
                catch (Exception e)
                {
                    Problem?.Invoke("Decision: " + e.Message);
                    gate.Release(TimeSpan.FromMilliseconds(200));
                }
            }
        }
        catch (OperationCanceledException) { }
    }

    void Decide(FileGate gate)
    {
        var clock = Stopwatch.StartNew();
        var vault = gate.Vault;
        var mode = _settings.ModeOf(vault.Id);

        List<Opener> openers = [];
        for (int i = 0; i < 4 && !openers.Any(o => o.Confirmed); i++)
        {
            if (i > 0) Thread.Sleep(10);
            openers = OpenerFinder.Find(gate.FilePath);
        }
        var processes = OpenerFinder.Processes();
        if (openers.Any(o => o.Pid == Environment.ProcessId)) { gate.Release(TimeSpan.FromMilliseconds(200)); return; }

        var people = openers.Select(o => (o.Confirmed, Who: ProgramIdentity.Of(o.Pid, processes))).ToList();
        var owners = new List<(ProgramIdentity Who, string? Note)>();
        var trusted = new List<ProgramIdentity>();
        var strangers = new List<ProgramIdentity>();
        foreach (var (confirmed, who) in people)
        {
            if (who.Owns(vault, out var note)) owners.Add((who, note));       // even when only likely: never harm the real app
            else if (IsTrusted(who, vault)) { if (confirmed) trusted.Add(who); }
            else if (confirmed) strangers.Add(who);
        }

        bool letIn = owners.Count > 0 || trusted.Count > 0;
        bool unknownOnly = !letIn && strangers.Count == 0;
        bool refuse = mode == VaultMode.Block && !letIn && (!unknownOnly || vault.IsDecoy || !OwnerRunning(vault, processes));

        // Strangers waiting next to the real app would slip in with it, so pause them first.
        var frozen = new HashSet<int>();
        var patterns = strangers.ToDictionary(s => s.Pid, s => NotePattern(s, vault));
        foreach (var s in strangers)
        {
            bool theft = patterns[s.Pid] is not null && _settings.FreezeOnTheftPattern && (!s.InWindows || s.RunsScripts);
            if (mode == VaultMode.Block && (letIn || theft) && Programs.Freeze(s.Pid, s.Created)) frozen.Add(s.Pid);
        }

        if (refuse) gate.Refuse();
        else gate.Release(TimeSpan.FromMilliseconds(owners.Count > 0 ? 400 : 100));
        double ms = clock.Elapsed.TotalMilliseconds;

        foreach (var (who, note) in owners) Report(gate, who, Outcome.AllowedOwner, note is null ? Severity.Info : Severity.Warning, note is null ? [] : [note], ms);
        foreach (var who in trusted) Report(gate, who, Outcome.AllowedTrusted, Severity.Info, [], ms);
        foreach (var who in strangers)
        {
            var reasons = who.WarningSigns();
            if (patterns[who.Pid] is { } p) reasons.Insert(0, p);
            var outcome = frozen.Contains(who.Pid) ? Outcome.Frozen : refuse ? Outcome.Refused : Outcome.WatchedOnly;
            Report(gate, who, outcome, patterns[who.Pid] is null ? Severity.Warning : Severity.Critical, reasons, ms);
        }
        if (unknownOnly)
            Report(gate, null, refuse ? Outcome.Refused : mode == VaultMode.Watch ? Outcome.WatchedOnly : Outcome.AllowedUnknown, Severity.Info,
                ["Couldn't identify the program. It may be Windows, an antivirus or a backup tool"], ms);
    }

    static bool OwnerRunning(Vault vault, Dictionary<int, RunningProcess> processes) =>
        processes.Values.Any(p => vault.Owners.Any(o => FileSystemName.MatchesSimpleExpression(o.Exe, p.Name)));

    /// <summary>A program reaching for several unrelated vaults, or any decoy, behaves like a stealer.</summary>
    string? NotePattern(ProgramIdentity who, Vault vault)
    {
        lock (_touched)
        {
            var now = DateTime.UtcNow;
            foreach (var old in _touched.Where(t => t.Value.Values.All(x => now - x > PatternWindow)).Select(t => t.Key).ToList()) _touched.Remove(old);
            if (!_touched.TryGetValue((who.Pid, who.Created), out var vaults)) _touched[(who.Pid, who.Created)] = vaults = [];
            vaults[vault.Id] = now;
            if (vault.IsDecoy) return "Opened a decoy file that no real program needs";
            int count = vaults.Values.Count(x => now - x <= PatternWindow);
            return count >= PatternVaults ? $"Reached for {count} different vaults within a minute, like a password stealer" : null;
        }
    }

    bool IsTrusted(ProgramIdentity who, Vault vault)
    {
        TrustRule[] rules;
        lock (_settings.Trust)
            rules = [.. _settings.Trust.Where(r => r.VaultId == vault.Id && r.ProgramPath.Equals(who.FilePath, StringComparison.OrdinalIgnoreCase)
                && (r.ExpiresUtc is null || r.ExpiresUtc > DateTime.UtcNow))];
        if (rules.Length == 0) return false;
        try { var hash = Programs.Sha256(who.FilePath); return rules.Any(r => r.Sha256 == hash); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return false; }
    }

    /// <summary>Script hosts such as PowerShell can only be trusted for a short time.</summary>
    public bool Trust(string programPath, string vaultId, bool always)
    {
        bool host = new ProgramIdentity(0, Path.GetFileName(programPath), programPath, 0, new(SignatureState.None, ""), "").RunsScripts;
        lock (_settings.Trust)
            _settings.Trust.Add(new TrustRule
            {
                ProgramPath = programPath, VaultId = vaultId, Sha256 = Programs.Sha256(programPath),
                ExpiresUtc = always && !host ? null : DateTime.UtcNow.AddMinutes(10)
            });
        _settings.Save();
        return always && !host;
    }

    void Report(FileGate gate, ProgramIdentity? who, Outcome outcome, Severity severity, IEnumerable<string> reasons, double ms)
    {
        // Routine reads are logged at most once a minute per program and vault.
        if (severity == Severity.Info)
            lock (_lastLogged)
            {
                string key = $"{gate.Vault.Id}|{who?.FilePath}|{outcome}";
                if (_lastLogged.TryGetValue(key, out var last) && DateTime.UtcNow - last < TimeSpan.FromMinutes(1)) return;
                _lastLogged[key] = DateTime.UtcNow;
            }
        var e = new ActivityEvent
        {
            VaultId = gate.Vault.Id, VaultName = gate.Vault.Name, File = gate.FilePath, Pid = who?.Pid ?? 0, Created = who?.Created ?? 0,
            Program = who?.Name ?? "Unknown program", ProgramPath = who?.FilePath ?? "", Signer = who?.Signature.Text ?? "",
            StartedBy = who?.StartedBy ?? "", Outcome = outcome, Severity = severity, Reasons = [.. reasons], Milliseconds = Math.Round(ms, 1)
        };
        try { _log.Add(e); } catch (IOException x) { Problem?.Invoke("Activity log: " + x.Message); }
        Activity?.Invoke(e);
    }

    public void Dispose()
    {
        _stop.Cancel();
        _queue.CompleteAdding();
        foreach (var t in _threads) t.Join(2000);
        foreach (var g in _gates.Values) g.Dispose(); // lets any waiting program continue
        _gates.Clear();
    }
}
