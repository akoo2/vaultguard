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
    readonly ConcurrentDictionary<string, FileGate> _gates = new(StringComparer.OrdinalIgnoreCase);
    readonly BlockingCollection<FileGate> _queue = [];
    readonly CancellationTokenSource _stop = new();
    readonly List<Thread> _threads = [];
    readonly Dictionary<(int, long), Dictionary<string, DateTime>> _touched = [];
    readonly Dictionary<string, DateTime> _lastLogged = [];
    readonly Dictionary<(int Pid, long Created), (int Count, DateTime Last)> _refusals = [];
    readonly BlockingCollection<Handover> _handovers = [];
    readonly HashSet<(int Pid, long Created)> _frozen = [];

    /// <summary>A gate to lock again as soon as the real app is done, and strangers paused until then.</summary>
    sealed record Handover(FileGate? Gate, List<ProgramIdentity> Paused, DateTime Started, TimeSpan Limit);
    volatile List<Vault> _vaults = [];

    public event Action<ActivityEvent>? Activity;
    /// <summary>Raised when the engine itself has a problem, so protection never fails silently.</summary>
    public event Action<string>? Problem;

    public GuardEngine(UserFolders folders, Settings settings, ActivityLog log)
    {
        _folders = folders; _settings = settings; _log = log;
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
        Run("Lock again", HandoverLoop, ThreadPriority.AboveNormal);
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
        Dictionary<int, RunningProcess>? processes = null;
        foreach (var (file, vault) in wanted)
            if (!_gates.ContainsKey(file))
            {
                var gate = new FileGate(file, vault, Enqueue);
                if (_gates.TryAdd(file, gate)) ArmSafely(gate, processes ??= OpenerFinder.Processes()); else gate.Dispose();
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
                    if (g.State == GateState.Idle && now >= g.NextTry && !ArmSafely(g))
                        g.NextTry = now + TimeSpan.FromMilliseconds(Math.Min(2000, 100 * (1 + g.FailedTries)));
                    // Never leave a program hanging because a decision got stuck.
                    else if (g.State == GateState.Waiting && now - g.WaitingSince > TimeSpan.FromSeconds(3))
                    {
                        Problem?.Invoke($"A decision about {Path.GetFileName(g.FilePath)} took too long");
                        if (_settings.ModeOf(g.Vault.Id) == VaultMode.Block && !OwnerRunning(g.Vault, OpenerFinder.Processes())) g.Refuse(() => false);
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

    void Decide(FileGate gate, int attempt = 0)
    {
        var clock = Stopwatch.StartNew();
        var vault = gate.Vault;
        var mode = _settings.ModeOf(vault.Id);

        List<Opener> openers = [];
        for (int i = 0; i < 4; i++)
        {
            if (i > 0) Thread.Sleep(10);
            openers = OpenerFinder.Find(gate.FilePath, gate.Id);
            if (openers.Any(o => o.Confirmed) || (i > 0 && openers.Count > 0)) break;
        }
        var processes = OpenerFinder.Processes();
        if (openers.Any(o => o.Pid == Environment.ProcessId && o.Confirmed)) { gate.Release(TimeSpan.FromMilliseconds(200)); return; }

        var owners = new List<(ProgramIdentity Who, string? Note)>();
        List<ProgramIdentity> trusted = [], strangers = [], likely = [];
        foreach (var o in openers.Where(o => o.Pid != Environment.ProcessId))
        {
            var who = ProgramIdentity.Of(o.Pid, processes);
            if (who.Owns(vault, out var note)) owners.Add((who, note)); // even when only likely: never harm the real app
            else if (IsTrusted(who, vault)) trusted.Add(who);
            else (o.Confirmed ? strangers : likely).Add(who);
        }

        bool letIn = owners.Count > 0 || trusted.Count > 0;
        // Someone may have joined the queue while we were checking the others.
        if (mode == VaultMode.Block && letIn && attempt < 3 && OpenerFinder.Find(gate.FilePath, gate.Id).Any(o =>
                o.Confirmed && o.Pid != Environment.ProcessId && !openers.Any(x => x.Pid == o.Pid && x.Confirmed)))
        {
            Decide(gate, attempt + 1);
            return;
        }
        // Refusing is safe without knowing exactly who is asking, as long as the real app isn't among those waiting.
        bool refuse = mode == VaultMode.Block && !letIn &&
            (strangers.Count > 0 || likely.Count > 0 || vault.IsDecoy || !OwnerRunning(vault, processes));

        var frozen = new HashSet<int>();
        var patterns = strangers.ToDictionary(s => s.Pid, s => NotePattern(s, vault));
        foreach (var s in strangers)
        {
            bool theft = patterns[s.Pid] is not null && _settings.FreezeOnTheftPattern && MayPause(s);
            if (mode == VaultMode.Block && theft && FreezeForUser(s)) frozen.Add(s.Pid);
        }

        var gotIn = new HashSet<int>();
        if (refuse)
        {
            // A program that keeps trying is slowed down, so it can't crowd out the real app.
            int tries = strangers.Where(s => !frozen.Contains(s.Pid)).Select(CountRefusal).DefaultIfEmpty().Max();
            var paused = tries < 3 ? [] : strangers.Where(s => !frozen.Contains(s.Pid) && MayPause(s) && Programs.Freeze(s.Pid, s.Created)).ToList();
            if (!RefuseUnlessOwner(gate, vault))
            {
                foreach (var p in paused) Programs.Unfreeze(p.Pid, p.Created);
                if (attempt < 5) Decide(gate, attempt + 1); // the real app has just arrived, so start over
                else gate.Release(TimeSpan.FromMilliseconds(100));
                return;
            }
            if (paused.Count > 0) HandOver(new(null, paused, DateTime.UtcNow, TimeSpan.FromMilliseconds(Math.Min(2000, 250 << Math.Min(tries - 3, 3)))));
        }
        else if (mode == VaultMode.Block && letIn)
        {
            var paused = RecentlyRefused().Where(s => !frozen.Contains(s.Pid) && !strangers.Any(x => x.Pid == s.Pid) && Programs.Freeze(s.Pid, s.Created)).ToList();
            // Strangers waiting next to the real app would slip in with it, so pause them and note what they have open.
            var waiting = strangers.Select(s => (Who: s, Before: Programs.Freeze(s.Pid, s.Created) ? Programs.Handles(s.Pid, s.Created) : null)).ToList();
            gate.Release(TimeSpan.FromSeconds(5)); // the handover locks it again much sooner
            foreach (var (s, before) in waiting)
            {
                // Letting the app in let this one in too. It is paused, so take the file back before it can read.
                if (before != null && LeaveEmptyHanded(gate, s, before)) { CountRefusal(s); paused.Add(s); } // resumes once the file is locked
                else if (before != null && MayPause(s) && FreezeForUser(s)) { Programs.Unfreeze(s.Pid, s.Created); frozen.Add(s.Pid); }
                else
                {
                    if (before != null) Programs.Unfreeze(s.Pid, s.Created);
                    if (!frozen.Contains(s.Pid)) gotIn.Add(s.Pid);
                }
            }
            HandOver(new(gate, paused, DateTime.UtcNow, TimeSpan.FromSeconds(1)));
        }
        else gate.Release(TimeSpan.FromMilliseconds(100));
        double ms = clock.Elapsed.TotalMilliseconds;

        foreach (var (who, note) in owners) Report(gate, who, Outcome.AllowedOwner, note is null ? Severity.Info : Severity.Warning, note is null ? [] : [note], ms);
        foreach (var who in trusted) Report(gate, who, Outcome.AllowedTrusted, Severity.Info, [], ms);
        foreach (var who in strangers)
        {
            var reasons = who.WarningSigns();
            if (patterns[who.Pid] is { } p) reasons.Insert(0, p);
            var outcome = frozen.Contains(who.Pid) ? Outcome.Frozen : gotIn.Contains(who.Pid) ? Outcome.GotIn
                : mode == VaultMode.Block ? Outcome.Refused : Outcome.WatchedOnly;
            Report(gate, who, outcome, patterns[who.Pid] is null && !gotIn.Contains(who.Pid) ? Severity.Warning : Severity.Critical, reasons, ms);
        }
        if (letIn || strangers.Count > 0) return;
        var unsure = refuse ? Outcome.Refused : mode == VaultMode.Watch ? Outcome.WatchedOnly : Outcome.AllowedUnknown;
        foreach (var who in likely)
            Report(gate, who with { Pid = 0 }, unsure, refuse ? Severity.Warning : Severity.Info, ["Probably this program, but VaultGuard couldn't confirm it"], ms);
        if (likely.Count == 0)
            Report(gate, null, unsure, Severity.Info, ["Couldn't identify the program. It may be Windows, an antivirus or a backup tool"], ms);
    }

    /// <summary>Returns true once a paused program's open has finished and it holds no copy of the file.</summary>
    static bool LeaveEmptyHanded(FileGate gate, ProgramIdentity who, HashSet<long> before)
    {
        for (long end = Environment.TickCount64 + 200; Environment.TickCount64 < end; Thread.Yield())
        {
            if (Programs.TakeBack(who.Pid, who.Created, before, gate.Id)) return true;
            if (OpenerFinder.Find(gate.FilePath, gate.Id).Any(o => o.Pid == who.Pid)) continue; // still opening
            OpenerFinder.WaitUntilStill([who.Pid]);
            Programs.TakeBack(who.Pid, who.Created, before, gate.Id);
            return !gate.Users().Contains(who.Pid); // its open may also have failed by itself
        }
        return false;
    }

    /// <summary>
    /// The real app could arrive between looking and refusing, and would be turned away too. So hold it still for a few
    /// milliseconds, look once more, and refuse only if it isn't waiting. Returns false if it is.
    /// </summary>
    static bool RefuseUnlessOwner(FileGate gate, Vault vault)
    {
        var processes = OpenerFinder.Processes();
        var held = processes.Values.Where(p => IsOwnerName(vault, p.Name) && Programs.Freeze(p.Pid, p.Created)).ToList();
        try
        {
            if (held.Count > 0 && OpenerFinder.Find(gate.FilePath, gate.Id).Any(o =>
                    held.Any(h => h.Pid == o.Pid) && ProgramIdentity.Of(o.Pid, processes).Owns(vault, out _))) return false;
            gate.Refuse(() => OpenerFinder.Find(gate.FilePath, gate.Id).Any(o => o.Confirmed));
            return true;
        }
        finally { foreach (var p in held) Programs.Unfreeze(p.Pid, p.Created); }
    }

    /// <summary>
    /// Locking takes two steps, and an app opening the file between them would be refused by accident. So lock only when
    /// nobody is using the file, while the real app is held still.
    /// </summary>
    static bool ArmSafely(FileGate gate, Dictionary<int, RunningProcess>? processes = null)
    {
        if (gate.State != GateState.Idle) return gate.State != GateState.Closed;
        var owners = (processes ?? OpenerFinder.Processes()).Values.Where(p => IsOwnerName(gate.Vault, p.Name)).ToList();
        if (owners.Count == 0) return gate.TryArm();
        if (gate.Users().Count > 0) { gate.NoteBusy(); return false; }
        var held = owners.Where(p => Programs.Freeze(p.Pid, p.Created)).ToList();
        try
        {
            OpenerFinder.WaitUntilStill([.. held.Select(h => h.Pid)]);
            return gate.TryArm();
        }
        finally { foreach (var p in held) Programs.Unfreeze(p.Pid, p.Created); }
    }

    /// <summary>Names a stranger that opened the file in the instant its real app did.</summary>
    void CatchSlipIns(FileGate gate)
    {
        var users = gate.Users();
        if (users.Count == 0) return;
        var processes = OpenerFinder.Processes();
        foreach (int pid in users)
        {
            var who = ProgramIdentity.Of(pid, processes);
            if (who.FilePath.Length == 0 || who.Owns(gate.Vault, out _) || IsTrusted(who, gate.Vault)) continue;
            lock (_frozen) if (_frozen.Contains((who.Pid, who.Created))) continue;
            bool stopped = _settings.FreezeOnTheftPattern && MayPause(who) && FreezeForUser(who);
            Report(gate, who, stopped ? Outcome.Frozen : Outcome.GotIn, Severity.Critical,
                ["Opened the file in the same instant as its real app, so it may have read it", .. who.WarningSigns()], 0);
        }
    }

    /// <summary>Freezes a program once, until the user decides about it.</summary>
    bool FreezeForUser(ProgramIdentity who)
    {
        lock (_frozen)
        {
            if (_frozen.Contains((who.Pid, who.Created))) return true;
            return Programs.Freeze(who.Pid, who.Created) && _frozen.Add((who.Pid, who.Created));
        }
    }

    public void LetContinue(int pid, long created)
    {
        lock (_frozen) if (_frozen.Remove((pid, created))) Programs.Unfreeze(pid, created);
    }

    /// <summary>Pausing a part of Windows, such as File Explorer, could lock up the desktop.</summary>
    static bool MayPause(ProgramIdentity who) => !who.InWindows || who.RunsScripts;

    int CountRefusal(ProgramIdentity who)
    {
        lock (_refusals)
        {
            var now = DateTime.UtcNow;
            foreach (var old in _refusals.Where(r => now - r.Value.Last > TimeSpan.FromSeconds(10)).Select(r => r.Key).ToList()) _refusals.Remove(old);
            int count = _refusals.TryGetValue((who.Pid, who.Created), out var r) ? r.Count + 1 : 1;
            _refusals[(who.Pid, who.Created)] = (count, now);
            return count;
        }
    }

    List<ProgramIdentity> RecentlyRefused()
    {
        List<(int Pid, long Created)> keys;
        lock (_refusals) keys = [.. _refusals.Where(r => DateTime.UtcNow - r.Value.Last < TimeSpan.FromSeconds(10)).Select(r => r.Key)];
        return [.. keys.Select(k => new ProgramIdentity(k.Pid, "", Programs.PathOf(k.Pid), k.Created, new(SignatureState.None, ""), "") is var p
            ? p with { Name = Path.GetFileName(p.FilePath) } : p).Where(MayPause)];
    }

    void HandOver(Handover h)
    {
        try { _handovers.Add(h); } catch (InvalidOperationException) { Finish(h); }
    }

    static void Finish(Handover h)
    {
        foreach (var p in h.Paused) Programs.Unfreeze(p.Pid, p.Created);
        if (h.Gate != null) h.Gate.NextTry = DateTime.UtcNow;
    }

    /// <summary>Locks files again within milliseconds of the real app opening and closing them.</summary>
    void HandoverLoop()
    {
        var open = new List<Handover>();
        while (!_stop.IsCancellationRequested)
        {
            try
            {
                if (open.Count == 0 && _handovers.TryTake(out var first, 200)) open.Add(first);
                while (_handovers.TryTake(out var more)) open.Add(more);
                foreach (var h in open.ToList())
                {
                    var age = DateTime.UtcNow - h.Started;
                    bool done = age > h.Limit;
                    if (!done && h.Gate is { } g)
                    {
                        // Locking before the app's own open has gone through would get in its way.
                        bool appIsIn = open.Count > 3 ? age > TimeSpan.FromMilliseconds(50) : !OpenerFinder.Find(g.FilePath, g.Id).Any(o => o.Confirmed);
                        done = g.State != GateState.Idle || (appIsIn && ArmSafely(g));
                        if (!done) CatchSlipIns(g);
                    }
                    if (!done) continue;
                    open.Remove(h);
                    Finish(h);
                }
                if (open.Count == 0) continue;
                // A one-millisecond sleep can take fifteen, long enough for a thief, so don't sleep at first.
                if (open.Any(h => h.Gate != null && DateTime.UtcNow - h.Started < TimeSpan.FromMilliseconds(40))) Thread.Yield();
                else Thread.Sleep(1);
            }
            catch (Exception e) { Problem?.Invoke("Locking again: " + e.Message); }
        }
        foreach (var h in open.Concat(_handovers)) Finish(h);
    }

    static bool OwnerRunning(Vault vault, Dictionary<int, RunningProcess> processes) =>
        processes.Values.Any(p => IsOwnerName(vault, p.Name));

    static bool IsOwnerName(Vault vault, string exe) => vault.Owners.Any(o => FileSystemName.MatchesSimpleExpression(o.Exe, exe));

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
        // Routine reads are logged once a minute, repeated tries by the same program once every ten seconds.
        lock (_lastLogged)
        {
            var now = DateTime.UtcNow;
            string key = severity == Severity.Info ? $"{gate.Vault.Id}|{who?.FilePath}|{outcome}" : $"{gate.FilePath}|{who?.FilePath}|{who?.Pid}|{who?.Created}|{outcome}|{severity}";
            if (_lastLogged.TryGetValue(key, out var last) && now - last < (severity == Severity.Info ? TimeSpan.FromMinutes(1) : TimeSpan.FromSeconds(10))) return;
            if (_lastLogged.Count > 2000) _lastLogged.Clear();
            _lastLogged[key] = now;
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
        _handovers.CompleteAdding();
        foreach (var t in _threads) t.Join(2000);
        foreach (var g in _gates.Values) g.Dispose(); // lets any waiting program continue
        _gates.Clear();
    }
}
