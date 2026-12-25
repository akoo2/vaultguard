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
    sealed record Handover(FileGate? Gate, List<ProgramIdentity> Paused, DateTime Started, TimeSpan Limit)
    {
        /// <summary>Unproven programs, held for a few milliseconds only.</summary>
        public List<RunningProcess> Brief { get; set; } = [];
        public DateTime BriefSince { get; init; }
        public Dictionary<int, RunningProcess>? Processes { get; init; }
        public HashSet<int> Checked { get; } = [];
    }
    static readonly TimeSpan BriefLimit = TimeSpan.FromMilliseconds(40);
    readonly ConcurrentDictionary<(int Pid, long Created), bool> _unproven = new();
    /// <summary>When unproven programs were held, and for how many milliseconds.</summary>
    readonly Queue<(DateTime At, double Ms)> _briefPauses = new();
    int _briefSkipped;
    /// <summary>How often unproven programs were not held, because they had been held too much already.</summary>
    public int BriefSkipped => _briefSkipped;
    /// <summary>The most rounds it took to turn away strangers waiting next to the real app.</summary>
    public int MostLooks { get; private set; }
    volatile List<Vault> _vaults = [];

    public event Action<ActivityEvent>? Activity;
    /// <summary>Raised when the engine itself has a problem, so protection never fails silently.</summary>
    public event Action<string>? Problem;

    public GuardEngine(UserFolders folders, Settings settings, ActivityLog log)
    {
        _folders = folders; _settings = settings; _log = log;
    }

    public IReadOnlyList<Vault> Vaults => _vaults;
    public IEnumerable<(string File, Vault Vault)> GuardedFiles => _gates.Values.Select(g => (g.FilePath, g.Vault));
    public string? VaultOf(string file) => _gates.TryGetValue(file, out var g) ? g.Vault.Name : null;

    readonly ConcurrentDictionary<string, (ProgramIdentity Who, DateTime Time)> _lastIn = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>The only program let into this file in the last few seconds, or null if there were several or none.</summary>
    public ProgramIdentity? LastIn(string file) =>
        _lastIn.TryGetValue(file, out var x) && DateTime.UtcNow - x.Time < TimeSpan.FromSeconds(5) ? x.Who : null;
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
        Run("Check programs", () =>
        {
            do { try { CheckNewPrograms(); } catch (Exception e) { Problem?.Invoke("Checking programs: " + e.Message); } }
            while (!_stop.Token.WaitHandle.WaitOne(500));
        }, ThreadPriority.BelowNormal);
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
                        Problem?.Invoke($"A decision about {Path.GetFileName(g.FilePath)} took too long (step: {g.Step})");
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

        gate.Step = "finding who asks";
        List<Opener> openers = [];
        for (int i = 0; i < 4; i++)
        {
            if (i > 0) Thread.Sleep(10);
            openers = OpenerFinder.Find(gate.FilePath, gate.Id);
            if (openers.Any(o => o.Confirmed) || (i > 0 && openers.Count > 0)) break;
        }
        gate.Step = "identifying";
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
            gate.Step = "refusing";
            // A program that keeps trying is slowed down, so it can't crowd out the real app.
            int tries = strangers.Where(s => !frozen.Contains(s.Pid)).Select(CountRefusal).DefaultIfEmpty().Max();
            var paused = tries < 3 || !OwnerRunning(vault, processes) ? [] : strangers.Where(s => !frozen.Contains(s.Pid) && MayPause(s) && Programs.Freeze(s.Pid, s.Created)).ToList();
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
            gate.Step = "pausing others";
            // Hold back everyone who could slip in with the real app: programs refused a moment ago and unproven ones.
            // Never the app itself, wherever it is installed: it has to finish opening its file.
            bool welcome(int pid, string name) => owners.Any(x => x.Who.Pid == pid) || trusted.Any(x => x.Pid == pid) ||
                (IsOwnerName(vault, name) && ProgramIdentity.Of(pid, processes).Owns(vault, out _));
            var paused = RecentlyRefused().Where(s => !welcome(s.Pid, s.Name) && Programs.Freeze(s.Pid, s.Created)).ToList();
            var briefSince = DateTime.UtcNow;
            var brief = Unproven(processes).Where(p => !welcome(p.Pid, p.Name) && Programs.Freeze(p.Pid, p.Created)).ToList();
            try
            {
                // Then refuse the strangers in the queue one by one. The app's own request stays untouched.
                var stuck = new List<Opener>();
                int looks = 0;
                // The real app waits meanwhile. That is better than letting strangers in with it, so be patient.
                for (long end = Environment.TickCount64 + 1500; ; Thread.Yield())
                {
                    gate.Step = "looking for strangers";
                    stuck = [.. OpenerFinder.Find(gate.FilePath, gate.Id).Where(o => o.Confirmed && o.Pid != Environment.ProcessId
                        && !owners.Any(x => x.Who.Pid == o.Pid) && !trusted.Any(x => x.Pid == o.Pid))];
                    if (stuck.Count == 0 || Environment.TickCount64 > end) break;
                    looks++;
                    foreach (var o in stuck)
                    {
                        if (!strangers.Any(x => x.Pid == o.Pid))
                        {
                            var late = ProgramIdentity.Of(o.Pid, processes = OpenerFinder.Processes());
                            if (late.Owns(vault, out _)) { owners.Add((late, null)); continue; }
                            if (IsTrusted(late, vault)) { trusted.Add(late); continue; }
                            strangers.Add(late);
                            patterns[late.Pid] = NotePattern(late, vault);
                        }
                        var who = strangers.First(x => x.Pid == o.Pid);
                        gate.Step = "cancelling a stranger";
                        if (!paused.Any(x => x.Pid == o.Pid) && MayPause(who) && Programs.Freeze(who.Pid, who.Created)) paused.Add(who);
                        OpenerFinder.Cancel(o, who.Created); // if it manages to ask again, the next look finds it
                    }
                }
                MostLooks = Math.Max(MostLooks, looks);
                foreach (var who in stuck.Select(o => strangers.First(x => x.Pid == o.Pid)))
                    if (MayPause(who) && FreezeForUser(who)) frozen.Add(who.Pid); else gotIn.Add(who.Pid);
                foreach (var who in strangers) CountRefusal(who);
                gate.Release(TimeSpan.FromSeconds(5)); // the handover locks it again much sooner
                HandOver(new(gate, paused, DateTime.UtcNow, TimeSpan.FromSeconds(1)) { Brief = brief, BriefSince = briefSince, Processes = processes });
            }
            catch
            {
                // Whatever goes wrong, nothing may stay paused.
                Finish(new(null, paused, DateTime.UtcNow, TimeSpan.Zero) { Brief = brief, BriefSince = briefSince });
                throw;
            }
        }
        else gate.Release(TimeSpan.FromMilliseconds(100));
        double ms = clock.Elapsed.TotalMilliseconds;
        if (!refuse)
        {
            var inside = owners.Select(o => o.Who).Concat(trusted).Concat(strangers.Where(s => mode != VaultMode.Block || gotIn.Contains(s.Pid))).ToList();
            if (inside.Count == 1 && likely.Count == 0) _lastIn[gate.FilePath] = (inside[0], DateTime.UtcNow); else _lastIn.TryRemove(gate.FilePath, out _);
        }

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
    /// Programs with no valid signature running from a folder anyone can write to, which describes most stealers. New
    /// programs count as unproven until they have been checked. They are held for at most a tenth of the time, so an app
    /// that opens its file constantly can't slow them down much.
    /// </summary>
    List<RunningProcess> Unproven(Dictionary<int, RunningProcess> processes)
    {
        lock (_briefPauses)
        {
            while (_briefPauses.TryPeek(out var t) && DateTime.UtcNow - t.At > TimeSpan.FromSeconds(10)) _briefPauses.Dequeue();
            if (_briefPauses.Sum(p => p.Ms) > 1000) { Interlocked.Increment(ref _briefSkipped); return []; }
        }
        return [.. processes.Values.Where(p => p.Pid > 4 && p.Pid != Environment.ProcessId &&
            (_unproven.TryGetValue((p.Pid, p.Created), out bool u) ? u : InOpenFolder(p.Pid, out _)))];
    }

    static bool InOpenFolder(int pid, out string path)
    {
        path = Programs.PathOf(pid);
        return path.Length > 0 && !new ProgramIdentity(pid, Path.GetFileName(path), path, 0, new(SignatureState.None, ""), "").InProtectedFolder;
    }

    void CheckNewPrograms()
    {
        var processes = OpenerFinder.Processes();
        foreach (var p in processes.Values)
            if (p.Pid > 4 && !_unproven.ContainsKey((p.Pid, p.Created)))
                _unproven[(p.Pid, p.Created)] = InOpenFolder(p.Pid, out string path) && !Signatures.Check(path).Good;
        foreach (var key in _unproven.Keys)
            if (!processes.TryGetValue(key.Pid, out var p) || p.Created != key.Created) _unproven.TryRemove(key, out _);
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
    void CatchSlipIns(FileGate gate, HashSet<int> alreadyChecked)
    {
        var users = gate.Users().Where(alreadyChecked.Add).ToList();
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

    void EndBrief(Handover h)
    {
        if (h.Brief.Count == 0) return;
        foreach (var p in h.Brief) Programs.Unfreeze(p.Pid, p.Created);
        h.Brief = [];
        lock (_briefPauses) _briefPauses.Enqueue((DateTime.UtcNow, (DateTime.UtcNow - h.BriefSince).TotalMilliseconds));
    }

    void Finish(Handover h)
    {
        EndBrief(h);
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
                        done = g.State != GateState.Idle || ArmSafely(g, age < BriefLimit ? h.Processes : null);
                        if (!done) CatchSlipIns(g, h.Checked);
                    }
                    if (!done && age > BriefLimit) EndBrief(h);
                    if (!done) continue;
                    open.Remove(h);
                    Finish(h);
                }
                if (open.Count == 0) continue;
                // A one-millisecond sleep can take fifteen, long enough for a thief, so don't sleep at first.
                if (open.Any(h => h.Gate != null && DateTime.UtcNow - h.Started < BriefLimit)) Thread.Yield();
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
