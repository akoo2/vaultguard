// Runs the VaultGuard checks on a throwaway machine with made-up vaults and the harmless pretend stealer.
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.Json;
using Microsoft.Win32;
using VaultGuard;
using ActivityEvent = VaultGuard.ActivityEvent;

const string Root = @"C:\SandboxTest\", Label = "VAULTGUARD-FAKE-DATA";
if (!ThrowawayMachine.IsThis) { Console.WriteLine("These tests only run on a throwaway machine, never on your own PC."); return 2; }
Directory.CreateDirectory(@"C:\Results");
string[] groups = args.Length > 0 ? args : ["Guard", "Features"];

string stealerDir = Path.Combine(AppContext.BaseDirectory, "stealer");
string home = Root + "FakeProfile";
var results = new List<Result>();

Directory.CreateDirectory(Root + "staging");
Directory.CreateDirectory(Root + "out");
File.WriteAllText(Root + "FAKE-VAULTS.marker", "Everything in this folder is made up.");
string thief = Install(Root + @"Downloads\free-game", "free-game.exe");
string impostor = Install(Root + @"Temp", "chrome.exe");
string chrome = Install(@"C:\Program Files\Google\Chrome\Application", "chrome.exe");

if (groups.Contains("Cancel")) CancelTests();
if (groups.Contains("Guard")) GuardTests();
if (groups.Contains("Features")) FeatureTests();

string Line(Result r) => $"{(r.Ok ? "PASS" : "FAIL")}  [{r.Group}] {r.Name}{(r.Detail.Length > 0 ? "  -- " + r.Detail : "")}";
File.WriteAllLines(@"C:\Results\results.txt", results.Select(Line).Append($"{results.Count(r => r.Ok)} of {results.Count} passed"));
File.WriteAllText(@"C:\Results\results.json", JsonSerializer.Serialize(results, new JsonSerializerOptions { WriteIndented = true }));
if (groups.Contains("Features")) SeedForPictures();
return results.Count > 0 && results.All(r => r.Ok) ? 0 : 1;

// ---------------------------------------------------------------- turning away strangers queued beside the real app

void CancelTests()
{
    string file = Path.Combine(home, "queue.txt");
    Directory.CreateDirectory(home);
    foreach (int way in (int[])[0, 1, 2])
        for (int round = 1; round <= 4; round++)
        {
            File.WriteAllText(file, Label + " queue");
            OpenerFinder.Way = way;
            using var arrived = new ManualResetEventSlim();
            bool answer = false;
            FileGate gate = null!;
            gate = new FileGate(file, new Vault { Id = "test", Name = "Test", Category = "", FindFiles = () => [] }, _ => { if (Volatile.Read(ref answer)) gate.Refuse(() => false); else arrived.Set(); });
            bool armed = gate.TryArm();
            var thieves = Enumerable.Range(0, 5).Select(_ => Task.Run(() => Run(thief, "loop", file))).ToArray();
            arrived.Wait(5000);
            Until(() => OpenerFinder.Find(file, gate.Id).Count(o => o.Confirmed) >= 5, 2000);
            var app = Task.Run(() => Run(chrome, "read", file));
            bool Queued(Opener o) => o.Confirmed && Programs.PathOf(o.Pid) == chrome;
            Until(() => OpenerFinder.Find(file, gate.Id).Any(Queued), 2000);
            var processes = OpenerFinder.Processes();
            var strangers = OpenerFinder.Find(file, gate.Id).Where(o => o.Confirmed && !Queued(o)).ToList();
            foreach (var o in strangers) Programs.Freeze(o.Pid, processes[o.Pid].Created);
            string States() => string.Join(",", strangers.Select(o => { try { using var p = Process.GetProcessById(o.Pid); var t = p.Threads.Cast<ProcessThread>().First(t => t.Id == o.Threads[0]); return $"{t.ThreadState}/{(t.ThreadState == System.Diagnostics.ThreadState.Wait ? t.WaitReason : "")}"; } catch (Exception e) { return e.GetType().Name; } }).Distinct());
            string before = States();
            var clock = Stopwatch.StartNew();
            int looks = 0, left = 0;
            var trail = new List<int>();
            while (true)
            {
                var now = OpenerFinder.Find(file, gate.Id).Where(o => o.Confirmed && !Queued(o)).ToList();
                left = now.Count;
                if (trail.Count < 12) trail.Add(left);
                if (left == 0 || clock.ElapsedMilliseconds > 600) break;
                looks++;
                foreach (var o in now) OpenerFinder.Cancel(o, processes[o.Pid].Created);
            }
            double ms = clock.Elapsed.TotalMilliseconds;
            string after = States();
            gate.Release(TimeSpan.Zero);
            string real = app.Result[0].Result;
            var users = gate.Users();
            Volatile.Write(ref answer, true);
            bool again = Until(gate.TryArm, 500);
            foreach (var o in strangers) Programs.Unfreeze(o.Pid, processes[o.Pid].Created);
            Task.WaitAll(thieves);
            string got = string.Join(",", thieves.Select(t => t.Result[0].Result));
            gate.Dispose();
            Add(new("Cancel", $"Way {way}, round {round}", left == 0 && real == "READ" && !got.Contains("READ"),
                $"armed {armed}; queued {strangers.Count}; left {left} after {looks} looks, {ms:0.0} ms; trail {string.Join(" ", trail)}; app {real}; thieves {got}; still open by {users.Count}; locked again {again}; state {before} -> {after}"));
        }
}

// ---------------------------------------------------------------- vault guard

void GuardTests()
{
    const string g = "Guard";
    double slowest = 0;
    string C(params string[] p) => Path.Combine([home, "AppData", "Local", "Google", "Chrome", "User Data", .. p]);
    string R(params string[] p) => Path.Combine([home, "AppData", "Roaming", .. p]);
    string key = C("Local State"), logins = C("Default", "Login Data"), wallet = C("Default", "Local Extension Settings", "nkbihfbeogaeaoehlefnkodbefgpgknn", "000003.log");
    string firefox = R("Mozilla", "Firefox", "Profiles", "test.default", "logins.json"), exodus = R("Exodus", "exodus.wallet", "seed.seco"), discord = R("discord", "Local State");
    string[] all = [key, logins, wallet, firefox, exodus, discord];

    void Fresh() { foreach (var f in all) { Directory.CreateDirectory(Path.GetDirectoryName(f)!); File.WriteAllText(f, $"{Label} {Path.GetFileName(f)}"); } }

    // Each case starts with fresh files and a fresh guard, so one case can't affect the next.
    void Case(string name, VaultMode mode, Func<GuardEngine, ConcurrentQueue<ActivityEvent>, Settings, (bool, string)> body, bool freeze = false, bool decoys = false)
    {
        GuardEngine? engine = null;
        var events = new ConcurrentQueue<ActivityEvent>();
        var problems = new ConcurrentQueue<string>();
        try
        {
            if (Directory.Exists(home)) Directory.Delete(home, true);
            Fresh();
            var folders = UserFolders.At(home);
            var settings = Settings.Load(folders);
            settings.FreezeOnTheftPattern = freeze;
            settings.DecoysOn = decoys;
            if (decoys) Decoys.Create(folders);
            foreach (var v in VaultCatalog.Build(folders, settings)) settings.Modes[v.Id] = mode;
            engine = new GuardEngine(folders, settings, new ActivityLog(folders.Data));
            engine.Activity += events.Enqueue;
            engine.Problem += problems.Enqueue;
            engine.Start();
            Until(() => engine.Coverage("chrome") is { Total: 3, Guarded: 3 }, 5000);
            var (guarded, total) = engine.Coverage("chrome");
            var (ok, detail) = guarded == total && total == 3 ? body(engine, events, settings) : (false, $"only {guarded} of {total} files were guarded");
            if (!events.IsEmpty) slowest = Math.Max(slowest, events.Max(e => e.Milliseconds));
            if (!problems.IsEmpty) { ok = false; detail += " | problems: " + string.Join("; ", problems.Distinct()); }
            Add(new(g, name, ok, detail));
        }
        catch (Exception e) { Add(new(g, name, false, e.GetType().Name + ": " + e.Message)); }
        finally
        {
            engine?.Dispose();
            foreach (var p in Process.GetProcesses().Where(p => p.ProcessName is "free-game" or "chrome")) try { p.Kill(); p.WaitForExit(2000); } catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception) { }
        }
    }

    (bool, string) Expect(string expected, string exe, string mode, string file, ConcurrentQueue<ActivityEvent> events)
    {
        var a = Run(exe, mode, file);
        string got = $"{a[0].Result} in {a[0].Ms} ms";
        return (a[0].Result == expected, $"{got}; log: {Log(events)}");
    }

    Case("A stranger is refused a plain read", VaultMode.Block, (_, ev, _) => Expect("REFUSED", thief, "read", key, ev));
    Case("The refused program is named in the log", VaultMode.Block, (_, ev, _) =>
    {
        Run(thief, "read", key);
        return (Until(() => ev.Any(e => e.Program == "free-game.exe" && e.Outcome == Outcome.Refused), 2000), Log(ev));
    });
    Case("A stranger can't copy a vault file", VaultMode.Block, (_, ev, _) => Expect("REFUSED", thief, "copy", logins, ev));
    Case("A stranger can't read through a hard link", VaultMode.Block, (_, ev, _) => Expect("REFUSED", thief, "link", logins, ev));
    Case("Looking at size and date still works", VaultMode.Block, (_, ev, _) => Expect("SEEN", thief, "stat", key, ev));
    Case("A stranger can't replace a vault file", VaultMode.Block, (_, ev, _) =>
    {
        var r = Expect("REFUSED", thief, "move", key, ev);
        return r;
    });
    Case("A fake chrome.exe in a temp folder is refused", VaultMode.Block, (_, ev, _) => Expect("REFUSED", impostor, "read", key, ev));
    Case("The refusal repeats: 3 seconds of non-stop tries", VaultMode.Block, (_, ev, _) => Expect("REFUSED", thief, "loop", key, ev));
    Case("Five thieves at once are all refused", VaultMode.Block, (_, ev, _) =>
    {
        var tasks = Enumerable.Range(0, 5).Select(_ => Task.Run(() => Run(thief, "loop", key))).ToArray();
        Task.WaitAll(tasks);
        var got = tasks.Select(t => t.Result[0].Result).ToList();
        return (got.All(x => x == "REFUSED"), string.Join(",", got));
    });

    Case("The real app opens its own file", VaultMode.Block, (_, ev, _) => Expect("READ", chrome, "read", key, ev));
    Case("The real app can save by renaming", VaultMode.Block, (_, ev, _) => Expect("REPLACED", chrome, "move", key, ev));
    Case("The real app can save by replacing", VaultMode.Block, (_, ev, _) => Expect("REPLACED", chrome, "replace", key, ev));
    Case("The guard returns after the real app is done", VaultMode.Block, (_, ev, _) =>
    {
        Run(chrome, "read", key);
        Thread.Sleep(1500);
        return Expect("REFUSED", thief, "read", key, ev);
    });
    Case("The guard returns after a file is replaced", VaultMode.Block, (_, ev, _) =>
    {
        Run(chrome, "replace", key);
        Thread.Sleep(1500);
        return Expect("REFUSED", thief, "read", key, ev);
    });
    for (int round = 1; round <= 4; round++)
        Case($"A refused thief that keeps trying gets nothing while the real app works (round {round})", VaultMode.Block, (_, ev, _) =>
        {
            var t = Task.Run(() => Run(thief, "loop", key));
            if (!Until(() => ev.Any(e => e.Program == "free-game.exe"), 5000)) return (false, "the thief never tried");
            var o = Run(chrome, "own-loop", key);
            string app = o[0].Result, stolen = t.Result[0].Result;
            return (app == "READ" && stolen == "REFUSED", $"real app: {app} in {o[0].Ms} ms; thief: {stolen} in {t.Result[0].Ms} ms; log: {Log(ev)}");
        });
    for (int round = 1; round <= 3; round++)
    Case($"Five thieves hammering at once can't get the real app refused (round {round})", VaultMode.Block, (engine, ev, _) =>
    {
        var thieves = Enumerable.Range(0, 5).Select(_ => Task.Run(() => Run(thief, "long-loop", key, 16000))).ToArray();
        // All five must have been refused once; a brand-new thief is measured separately below.
        if (!Until(() => ev.Where(e => e.Program == "free-game.exe").Select(e => e.Pid).Distinct().Count() == 5, 4500)) return (false, "not all five tried in time: " + Log(ev));
        var o = Run(chrome, "own-loop", key);
        Task.WaitAll(thieves);
        string got = string.Join(",", thieves.Select(t => $"{t.Result[0].Result} {t.Result[0].Ms}ms"));
        return (o[0].Result == "READ" && thieves.All(t => t.Result[0].Result == "REFUSED"), $"real app: {o[0].Result} in {o[0].Ms} ms; thieves: {got}; most looks: {engine.MostLooks}; frozen or got in: {string.Join(" / ", ev.Where(e => e.Outcome is Outcome.Frozen or Outcome.GotIn).Select(e => $"{e.Pid} {e.Outcome} after {e.Milliseconds}ms: {e.ReasonText}"))}");
    });
    Case("The real app opens its file 300 times in a row without one failure", VaultMode.Block, (_, ev, _) => Expect("READ", chrome, "own-burst", key, ev));
    Case("The same burst works while a thief hammers the file", VaultMode.Block, (_, ev, _) =>
    {
        var t = Task.Run(() => Run(thief, "loop", key));
        Until(() => ev.Any(e => e.Program == "free-game.exe"), 5000);
        var o = Run(chrome, "own-burst", key);
        return (o[0].Result == "READ", $"real app: {o[0].Result} in {o[0].Ms} ms; thief: {t.Result[0].Result}");
    });
    Case("A brand-new thief arriving in the same instant as the real app gets nothing", VaultMode.Block, (engine, ev, _) =>
    {
        int got = 0;
        var answers = new List<string>();
        for (int i = 0; i < 32; i++)
        {
            var owner = Task.Run(() => Run(chrome, "read", key));
            var a = Run(thief, "read", key);
            if (a[0].Result == "READ") got++;
            answers.Add($"{a[0].Result}/{owner.Result[0].Result}");
        }
        return (got == 0 && answers.All(x => x.EndsWith("/READ")), $"got in {got} of 32 times (thief/real app: {string.Join(", ", answers.GroupBy(x => x).Select(x => $"{x.Count()}x {x.Key}"))}); pauses skipped: {engine.BriefSkipped}; frozen or got in: {string.Join(" / ", ev.Where(e => e.Outcome is Outcome.Frozen or Outcome.GotIn).Select(e => $"{e.Outcome}: {e.ReasonText}"))}");
    });
    foreach (var (how, mode) in new[] { ("read through a hard link", "link"), ("replace a file", "move"), ("copy a file", "copy") })
        Case($"With the app running, a stranger can't {how}", VaultMode.Block, (_, ev, _) =>
        {
            var owner = Task.Run(() => Run(chrome, "wait", key));
            Thread.Sleep(1000);
            var r = Expect("REFUSED", thief, mode, key, ev);
            owner.Wait();
            return r;
        });
    Case("With the app running, its key file is still refused to strangers", VaultMode.Block, (_, ev, _) =>
    {
        var owner = Task.Run(() => Run(chrome, "hold", logins, 9000));
        Thread.Sleep(1000);
        var r = Expect("REFUSED", thief, "read", key, ev);
        owner.Wait();
        return r;
    });
    Case("KNOWN LIMIT: a file the app holds open can be read", VaultMode.Block, (_, ev, _) =>
    {
        var owner = Task.Run(() => Run(chrome, "hold", logins, 9000));
        Thread.Sleep(1000);
        var a = Run(thief, "read", logins);
        owner.Wait();
        return (true, $"thief: {a[0].Result}");
    });

    Case("Watch only lets it through but records it", VaultMode.Watch, (_, ev, _) =>
    {
        var (ok, detail) = Expect("READ", thief, "read", key, ev);
        return (ok && Until(() => ev.Any(e => e.Program == "free-game.exe" && e.Outcome == Outcome.WatchedOnly), 2000), detail);
    });
    Case("Reaching for many vaults gets it frozen", VaultMode.Block, (_, ev, _) =>
    {
        var a = Run(thief, "read", all, 3000);
        var critical = ev.FirstOrDefault(e => e.Outcome == Outcome.Frozen && e.Severity == Severity.Critical);
        bool ended = critical != null && Programs.End(critical.Pid, critical.Created);
        return (a[0].Result == "FROZEN" && ended, $"{string.Join(",", a.Select(x => x.Result))}; ended: {ended}; log: {Log(ev)}");
    }, freeze: true);
    Case("Opening a decoy raises a critical alert", VaultMode.Block, (_, ev, _) =>
    {
        var a = Run(thief, "read", Decoys.Files(UserFolders.At(home))[0]);
        return (a[0].Result == "REFUSED" && ev.Any(e => e.Severity == Severity.Critical), Log(ev));
    }, decoys: true);
    Case("A program you trust is let in", VaultMode.Block, (engine, ev, _) =>
    {
        engine.Trust(thief, "chrome", always: true);
        return Expect("READ", thief, "read", key, ev);
    });
    Case("Trust for one vault doesn't open another", VaultMode.Block, (engine, ev, _) =>
    {
        engine.Trust(thief, "chrome", always: true);
        return Expect("REFUSED", thief, "read", discord, ev);
    });
    Case("Closing VaultGuard leaves files usable", VaultMode.Block, (engine, ev, _) =>
    {
        engine.Dispose();
        return Expect("READ", chrome, "read", key, ev);
    });
    Add(new(g, "INFO: slowest decision", true, slowest + " ms"));
}

// ---------------------------------------------------------------- other features

void FeatureTests()
{
    void Check(string name, Func<(bool, string)> body)
    {
        try { var (ok, detail) = body(); Add(new("Features", name, ok, detail)); }
        catch (Exception e) { Add(new("Features", name, false, e.GetType().Name + ": " + e.Message)); }
    }
    string data = Root + "FeatureData";
    Directory.CreateDirectory(data);
    var t0 = DateTime.UtcNow;
    const string A = "0x1111111111111111111111111111111111111111", B = "0x1122222222222222222222222222222222222211";

    Check("A fast address swap is noticed", () =>
    {
        var j = new ClipboardJudge();
        bool quiet = j.Changed(A, t0, TimeSpan.Zero) is null;
        return (quiet && j.Changed(B, t0.AddMilliseconds(500), TimeSpan.Zero)?.Original == A, "");
    });
    Check("A slow swap with nobody at the keyboard is noticed", () =>
    {
        var j = new ClipboardJudge();
        j.Changed(A, t0, TimeSpan.Zero);
        return (j.Changed(B, t0.AddSeconds(20), TimeSpan.FromSeconds(10)) != null, "");
    });
    Check("Copying two addresses yourself gives no warning", () =>
    {
        var j = new ClipboardJudge();
        j.Changed(A, t0, TimeSpan.Zero);
        return (j.Changed(B, t0.AddSeconds(8), TimeSpan.FromMilliseconds(50)) is null, "");
    });
    Check("Putting the address back gives no second warning", () =>
    {
        var j = new ClipboardJudge();
        j.Changed(A, t0, TimeSpan.Zero);
        j.Changed(B, t0.AddMilliseconds(500), TimeSpan.Zero);
        j.Expect(A);
        return (j.Changed(A, DateTime.UtcNow, TimeSpan.Zero) is null, "");
    });
    Check("A scam command is noticed", () => (ClipboardJudge.CommandWarning("mshta https://example.invalid/check # I am not a robot") != null, ""));
    Check("Ordinary text and commands give no warning", () =>
    {
        string[] fine = ["Meet me at 5", "curl https://example.com/file.zip -o file.zip", "npm install left-pad", "How does a captcha verify you are human?", "git commit -m \"human readable\""];
        var wrong = fine.Where(f => ClipboardJudge.CommandWarning(f) != null).ToList();
        return (wrong.Count == 0, string.Join(" | ", wrong));
    });
    Check("Windows' own programs show as signed", () => { var s = Signatures.Check(@"C:\Windows\System32\notepad.exe"); return (s.Good, s.Text); });
    Check("The pretend stealer shows as not signed", () => { var s = Signatures.Check(thief); return (s.State == SignatureState.None, s.Text); });
    Check("A disguised file name is flagged", () =>
    {
        string f = Path.Combine(data, "invoice.pdf.exe");
        File.Copy(thief, f, true);
        using var scanner = new Scanner();
        var r = scanner.Scan(f);
        return (r.Verdict == Verdict.LookCloser, r.VerdictText + ": " + r.NotesText);
    });
    Check("Quarantine and restore give back the same file", () =>
    {
        string f = Path.Combine(data, "suspicious.bin");
        File.WriteAllBytes(f, [.. Enumerable.Range(0, 5000).Select(i => (byte)i)]);
        string before = Programs.Sha256(f);
        var q = new Quarantine(data);
        var item = q.Add(f, "test");
        bool gone = !File.Exists(f), listed = q.List().Count == 1;
        q.Restore(item);
        return (gone && listed && Programs.Sha256(f) == before && q.List().Count == 0, $"gone={gone} listed={listed}");
    });
    Check("Windows files can't be quarantined", () =>
    {
        try { new Quarantine(data).Add(@"C:\Windows\System32\notepad.exe", "test"); return (false, "it was accepted"); }
        catch (InvalidOperationException) { return (File.Exists(@"C:\Windows\System32\notepad.exe"), ""); }
    });
    Check("A new startup entry is found, switched off and restored", () =>
    {
        const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
        var m = new StartupMonitor(Settings.Load(UserFolders.At(Root + "StartupHome")), data);
        m.FindNew();
        using var run = Registry.CurrentUser.CreateSubKey(RunKey);
        run.SetValue("VaultGuardTest", $"\"{thief}\"");
        var fresh = m.FindNew();
        if (fresh.Count != 1) return (false, $"found {fresh.Count}");
        m.Disable(fresh[0]);
        bool off = run.GetValue("VaultGuardTest") is null;
        m.Restore(fresh[0]);
        bool back = run.GetValue("VaultGuardTest") as string == $"\"{thief}\"", quiet = m.FindNew().Count == 0;
        run.DeleteValue("VaultGuardTest");
        return (off && back && quiet, $"off={off} back={back} quiet={quiet}");
    });
    Check("A browser under remote control is noticed", () =>
    {
        var watch = new BrowserWatch();
        watch.Check();
        using var p = Process.Start(new ProcessStartInfo(chrome, $"wait {Root}out\\debug.json {Root}x --remote-debugging-port=9222") { UseShellExecute = false })!;
        Thread.Sleep(500);
        var found = watch.Check();
        p.Kill();
        return (found.Count == 1, $"found {found.Count}");
    });
    WriteTests(Check);
    Check("The health check runs", () => { var h = HealthCheck.Run(); return (h.Count == 6, string.Join("; ", h.Select(x => $"{x.Name}={x.StateText}"))); });
    Check("INFO: does an antivirus answer in this Sandbox?", () =>
    {
        using var s = new Scanner();
        return (true, s.AskAntivirus("hello"u8.ToArray(), "hello.txt") is { } r ? "yes, says malware=" + r : "no antivirus answered");
    });
}

/// Does the "File writes" page name the right program?
void WriteTests(Action<string, Func<(bool, string)>> check)
{
    string writeHome = Root + "WriteHome", docs = Path.Combine(writeHome, "Documents");
    string Show(IEnumerable<FileWrite> rows) => string.Join(" / ", rows.Take(5).Select(r => $"{r.FileName}: {r.ProgramText}, {r.StateText}, {r.SizeText}"));

    (bool, string) Watch(Func<WriteWatch, ConcurrentQueue<FileWrite>, JsonLog<FileWrite>, (bool, string)> body)
    {
        if (Directory.Exists(writeHome)) Directory.Delete(writeHome, true);
        Directory.CreateDirectory(docs);
        var folders = UserFolders.At(writeHome);
        var log = new JsonLog<FileWrite>(folders.Data, "writes.jsonl");
        var rows = new ConcurrentQueue<FileWrite>();
        var problems = new ConcurrentQueue<string>();
        using var w = new WriteWatch(folders, Settings.Load(folders), null, log);
        w.Added += rows.Enqueue;
        w.Problem += problems.Enqueue;
        w.Start();
        var (ok, detail) = body(w, rows, log);
        return (ok && problems.IsEmpty, detail + (problems.IsEmpty ? "" : " | problems: " + string.Join("; ", problems.Distinct())));
    }

    check("A program writing a file is named while it writes", () => Watch((_, rows, _) =>
    {
        var run = Task.Run(() => Run(thief, "write-slow", Path.Combine(docs, "report.docx")));
        bool live = Until(() => rows.Any(r => r is { Program: "free-game.exe", State: WriteState.Writing }), 5000);
        run.Wait();
        bool done = Until(() => rows.All(r => r.State == WriteState.Done), 4000);
        var row = rows.FirstOrDefault();
        long real = new FileInfo(Path.Combine(docs, "report.docx")).Length;
        return (live && done && rows.Count == 1 && row!.New && row.Size == real && row.ProgramPath.Equals(thief, StringComparison.OrdinalIgnoreCase), $"live={live} done={done} real size={real}; {Show(rows)}");
    }));
    check("Changing an existing file names the program", () => Watch((_, rows, _) =>
    {
        string f = Path.Combine(docs, "notes.txt");
        File.WriteAllText(f, Label);
        Until(() => !rows.IsEmpty, 3000);
        Run(thief, "write-slow", f);
        bool ok = Until(() => rows.Any(r => r.Program == "free-game.exe"), 3000);
        return (ok, Show(rows));
    }));
    check("A download keeps its program when it gets its final name", () => Watch((_, rows, _) =>
    {
        Run(thief, "write-part", Path.Combine(docs, "movie.mp4"));
        bool ok = Until(() => rows.Any(r => r is { FileName: "movie.mp4", Program: "free-game.exe" }), 3000);
        return (ok && rows.Count == 1, Show(rows));
    }));
    check("Reading a file is not listed as writing", () => Watch((_, rows, _) =>
    {
        string f = Path.Combine(docs, "old.txt");
        File.WriteAllText(f, Label);
        Until(() => !rows.IsEmpty, 3000);
        Run(thief, "read", f);
        Thread.Sleep(1500);
        return (rows.Count == 1 && !rows.Any(r => r.Program == "free-game.exe"), Show(rows));
    }));
    check("Finished writes are still listed after a restart", () => Watch((w, rows, log) =>
    {
        Run(thief, "write-slow", Path.Combine(docs, "kept.txt"));
        w.Dispose();
        var kept = log.Recent(10);
        return (kept.Count == 1 && kept[0].Program == "free-game.exe", Show(kept));
    }));
    check("Quick writes never get a wrong name", () => Watch((_, rows, _) =>
    {
        string[] files = [.. Enumerable.Range(0, 40).Select(i => Path.Combine(docs, $"quick{i % 20}.txt"))]; // 20 new, then changed again
        Run(thief, "write-fast", files);
        Until(() => rows.Count >= 20, 4000);
        Thread.Sleep(500);
        var known = rows.Where(r => r.Known).ToList();
        return (rows.Select(r => r.File).Distinct().Count() == 20 && known.All(r => r.Program == "free-game.exe"),
            $"named {known.Count} of {rows.Count}; others: {string.Join(", ", known.Select(r => r.Program).Where(p => p != "free-game.exe").Distinct())}");
    }));
    check("Three thousand files at once are all listed, or the page says some are missing", () => Watch((w, rows, _) =>
    {
        for (int i = 0; i < 3000; i++) File.WriteAllText(Path.Combine(docs, $"f{i}.txt"), Label);
        Until(() => rows.Count >= 3000, 20000);
        return (rows.Count == 3000 || w.Missed > 0, $"{rows.Count} listed, missed reports: {w.Missed}");
    }));
    check("A change to a vault file names the real app", () =>
    {
        string key = Path.Combine(home, "AppData", "Local", "Google", "Chrome", "User Data", "Local State");
        Directory.CreateDirectory(Path.GetDirectoryName(key)!);
        var folders = UserFolders.At(home);
        var settings = Settings.Load(folders);
        settings.Modes["chrome"] = VaultMode.Block;
        var details = new List<string>();
        bool all = true;
        foreach (var mode in (string[])["write-fast", "move", "replace"])
        {
            File.WriteAllText(key, Label);
            using var engine = new GuardEngine(folders, settings, new ActivityLog(folders.Data));
            var rows = new ConcurrentQueue<FileWrite>();
            using var w = new WriteWatch(folders, settings, engine, new JsonLog<FileWrite>(folders.Data, "writes.jsonl"));
            w.Added += rows.Enqueue;
            engine.Start();
            w.Start();
            Until(() => engine.Coverage("chrome") is { Guarded: 1, Total: 1 }, 3000);
            Thread.Sleep(1200);
            string did = Run(chrome, mode, key)[0].Result;
            bool ok = Until(() => rows.Any(r => r is { Program: "chrome.exe", VaultName: "Google Chrome" }), 3000);
            all &= ok;
            details.Add($"{mode} ({did}): {Show(rows)}");
        }
        return (all, string.Join(" | ", details));
    });
}

/// Leaves made-up vaults and some activity behind, so the app's pictures show something.
void SeedForPictures()
{
    string profile = Path.Combine(home, "AppData");
    string[] files = [@"Local\Google\Chrome\User Data\Local State", @"Local\Google\Chrome\User Data\Default\Login Data", @"Roaming\Exodus\exodus.wallet\seed.seco", @"Roaming\discord\Local State"];
    foreach (var f in files.Select(f => Path.Combine(profile, f))) { Directory.CreateDirectory(Path.GetDirectoryName(f)!); File.WriteAllText(f, Label); }
    var folders = UserFolders.At(home);
    var settings = Settings.Load(folders);
    foreach (var id in (string[])["chrome", "exodus"]) settings.Modes[id] = VaultMode.Block;
    settings.Save();
    using var engine = new GuardEngine(folders, settings, new ActivityLog(folders.Data));
    engine.Start();
    Thread.Sleep(500);
    Run(chrome, "read", Path.Combine(profile, files[0]));
    Run(thief, "read", files.Select(f => Path.Combine(profile, f)).ToArray(), 3000);
    foreach (var p in Process.GetProcessesByName("free-game")) p.Kill();

    // Some earlier writes, then a program that keeps writing while the pictures are taken.
    string docs = Path.Combine(home, "Documents"), downloads = Path.Combine(home, "Downloads");
    Directory.CreateDirectory(docs);
    Directory.CreateDirectory(downloads);
    using (var writes = new WriteWatch(folders, settings, engine, new JsonLog<FileWrite>(folders.Data, "writes.jsonl")))
    {
        writes.Start();
        Run(chrome, "write-part", Path.Combine(downloads, "holiday photos.zip"));
        Run(thief, "write-slow", Path.Combine(docs, "budget.xlsx"));
        Run(chrome, "move", Path.Combine(profile, files[0]));
        Run(thief, "write-fast", Path.Combine(docs, "notes.txt"));
        Thread.Sleep(1000);
    }
    var scene = new ProcessStartInfo(thief) { UseShellExecute = true, WindowStyle = ProcessWindowStyle.Hidden };
    scene.ArgumentList.Add("write-scene");
    scene.ArgumentList.Add(Root + @"out\scene.json");
    for (int i = 1; i <= 12; i++) scene.ArgumentList.Add(Path.Combine(docs, $"export {i}.csv"));
    Process.Start(scene);
}

// ---------------------------------------------------------------- helpers

void Add(Result r)
{
    results.Add(r);
    File.AppendAllText(@"C:\Results\progress.txt", Line(r) + Environment.NewLine);
}

string Install(string folder, string exe)
{
    Directory.CreateDirectory(folder);
    foreach (var f in Directory.EnumerateFiles(stealerDir))
        File.Copy(f, Path.Combine(folder, Path.GetFileName(f) == "PretendStealer.exe" ? exe : Path.GetFileName(f)), true);
    return Path.Combine(folder, exe);
}

/// The result is FROZEN when the program was still there at the end of the wait, and ENDED when it closed without a report.
List<Attempt> Run(string exe, string mode, object files, int timeout = 12000)
{
    string report = Root + @"out\" + Guid.NewGuid().ToString("N") + ".json";
    var info = new ProcessStartInfo(exe) { UseShellExecute = false, CreateNoWindow = true };
    info.ArgumentList.Add(mode);
    info.ArgumentList.Add(report);
    foreach (var f in files as string[] ?? [(string)files]) info.ArgumentList.Add(f);
    using var p = Process.Start(info)!;
    if (!p.WaitForExit(timeout)) return [new("", "FROZEN", timeout)];
    if (!File.Exists(report)) return [new("", $"ENDED (0x{p.ExitCode:X})", 0)];
    return JsonSerializer.Deserialize<List<Attempt>>(File.ReadAllText(report))!;
}

static bool Until(Func<bool> done, int ms)
{
    var clock = Stopwatch.StartNew();
    while (clock.ElapsedMilliseconds < ms) { if (done()) return true; Thread.Sleep(50); }
    return done();
}

static string Log(ConcurrentQueue<ActivityEvent> events) =>
    string.Join(" / ", events.Take(6).Select(e => $"{e.Program} {e.FileName} {e.Outcome} {e.Milliseconds}ms"));

record Attempt(string File, string Result, long Ms);
record Result(string Group, string Name, bool Ok, string Detail);
