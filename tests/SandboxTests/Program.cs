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
string[] groups = args.Length > 0 ? args : ["Lease", "Batch", "Features"];

string stealerDir = Path.Combine(AppContext.BaseDirectory, "stealer");
string home = Root + "FakeProfile";
var results = new List<Result>();

Directory.CreateDirectory(Root + "staging");
Directory.CreateDirectory(Root + "out");
File.WriteAllText(Root + "FAKE-VAULTS.marker", "Everything in this folder is made up.");
string thief = Install(Root + @"Downloads\free-game", "free-game.exe");
string impostor = Install(Root + @"Temp", "chrome.exe");
string chrome = Install(@"C:\Program Files\Google\Chrome\Application", "chrome.exe");

foreach (var kind in new[] { GateKind.Lease, GateKind.Batch }) if (groups.Contains(kind.ToString())) GuardTests(kind);
if (groups.Contains("Features")) FeatureTests();

string Line(Result r) => $"{(r.Ok ? "PASS" : "FAIL")}  [{r.Group}] {r.Name}{(r.Detail.Length > 0 ? "  -- " + r.Detail : "")}";
File.WriteAllLines(@"C:\Results\results.txt", results.Select(Line).Append($"{results.Count(r => r.Ok)} of {results.Count} passed"));
File.WriteAllText(@"C:\Results\results.json", JsonSerializer.Serialize(results, new JsonSerializerOptions { WriteIndented = true }));
return results.Count > 0 && results.All(r => r.Ok) ? 0 : 1;

// ---------------------------------------------------------------- vault guard

void GuardTests(GateKind kind)
{
    string g = kind.ToString();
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
            engine = new GuardEngine(folders, settings, new ActivityLog(folders.Data), kind);
            engine.Activity += events.Enqueue;
            engine.Problem += problems.Enqueue;
            engine.Start();
            Until(() => engine.Coverage("chrome") is { Total: 3, Guarded: 3 }, 5000);
            var (guarded, total) = engine.Coverage("chrome");
            var (ok, detail) = guarded == total && total == 3 ? body(engine, events, settings) : (false, $"only {guarded} of {total} files were guarded");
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
        string got = a is null ? "NO ANSWER" : $"{a[0].Result} in {a[0].Ms} ms";
        return (a?[0].Result == expected, $"{got}; log: {Log(events)}");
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
    Case("The refusal repeats: 2 seconds of non-stop tries", VaultMode.Block, (_, ev, _) => Expect("REFUSED", thief, "loop", key, ev));
    Case("Five thieves at once are all refused", VaultMode.Block, (_, ev, _) =>
    {
        var tasks = Enumerable.Range(0, 5).Select(_ => Task.Run(() => Run(thief, "loop", key))).ToArray();
        Task.WaitAll(tasks);
        var got = tasks.Select(t => t.Result?[0].Result ?? "NO ANSWER").ToList();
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
    Case("The real app never fails while a thief hammers the same file", VaultMode.Block, (_, ev, _) =>
    {
        var owner = Task.Run(() => Run(chrome, "own-loop", key));
        Thread.Sleep(300);
        var t = Run(thief, "loop", key, 6000);
        var o = owner.Result;
        return (o?[0].Result == "READ", $"real app: {o?[0].Result ?? "NO ANSWER"}; thief: {t?[0].Result ?? "frozen or no answer"}");
    });
    Case("A thief gets nothing while the real app uses the same file", VaultMode.Block, (_, ev, _) =>
    {
        var owner = Task.Run(() => Run(chrome, "own-loop", key));
        Thread.Sleep(300);
        var t = Run(thief, "loop", key, 6000);
        owner.Wait();
        return (t?[0].Result != "READ", $"thief: {t?[0].Result ?? "frozen or no answer"}; log: {Log(ev)}");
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
        return (true, $"thief: {a?[0].Result ?? "NO ANSWER"}");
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
        return (a is null && ended, $"{(a is null ? "stopped part-way" : string.Join(",", a.Select(x => x.Result)))}; ended: {ended}; log: {Log(ev)}");
    }, freeze: true);
    Case("Opening a decoy raises a critical alert", VaultMode.Block, (_, ev, _) =>
    {
        var a = Run(thief, "read", Decoys.Files(UserFolders.At(home))[0]);
        return (a?[0].Result == "REFUSED" && ev.Any(e => e.Severity == Severity.Critical), Log(ev));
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
    Check("The health check runs", () => { var h = HealthCheck.Run(); return (h.Count == 6, string.Join("; ", h.Select(x => $"{x.Name}={x.StateText}"))); });
    Check("INFO: does an antivirus answer in this Sandbox?", () =>
    {
        using var s = new Scanner();
        return (true, s.AskAntivirus("hello"u8.ToArray(), "hello.txt") is { } r ? "yes, says malware=" + r : "no antivirus answered");
    });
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

/// Returns null when the program was frozen, ended or never answered.
List<Attempt>? Run(string exe, string mode, object files, int timeout = 12000)
{
    string report = Root + @"out\" + Guid.NewGuid().ToString("N") + ".json";
    var info = new ProcessStartInfo(exe) { UseShellExecute = false, CreateNoWindow = true };
    info.ArgumentList.Add(mode);
    info.ArgumentList.Add(report);
    foreach (var f in files as string[] ?? [(string)files]) info.ArgumentList.Add(f);
    using var p = Process.Start(info)!;
    if (!p.WaitForExit(timeout) || !File.Exists(report)) return null;
    return JsonSerializer.Deserialize<List<Attempt>>(File.ReadAllText(report));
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
