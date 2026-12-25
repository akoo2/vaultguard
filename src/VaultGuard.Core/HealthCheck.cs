using Microsoft.Win32;

namespace VaultGuard;

public enum HealthState { Good, Improve, Unknown }

public sealed record HealthItem(string Name, HealthState State, string Detail)
{
    public string StateText => State switch { HealthState.Good => "Good", HealthState.Improve => "Can be better", _ => "Check yourself" };
}

/// <summary>Reads Windows security settings. It never changes them.</summary>
public static class HealthCheck
{
    public static List<HealthItem> Run()
    {
        var list = new List<HealthItem>
        {
            Antivirus() is not { } av
                ? new("Antivirus", HealthState.Unknown, "Windows didn't report an antivirus status.")
                : av == 0
                    ? new("Antivirus", HealthState.Good, "An antivirus is on and up to date.")
                    : new("Antivirus", HealthState.Improve, "Open Windows Security and check virus protection. VaultGuard doesn't replace an antivirus.")
        };

        Add("Ransomware protection", Read(@"SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access", "EnableControlledFolderAccess"),
            v => v is 1 or 3, "Controlled folder access is on.",
            "Controlled folder access is off. Turning it on protects your documents, but it may stop some games and small tools.", missing: 0);
        Add("Admin approval prompts", Read(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA"),
            v => v != 0, "Windows asks before a program gets administrator rights.", "User Account Control is off. Any program you run can take full control.");
        Add("Smart App Control", Read(@"SYSTEM\CurrentControlSet\Control\CI\Policy", "VerifiedAndReputablePolicyState"),
            v => v is 1 or 2, "On or evaluating. It can block unknown apps, VaultGuard included.", "Off. It blocks unknown apps, which can include small tools you trust.");
        Add("Chrome key protection", Read(@"SOFTWARE\Policies\Google\Chrome", "ApplicationBoundEncryptionEnabled"),
            v => v != 0, "No policy has switched off Chrome's App-Bound Encryption.",
            "A policy has switched off Chrome's App-Bound Encryption. If you didn't do that, treat it as a warning sign.", missing: 1);
        list.Add(new("Firefox Primary Password", HealthState.Unknown, "If you save passwords in Firefox, set a Primary Password in Settings, Privacy & Security."));
        return list;

        void Add(string name, int? value, Func<int, bool> good, string yes, string no, int? missing = null)
        {
            value ??= missing;
            list.Add(value is null ? new(name, HealthState.Unknown, "Windows didn't show this setting.")
                : good(value.Value) ? new(name, HealthState.Good, yes) : new(name, HealthState.Improve, no));
        }
    }

    /// <summary>Windows Server has no Security Center to ask.</summary>
    static int? Antivirus()
    {
        try { return Native.WscGetSecurityProviderHealth(4, out int health) == 0 ? health : null; }
        catch (DllNotFoundException) { return null; }
    }

    static int? Read(string key, string value)
    {
        try { using var k = Registry.LocalMachine.OpenSubKey(key); return k?.GetValue(value) as int?; }
        catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException) { return null; }
    }
}

/// <summary>Notices a browser started in the remote-control mode stealers use to read its data.</summary>
public sealed class BrowserWatch
{
    readonly HashSet<(int, long)> _seen = [];

    static readonly (string Flag, string Why)[] Flags =
    [
        ("--remote-debugging-port", "It was started so another program can control it"),
        ("--remote-debugging-pipe", "It was started so another program can control it"),
        ("LockProfileCookieDatabase", "It was started with its cookie lock switched off"),
    ];

    public static string? Judge(string commandLine) =>
        Flags.Where(f => commandLine.Contains(f.Flag, StringComparison.OrdinalIgnoreCase)).Select(f => f.Why).FirstOrDefault();

    public List<ActivityEvent> Check()
    {
        var found = new List<ActivityEvent>();
        var all = OpenerFinder.Processes();
        _seen.RemoveWhere(s => !all.TryGetValue(s.Item1, out var p) || p.Created != s.Item2);
        foreach (var p in all.Values.Where(p => VaultCatalog.BrowserExes.Contains(p.Name, StringComparer.OrdinalIgnoreCase)))
        {
            if (!_seen.Add((p.Pid, p.Created))) continue;
            string command = Programs.CommandLineOf(p.Pid);
            if (command.Contains("--type=") || Judge(command) is not { } why) continue; // helper processes repeat the flags
            var id = ProgramIdentity.Of(p.Pid, all);
            found.Add(new()
            {
                VaultName = "Browser remote control", Program = p.Name, ProgramPath = id.FilePath, Pid = p.Pid, Created = p.Created, Signer = id.Signature.Text,
                StartedBy = id.StartedBy, Outcome = Outcome.WatchedOnly, Severity = Severity.Warning, Reasons = [why, "Developer and testing tools also do this"]
            });
        }
        return found;
    }
}
