using Microsoft.Win32;

namespace VaultGuard;

public sealed class StartupEntry
{
    public string Place { get; set; } = "";   // "HKCU\...\Run", or a Startup folder path
    public string Name { get; set; } = "";
    public string Command { get; set; } = "";
    public string? MovedTo { get; set; }
    public bool ExpandString { get; set; }
    public string Key => $"{Place}|{Name}|{Command}";
    public bool NeedsAdmin => Place.StartsWith("HKLM") ||
        Place.Equals(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), StringComparison.OrdinalIgnoreCase);

    public string ProgramPath
    {
        get
        {
            string c = Environment.ExpandEnvironmentVariables(Command).Trim();
            if (c.StartsWith('"')) return c.IndexOf('"', 1) is > 0 and var end ? c[1..end] : c.Trim('"');
            int exe = c.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
            return exe > 0 ? c[..(exe + 4)] : c;
        }
    }
}

/// <summary>Shows what starts with Windows, spots new entries, and can switch one off and back on.</summary>
public sealed class StartupMonitor(Settings settings, string dataFolder)
{
    const string Run = @"Software\Microsoft\Windows\CurrentVersion\Run";
    const string RunOnce = @"Software\Microsoft\Windows\CurrentVersion\RunOnce";
    const string Run32 = @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";

    public static List<StartupEntry> List()
    {
        var all = new List<StartupEntry>();
        foreach (var (hive, name, path) in new[]
                 {
                     (Registry.CurrentUser, "HKCU", Run), (Registry.CurrentUser, "HKCU", RunOnce),
                     (Registry.LocalMachine, "HKLM", Run), (Registry.LocalMachine, "HKLM", RunOnce), (Registry.LocalMachine, "HKLM", Run32)
                 })
        {
            using var key = hive.OpenSubKey(path);
            if (key is null) continue;
            foreach (var value in key.GetValueNames())
                all.Add(new()
                {
                    Place = $@"{name}\{path}", Name = value,
                    Command = key.GetValue(value, "", RegistryValueOptions.DoNotExpandEnvironmentNames)?.ToString() ?? "",
                    ExpandString = key.GetValueKind(value) == RegistryValueKind.ExpandString
                });
        }
        foreach (var folder in new[] { Environment.SpecialFolder.Startup, Environment.SpecialFolder.CommonStartup })
        {
            string dir = Environment.GetFolderPath(folder);
            if (!Directory.Exists(dir)) continue;
            foreach (var file in Directory.EnumerateFiles(dir).Where(f => !f.EndsWith("desktop.ini", StringComparison.OrdinalIgnoreCase)))
                all.Add(new() { Place = dir, Name = Path.GetFileName(file), Command = file });
        }
        return all;
    }

    /// <summary>The first call remembers what is already there; later calls return only what is new.</summary>
    public List<StartupEntry> FindNew()
    {
        var now = List();
        var known = settings.KnownStartup;
        var fresh = known is null ? [] : now.Where(e => !known.Contains(e.Key)).ToList();
        if (known is null || fresh.Count > 0 || known.Count != now.Count)
        {
            settings.KnownStartup = [.. now.Select(e => e.Key)];
            settings.Save();
        }
        return fresh;
    }

    public static List<string> Signs(StartupEntry e)
    {
        string path = e.ProgramPath;
        if (!File.Exists(path)) return ["The program it starts can't be found"];
        if (!path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return []; // shortcuts and scripts carry no signature
        return new ProgramIdentity(0, Path.GetFileName(path), path, 0, Signatures.Check(path), "").WarningSigns();
    }

    public void Disable(StartupEntry e)
    {
        if (e.Place.StartsWith("HK"))
        {
            using var key = Open(e.Place);
            key.DeleteValue(e.Name);
        }
        else
        {
            string store = Path.Combine(dataFolder, "DisabledStartup");
            Directory.CreateDirectory(store);
            e.MovedTo = Path.Combine(store, Guid.NewGuid().ToString("N") + ".off");
            File.Move(e.Command, e.MovedTo);
        }
        settings.DisabledStartup.Add(e);
        settings.Save();
    }

    public void Restore(StartupEntry e)
    {
        if (e.Place.StartsWith("HK"))
        {
            using var key = Open(e.Place);
            if (key.GetValue(e.Name) != null) throw new InvalidOperationException("Another startup entry now uses that name.");
            key.SetValue(e.Name, e.Command, e.ExpandString ? RegistryValueKind.ExpandString : RegistryValueKind.String);
        }
        else if (e.MovedTo != null) File.Move(e.MovedTo, e.Command);
        settings.DisabledStartup.Remove(e);
        settings.KnownStartup?.Add(e.Key);
        settings.Save();
    }

    static RegistryKey Open(string place)
    {
        var hive = place.StartsWith("HKCU") ? Registry.CurrentUser : Registry.LocalMachine;
        return hive.OpenSubKey(place[5..], true) ?? throw new InvalidOperationException("That startup location no longer exists.");
    }
}
