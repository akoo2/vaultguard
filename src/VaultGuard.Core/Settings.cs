using System.Text.Json;
using System.Text.Json.Serialization;

namespace VaultGuard;

/// <summary>Where the user's folders are. Tests point this at a made-up profile.</summary>
public sealed record UserFolders(string Local, string Roaming, string Profile, string Data)
{
    public static UserFolders Real()
    {
        string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return new(local, Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), Path.Combine(local, "VaultGuard"));
    }

    public static UserFolders At(string home) =>
        new(Path.Combine(home, "AppData", "Local"), Path.Combine(home, "AppData", "Roaming"), home,
            Path.Combine(home, "VaultGuardData"));
}

public sealed class Settings
{
    static readonly JsonSerializerOptions Json = new() { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
    readonly Lock _saveLock = new();
    string _file = "";

    public Dictionary<string, VaultMode> Modes { get; set; } = [];
    public List<TrustRule> Trust { get; set; } = [];
    public List<CustomVault> CustomVaults { get; set; } = [];
    public bool FreezeOnTheftPattern { get; set; } = true;
    public bool DecoysOn { get; set; }
    public bool ClipboardGuard { get; set; } = true;
    public bool BrowserGuard { get; set; } = true;
    public bool StartupMonitor { get; set; } = true;
    public List<string>? KnownStartup { get; set; }
    public List<StartupEntry> DisabledStartup { get; set; } = [];

    /// <summary>Everything starts in watch-only mode; blocking is the user's choice.</summary>
    public VaultMode ModeOf(string vaultId) => Modes.TryGetValue(vaultId, out var m) ? m : VaultMode.Watch;

    public static Settings Load(UserFolders folders)
    {
        Directory.CreateDirectory(folders.Data);
        string file = Path.Combine(folders.Data, "settings.json");
        Settings s = new();
        if (File.Exists(file))
        {
            try { s = JsonSerializer.Deserialize<Settings>(File.ReadAllText(file), Json) ?? new(); }
            catch (JsonException) { File.Copy(file, file + ".damaged", true); }
        }
        s._file = file;
        return s;
    }

    public void Save()
    {
        lock (_saveLock)
        {
            string tmp = _file + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(this, Json));
            File.Move(tmp, _file, true);
        }
    }
}

/// <summary>One JSON line per event, kept on this computer only.</summary>
public sealed class ActivityLog(string folder)
{
    static readonly JsonSerializerOptions Json = new() { Converters = { new JsonStringEnumConverter() } };
    readonly Lock _lock = new();
    string FilePath => Path.Combine(folder, "activity.jsonl");

    public void Add(ActivityEvent e)
    {
        lock (_lock)
        {
            Directory.CreateDirectory(folder);
            var info = new FileInfo(FilePath);
            if (info.Exists && info.Length > 5_000_000) File.Move(FilePath, FilePath + ".old", true);
            File.AppendAllText(FilePath, JsonSerializer.Serialize(e, Json) + Environment.NewLine);
        }
    }

    public List<ActivityEvent> Recent(int count)
    {
        lock (_lock)
        {
            if (!File.Exists(FilePath)) return [];
            var list = new List<ActivityEvent>();
            foreach (var line in File.ReadLines(FilePath).TakeLast(count))
                try { if (JsonSerializer.Deserialize<ActivityEvent>(line, Json) is { } e) list.Add(e); } catch (JsonException) { }
            return list;
        }
    }
}
