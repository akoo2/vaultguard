using System.Text.Json;
using System.Text.Json.Serialization;

namespace VaultGuard;

/// <summary>Where the user's folders are. Tests point this at a made-up profile.</summary>
public sealed record UserFolders(string Local, string Roaming, string Profile, string Data)
{
    /// <summary>Where people keep their own files, plus the folder that starts programs with Windows.</summary>
    public string[] Personal { get; init; } =
        [.. ((string[])["Desktop", "Documents", "Downloads", "Pictures", "Music", "Videos"]).Select(f => Path.Combine(Profile, f)),
         Path.Combine(Roaming, "Microsoft", "Windows", "Start Menu", "Programs", "Startup")];

    public static UserFolders Real()
    {
        string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return new(local, Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), Path.Combine(local, "VaultGuard"))
        {
            // Asked from Windows, because OneDrive may have moved them.
            Personal = [.. new[] { Environment.SpecialFolder.DesktopDirectory, Environment.SpecialFolder.MyDocuments, Environment.SpecialFolder.MyPictures,
                    Environment.SpecialFolder.MyMusic, Environment.SpecialFolder.MyVideos, Environment.SpecialFolder.Startup }
                .Select(Environment.GetFolderPath).Append(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads")).Where(f => f.Length > 0)]
        };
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
    public bool WatchWrites { get; set; } = true;
    public bool WatchAppData { get; set; }
    public List<string> WriteFolders { get; set; } = [];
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

public sealed class ActivityLog(string folder) : JsonLog<ActivityEvent>(folder, "activity.jsonl");

/// <summary>One JSON line per entry, kept on this computer only.</summary>
public class JsonLog<T>(string folder, string fileName) where T : class
{
    static readonly JsonSerializerOptions Json = new() { Converters = { new JsonStringEnumConverter() } };
    readonly Lock _lock = new();
    string FilePath => Path.Combine(folder, fileName);

    public void Add(T e) => Add([e]);

    /// <summary>Saves many at once, because opening the file for each one is slow.</summary>
    public void Add(IEnumerable<T> entries)
    {
        lock (_lock)
        {
            Directory.CreateDirectory(folder);
            var info = new FileInfo(FilePath);
            if (info.Exists && info.Length > 5_000_000) File.Move(FilePath, FilePath + ".old", true);
            File.AppendAllLines(FilePath, entries.Select(e => JsonSerializer.Serialize(e, Json)));
        }
    }

    public List<T> Recent(int count)
    {
        lock (_lock)
        {
            if (!File.Exists(FilePath)) return [];
            var list = new List<T>();
            foreach (var line in File.ReadLines(FilePath).TakeLast(count))
                try { if (JsonSerializer.Deserialize<T>(line, Json) is { } e) list.Add(e); } catch (JsonException) { }
            return list;
        }
    }

    public void Clear()
    {
        lock (_lock) { File.Delete(FilePath); File.Delete(FilePath + ".old"); }
    }
}
