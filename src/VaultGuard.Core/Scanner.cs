using System.Security.Cryptography;
using System.Text.Json;

namespace VaultGuard;

public enum Verdict { NothingFound, LookCloser, Malware, NotScanned }

public sealed record ScanResult(string File, Verdict Verdict, List<string> Notes)
{
    public string VerdictText => Verdict switch
    {
        Verdict.Malware => "Malware found",
        Verdict.LookCloser => "Look closer",
        Verdict.NotScanned => "Not scanned",
        _ => "Nothing found"
    };
    public string NotesText => string.Join("; ", Notes);
}

/// <summary>Asks the antivirus already installed on the computer, then adds plain warning signs.</summary>
public sealed unsafe class Scanner : IDisposable
{
    const long MaxSize = 100_000_000;
    readonly IntPtr _context;

    public Scanner() { if (Native.AmsiInitialize("VaultGuard", out _context) != 0) _context = 0; }

    /// <returns>true for malware, false for nothing found, null when no antivirus answered.</returns>
    public bool? AskAntivirus(byte[] content, string name)
    {
        if (_context == 0 || content.Length == 0) return null;
        fixed (byte* b = content)
            return Native.AmsiScanBuffer(_context, b, (uint)content.Length, name, 0, out int result) == 0 ? result >= 32768 : null;
    }

    public ScanResult Scan(string file)
    {
        try
        {
            var info = new FileInfo(file);
            var notes = new List<string>();
            if (info.Length > MaxSize) return new(file, Verdict.NotScanned, ["Too large to scan here (over 100 MB)"]);
            bool? malware = AskAntivirus(File.ReadAllBytes(file), info.Name);
            if (malware == true) return new(file, Verdict.Malware, ["Your antivirus recognised it as malware"]);
            bool unanswered = malware is null && info.Length > 0;
            if (unanswered) notes.Add("No antivirus answered, so only basic checks were done");

            int score = 0;
            if (Programs.DoubleExtension(file)) { notes.Add("Disguised name: a program pretending to be a document"); score += 2; }
            bool internet = Programs.CameFromInternet(file);
            if (internet) notes.Add("Downloaded from the internet");
            if (info.Extension.ToLowerInvariant() is ".exe" or ".dll" or ".scr" or ".msi" or ".com")
            {
                var s = Signatures.Check(file);
                notes.Add(s.Good ? "Signed by " + s.Text : s.Text);
                if (s.State == SignatureState.Invalid) score += 2;
                if (s.State == SignatureState.None && internet) score += 1;
            }
            return new(file, score > 0 ? Verdict.LookCloser : unanswered ? Verdict.NotScanned : Verdict.NothingFound, notes);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return new(file, Verdict.NotScanned, [e.Message]); }
    }

    public void Dispose() { if (_context != 0) Native.AmsiUninitialize(_context); }
}

public sealed record QuarantinedFile(string Id, string OriginalPath, string Sha256, DateTime When, string Why);

/// <summary>Stores files scrambled so they can't run, and can put them back exactly as they were.</summary>
public sealed class Quarantine(string dataFolder)
{
    readonly string _dir = Path.Combine(dataFolder, "Quarantine");

    string Stored(string id) => Path.Combine(_dir, id + ".bin");
    string Details(string id) => Path.Combine(_dir, id + ".json");

    static byte[] Scramble(byte[] b)
    {
        var r = new byte[b.Length];
        for (int i = 0; i < b.Length; i++) r[i] = (byte)(b[i] ^ 0xA5);
        return r;
    }

    static string Hash(byte[] b) => Convert.ToHexString(SHA256.HashData(b));

    public QuarantinedFile Add(string file, string why)
    {
        file = Path.GetFullPath(file);
        string[] system =
        [
            Environment.GetFolderPath(Environment.SpecialFolder.Windows), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)
        ];
        if (system.Any(d => ProgramIdentity.Under(file, d)))
            throw new InvalidOperationException("Files in Windows and Program Files can't be quarantined, because that could break the computer.");

        Directory.CreateDirectory(_dir);
        byte[] content = File.ReadAllBytes(file);
        var item = new QuarantinedFile(Guid.NewGuid().ToString("N"), file, Hash(content), DateTime.Now, why);
        File.WriteAllBytes(Stored(item.Id), Scramble(content));
        File.WriteAllText(Details(item.Id), JsonSerializer.Serialize(item));
        try
        {
            if (Hash(Scramble(File.ReadAllBytes(Stored(item.Id)))) != item.Sha256) throw new IOException("The safe copy didn't match, so the original was left alone.");
            File.Delete(file);
        }
        catch { Delete(item); throw; }
        return item;
    }

    public List<QuarantinedFile> List() => !Directory.Exists(_dir) ? [] :
        [.. Directory.EnumerateFiles(_dir, "*.json").Select(f => JsonSerializer.Deserialize<QuarantinedFile>(File.ReadAllText(f))!).OrderByDescending(x => x.When)];

    public void Restore(QuarantinedFile item)
    {
        if (File.Exists(item.OriginalPath)) throw new IOException("A file with that name is already there.");
        byte[] content = Scramble(File.ReadAllBytes(Stored(item.Id)));
        if (Hash(content) != item.Sha256) throw new IOException("The stored copy is damaged.");
        Directory.CreateDirectory(Path.GetDirectoryName(item.OriginalPath)!);
        File.WriteAllBytes(item.OriginalPath, content);
        Delete(item);
    }

    public void Delete(QuarantinedFile item)
    {
        File.Delete(Stored(item.Id));
        File.Delete(Details(item.Id));
    }
}
