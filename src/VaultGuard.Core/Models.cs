namespace VaultGuard;

public enum VaultMode { Off, Watch, Block }
public enum Outcome { AllowedOwner, AllowedTrusted, WatchedOnly, Refused, Frozen, AllowedUnknown, GotIn }
public enum Severity { Info, Warning, Critical }

/// <summary>A program that is allowed to open a vault.</summary>
public sealed record Owner(string Exe, string[] Publishers, string[] InstallDirs);

public sealed class Vault
{
    public required string Id { get; init; }
    public required string Name { get; init; }
    public required string Category { get; init; }
    public Owner[] Owners { get; init; } = [];
    public bool IsDecoy { get; init; }
    /// <summary>Many tools legitimately read these (ssh, git, cloud CLIs), so blocking needs extra care.</summary>
    public bool SharedByTools { get; init; }
    public required Func<IEnumerable<string>> FindFiles { get; init; }
}

public sealed record ActivityEvent
{
    public DateTime Time { get; init; } = DateTime.Now;
    public string VaultId { get; init; } = "";
    public string VaultName { get; init; } = "";
    public string File { get; init; } = "";
    public int Pid { get; init; }
    public long Created { get; init; }
    public string Program { get; init; } = "Unknown program";
    public string ProgramPath { get; init; } = "";
    public string Signer { get; init; } = "";
    public string StartedBy { get; init; } = "";
    public Outcome Outcome { get; init; }
    public Severity Severity { get; init; }
    public string[] Reasons { get; init; } = [];
    public double Milliseconds { get; init; }
    public string ReasonText => string.Join("; ", Reasons);
    public string FileName => Path.GetFileName(File);
    public string When => Text.When(Time);
    public string PublisherText => ProgramPath.Length == 0 ? "" : Signer;
    public string Details => string.Join("\n", new[]
    {
        ReasonText, File.Length > 0 ? "File: " + File : "", ProgramPath.Length > 0 ? "Program: " + ProgramPath : "", StartedBy.Length > 0 ? "Started by: " + StartedBy : ""
    }.Where(x => x.Length > 0));
    public string OutcomeText => Outcome switch
    {
        Outcome.AllowedOwner => "Allowed (its own app)",
        Outcome.AllowedTrusted => "Allowed (you trust it)",
        Outcome.WatchedOnly => "Seen, not stopped (watch only)",
        Outcome.Refused => "Refused",
        Outcome.Frozen => "Frozen",
        Outcome.GotIn => "Got in before it could be stopped",
        _ => "Allowed (couldn't identify it)"
    };
}

public sealed class TrustRule
{
    public string ProgramPath { get; set; } = "";
    public string Sha256 { get; set; } = "";
    public string VaultId { get; set; } = "";
    public DateTime? ExpiresUtc { get; set; }
}

public sealed class CustomVault
{
    public string Name { get; set; } = "";
    public string PathToGuard { get; set; } = "";
    public List<string> AllowedPrograms { get; set; } = [];
}
