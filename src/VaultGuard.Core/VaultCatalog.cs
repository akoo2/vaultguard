namespace VaultGuard;

/// <summary>The apps VaultGuard knows, where they keep their secrets and who may open them.</summary>
public static class VaultCatalog
{
    const int MaxFilesPerVault = 400;

    // Browser extension IDs whose storage holds a wallet or password manager.
    static readonly string[] SecretExtensions =
    [
        "nkbihfbeogaeaoehlefnkodbefgpgknn", // MetaMask
        "ejbalbakoplchlghecdalmeeeajnimhm", // MetaMask (Edge)
        "bfnaelmomeimhlpmgjnjophhpkkoljpa", // Phantom
        "hnfanknocfeofbddgcijnmhnfnkdnaad", // Coinbase Wallet
        "egjidjbpglichdcondbcbdnbeeppgdph", // Trust Wallet
        "acmacodkjbdgmoleebolmdjonilkdbch", // Rabby
        "mcohilncbfahbmgdjkbpemcciiolgcge", // OKX Wallet
        "dmkamcknogkgcdfhhbddcghachkejeap", // Keplr
        "ibnejdfjmmkpcnlpebklmnkoeoihofec", // TronLink
        "fnjhmkhhmkbjkkabndcnnogagogbneec", // Ronin
        "nngceckbapebfimnlniiiahkandclblb", // Bitwarden
    ];

    public static List<Vault> Build(UserFolders f, Settings settings)
    {
        string L(params string[] p) => Path.Combine([f.Local, .. p]);
        string R(params string[] p) => Path.Combine([f.Roaming, .. p]);
        string P(params string[] p) => Path.Combine([f.Profile, .. p]);
        string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        string[] Inst(params string[] parts) => [Path.Combine([pf, .. parts]), Path.Combine([pf86, .. parts]), Path.Combine([f.Local, .. parts])];

        Vault Chromium(string id, string name, string dir, string exe, string[] publishers, string[] install, bool flat = false) => new()
        {
            Id = id, Name = name, Category = "Browser",
            Owners = [new(exe, publishers, install), new("elevation_service.exe", publishers, install)],
            FindFiles = () => ChromiumFiles(dir, flat)
        };
        Vault App(string id, string name, string category, string exe, string[] publishers, string[] install, Func<IEnumerable<string>> files) => new()
        {
            Id = id, Name = name, Category = category, Owners = [new(exe, publishers, install)], FindFiles = files
        };

        var list = new List<Vault>
        {
            Chromium("chrome", "Google Chrome", L("Google", "Chrome", "User Data"), "chrome.exe", ["Google LLC", "Google Inc"], Inst("Google", "Chrome")),
            Chromium("edge", "Microsoft Edge", L("Microsoft", "Edge", "User Data"), "msedge.exe", ["Microsoft Corporation"], Inst("Microsoft", "Edge")),
            Chromium("brave", "Brave", L("BraveSoftware", "Brave-Browser", "User Data"), "brave.exe", ["Brave Software, Inc."], Inst("BraveSoftware", "Brave-Browser")),
            Chromium("vivaldi", "Vivaldi", L("Vivaldi", "User Data"), "vivaldi.exe", ["Vivaldi Technologies AS"], Inst("Vivaldi")),
            Chromium("opera", "Opera", R("Opera Software", "Opera Stable"), "opera.exe", ["Opera Norway AS", "Opera Software AS"], [.. Inst("Opera"), L("Programs", "Opera")], flat: true),
            Chromium("operagx", "Opera GX", R("Opera Software", "Opera GX Stable"), "opera.exe", ["Opera Norway AS", "Opera Software AS"], [L("Programs", "Opera GX")], flat: true),
            App("firefox", "Firefox", "Browser", "firefox.exe", ["Mozilla Corporation"], Inst("Mozilla Firefox"), () =>
                Folders(R("Mozilla", "Firefox", "Profiles")).SelectMany(p => Existing(
                    Path.Combine(p, "key4.db"), Path.Combine(p, "logins.json"), Path.Combine(p, "cookies.sqlite")))),

            App("exodus", "Exodus", "Wallet", "Exodus.exe", ["Exodus Movement Inc", "Exodus Movement, Inc."], [L("exodus")], () => Tree(R("Exodus", "exodus.wallet"))),
            App("electrum", "Electrum", "Wallet", "electrum*.exe", ["Electrum Technologies GmbH"], Inst("Electrum"), () => Tree(R("Electrum", "wallets"))),
            App("atomic", "Atomic Wallet", "Wallet", "Atomic Wallet.exe", [], [L("Programs", "atomic")], () => Tree(R("atomic", "Local Storage", "leveldb"))),
            App("guarda", "Guarda", "Wallet", "Guarda.exe", [], [L("Programs", "Guarda")], () => Tree(R("Guarda", "Local Storage", "leveldb"))),
            App("ledger", "Ledger Wallet", "Wallet", "Ledger*.exe", ["Ledger SAS", "LEDGER SAS"], Inst("Ledger Live"), () => Existing(R("Ledger Live", "app.json"))),
            new()
            {
                Id = "bitcoin", Name = "Bitcoin Core", Category = "Wallet",
                Owners = [new("bitcoin-qt.exe", [], Inst("Bitcoin")), new("bitcoind.exe", [], Inst("Bitcoin"))],
                FindFiles = () => Existing(R("Bitcoin", "wallet.dat"), L("Bitcoin", "wallet.dat")).Concat(Tree(R("Bitcoin", "wallets"))).Concat(Tree(L("Bitcoin", "wallets")))
            },
            App("ethereum", "Ethereum keystore", "Wallet", "geth.exe", [], Inst("Geth"), () => Tree(R("Ethereum", "keystore"))),

            App("bitwarden", "Bitwarden", "Password manager", "Bitwarden.exe", ["Bitwarden Inc.", "8bit Solutions LLC"], [.. Inst("Bitwarden"), L("Programs", "Bitwarden")], () => Existing(R("Bitwarden", "data.json"))),
            App("1password", "1Password", "Password manager", "1Password.exe", ["Agilebits", "AgileBits Inc."], [L("1Password"), .. Inst("1Password")], () => Tree(L("1Password", "data"))),

            App("discord", "Discord", "Messenger", "Discord.exe", ["Discord Inc."], [L("Discord")], () => Existing(R("discord", "Local State")).Concat(Tree(R("discord", "Local Storage", "leveldb")))),
            App("telegram", "Telegram", "Messenger", "Telegram.exe", ["Telegram FZ-LLC"], [R("Telegram Desktop")], () => TelegramFiles(R("Telegram Desktop", "tdata"))),
            App("signal", "Signal", "Messenger", "Signal.exe", ["Signal Messenger, LLC"], [L("Programs", "signal-desktop")], () => Existing(R("Signal", "config.json"), R("Signal", "Local State"), R("Signal", "sql", "db.sqlite"))),
            App("steam", "Steam", "Games", "steam*.exe", ["Valve Corp.", "Valve"], [Path.Combine(pf86, "Steam")], () => Existing(L("Steam", "local.vdf"))),

            new()
            {
                Id = "ssh", Name = "SSH keys", Category = "Developer keys", SharedByTools = true,
                FindFiles = () => Folder(P(".ssh")).Where(x => !x.EndsWith(".pub", StringComparison.OrdinalIgnoreCase)
                    && !Path.GetFileName(x).StartsWith("known_hosts", StringComparison.OrdinalIgnoreCase)
                    && !Path.GetFileName(x).Equals("config", StringComparison.OrdinalIgnoreCase))
            },
            new()
            {
                Id = "cloud", Name = "Cloud logins", Category = "Developer keys", SharedByTools = true,
                FindFiles = () => Existing(P(".aws", "credentials"), P(".azure", "msal_token_cache.bin"), P(".kube", "config"), P(".docker", "config.json"))
            },
            new()
            {
                Id = "decoy", Name = "Decoy files", Category = "Trap", IsDecoy = true,
                FindFiles = () => settings.DecoysOn ? Existing(Decoys.Files(f)) : []
            }
        };

        foreach (var c in settings.CustomVaults)
        {
            string path = c.PathToGuard;
            list.Add(new Vault
            {
                Id = "custom:" + path.ToLowerInvariant(), Name = c.Name, Category = "Added by you",
                Owners = [.. c.AllowedPrograms.Select(a => new Owner(Path.GetFileName(a), [], [Path.GetDirectoryName(a) ?? ""]))],
                FindFiles = () => File.Exists(path) ? [path] : Tree(path)
            });
        }
        return list;
    }

    public static string[] BrowserExes { get; } = ["chrome.exe", "msedge.exe", "brave.exe", "vivaldi.exe", "opera.exe"];

    static IEnumerable<string> ChromiumFiles(string dir, bool flat)
    {
        foreach (var x in Existing(Path.Combine(dir, "Local State"))) yield return x;
        var profiles = Folders(dir).Where(d => Path.GetFileName(d) is var n && (n == "Default" || n.StartsWith("Profile ") || n == "Guest Profile"));
        if (flat) profiles = profiles.Append(dir);
        foreach (var p in profiles)
        {
            foreach (var x in Existing(Path.Combine(p, "Login Data"), Path.Combine(p, "Login Data For Account"),
                         Path.Combine(p, "Web Data"), Path.Combine(p, "Network", "Cookies"), Path.Combine(p, "Cookies")))
                yield return x;
            foreach (var id in SecretExtensions)
                foreach (var x in Folder(Path.Combine(p, "Local Extension Settings", id))) yield return x;
        }
    }

    static IEnumerable<string> TelegramFiles(string tdata) =>
        Folder(tdata).Where(x => Path.GetFileName(x).StartsWith("key_data")).Concat(
            Folders(tdata).Where(d => Path.GetFileName(d) is { Length: 16 }).SelectMany(d => Folder(d).Where(x => Path.GetFileName(x).StartsWith("map"))));

    static IEnumerable<string> Existing(params string[] files) => files.Where(File.Exists);
    static IEnumerable<string> Folders(string dir) => Safe(dir, d => Directory.EnumerateDirectories(d));
    static IEnumerable<string> Folder(string dir) => Safe(dir, d => Directory.EnumerateFiles(d)).Where(NotLockFile);
    static IEnumerable<string> Tree(string dir) => Safe(dir, d => Directory.EnumerateFiles(d, "*",
        new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 4, IgnoreInaccessible = true })).Where(NotLockFile);

    // LevelDB's LOCK and LOG files hold no secrets and are opened constantly.
    static bool NotLockFile(string f) => Path.GetFileName(f) is not ("LOCK" or "LOG" or "LOG.old");

    static List<string> Safe(string dir, Func<string, IEnumerable<string>> list)
    {
        try { return Directory.Exists(dir) ? [.. list(dir).Take(MaxFilesPerVault)] : []; }
        catch (IOException) { return []; }
        catch (UnauthorizedAccessException) { return []; }
    }
}

/// <summary>Bait files no real program needs. Opening one is a strong warning sign.</summary>
public static class Decoys
{
    const string Text = "This is a decoy file made by VaultGuard. It contains nothing real.\r\n";

    public static string[] Files(UserFolders f) =>
    [
        Path.Combine(f.Profile, "Documents", "Wallet backup", "seed phrase.txt"),
        Path.Combine(f.Profile, "Documents", "Wallet backup", "passwords.txt")
    ];

    public static void Create(UserFolders f)
    {
        foreach (var file in Files(f))
        {
            Directory.CreateDirectory(Path.GetDirectoryName(file)!);
            if (!File.Exists(file)) File.WriteAllText(file, Text);
        }
    }

    /// <summary>Deletes only files that still hold the decoy text.</summary>
    public static void Remove(UserFolders f)
    {
        foreach (var file in Files(f))
            if (File.Exists(file) && File.ReadAllText(file) == Text) File.Delete(file);
        string dir = Path.GetDirectoryName(Files(f)[0])!;
        if (Directory.Exists(dir) && !Directory.EnumerateFileSystemEntries(dir).Any()) Directory.Delete(dir);
    }
}
