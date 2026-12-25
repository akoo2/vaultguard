using System.Collections.Concurrent;
using System.IO.Enumeration;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace VaultGuard;

public enum SignatureState { Valid, WindowsCatalog, None, Invalid }
public sealed record Signature(SignatureState State, string Publisher)
{
    public bool Good => State is SignatureState.Valid or SignatureState.WindowsCatalog;
    public string Text => State switch
    {
        SignatureState.Valid => Publisher,
        SignatureState.WindowsCatalog => "Microsoft Windows",
        SignatureState.Invalid => "Signature is not valid",
        _ => "Not signed"
    };
}

public sealed record ProgramIdentity(int Pid, string Name, string FilePath, long Created, Signature Signature, string StartedBy)
{
    // Programs that run other people's code. Trusting one would trust every script on the computer.
    static readonly HashSet<string> Hosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe",
        "python.exe", "pythonw.exe", "py.exe", "node.exe", "java.exe", "javaw.exe", "dotnet.exe", "bash.exe", "wsl.exe", "msbuild.exe",
        "regasm.exe", "regsvcs.exe", "installutil.exe", "autoit3.exe", "ruby.exe", "perl.exe", "php.exe", "deno.exe", "bun.exe"
    };

    static readonly string Windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
    static readonly string[] ProgramDirs = [Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)];

    public bool RunsScripts => Hosts.Contains(Name);
    public bool InWindows => Under(FilePath, Windows) && !Under(FilePath, Path.Combine(Windows, "Temp"));
    /// <summary>Only an administrator can put files here, so the location itself carries some trust.</summary>
    public bool InProtectedFolder => InWindows || ProgramDirs.Any(d => Under(FilePath, d));

    public static bool Under(string path, string dir) =>
        dir.Length > 0 && path.StartsWith(dir.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);

    public static ProgramIdentity Of(int pid, Dictionary<int, RunningProcess> processes)
    {
        processes.TryGetValue(pid, out var p);
        string path = Programs.PathOf(pid);
        string name = p?.Name ?? (path.Length > 0 ? Path.GetFileName(path) : $"process {pid}");
        return new(pid, name, path, p?.Created ?? 0, path.Length > 0 ? Signatures.Check(path) : new(SignatureState.None, ""), Chain(p, processes));
    }

    static string Chain(RunningProcess? p, Dictionary<int, RunningProcess> all)
    {
        var names = new List<string>();
        // A parent must be older than its child; otherwise its number was reused by another program.
        while (p != null && names.Count < 4 && all.TryGetValue(p.ParentPid, out var parent) && parent.Pid > 4 && parent.Created <= p.Created)
        {
            names.Add(parent.Name);
            p = parent;
        }
        return string.Join(" ← ", names);
    }

    /// <summary>Is this really the vault's own app, not something using its name?</summary>
    public bool Owns(Vault vault, out string? note)
    {
        note = null;
        foreach (var o in vault.Owners)
        {
            if (!FileSystemName.MatchesSimpleExpression(o.Exe, Name) || !FileSystemName.MatchesSimpleExpression(o.Exe, Path.GetFileName(FilePath))) continue;
            bool rightPublisher = Signature.State == SignatureState.Valid && o.Publishers.Contains(Signature.Publisher, StringComparer.OrdinalIgnoreCase);
            if (rightPublisher) return true;
            bool rightPlace = o.InstallDirs.Any(d => Under(FilePath, d));
            if (!rightPlace) continue;
            // Refusing a real browser its own key file could make saved passwords unreadable, so an app in its proper,
            // admin-only folder is accepted. In a folder any program can write to, a valid signature is required too.
            if (InProtectedFolder) return true;
            if (Signature.State == SignatureState.Valid)
            {
                note = $"In the right folder, but signed by \"{Signature.Publisher}\"";
                return true;
            }
            if (vault.Id.StartsWith("custom:")) return true; // the user picked this exact folder and program
        }
        return false;
    }

    public List<string> WarningSigns()
    {
        var signs = new List<string>();
        if (FilePath.Length == 0) return signs;
        if (Signature.State == SignatureState.None) signs.Add("Not signed by any publisher");
        if (Signature.State == SignatureState.Invalid) signs.Add("Its signature is not valid");
        if (Under(FilePath, Path.GetTempPath())) signs.Add("Runs from a temporary folder");
        if (FilePath.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase)) signs.Add("Runs from Downloads");
        if (Programs.CameFromInternet(FilePath)) signs.Add("Downloaded from the internet");
        if (Programs.DoubleExtension(FilePath)) signs.Add("Has a disguised file name");
        if (RunsScripts) signs.Add("Runs scripts written by others");
        return signs;
    }
}

public static unsafe class Programs
{
    public static string PathOf(int pid)
    {
        IntPtr h = Native.OpenProcess(Native.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == 0) return "";
        try
        {
            char* buffer = stackalloc char[2048];
            int size = 2048;
            return Native.QueryFullProcessImageNameW(h, 0, buffer, ref size) ? new string(buffer, 0, size) : "";
        }
        finally { Native.CloseHandle(h); }
    }

    public static string CommandLineOf(int pid)
    {
        IntPtr h = Native.OpenProcess(Native.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == 0) return "";
        try
        {
            Native.NtQueryInformationProcess(h, 60, null, 0, out int needed);
            if (needed is <= 16 or > 1 << 20) return "";
            var bytes = new byte[needed];
            fixed (byte* b = bytes)
            {
                if (Native.NtQueryInformationProcess(h, 60, b, needed, out _) != 0) return "";
                return new string(*(char**)(b + 8), 0, *(ushort*)b / 2);
            }
        }
        finally { Native.CloseHandle(h); }
    }

    /// <summary>The start time guards against acting on a different program that got the same number.</summary>
    static bool With(int pid, long created, uint access, Func<IntPtr, bool> act)
    {
        IntPtr h = Native.OpenProcess(access | Native.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == 0) return false;
        try { return Native.GetProcessTimes(h, out long c, out _, out _, out _) && c == created && act(h); }
        finally { Native.CloseHandle(h); }
    }

    public static bool Freeze(int pid, long created) => With(pid, created, Native.PROCESS_SUSPEND_RESUME, h => Native.NtSuspendProcess(h) == 0);
    public static bool Unfreeze(int pid, long created) => With(pid, created, Native.PROCESS_SUSPEND_RESUME, h => Native.NtResumeProcess(h) == 0);
    public static bool End(int pid, long created) => With(pid, created, Native.PROCESS_TERMINATE, h => Native.TerminateProcess(h, 1));

    /// <summary>The numbers of everything a program has open. Compared before and after, it shows what is new.</summary>
    public static HashSet<long> Handles(int pid, long created)
    {
        var all = new HashSet<long>();
        With(pid, created, Native.PROCESS_QUERY_INFORMATION, h => { ReadHandles(h, all); return true; });
        return all;
    }

    static void ReadHandles(IntPtr process, HashSet<long> into)
    {
        for (int size = 64 << 10; size <= 16 << 20; size *= 2)
        {
            var bytes = new byte[size];
            fixed (byte* b = bytes)
            {
                int status = Native.NtQueryInformationProcess(process, 51, b, size, out _);
                if (status == unchecked((int)0xC0000004)) continue; // too small
                if (status != 0) return;
                long count = *(long*)b;
                for (long i = 0; i < count; i++) into.Add(*(long*)(b + 16 + i * 40));
                return;
            }
        }
    }

    /// <summary>
    /// Closes a paused program's newly opened copy of a vault file, before the program can read from it. Only handles that
    /// were not there before are touched, and only if they are that exact file.
    /// </summary>
    public static bool TakeBack(int pid, long created, HashSet<long> before, FileId file) =>
        With(pid, created, Native.PROCESS_QUERY_INFORMATION | Native.PROCESS_DUP_HANDLE, process =>
        {
            const uint CloseSource = 1, SameAccess = 2;
            var now = new HashSet<long>();
            ReadHandles(process, now);
            bool taken = false;
            foreach (long handle in now.Where(x => !before.Contains(x)))
            {
                if (!Native.DuplicateHandle(process, (IntPtr)handle, -1, out IntPtr copy, 0, false, SameAccess)) continue;
                using var mine = new Microsoft.Win32.SafeHandles.SafeFileHandle(copy, true);
                if (FileId.Of(mine) != file) continue;
                taken |= Native.DuplicateHandle(process, (IntPtr)handle, 0, out _, 0, false, CloseSource);
            }
            return taken;
        });

    public static bool CameFromInternet(string path)
    {
        try { return File.ReadAllText(path + ":Zone.Identifier").Contains("ZoneId=3"); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or NotSupportedException) { return false; }
    }

    static readonly string[] Documents = [".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt", ".mp4", ".mp3", ".zip"];
    static readonly string[] Runnable = [".exe", ".scr", ".com", ".bat", ".cmd", ".js", ".vbs", ".lnk", ".hta", ".ps1", ".msi"];
    public static bool DoubleExtension(string path) =>
        Runnable.Contains(Path.GetExtension(path).ToLowerInvariant()) &&
        Documents.Contains(Path.GetExtension(Path.GetFileNameWithoutExtension(path)).Trim().ToLowerInvariant());

    public static string Sha256(string path)
    {
        using var s = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        return Convert.ToHexString(SHA256.HashData(s));
    }
}

public static unsafe class Signatures
{
    static readonly ConcurrentDictionary<(string, long, long), Signature> Cache = new();

    public static Signature Check(string path)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists) return new(SignatureState.None, "");
            return Cache.GetOrAdd((path.ToLowerInvariant(), info.Length, info.LastWriteTimeUtc.Ticks), _ => Verify(path));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return new(SignatureState.None, ""); }
    }

    static Signature Verify(string path)
    {
        int result;
        fixed (char* p = path)
        {
            var file = new Native.WINTRUST_FILE_INFO { Size = sizeof(Native.WINTRUST_FILE_INFO), Path = p };
            var data = new Native.WINTRUST_DATA
            {
                Size = sizeof(Native.WINTRUST_DATA), UiChoice = 2 /* no UI */, RevocationChecks = 0, UnionChoice = 1 /* file */,
                File = &file, StateAction = 1 /* verify */, ProviderFlags = 0x1000 /* never go online */
            };
            var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
            result = Native.WinVerifyTrust(-1, &action, &data);
            data.StateAction = 2; // close
            Native.WinVerifyTrust(-1, &action, &data);
        }
        if (result == 0) return new(SignatureState.Valid, Publisher(path));
        if (InWindowsCatalog(path)) return new(SignatureState.WindowsCatalog, "Microsoft Windows");
        return new(result == unchecked((int)0x800B0100) ? SignatureState.None : SignatureState.Invalid, "");
    }

    static string Publisher(string path)
    {
        try
        {
#pragma warning disable SYSLIB0057 // the replacement loader does not read signed programs
            using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
#pragma warning restore SYSLIB0057
            return cert.GetNameInfo(X509NameType.SimpleName, false);
        }
        catch (CryptographicException) { return ""; }
    }

    /// <summary>Many Windows files are signed through a separate catalog that only administrators can change.</summary>
    static bool InWindowsCatalog(string path)
    {
        if (!Native.CryptCATAdminAcquireContext2(out IntPtr admin, 0, "SHA256", 0, 0)) return false;
        try
        {
            using var file = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            byte* hash = stackalloc byte[64];
            int size = 64;
            if (!Native.CryptCATAdminCalcHashFromFileHandle2(admin, file, ref size, hash, 0)) return false;
            IntPtr catalog = Native.CryptCATAdminEnumCatalogFromHash(admin, hash, size, 0, 0);
            if (catalog == 0) return false;
            Native.CryptCATAdminReleaseCatalogContext(admin, catalog, 0);
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return false; }
        finally { Native.CryptCATAdminReleaseContext(admin, 0); }
    }
}
