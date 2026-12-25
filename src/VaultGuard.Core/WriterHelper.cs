using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Principal;
using Microsoft.Win32;

namespace VaultGuard;

/// <summary>
/// Listens to the small Windows service that sees which program writes which file. It is optional: the person switches it
/// on in the settings and Windows asks for permission once. Without it, <see cref="WriteWatch"/> looks who has a file open.
/// </summary>
public sealed class WriterHelper : IDisposable
{
    public sealed record Writer(int Pid, string Program, DateTime Time, bool Open);

    const string Pipe = "VaultGuard.Writes", Service = @"SYSTEM\CurrentControlSet\Services\VaultGuardWrites";
    readonly Dictionary<string, List<Writer>> _writers = new(StringComparer.OrdinalIgnoreCase);
    readonly CancellationTokenSource _stop = new();
    readonly bool _always;
    volatile bool _connected;
    int _heard;
    DateTime _reached;
    /// <summary>For the tests: reports arrive this much later.</summary>
    internal TimeSpan Late;

    public static string Shipped => Path.Combine(AppContext.BaseDirectory, "VaultGuard.Helper.exe");
    public static string InstalledFile => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "VaultGuard Helper", "VaultGuard.Helper.exe");
    public static bool Installed { get { using var k = Registry.LocalMachine.OpenSubKey(Service); return k != null; } }
    /// <summary>This VaultGuard came with another version of the service than the one that is running.</summary>
    public static bool Outdated => Installed && File.Exists(Shipped) && File.Exists(InstalledFile) && !File.ReadAllBytes(Shipped).AsSpan().SequenceEqual(File.ReadAllBytes(InstalledFile));

    public bool Connected => _connected;

    public WriterHelper() : this(false) { }
    internal WriterHelper(bool evenIfNotInstalled)
    {
        _always = evenIfNotInstalled;
        new Thread(Listen) { IsBackground = true, Name = "VaultGuard helper" }.Start();
    }

    /// <summary>Installs or removes the service. Windows asks for permission first.</summary>
    /// <returns>Null if it worked, "" if the person said no, or else what went wrong.</returns>
    public static string? Switch(bool on)
    {
        string program = File.Exists(Shipped) || on ? Shipped : InstalledFile;
        if (!File.Exists(program)) return "VaultGuard.Helper.exe is missing. It comes with the download.";
        try
        {
            using var me = WindowsIdentity.GetCurrent();
            using var p = Process.Start(new ProcessStartInfo(program, on ? "install " + me.User!.Value : "uninstall") { UseShellExecute = true, Verb = "runas", WindowStyle = ProcessWindowStyle.Hidden })!;
            if (!p.WaitForExit(60_000)) return "Windows is taking too long. Try again after a restart.";
            return p.ExitCode == 0 ? null : new Win32Exception(p.ExitCode).Message;
        }
        catch (Win32Exception e) when (e.NativeErrorCode == 1223) { return ""; }
        catch (Win32Exception e) { return e.Message; }
    }

    /// <summary>Whether everything up to this time has been heard. Before that, the last writer may be the wrong one.</summary>
    public bool Knows(DateTime time) { lock (_writers) return _reached >= time; }

    /// <summary>Who wrote this file last, at about this time or later. Null if that isn't certain.</summary>
    public Writer? LastWriter(string path, DateTime time)
    {
        lock (_writers) return _reached >= time && _writers.TryGetValue(path, out var all) && all.MaxBy(w => w.Time) is { } last && (last.Open || last.Time > time.AddSeconds(-1.5)) ? last : null;
    }

    void Listen()
    {
        while (!_stop.IsCancellationRequested)
        {
            try
            {
                if (_always || Installed)
                {
                    // Anonymous: whoever is at the other end can't act in our name.
                    using var pipe = new NamedPipeClientStream(".", Pipe, PipeDirection.In, PipeOptions.None, TokenImpersonationLevel.Anonymous);
                    pipe.Connect(500);
                    // Any program could make a pipe with this name and tell lies. Only a Windows service can own one as LocalService.
                    if (pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier owner && owner.IsWellKnown(WellKnownSidType.LocalServiceSid))
                    {
                        using var close = _stop.Token.Register(pipe.Dispose);
                        using var reader = new StreamReader(pipe);
                        _connected = true;
                        while (reader.ReadLine() is { } line) Hear(line);
                    }
                }
            }
            catch (Exception e) when (e is IOException or TimeoutException or UnauthorizedAccessException or ObjectDisposedException or InvalidOperationException) { }
            _connected = false;
            lock (_writers) { _writers.Clear(); _reached = default; }
            _stop.Token.WaitHandle.WaitOne(1000);
        }
    }

    /// <summary>T and a time: everything until then was told. Or: kind (W wrote, C created, R renamed to, X closed), time, process number, program and file.</summary>
    void Hear(string line)
    {
        var parts = line.Split('\t');
        if (parts.Length < 2 || !long.TryParse(parts[1], out long time)) return;
        var when = DateTime.FromFileTime(time);
        if (Late > TimeSpan.Zero && when + Late - DateTime.Now is { Ticks: > 0 } wait) Thread.Sleep(wait);
        if (parts is ["T", _]) { lock (_writers) if (when > _reached) _reached = when; return; }
        if (parts is not [var kind, _, var number, var program, var path] || !int.TryParse(number, out int pid)) return;
        lock (_writers)
        {
            if (++_heard % 5000 == 0)
                foreach (var old in _writers.Where(w => w.Value.All(x => !x.Open && x.Time < DateTime.Now.AddMinutes(-1))).Select(w => w.Key).ToList()) _writers.Remove(old);
            if (!_writers.TryGetValue(path, out var all)) _writers[path] = all = [];
            all.RemoveAll(w => w.Pid == pid || (!w.Open && w.Time < when.AddMinutes(-1)));
            all.Add(new(pid, program, when, kind is "W"));
        }
    }

    public void Dispose() => _stop.Cancel();
}
