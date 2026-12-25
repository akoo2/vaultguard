using System.Runtime.InteropServices;

namespace VaultGuard.Helper;

/// <summary>
/// Reads which program writes which file from Windows' own event stream. It never opens those files, so it can't get in
/// the way of a program, and it sees names only: never what is written.
/// </summary>
internal static unsafe class FileTrace
{
    const string Session = "VaultGuard file writes";
    static readonly Guid Files = new("EDD08927-9CC4-4E65-B970-C2560FB5C289"), Processes = new("22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716");
    // Operations, opens, writes, renames and new files
    const ulong FileKeywords = 0x20 | 0x80 | 0x200 | 0x800 | 0x1000, ProcessKeywords = 0x10;

    sealed class OpenFile(string path) { public readonly string Path = path; public long LastTold; public int Pid; }

    static readonly Dictionary<ulong, OpenFile> Open = [];
    static readonly Dictionary<int, string> Programs = [];
    static readonly Dictionary<(int, int, int), Dictionary<string, (int Offset, int Sid)>> Layouts = [];
    static List<(string Device, string Drive)> _drives = [];
    static long _drivesRead;
    static ulong _session, _trace;

    /// <summary>Kind (W wrote, C created, R renamed to, X closed), time, process number, program and file.</summary>
    public static Action<char, long, int, string, string>? Told;
    public static Action? Started;
    /// <summary>Everything up to this time has been told.</summary>
    public static long Reached => Volatile.Read(ref _reached);
    static long _reached;
    public static string Profiles = "", OwnProfile = "";

    /// <summary>Works until <see cref="Stop"/>. Returns an error number.</summary>
    public static int Run()
    {
        const int size = 120 + 1024;
        byte* properties = stackalloc byte[size];
        Fill(properties, size);
        Native.ControlTraceW(0, Session, properties, 1); // left behind by a crash
        Fill(properties, size);
        int error = Native.StartTraceW(out _session, Session, properties);
        if (error != 0) return error;
        Guid files = Files, processes = Processes;
        error = Native.EnableTraceEx2(_session, &files, 1, 255, FileKeywords, 0, 0, null);
        if (error == 0) error = Native.EnableTraceEx2(_session, &processes, 1, 255, ProcessKeywords, 0, 0, null);
        if (error == 0)
        {
            byte* log = stackalloc byte[448];
            new Span<byte>(log, 448).Clear();
            fixed (char* name = Session)
            {
                *(char**)(log + 8) = name;
                *(uint*)(log + 28) = 0x100 | 0x10000000; // as it happens, as event records
                *(delegate* unmanaged<byte*, void>*)(log + 424) = &OnEvent;
                _trace = Native.OpenTraceW(log);
                if (_trace == ulong.MaxValue) error = Marshal.GetLastPInvokeError();
                else { Started?.Invoke(); ulong t = _trace; error = Native.ProcessTrace(&t, 1, null, null); Native.CloseTrace(_trace); }
            }
        }
        Stop();
        return error;
    }

    public static void Stop()
    {
        const int size = 120 + 1024;
        byte* properties = stackalloc byte[size];
        Fill(properties, size);
        Native.ControlTraceW(0, Session, properties, 1);
    }

    static void Fill(byte* p, int size)
    {
        new Span<byte>(p, size).Clear();
        *(int*)p = size;
        *(int*)(p + 40) = 1;           // precise clock
        *(int*)(p + 44) = 0x20000;     // a trace session
        *(int*)(p + 48) = 64;          // kilobytes in a buffer
        *(int*)(p + 52) = 16;
        *(int*)(p + 56) = 128;
        *(int*)(p + 64) = 0x100 | 0x10; // as it happens, and the next number is in milliseconds
        *(int*)(p + 68) = 200;
        *(int*)(p + 116) = 120;
    }

    [UnmanagedCallersOnly]
    static void OnEvent(byte* e)
    {
        try { Handle(e); }
        catch (Exception) { } // one odd event must not end the service
        Volatile.Write(ref _reached, *(long*)(e + 16));
    }

    static void Handle(byte* e)
    {
        int pid = *(int*)(e + 12), id = *(ushort*)(e + 40), version = *(e + 42), length = *(ushort*)(e + 86);
        byte* data = *(byte**)(e + 96);
        if (*(Guid*)(e + 24) == Processes)
        {
            if (id != 1 || Layout(e, 1, id, version) is not { } start) return;
            int started = (int)Number(data, length, start, "ProcessID");
            string image = Text(data, length, start, "ImageName");
            if (Programs.Count > 5000) Programs.Clear();
            if (started > 0 && image.Length > 0) Programs[started] = DrivePath(image) ?? image;
            return;
        }
        if (id is not (12 or 13 or 14 or 16 or 27 or 30) || Layout(e, 0, id, version) is not { } at) return;
        ulong file = Number(data, length, at, "FileObject");
        long time = *(long*)(e + 16);
        switch (id)
        {
            case 12 or 30: // opened, or created
                if (DrivePath(Text(data, length, at, "FileName")) is not { } path) return;
                if (Open.Count > 200_000) Open.Clear();
                if (!Open.TryGetValue(file, out var opened) || opened.Path != path) Open[file] = new OpenFile(path) { Pid = pid };
                if (id == 30) Tell('C', time, pid, path);
                break;
            case 16: // written
                // Windows itself writes out what programs wrote earlier; that isn't news.
                if (pid <= 4 || !Open.TryGetValue(file, out var written)) return;
                long now = Environment.TickCount64;
                if (written.LastTold != 0 && now - written.LastTold < 1000) return;
                (written.LastTold, written.Pid) = (now, pid);
                Tell('W', time, pid, written.Path);
                break;
            case 13: // closed by the program; Windows itself may keep it a little longer
                if (!Open.TryGetValue(file, out var closed) || closed.LastTold == 0) return;
                closed.LastTold = 0;
                Tell('X', time, closed.Pid, closed.Path);
                break;
            case 14:
                Open.Remove(file);
                break;
            case 27: // renamed
                if (DrivePath(Text(data, length, at, "FilePath")) is { } to) Tell('R', time, pid, to);
                break;
        }
    }

    static void Tell(char kind, long time, int pid, string path)
    {
        if (pid <= 4 || IsPrivate(path) || path.AsSpan().IndexOfAny('\t', '\r', '\n') >= 0) return;
        if (!Programs.TryGetValue(pid, out var program))
        {
            program = ProgramOf(pid);
            if (program.Length > 0) Programs[pid] = program;
        }
        Told?.Invoke(kind, time, pid, program, path);
    }

    /// <summary>In another person's own folders. Whoever switched this on has no business seeing those names.</summary>
    static bool IsPrivate(string path) =>
        Under(path, Profiles) && !Under(path, OwnProfile) && !Under(path, Path.Combine(Profiles, "Public"));
    static bool Under(string path, string folder) => folder.Length > 0 && path.Length > folder.Length && path[folder.Length] == '\\' && path.StartsWith(folder, StringComparison.OrdinalIgnoreCase);

    /// <summary>The program behind a process number, without needing any access to it.</summary>
    static string ProgramOf(int pid)
    {
        char* name = stackalloc char[1024];
        long* ask = stackalloc long[3]; // process number, then a text: its size, room and place
        ask[0] = pid;
        ask[1] = 2048L << 16;
        ask[2] = (long)name;
        if (Native.NtQuerySystemInformation(88, ask, 24, null) != 0) return "";
        string image = new(name, 0, *(ushort*)(ask + 1) / 2);
        return DrivePath(image) ?? image;
    }

    /// <summary>Turns \Device\HarddiskVolume3\… into C:\… Null if it has no drive letter.</summary>
    static string? DrivePath(string path)
    {
        char* target = stackalloc char[512];
        for (int i = 0; i < 2; i++)
        {
            foreach (var (device, drive) in _drives)
                if (path.Length > device.Length && path[device.Length] == '\\' && path.StartsWith(device, StringComparison.OrdinalIgnoreCase)) return drive + path[device.Length..];
            if (Environment.TickCount64 - _drivesRead < 10_000 && _drivesRead != 0) return null;
            _drivesRead = Environment.TickCount64;
            var drives = new List<(string, string)>();
            for (char c = 'A'; c <= 'Z'; c++)
                if (Native.QueryDosDeviceW(c + ":", target, 512) > 0) drives.Add((new string(target), c + ":"));
            _drives = drives;
        }
        return null;
    }

    /// <summary>Where each value is in this kind of event. Windows describes that itself, so a new version doesn't break it.</summary>
    static Dictionary<string, (int Offset, int Sid)>? Layout(byte* e, int provider, int id, int version)
    {
        if (Layouts.TryGetValue((provider, id, version), out var known)) return known;
        int size = 0;
        Native.TdhGetEventInformation(e, 0, null, null, ref size);
        if (size == 0) return null;
        var info = new byte[size];
        var at = new Dictionary<string, (int Offset, int Sid)>();
        int sid = -1;
        fixed (byte* p = info)
        {
            if (Native.TdhGetEventInformation(e, 0, null, p, ref size) != 0) return null;
            int count = *(int*)(p + 104), offset = 0;
            for (int i = 0; i < count; i++)
            {
                byte* property = p + 112 + i * 24;
                at[new string((char*)(p + *(int*)(property + 4)))] = (offset, sid);
                int type = *(ushort*)(property + 8);
                if (type == 19 && sid < 0) { sid = offset; continue; } // an account number: its length is in it, so everything after it moves
                int length = type switch { 3 or 4 => 1, 5 or 6 => 2, 7 or 8 or 11 or 13 or 20 => 4, 9 or 10 or 12 or 16 or 17 or 21 => 8, 15 => 16, _ => 0 };
                if (length == 0) break; // a text: nothing after it has a fixed place
                offset += length;
            }
        }
        return Layouts[(provider, id, version)] = at;
    }

    static int Place(byte* data, int length, Dictionary<string, (int Offset, int Sid)> at, string name)
    {
        if (!at.TryGetValue(name, out var a)) return int.MaxValue / 2;
        return a.Sid < 0 ? a.Offset : a.Sid + 8 > length ? int.MaxValue / 2 : a.Offset + 8 + 4 * data[a.Sid + 1];
    }

    static ulong Number(byte* data, int length, Dictionary<string, (int Offset, int Sid)> at, string name)
    {
        int o = Place(data, length, at, name);
        return o + 4 > length ? 0 : name == "ProcessID" || o + 8 > length ? *(uint*)(data + o) : *(ulong*)(data + o);
    }

    static string Text(byte* data, int length, Dictionary<string, (int Offset, int Sid)> at, string name)
    {
        int o = Place(data, length, at, name);
        if (o >= length) return "";
        var text = new ReadOnlySpan<char>(data + o, (length - o) / 2);
        int end = text.IndexOf('\0');
        return new string(end < 0 ? text : text[..end]);
    }
}
