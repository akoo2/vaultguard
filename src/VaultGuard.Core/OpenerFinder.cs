using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Text;

namespace VaultGuard;

/// <param name="Confirmed">The program's own memory names our file. Otherwise it is only a likely match.</param>
/// <param name="Threads">The threads waiting for our file.</param>
public sealed record Opener(int Pid, bool Confirmed, List<int> Threads);

public sealed record RunningProcess(int Pid, int ParentPid, string Name, long Created);

/// <summary>
/// An oplock says "someone is opening the file" but not who. The opener is paused inside a system call, so we
/// look for threads paused in an open or rename call and read which path they asked for. No admin rights needed;
/// programs with higher rights than ours stay invisible and are reported as unknown.
/// </summary>
public static unsafe class OpenerFinder
{
    static readonly int CreateCall = CallNumber("NtCreateFile", 0x55), OpenCall = CallNumber("NtOpenFile", 0x33),
        RenameCall = CallNumber("NtSetInformationFile", 0x27);

    static int CallNumber(string name, int fallback)
    {
        byte* p = (byte*)NativeLibrary.GetExport(NativeLibrary.Load("ntdll.dll"), name);
        return p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8 ? *(int*)(p + 4) : fallback;
    }

    public static List<Opener> Find(string file, FileId id)
    {
        var found = new Dictionary<int, Opener>();
        WalkProcesses((process, threads, count) =>
        {
            if (process.Pid <= 4) return;
            IntPtr handle = 0;
            long* last = stackalloc long[3];
            for (int i = 0; i < count; i++)
            {
                byte* t = threads + i * 0x50;
                bool pausedInKernel = *(int*)(t + 0x44) == 5 && *(int*)(t + 0x48) == 0; // waiting, "Executive"
                if (!pausedInKernel) continue;
                IntPtr thread = Native.OpenThread(Native.THREAD_QUERY_INFORMATION | Native.THREAD_GET_CONTEXT, false, (int)*(long*)(t + 0x30));
                if (thread == 0) continue;
                try
                {
                    if (Native.NtQueryInformationThread(thread, 21, last, 24, null) != 0 &&
                        Native.NtQueryInformationThread(thread, 21, last, 16, null) != 0) continue;
                    int call = (ushort)last[1];
                    if (call != CreateCall && call != OpenCall && call != RenameCall) continue;
                    if (handle == 0) handle = Native.OpenProcess(Native.PROCESS_VM_READ | Native.PROCESS_QUERY_INFORMATION, false, process.Pid);
                    bool confirmed = call != RenameCall && handle != 0 && AsksFor(handle, thread, file, id);
                    if (!found.TryGetValue(process.Pid, out var old) || (confirmed && !old.Confirmed))
                        found[process.Pid] = old = new Opener(process.Pid, confirmed, []);
                    if (confirmed) old.Threads.Add((int)*(long*)(t + 0x30));
                }
                finally { Native.CloseHandle(thread); }
            }
            if (handle != 0) Native.CloseHandle(handle);
        });
        return [.. found.Values];
    }

    /// <summary>Looks on the paused thread's stack for the OBJECT_ATTRIBUTES structure that names the file.</summary>
    static bool AsksFor(IntPtr process, IntPtr thread, string file, FileId id)
    {
        long* basic = stackalloc long[6];
        if (Native.NtQueryInformationThread(thread, 0, basic, 48, null) != 0) return false;
        long* tib = stackalloc long[3]; // exception list, stack base, stack limit
        if (!Native.ReadProcessMemory(process, (IntPtr)basic[1], tib, 24, out _)) return false;
        long top = tib[1], limit = tib[2], from = Math.Max(limit, top - (1 << 20));

        byte* context = (byte*)NativeMemory.AlignedAlloc(1232, 16);
        try
        {
            new Span<byte>(context, 1232).Clear();
            *(uint*)(context + 0x30) = 0x100001; // CONTEXT_CONTROL
            if (Native.GetThreadContext(thread, context) && *(long*)(context + 0x98) is var rsp && rsp >= limit && rsp < top) from = rsp & ~7L;
        }
        finally { NativeMemory.AlignedFree(context); }

        int length = (int)Math.Min(top - from, 1 << 20);
        if (length < 48) return false;
        var stack = new byte[length];
        byte* us = stackalloc byte[16];
        fixed (byte* b = stack)
        {
            if (!Native.ReadProcessMemory(process, (IntPtr)from, b, length, out _)) return false;
            for (int i = 0; i + 48 <= length; i += 8)
            {
                if (*(int*)(b + i) != 0x30) continue; // OBJECT_ATTRIBUTES.Length
                long root = *(long*)(b + i + 8), name = *(long*)(b + i + 16);
                if (name < 0x10000 || !Native.ReadProcessMemory(process, (IntPtr)name, us, 16, out _)) continue;
                int bytes = *(ushort*)us;
                if (bytes is 0 or > 4096 || (bytes & 1) != 0) continue;
                var text = new byte[bytes];
                fixed (byte* s = text)
                    if (!Native.ReadProcessMemory(process, *(IntPtr*)(us + 8), s, bytes, out _)) continue;
                if (SameFile(Encoding.Unicode.GetString(text), root != 0, file, id)) return true;
            }
        }
        return false;
    }

    static bool SameFile(string asked, bool relative, string file, FileId id)
    {
        if (relative) return Path.GetFileName(asked).Equals(Path.GetFileName(file), StringComparison.OrdinalIgnoreCase);
        foreach (var prefix in (string[])[@"\??\", @"\\?\", @"\DosDevices\"])
            if (asked.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) { asked = asked[prefix.Length..]; break; }
        if (asked.Equals(file, StringComparison.OrdinalIgnoreCase)) return true;
        // Another name for the same file: a hard link, a short name or a linked folder. Local drives only, because a
        // network path could take seconds to answer while a program is waiting on us.
        if (!id.Known || asked.Length < 4 || asked[1] != ':' || !char.IsAsciiLetter(asked[0])) return false;
        try { if (new DriveInfo(asked[..1]).DriveType == DriveType.Network) return false; }
        catch (ArgumentException) { return false; }
        return FileId.Of(@"\\?\" + asked) == id;
    }

    /// <summary>Refuses one waiting program: its open fails, while others waiting for the same file are left alone.</summary>
    /// <remarks>
    /// Pause the program first. It leaves the queue at once and stops inside Windows, before its own code runs again, so
    /// it can't simply ask again. The cancel call itself returns only when the program continues, so a helper thread
    /// waits for that. Look again with <see cref="Find"/> to see whether the program is gone from the queue.
    /// </remarks>
    public static void Cancel(Opener opener)
    {
        foreach (int id in opener.Threads)
        {
            var order = new CancelOrder(opener.Pid);
            var helper = new Thread(() =>
            {
                BeforeCancel?.Invoke();
                IntPtr thread = Native.OpenThread(Native.THREAD_TERMINATE, false, id);
                if (thread != 0)
                {
                    if (Interlocked.CompareExchange(ref order.State, 1, 0) == 0) Native.CancelSynchronousIo(thread);
                    Native.CloseHandle(thread);
                }
                Cancelling.TryRemove(new(id, order));
            }, 128 << 10) { IsBackground = true, Priority = ThreadPriority.AboveNormal };
            if (Cancelling.TryAdd(id, order)) helper.Start();
        }
    }

    /// <summary>
    /// Drops the cancels for a program that haven't begun. Call it before the program continues: a cancel stops whatever
    /// the thread is doing at that moment, so a late one would hit its next file, which is none of our business.
    /// </summary>
    public static void DropCancels(int pid)
    {
        foreach (var (id, order) in Cancelling)
            if (order.Pid == pid && Interlocked.CompareExchange(ref order.State, 2, 0) == 0) Cancelling.TryRemove(new(id, order));
    }

    /// <summary>Lets the tests make a cancel start late.</summary>
    internal static Action? BeforeCancel;

    sealed class CancelOrder(int pid)
    {
        public readonly int Pid = pid;
        public int State; // 0 waiting to start, 1 begun, 2 dropped
    }

    /// <summary>Threads with a cancel on its way, so each gets only one helper.</summary>
    static readonly ConcurrentDictionary<int, CancelOrder> Cancelling = new();

    /// <summary>A program told to pause can still be finishing a system call; this waits a moment until it is really still.</summary>
    /// <param name="finished">
    /// Also wait until it isn't opening, renaming or replacing any file any more. Otherwise a program waiting for Windows counts as still, even
    /// one that is halfway through replacing a file.
    /// </param>
    /// <returns>false if it is still busy, for example because the computer is overloaded.</returns>
    public static bool WaitUntilStill(HashSet<int> pids, bool finished = false)
    {
        for (long end = Environment.TickCount64 + 50; Environment.TickCount64 < end; Thread.Yield())
        {
            bool busy = false;
            WalkProcesses((p, threads, count) =>
            {
                if (!pids.Contains(p.Pid)) return;
                for (int i = 0; i < count; i++)
                {
                    int state = *(int*)(threads + i * 0x50 + 0x44), reason = *(int*)(threads + i * 0x50 + 0x48);
                    busy |= state is 1 or 2 or 3 or 7; // ready, running, standby, deferred
                    // Windows pauses a thread only once its system call is over, and then gives this as the reason it waits.
                    if (finished && !busy && state is (5 or 6) && reason is not (5 or 12)) busy = OnFiles((int)*(long*)(threads + i * 0x50 + 0x30));
                }
            });
            if (!busy) return true;
        }
        return false;
    }

    /// <summary>Whether a waiting thread is in the middle of opening, renaming or replacing a file.</summary>
    static bool OnFiles(int id)
    {
        IntPtr thread = Native.OpenThread(Native.THREAD_QUERY_INFORMATION | Native.THREAD_GET_CONTEXT, false, id);
        if (thread == 0) return false; // it has ended
        try
        {
            long* last = stackalloc long[3];
            if (Native.NtQueryInformationThread(thread, 21, last, 24, null) != 0 &&
                Native.NtQueryInformationThread(thread, 21, last, 16, null) != 0) return true; // it moved on just now, so look again
            int call = (ushort)last[1];
            return call == CreateCall || call == OpenCall || call == RenameCall;
        }
        finally { Native.CloseHandle(thread); }
    }

    public static Dictionary<int, RunningProcess> Processes()
    {
        var all = new Dictionary<int, RunningProcess>();
        WalkProcesses((p, _, _) => all[p.Pid] = p);
        return all;
    }

    delegate void Visit(RunningProcess process, byte* threads, int threadCount);

    static void WalkProcesses(Visit visit)
    {
        int size = 1 << 20;
        byte* buffer = null;
        try
        {
            while (true)
            {
                buffer = (byte*)NativeMemory.Alloc((nuint)size);
                int status = Native.NtQuerySystemInformation(5, buffer, size, out int needed);
                if (status == 0) break;
                NativeMemory.Free(buffer);
                buffer = null;
                if (status != unchecked((int)0xC0000004)) return;
                size = needed + (256 << 10);
            }
            for (byte* p = buffer; ; p += *(uint*)p)
            {
                int nameBytes = *(ushort*)(p + 0x38);
                char* name = *(char**)(p + 0x40);
                visit(new RunningProcess((int)*(long*)(p + 0x50), (int)*(long*)(p + 0x58),
                    name == null ? "" : new string(name, 0, nameBytes / 2), *(long*)(p + 0x20)), p + 0x100, *(int*)(p + 4));
                if (*(uint*)p == 0) break;
            }
        }
        finally { if (buffer != null) NativeMemory.Free(buffer); }
    }
}
