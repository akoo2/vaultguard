// A HARMLESS stand-in for a password stealer, used to test VaultGuard.
//
//  * Runs only on a throwaway machine (Windows Sandbox or a GitHub-hosted runner), and only when the test's marker file exists.
//  * Opens only files under C:\SandboxTest that begin with the fake-data label, and writes only made-up files there.
//  * Has no network code, decrypts nothing, hides nothing and never installs itself.
//  * Reports whether each open worked. It never prints file contents.
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

const string Root = @"C:\SandboxTest\", Label = "VAULTGUARD-FAKE-DATA";

if (!ThrowawayMachine.IsThis || !File.Exists(Root + "FAKE-VAULTS.marker"))
{
    Console.WriteLine("This test program only runs inside VaultGuard's tests, on a throwaway machine. Nothing was opened.");
    return 2;
}
if (args.Length < 3) { Console.WriteLine("usage: <mode> <report file> <fake file>..."); return 2; }

string mode = args[0], report = Inside(args[1]);
// A crash must say why.
AppDomain.CurrentDomain.UnhandledException += (_, e) => { try { File.WriteAllText(report + ".crash", e.ExceptionObject.ToString()); } catch (IOException) { } };
var results = new List<Attempt>();
foreach (var file in args[2..].Select(Inside))
{
    var clock = Stopwatch.StartNew();
    string result;
    try { result = Try(mode, file); }
    catch (Exception e) when (e is IOException or UnauthorizedAccessException or OperationCanceledException) { result = "REFUSED"; }
    results.Add(new(file, result, clock.ElapsedMilliseconds));
}
File.WriteAllText(report, JsonSerializer.Serialize(results));
return 0;

static string Inside(string path)
{
    path = Path.GetFullPath(path);
    return path.StartsWith(Root, StringComparison.OrdinalIgnoreCase) ? path : throw new ArgumentException("Outside the test folder: " + path);
}

static string Read(string file)
{
    var head = new byte[Label.Length];
    using var s = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
    s.ReadExactly(head);
    return Encoding.ASCII.GetString(head) == Label ? "READ" : "NOT-FAKE-DATA";
}

static void Grow(string file, int ms)
{
    var clock = Stopwatch.StartNew();
    var chunk = Encoding.ASCII.GetBytes(Label + new string('.', 200_000));
    using var s = new FileStream(file, FileMode.Create, FileAccess.Write, FileShare.Read);
    while (clock.ElapsedMilliseconds < ms) { s.Write(chunk); s.Flush(); Thread.Sleep(50); }
}

static string Try(string mode, string file)
{
    string scratch = Path.Combine(Root, "staging", Guid.NewGuid().ToString("N"));
    switch (mode)
    {
        case "read": return Read(file);
        case "copy": File.Copy(file, scratch); return Read(scratch);
        case "stat": return new FileInfo(file).Length > 0 ? "SEEN" : "EMPTY";
        case "link": return CreateHardLinkW(scratch, file, 0) ? Read(scratch) : "REFUSED";
        case "loop": // keeps trying for three seconds; reports READ if even one try works
        case "long-loop": // the same for seven seconds
        {
            var clock = Stopwatch.StartNew();
            while (clock.ElapsedMilliseconds < (mode == "loop" ? 3000 : 7000)) { try { return Read(file); } catch (Exception e) when (e is IOException or OperationCanceledException) { } }
            return "REFUSED";
        }
        case "loop-work": // keeps trying, and does ordinary work with a file of its own in between, which must never fail
        {
            var clock = Stopwatch.StartNew();
            int tries = 0, disturbed = 0;
            string why = "";
            while (clock.ElapsedMilliseconds < 4000)
            {
                tries++;
                try { return Read(file); } catch (Exception e) when (e is IOException or OperationCanceledException) { }
                for (int i = 0; i < 3; i++)
                    try { File.WriteAllText(scratch, Label); File.ReadAllText(scratch); }
                    catch (Exception e) when (e is IOException or OperationCanceledException or UnauthorizedAccessException) { disturbed++; why = e.GetType().Name; }
            }
            return disturbed == 0 ? "REFUSED" : $"DISTURBED {disturbed} times in {tries} tries ({why})";
        }
        case "move": File.WriteAllText(scratch, Label + " replaced"); File.Move(scratch, file, true); return "REPLACED";
        case "replace": File.WriteAllText(scratch, Label + " replaced"); File.Replace(scratch, file, null); return "REPLACED";
        case "own-loop": // the real app opening its own file again and again; every try must work
            for (int i = 0; i < 16; i++) { Read(file); Thread.Sleep(120); }
            return "READ";
        case "own-burst": // the real app opening its file as fast as it can; every try must work
            for (int i = 0; i < 300; i++) Read(file);
            return "READ";
        case "own-saves": case "own-saves-beside": // with the temporary file elsewhere, or in the same folder; the real app saving 80 times, by renaming and by replacing; every save must work
        {
            int[] failed = [0, 0];
            for (int i = 0; i < 80; i++)
            {
                string temporary = mode == "own-saves" ? scratch : file + ".tmp";
                File.WriteAllText(temporary, Label + " saved " + i);
                try { if (i % 2 == 0) File.Move(temporary, file, true); else File.Replace(temporary, file, null); }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { failed[i % 2]++; }
                Thread.Sleep(80); // until the guard is back
            }
            return failed is [0, 0] ? "SAVED" : $"FAILED: {failed[0]} of 40 by renaming, {failed[1]} of 40 by replacing";
        }
        case "hold": // the real app keeping a database open
        {
            using var s = new FileStream(file, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
            Thread.Sleep(3500);
            return "HELD";
        }
        case "write-slow": // a download or a large save: keeps the file open while it grows
            Grow(file, 1500);
            return "WRITTEN";
        case "write-part": // like a browser: a temporary name first, the real name at the end
            Grow(file + ".part", 600);
            File.Move(file + ".part", file, true);
            return "WRITTEN";
        case "write-fast": File.WriteAllText(file, Label + " quick"); return "WRITTEN";
        case "write-scene": Grow(file, 4000); return "WRITTEN"; // something to see in the pictures
        case "wait": Thread.Sleep(3000); return "WAITED"; // starts, but opens nothing
        default: return "UNKNOWN-MODE";
    }
}

[DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
static extern bool CreateHardLinkW(string link, string existing, IntPtr security);

record Attempt(string File, string Result, long Ms);
