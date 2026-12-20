using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

// Attach probe for ROB RUN + EAC: checks whether an unsigned external process can
// open and read the protected game process. Read-only, no writes, no injection.

Console.OutputEncoding = Encoding.UTF8;
Console.WriteLine("=== ROB RUN attach probe ===");

var candidates = Process.GetProcesses()
    .Where(p => p.ProcessName.Contains("robrun", StringComparison.OrdinalIgnoreCase)
             || p.ProcessName.Contains("rob run", StringComparison.OrdinalIgnoreCase)
             || p.ProcessName.Contains("rob_run", StringComparison.OrdinalIgnoreCase)
             || p.ProcessName.Contains("start_protected", StringComparison.OrdinalIgnoreCase))
    .Select(p => (p.Id, p.ProcessName))
    .Distinct()
    .ToList();

if (candidates.Count == 0)
{
    Console.WriteLine("no game process found.");
    Console.WriteLine("(start the game and rerun this probe)");
    return;
}

foreach (var (pid, name) in candidates)
    Probe.ProbeProcess(pid, name);

internal static class Native
{
    public const int PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    public const int PROCESS_QUERY_INFORMATION = 0x0400;
    public const int PROCESS_VM_READ = 0x0010;
    public const int LIST_MODULES_ALL = 0x03;

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr OpenProcess(int access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool ReadProcessMemory(IntPtr h, ulong addr, byte[] buf, nint size, out nint read);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CloseHandle(IntPtr h);

    [DllImport("psapi.dll", SetLastError = true)]
    public static extern bool EnumProcessModulesEx(IntPtr h, nint[] modules, uint size, out uint needed, int filter);

    [DllImport("psapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern uint GetModuleFileNameEx(IntPtr h, nint mod, StringBuilder name, uint size);
}

internal static class Probe
{
    public static void ProbeProcess(int pid, string name)
    {
        Console.WriteLine($"--- {name} (pid {pid}) ---");

        foreach (var (label, access) in new (string, int)[]
        {
            ("QUERY_FULL+VM_READ", Native.PROCESS_QUERY_INFORMATION | Native.PROCESS_VM_READ),
            ("QUERY_LIMITED+VM_READ", Native.PROCESS_QUERY_LIMITED_INFORMATION | Native.PROCESS_VM_READ),
        })
        {
            var h = Native.OpenProcess(access, false, pid);
            if (h == IntPtr.Zero)
            {
                Console.WriteLine($"  OpenProcess[{label}]: FAIL err={Marshal.GetLastWin32Error()}");
                continue;
            }
            Console.WriteLine($"  OpenProcess[{label}]: OK");

            var mods = new nint[2048];
            uint needed = 0;
            if (Native.EnumProcessModulesEx(h, mods, (uint)(nint.Size * mods.Length), out needed, Native.LIST_MODULES_ALL))
            {
                var count = Math.Min((int)(needed / nint.Size), mods.Length);
                var sb = new StringBuilder(512);
                Console.WriteLine($"  modules ({count}):");
                for (int i = 0; i < count; i++)
                {
                    sb.Clear();
                    Native.GetModuleFileNameEx(h, mods[i], sb, 512);
                    var file = sb.ToString();
                    Console.WriteLine($"    0x{mods[i].ToInt64():X12}  {Path.GetFileName(file)}");
                }
            }
            else Console.WriteLine($"  EnumProcessModulesEx: FAIL err={Marshal.GetLastWin32Error()}");

            ReadTest(h, mods, needed);
            // handle-stripping check: try reading at a known-good address even
            // when module enumeration was denied
            if (needed == 0)
            {
                var blind = new byte[0x10];
                if (Native.ReadProcessMemory(h, FallbackNtdllBase, blind, blind.Length, out var got))
                    Console.WriteLine($"  blind RPM @ 0x{FallbackNtdllBase:X}: OK ({got} bytes): {blind[0]:X2} {blind[1]:X2}");
                else
                    Console.WriteLine($"  blind RPM @ 0x{FallbackNtdllBase:X}: FAIL err={Marshal.GetLastWin32Error()}");
            }
            Native.CloseHandle(h);
            if (needed != 0) return; // module enumeration + read test succeeded
        }
    }

    // ntdll base observed in the launcher process; KASLR is per-boot so the same
    // image base almost certainly holds in the game process of the same session.
    const ulong FallbackNtdllBase = 0x7FF9F7D20000;

    static void ReadTest(IntPtr h, nint[] mods, uint needed)
    {
        if (needed == 0) return;
        var count = Math.Min((int)(needed / nint.Size), mods.Length);
        var sb = new StringBuilder(512);
        for (int i = 0; i < count; i++)
        {
            sb.Clear();
            Native.GetModuleFileNameEx(h, mods[i], sb, 512);
            if (!Path.GetFileName(sb.ToString()).Equals("GameAssembly.dll", StringComparison.OrdinalIgnoreCase))
                continue;

            var baseAddr = (ulong)mods[i].ToInt64();
            var hdr = new byte[0x100];
            if (Native.ReadProcessMemory(h, baseAddr, hdr, hdr.Length, out var read) && read == hdr.Length)
            {
                Console.WriteLine($"  GameAssembly.dll @ 0x{baseAddr:X} header read OK: MZ={(char)hdr[0]}{(char)hdr[1]} pe_off={BitConverter.ToUInt32(hdr, 0x3C):X}");
            }
            else
            {
                Console.WriteLine($"  GameAssembly.dll header read FAIL err={Marshal.GetLastWin32Error()}");
                continue;
            }

            var needle = System.Text.Encoding.ASCII.GetBytes("BattleCharacterEntityView");
            var buf = new byte[0x400000];
            bool found = false;
            for (ulong off = 0; off < 160UL * 1024 * 1024 && !found; off += (ulong)(buf.Length - needle.Length))
            {
                var addr = baseAddr + off;
                if (!Native.ReadProcessMemory(h, addr, buf, buf.Length, out var got) || got <= needle.Length)
                    break;
                for (int j = 0; j <= got - needle.Length; j++)
                    if (buf[j] == needle[0] && buf[j + 1] == needle[1]
                        && buf[j + 2] == needle[2] && buf[j + 3] == needle[3]
                        && buf.AsSpan(j, needle.Length).SequenceEqual(needle))
                    {
                        Console.WriteLine($"  string 'BattleCharacterEntityView' found @ GameAssembly+0x{off + (ulong)j:X}");
                        found = true;
                        break;
                    }
            }
            if (!found) Console.WriteLine("  string scan: not found in scanned range (or reads blocked mid-scan)");
            return;
        }
    }
}
