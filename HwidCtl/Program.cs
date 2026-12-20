// HwidCtl - talks to the rrhwid kernel driver. Dev harness for the spoofer UI.
//
//   HwidCtl status
//   HwidCtl hook <devicePath>     e.g. hook \Device\Harddisk0\DR0
//   HwidCtl unhook
//   HwidCtl set <vendor> <product> <serial>
//   HwidCtl spoof <devicePath>    - hook that device + a plausible fake identity

using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace HwidCtl;

internal static class Program
{
    const uint Magic = 0x44574852;

    const uint PING = 0x00222800;
    const uint STATUS = 0x00222804;
    const uint HOOK = 0x00222808;
    const uint SET = 0x0022280C;
    const uint UNLOAD = 0x00222810;

    const int StatusSize = 112 + 8 * 248;
    const int HookReqSize = 136;
    const int HookRespSize = 96;

    // Newest build first: a rebuilt driver gets a versioned name so it can be
// mapped in the same boot, and the client must talk to that one.
static readonly string[] DeviceNames = BuildDeviceNames();

static string[] BuildDeviceNames()
{
    var list = new List<string>();
    for (int v = 12; v >= 2; v--) list.Add("RrHwid" + v);
    list.Add("RrHwid");
    return list.ToArray();
}

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share,
        IntPtr sa, uint disp, uint flags, IntPtr tmpl);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] inBuf, uint inSize,
        byte[] outBuf, uint outSize, out uint ret, IntPtr ov);

    static int Main(string[] args)
    {
        // "@RrHwid6" in the argument list pins the control device to use.
        string? pinned = null;
        if (args.Length > 0 && args[0].StartsWith('@'))
        {
            pinned = args[0][1..];
            args = args[1..];
        }

        if (!Open(out SafeFileHandle h, pinned))
        {
            Console.WriteLine("driver not reachable - map rrhwid.sys first");
            return 1;
        }

        using var handle = h;
        string cmd = args.Length > 0 ? args[0].ToLowerInvariant() : "status";

        switch (cmd)
        {
            case "ping":
            {
                var resp = new byte[8];
                if (!Io(handle, PING, MagicBuf(), resp, out _)) return Fail("ping");
                Console.WriteLine($"pong 0x{BitConverter.ToUInt32(resp, 0):X8}");
                return 0;
            }

            case "hook":
            {
                if (args.Length < 2) { Console.WriteLine("usage: hook \\Device\\Harddisk0\\DR0"); return 2; }
                return DoHook(handle, args[1], 1);
            }

            case "unhook":
                return DoHook(handle, "", 0);

            case "set":
            {
                if (args.Length < 4)
                {
                    Console.WriteLine("usage: set <vendor> <product> <serial> [revision]");
                    return 2;
                }
                string revision = args.Length > 4 ? args[4] : "";
                var req = new byte[104];
                BitConverter.GetBytes(Magic).CopyTo(req, 0);
                PutAscii(req, 8, 16, args[1]);
                PutAscii(req, 24, 32, args[2]);
                PutAscii(req, 56, 16, revision);
                PutAscii(req, 72, 32, args[3]);
                if (!Io(handle, SET, req, new byte[8], out _)) return Fail("set");
                Console.WriteLine($"set vendor='{args[1]}' product='{args[2]}' serial='{args[3]}' revision='{revision}'");
                return 0;
            }

            case "spoof":
            {
                var req = new byte[104];
                BitConverter.GetBytes(Magic).CopyTo(req, 0);
                PutAscii(req, 8, 16, "Samsung");
                PutAscii(req, 24, 32, "SSD 980 PRO 1TB");
                PutAscii(req, 56, 16, "2B6Q");
                PutAscii(req, 72, 32, NewSerial());
                if (!Io(handle, SET, req, new byte[8], out _)) return Fail("spoof/set");

                string path = args.Length > 1 ? args[1] : @"\Device\Harddisk0\DR0";
                DoHook(handle, path, 1);
                return PrintStatus(handle);
            }

            case "unload":
                Io(handle, UNLOAD, MagicBuf(), new byte[8], out _);
                Console.WriteLine("hooks removed");
                return 0;

            default:
                return PrintStatus(handle);
        }
    }

    static bool Open(out SafeFileHandle handle, string? pinned = null)
    {
        if (pinned != null)
        {
            handle = OpenDevice(pinned);
            return !handle.IsInvalid;
        }

        foreach (var name in DeviceNames)
        {
            handle = OpenDevice(name);
            if (!handle.IsInvalid) return true;
        }

        handle = OpenDevice(DeviceNames[0]);
        return false;
    }

    static SafeFileHandle OpenDevice(string name) =>
        CreateFileW(@"\\.\" + name, 0x80000000 | 0x40000000, 1 | 2,
            IntPtr.Zero, 3, 0, IntPtr.Zero);

    static int DoHook(SafeFileHandle h, string path, uint enable)
    {
        var req = new byte[HookReqSize];
        BitConverter.GetBytes(Magic).CopyTo(req, 0);
        BitConverter.GetBytes(enable).CopyTo(req, 4);
        if (enable != 0)
        {
            var bytes = Encoding.Unicode.GetBytes(path);
            Array.Copy(bytes, 0, req, 8, Math.Min(bytes.Length, 126));
        }

        var resp = new byte[HookRespSize];
        if (!Io(h, HOOK, req, resp, out _))
        {
            Console.WriteLine($"hook: call failed ({Marshal.GetLastWin32Error()})");
            return 1;
        }

        uint result = BitConverter.ToUInt32(resp, 0);
        string driver = Str(resp, 16, 40);
        if (enable == 0) { Console.WriteLine("all hooks removed"); return 0; }
        if (result != 0) { Console.WriteLine($"hook: driver said 0x{result:X8}"); return 1; }
        Console.WriteLine($"hooked {driver}  (slot {BitConverter.ToUInt32(resp, 4)})");
        return 0;
    }

    static int PrintStatus(SafeFileHandle h)
    {
        var resp = new byte[StatusSize];
        if (!Io(h, STATUS, MagicBuf(), resp, out uint ret)) return Fail("status");
        if (ret < 112) { Console.WriteLine($"short status reply ({ret})"); return 1; }

        Console.WriteLine($"version    = 0x{BitConverter.ToUInt32(resp, 4):X8}");
        Console.WriteLine($"hooked     = {BitConverter.ToUInt32(resp, 12)}");
        Console.WriteLine($"vendorHits = {BitConverter.ToUInt32(resp, 16)}");
        Console.WriteLine($"serialHits = {BitConverter.ToUInt32(resp, 20)}");
        Console.WriteLine($"ataHits    = {BitConverter.ToUInt32(resp, 24)}");
        Console.WriteLine($"vendor     = '{AsciiStr(resp, 32, 16)}'");
        Console.WriteLine($"product    = '{AsciiStr(resp, 48, 32)}'");
        Console.WriteLine($"serial     = '{AsciiStr(resp, 80, 32)}'");

        uint count = BitConverter.ToUInt32(resp, 8);
        for (int i = 0; i < count && i < 8; i++)
        {
            int at = 112 + i * 248;
            Console.WriteLine($"  slot{i}: driver={Str(resp, at, 40)} device={Str(resp, at + 80, 64)}");
            Console.WriteLine($"           calls={BitConverter.ToUInt32(resp, at + 208)} " +
                              $"hits={BitConverter.ToUInt32(resp, at + 212)} " +
                              $"last=0x{BitConverter.ToUInt32(resp, at + 216):X8} " +
                              $"st=0x{BitConverter.ToUInt32(resp, at + 220):X8}");
            Console.WriteLine($"           query: n={BitConverter.ToUInt32(resp, at + 224)} " +
                              $"prop={BitConverter.ToUInt32(resp, at + 228)} " +
                              $"in={BitConverter.ToUInt32(resp, at + 232)} " +
                              $"out={BitConverter.ToUInt32(resp, at + 236)} " +
                              $"st=0x{BitConverter.ToUInt32(resp, at + 240):X8}");
        }

        return 0;
    }

    static byte[] MagicBuf()
    {
        var b = new byte[4];
        BitConverter.GetBytes(Magic).CopyTo(b, 0);
        return b;
    }

    static void PutAscii(byte[] buf, int off, int len, string value)
    {
        var bytes = Encoding.ASCII.GetBytes(value);
        Array.Clear(buf, off, len);
        Array.Copy(bytes, 0, buf, off, Math.Min(bytes.Length, len - 1));
    }

    static string Str(byte[] buf, int off, int len)
    {
        int end = off;
        while (end < off + len && buf[end] != 0) end += 2;
        return Encoding.Unicode.GetString(buf, off, end - off);
    }

    static string AsciiStr(byte[] buf, int off, int len)
    {
        int end = off;
        while (end < off + len && buf[end] != 0) end++;
        return Encoding.ASCII.GetString(buf, off, end - off);
    }

    static string NewSerial()
    {
        const string alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ0123456789";
        var rnd = new Random();
        var sb = new StringBuilder("S");
        for (int i = 0; i < 15; i++) sb.Append(alphabet[rnd.Next(alphabet.Length)]);
        return sb.ToString();
    }

    static bool Io(SafeFileHandle h, uint code, byte[] req, byte[] resp, out uint ret) =>
        DeviceIoControl(h, code, req, (uint)req.Length, resp, (uint)resp.Length, out ret, IntPtr.Zero);

    static int Fail(string what)
    {
        Console.WriteLine($"{what}: failed ({Marshal.GetLastWin32Error()})");
        return 1;
    }
}