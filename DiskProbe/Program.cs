// DiskProbe - shows exactly what a protection sees when it asks the storage
// stack for disk identity. Used to verify the rrhwid kernel hook.
//
//   DiskProbe            storage descriptor + ATA identify for every physical drive
//   DiskProbe vol        same, but through \\.\C: (the path most protections use)

using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace DiskProbe;

internal static class Program
{
    const uint GENERIC_READ = 0x80000000;
    const uint GENERIC_WRITE = 0x40000000;
    const uint FILE_SHARE_READ = 1;
    const uint FILE_SHARE_WRITE = 2;
    const uint OPEN_EXISTING = 3;
    const uint FILE_ATTRIBUTE_NORMAL = 0x80;

    const uint IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400;
    const uint IOCTL_ATA_PASS_THROUGH_DIRECT = 0x0007D014;

    const uint STORAGE_DEVICE_PROPERTY = 0;
    const uint STORAGE_DEVICE_UNIQUE_ID = 5;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share,
        IntPtr sa, uint disp, uint flags, IntPtr tmpl);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[]? inBuf, uint inSize,
        byte[]? outBuf, uint outSize, out uint ret, IntPtr ov);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool GetVolumeInformationW(string root, StringBuilder? label, int labelSize,
        out uint serial, out uint maxLen, out uint flags, StringBuilder? fs, int fsSize);

    static int Main(string[] args)
    {
        bool viaVolume = args.Any(a => a.Equals("vol", StringComparison.OrdinalIgnoreCase));
        bool dumpUnique = args.Any(a => a.Equals("unique", StringComparison.OrdinalIgnoreCase));

        Console.WriteLine("== volumes ==");
        foreach (var d in DriveInfo.GetDrives())
        {
            if (d.DriveType != DriveType.Fixed || !d.IsReady) continue;
            GetVolumeInformationW(d.Name, null, 0, out uint serial, out _, out _, null, 0);
            Console.WriteLine($"  {d.Name,-4} fs={d.DriveFormat,-5} volumeSerial={serial:X8}");
        }

        if (viaVolume)
        {
            foreach (var d in DriveInfo.GetDrives())
            {
                if (d.DriveType != DriveType.Fixed || !d.IsReady) continue;
                string path = @"\\.\" + d.Name.TrimEnd('\\');
                Console.WriteLine($"== {path} ==");
                Describe(path, null, dumpUnique);
            }
        }
        else
        {
            for (int i = 0; i < 6; i++)
            {
                string path = @"\\.\PhysicalDrive" + i;
                using var h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
                if (h.IsInvalid) continue;
                Console.WriteLine($"== {path} ==");
                Describe(path, h, dumpUnique);
            }
        }

        return 0;
    }

    static void Describe(string path, SafeFileHandle? existing, bool dumpUnique)
    {
        SafeFileHandle h = existing ?? CreateFileW(path, GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);

        try
        {
            if (h.IsInvalid)
            {
                Console.WriteLine($"  open failed: {Marshal.GetLastWin32Error()}");
                return;
            }

            StorageDescriptor(h, STORAGE_DEVICE_PROPERTY, "device");
            if (dumpUnique) RawDescriptor(h, STORAGE_DEVICE_UNIQUE_ID, "unique");
            AtaIdentify(h);
        }
        finally
        {
            if (existing is null) h.Dispose();
        }
    }

    static void StorageDescriptor(SafeFileHandle h, uint propertyId, string label)
    {
        var query = new byte[12];
        BitConverter.GetBytes(propertyId).CopyTo(query, 0);
        BitConverter.GetBytes(0u).CopyTo(query, 4); // PropertyStandardQuery

        var outBuf = new byte[2048];
        if (!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, query, (uint)query.Length,
                outBuf, (uint)outBuf.Length, out uint ret, IntPtr.Zero) || ret < 28)
        {
            Console.WriteLine($"  {label}: query failed ({Marshal.GetLastWin32Error()})");
            return;
        }

        uint version = BitConverter.ToUInt32(outBuf, 0);
        uint size = BitConverter.ToUInt32(outBuf, 4);
        uint vendorOff = BitConverter.ToUInt32(outBuf, 12);
        uint productOff = BitConverter.ToUInt32(outBuf, 16);
        uint revisionOff = BitConverter.ToUInt32(outBuf, 20);
        uint serialOff = BitConverter.ToUInt32(outBuf, 24);
        byte bus = outBuf[28];

        if (size > ret) size = ret;

        Console.WriteLine($"  {label}: version=0x{version:X} size={size} bus={bus}");
        Console.WriteLine($"    vendor   = '{Ascii(outBuf, size, vendorOff)}'");
        Console.WriteLine($"    product  = '{Ascii(outBuf, size, productOff)}'");
        Console.WriteLine($"    revision = '{Ascii(outBuf, size, revisionOff)}'");
        Console.WriteLine($"    serial   = '{Ascii(outBuf, size, serialOff)}'");
    }

    static string Ascii(byte[] buf, uint size, uint off)
    {
        if (off == 0 || off >= size) return "";
        int end = (int)off;
        while (end < size && buf[end] != 0) end++;
        return Encoding.ASCII.GetString(buf, (int)off, end - (int)off).Trim();
    }

    static void RawDescriptor(SafeFileHandle h, uint propertyId, string label)
    {
        var query = new byte[12];
        BitConverter.GetBytes(propertyId).CopyTo(query, 0);

        var outBuf = new byte[4096];
        if (!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, query, (uint)query.Length,
                outBuf, (uint)outBuf.Length, out uint ret, IntPtr.Zero))
        {
            Console.WriteLine($"    {label}: query failed ({Marshal.GetLastWin32Error()})");
            return;
        }

        Console.WriteLine($"    {label}: {ret} bytes");
        int show = (int)Math.Min(ret, 320u);
        for (int row = 0; row < show; row += 16)
        {
            var hex = new StringBuilder();
            var ascii = new StringBuilder();
            for (int i = 0; i < 16; i++)
            {
                int at = row + i;
                if (at < show)
                {
                    hex.Append(outBuf[at].ToString("X2")).Append(' ');
                    byte b = outBuf[at];
                    ascii.Append(b >= 32 && b < 127 ? (char)b : '.');
                }
                else { hex.Append("   "); ascii.Append(' '); }
            }
            Console.WriteLine($"      {row:X4}  {hex} {ascii}");
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    struct AtaPassThroughDirect
    {
        public ushort Length;
        public ushort AtaFlags;
        public byte PathId;
        public byte TargetId;
        public byte ReservedAsUchar;
        public uint DataTransferLength;
        public uint TimeOutValue;
        public uint ReservedAsUlong;
        public IntPtr DataBuffer;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)] public byte[] PreviousTaskFile;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)] public byte[] CurrentTaskFile;
    }

    static void AtaIdentify(SafeFileHandle h)
    {
        var data = new byte[512];
        var handle = GCHandle.Alloc(data, GCHandleType.Pinned);
        try
        {
            var req = new AtaPassThroughDirect
            {
                AtaFlags = 0x02, // ATA_FLAGS_DATA_IN
                DataTransferLength = 512,
                TimeOutValue = 5,
                DataBuffer = handle.AddrOfPinnedObject(),
                PreviousTaskFile = new byte[8],
                CurrentTaskFile = new byte[8],
            };
            req.Length = (ushort)Marshal.SizeOf<AtaPassThroughDirect>();
            req.CurrentTaskFile[6] = 0xEC; // IDENTIFY DEVICE

            int size = Marshal.SizeOf<AtaPassThroughDirect>();
            var buf = new byte[size];
            IntPtr p = Marshal.AllocHGlobal(size);
            try
            {
                Marshal.StructureToPtr(req, p, false);
                Marshal.Copy(p, buf, 0, size);

                if (!DeviceIoControl(h, IOCTL_ATA_PASS_THROUGH_DIRECT, buf, (uint)buf.Length,
                        buf, (uint)buf.Length, out _, IntPtr.Zero))
                {
                    Console.WriteLine($"    ata: failed ({Marshal.GetLastWin32Error()})");
                    return;
                }
            }
            finally { Marshal.FreeHGlobal(p); }

            var model = new StringBuilder();
            for (int w = 27; w <= 46; w++) model.Append((char)data[w * 2 + 1]).Append((char)data[w * 2]);
            var serial = new StringBuilder();
            for (int w = 10; w <= 19; w++) serial.Append((char)data[w * 2 + 1]).Append((char)data[w * 2]);
            var fw = new StringBuilder();
            for (int w = 23; w <= 26; w++) fw.Append((char)data[w * 2 + 1]).Append((char)data[w * 2]);

            Console.WriteLine($"    ata: model='{model.ToString().Trim()}' fw='{fw.ToString().Trim()}' serial='{serial.ToString().Trim()}'");
        }
        finally { handle.Free(); }
    }
}