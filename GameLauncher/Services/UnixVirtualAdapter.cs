using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace GameLauncher.Services
{
    /// <summary>A native IP tunnel, owned by this process and removed when its descriptor closes.</summary>
    internal sealed class UnixVirtualAdapter : IDisposable
    {
        private int _fd = -1;
        private bool _routeAdded;
        private string _network = "";
        public string Name { get; private set; } = "";

        public static UnixVirtualAdapter Create(string ip, int subnet)
        {
            var adapter = new UnixVirtualAdapter();
            try
            {
                if (OperatingSystem.IsLinux()) adapter.OpenLinux();
                else if (OperatingSystem.IsMacOS()) adapter.OpenMac();
                else throw new PlatformNotSupportedException("Native virtual LAN is unavailable on this platform.");

                if (OperatingSystem.IsLinux())
                {
                    string ipTool = File.Exists("/usr/sbin/ip") ? "/usr/sbin/ip"
                        : File.Exists("/sbin/ip") ? "/sbin/ip"
                        : File.Exists("/usr/bin/ip") ? "/usr/bin/ip"
                        : throw new IOException("The ip utility is required to configure the virtual LAN.");
                    Run(ipTool, "address", "add", ip + "/24", "dev", adapter.Name);
                    Run(ipTool, "link", "set", "dev", adapter.Name, "mtu", "1280", "up");
                }
                else
                {
                    Run("/sbin/ifconfig", adapter.Name, "inet", ip, ip, "netmask", "255.255.255.0", "mtu", "1280", "up");
                    adapter._network = $"10.77.{subnet}.0/24";
                    Run("/sbin/route", "-n", "add", "-net", adapter._network, "-interface", adapter.Name);
                    adapter._routeAdded = true;
                }
                return adapter;
            }
            catch
            {
                adapter.Dispose();
                throw;
            }
        }

        private void OpenLinux()
        {
            _fd = Native.open("/dev/net/tun", 2 | 0x80000);
            if (_fd < 0) throw Error("Could not open /dev/net/tun");
            var ifreq = new byte[80];
            ifreq[16] = 0x01; // IFF_TUN | IFF_NO_PI
            ifreq[17] = 0x10;
            if (Native.ioctl(_fd, 0x400454ca, ifreq) < 0) throw Error("Could not create TUN interface (CAP_NET_ADMIN required)");
            Name = ReadName(ifreq);
            if (Name.Length == 0) throw new IOException("The kernel did not provide a TUN interface name.");
        }

        private void OpenMac()
        {
            _fd = Native.socket(32, 2, 2); // AF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL
            if (_fd < 0) throw Error("Could not create utun socket");
            if (Native.fcntl(_fd, 2, 1) < 0) throw Error("Could not mark utun socket close-on-exec");
            var info = new byte[100];
            Encoding.ASCII.GetBytes("com.apple.net.utun_control").CopyTo(info, 4);
            if (Native.ioctl(_fd, 0xc0644e03, info) < 0) throw Error("Could not locate utun control");
            var address = new byte[32];
            address[0] = 32; address[1] = 32; address[2] = 2;
            Array.Copy(info, 0, address, 4, 4);
            if (Native.connect(_fd, address, (uint)address.Length) < 0) throw Error("Could not create utun interface");
            var name = new byte[32];
            uint len = (uint)name.Length;
            if (Native.getsockopt(_fd, 2, 2, name, ref len) < 0) throw Error("Could not get utun interface name");
            Name = ReadName(name);
            if (Name.Length == 0) throw new IOException("The kernel did not provide a utun interface name.");
        }

        private static string ReadName(byte[] bytes)
        {
            int end = Array.IndexOf(bytes, (byte)0);
            return Encoding.ASCII.GetString(bytes, 0, end < 0 ? bytes.Length : end);
        }

        public byte[]? ReadPacket()
        {
            var poll = new PollFd { Fd = _fd, Events = 1 };
            int ready = Native.poll(ref poll, 1, 250);
            if (ready == 0) return null;
            if (ready < 0) throw Error("Could not wait for virtual LAN packets");
            if ((poll.Revents & 1) == 0) throw new IOException($"Virtual LAN poll failed ({poll.Revents}).");
            var buffer = new byte[65540];
            long count = Native.read(_fd, buffer, (nuint)buffer.Length);
            if (count < 0) throw Error("Could not read virtual LAN packet");
            return DecodePacket(buffer, (int)count, OperatingSystem.IsMacOS());
        }

        public void WritePacket(byte[] packet, int offset)
        {
            var buffer = EncodePacket(packet, offset, OperatingSystem.IsMacOS());
            long written = Native.write(_fd, buffer, (nuint)buffer.Length);
            if (written < 0) throw Error("Could not write virtual LAN packet");
            if (written != buffer.Length) throw new IOException("Incomplete virtual LAN packet write.");
        }

        internal static byte[]? DecodePacket(byte[] buffer, int count, bool mac)
        {
            int offset = mac ? 4 : 0;
            if (count <= offset) return null;
            if (mac && (buffer[0] != 0 || buffer[1] != 0 || buffer[2] != 0 || buffer[3] != 2)) return null;
            var packet = new byte[count - offset];
            Buffer.BlockCopy(buffer, offset, packet, 0, packet.Length);
            return packet;
        }

        internal static byte[] EncodePacket(byte[] packet, int offset, bool mac)
        {
            int length = packet.Length - offset;
            var buffer = new byte[length + (mac ? 4 : 0)];
            if (mac) buffer[3] = 2;
            Buffer.BlockCopy(packet, offset, buffer, buffer.Length - length, length);
            return buffer;
        }

        private static Exception Error(string message) => new IOException(message + ": " + new Win32Exception(Marshal.GetLastPInvokeError()).Message);

        private static void Run(string program, params string[] args)
        {
            var info = new ProcessStartInfo(program) { UseShellExecute = false, RedirectStandardError = true, RedirectStandardOutput = true, CreateNoWindow = true };
            foreach (var arg in args) info.ArgumentList.Add(arg);
            using var process = Process.Start(info) ?? throw new IOException($"Could not start {program}.");
            var errorTask = process.StandardError.ReadToEndAsync();
            var outputTask = process.StandardOutput.ReadToEndAsync();
            if (!process.WaitForExit(10000))
            {
                process.Kill();
                process.WaitForExit();
                throw new IOException($"{program} timed out.");
            }
            string error = errorTask.GetAwaiter().GetResult();
            string output = outputTask.GetAwaiter().GetResult();
            if (process.ExitCode != 0) throw new IOException($"{program} failed: {(!string.IsNullOrWhiteSpace(error) ? error : output).Trim()}");
        }

        public void Dispose()
        {
            if (_routeAdded)
            {
                try { Run("/sbin/route", "-n", "delete", "-net", _network, "-interface", Name); }
                catch (Exception ex) { DevLogService.Log("[VirtualNetwork] Could not remove route: " + ex.Message); }
                _routeAdded = false;
            }
            if (_fd >= 0) { Native.close(_fd); _fd = -1; }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PollFd { public int Fd; public short Events; public short Revents; }

        private static class Native
        {
            [DllImport("libc", SetLastError = true)] public static extern int open(string path, int flags);
            [DllImport("libc", SetLastError = true)] public static extern int socket(int domain, int type, int protocol);
            [DllImport("libc", SetLastError = true)] public static extern int fcntl(int fd, int command, int arg);
            [DllImport("libc", SetLastError = true)] public static extern int ioctl(int fd, nuint request, [In, Out] byte[] arg);
            [DllImport("libc", SetLastError = true)] public static extern int connect(int fd, byte[] address, uint length);
            [DllImport("libc", SetLastError = true)] public static extern int getsockopt(int fd, int level, int name, [Out] byte[] value, ref uint length);
            [DllImport("libc", SetLastError = true)] public static extern int poll(ref PollFd fds, uint count, int timeout);
            [DllImport("libc", SetLastError = true)] public static extern long read(int fd, [Out] byte[] buffer, nuint count);
            [DllImport("libc", SetLastError = true)] public static extern long write(int fd, byte[] buffer, nuint count);
            [DllImport("libc", SetLastError = true)] public static extern int close(int fd);
        }
    }
}
