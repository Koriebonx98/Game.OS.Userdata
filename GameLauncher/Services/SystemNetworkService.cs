using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Security;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace GameLauncher.Services;

public sealed record WifiNetworkInfo(string Ssid, int Signal, string Security, bool Connected)
{
    public bool IsOpen => string.IsNullOrWhiteSpace(Security) || Security == "--" || Security.Equals("Open", StringComparison.OrdinalIgnoreCase);
}
public sealed record BluetoothDeviceInfo(string Name, string Address, bool Connected);
public sealed record VpnProfileInfo(string Name, bool Active);

/// <summary>
/// Thin wrapper over the operating system's own network tooling (netsh / nmcli / bluetoothctl / rasdial)
/// so Settings → Network can scan and connect Wi-Fi, Bluetooth devices and VPN profiles.
/// Arguments are always passed through <see cref="ProcessStartInfo.ArgumentList"/> (never a shell string).
/// </summary>
public static class SystemNetworkService
{
    private static bool IsWindows => OperatingSystem.IsWindows();
    private static bool IsLinux   => OperatingSystem.IsLinux();
    private static bool IsMac     => OperatingSystem.IsMacOS();

    // ── Process helper ────────────────────────────────────────────────────
    private static async Task<(int Code, string Output)> RunAsync(string file, params string[] args)
    {
        try
        {
            var psi = new ProcessStartInfo(file)
            {
                RedirectStandardOutput = true,
                RedirectStandardError  = true,
                UseShellExecute        = false,
                CreateNoWindow         = true,
            };
            foreach (var a in args) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi);
            if (p == null) return (-1, "");
            var stdout = p.StandardOutput.ReadToEndAsync();
            var stderr = p.StandardError.ReadToEndAsync();
            using var cts = new System.Threading.CancellationTokenSource(TimeSpan.FromSeconds(25));
            try { await p.WaitForExitAsync(cts.Token); }
            catch (OperationCanceledException) { try { p.Kill(true); } catch { } return (-2, "Timed out."); }
            string o = await stdout, e = await stderr;
            return (p.ExitCode, string.IsNullOrWhiteSpace(o) ? e : o);
        }
        catch (Exception ex) { return (-1, ex.Message); }
    }

    private static Task<(int Code, string Output)> PowerShellAsync(string script) =>
        RunAsync("powershell", "-NoProfile", "-NonInteractive", "-Command", script);

    // ── Status ────────────────────────────────────────────────────────────
    /// <summary>One-line summary of the active connection(s), e.g. "Wi-Fi · 192.168.1.20".</summary>
    public static string GetConnectionSummary()
    {
        try
        {
            var active = NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up &&
                            n.NetworkInterfaceType is not (NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel))
                .Select(n => new
                {
                    Kind = n.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 ? "Wi-Fi"
                         : n.NetworkInterfaceType == NetworkInterfaceType.Ethernet ? "Ethernet" : n.Name,
                    Ip = n.GetIPProperties().UnicastAddresses
                          .FirstOrDefault(a => a.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)?.Address.ToString(),
                })
                .Where(x => x.Ip != null)
                .ToList();
            if (active.Count == 0) return "Not connected";
            return string.Join("  ·  ", active.Select(a => $"{a.Kind} {a.Ip}"));
        }
        catch { return "Unknown"; }
    }

    // ── Wi-Fi ─────────────────────────────────────────────────────────────
    public static async Task<List<WifiNetworkInfo>> ScanWifiAsync()
    {
        var list = new List<WifiNetworkInfo>();
        if (IsLinux)
        {
            var (code, o) = await RunAsync("nmcli", "-t", "-f", "IN-USE,SSID,SIGNAL,SECURITY", "dev", "wifi", "list", "--rescan", "yes");
            if (code != 0) return list;
            foreach (var line in o.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var f = SplitNmcli(line);
                if (f.Count < 4 || string.IsNullOrWhiteSpace(f[1])) continue;
                int.TryParse(f[2], out int sig);
                list.Add(new WifiNetworkInfo(f[1], sig, f[3], f[0].Trim() == "*"));
            }
        }
        else if (IsWindows)
        {
            var (_, cur) = await RunAsync("netsh", "wlan", "show", "interfaces");
            string connected = cur.Split('\n').Select(l => l.Trim())
                .Where(l => l.StartsWith("SSID", StringComparison.OrdinalIgnoreCase) && !l.StartsWith("SSID name", StringComparison.OrdinalIgnoreCase) && !l.StartsWith("BSSID", StringComparison.OrdinalIgnoreCase))
                .Select(l => l[(l.IndexOf(':') + 1)..].Trim()).FirstOrDefault() ?? "";
            var (code, o) = await RunAsync("netsh", "wlan", "show", "networks", "mode=bssid");
            if (code != 0) return list;
            string? ssid = null, auth = ""; int signal = 0;
            void Flush() { if (!string.IsNullOrWhiteSpace(ssid) && list.All(x => x.Ssid != ssid)) list.Add(new WifiNetworkInfo(ssid!, signal, auth!, ssid == connected)); }
            foreach (var raw in o.Split('\n'))
            {
                var l = raw.Trim();
                int c = l.IndexOf(':');
                if (c < 0) continue;
                string key = l[..c].Trim(), val = l[(c + 1)..].Trim();
                if (key.StartsWith("SSID", StringComparison.OrdinalIgnoreCase) && !key.StartsWith("SSID name", StringComparison.OrdinalIgnoreCase))
                { Flush(); ssid = val; auth = ""; signal = 0; }
                else if (key.Equals("Authentication", StringComparison.OrdinalIgnoreCase)) auth = val;
                else if (key.Equals("Signal", StringComparison.OrdinalIgnoreCase) && signal == 0) int.TryParse(val.TrimEnd('%'), out signal);
            }
            Flush();
        }
        return list.OrderByDescending(n => n.Connected).ThenByDescending(n => n.Signal).ToList();
    }

    public static async Task<(bool Ok, string Message)> ConnectWifiAsync(string ssid, string? password)
    {
        if (IsLinux)
        {
            var args = new List<string> { "dev", "wifi", "connect", ssid };
            if (!string.IsNullOrEmpty(password)) { args.Add("password"); args.Add(password); }
            var (code, o) = await RunAsync("nmcli", args.ToArray());
            return (code == 0, code == 0 ? $"Connected to {ssid}." : Trim(o));
        }
        if (IsWindows)
        {
            if (!string.IsNullOrEmpty(password))
            {
                string xml = $"<?xml version=\"1.0\"?><WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\"><name>{SecurityElement.Escape(ssid)}</name>" +
                             $"<SSIDConfig><SSID><name>{SecurityElement.Escape(ssid)}</name></SSID></SSIDConfig><connectionType>ESS</connectionType><connectionMode>auto</connectionMode>" +
                             "<MSM><security><authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption><useOneX>false</useOneX></authEncryption>" +
                             $"<sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>{SecurityElement.Escape(password)}</keyMaterial></sharedKey></security></MSM></WLANProfile>";
                string tmp = Path.Combine(Path.GetTempPath(), $"gameos-wifi-{Guid.NewGuid():N}.xml");
                try
                {
                    await File.WriteAllTextAsync(tmp, xml, Encoding.UTF8);
                    var (ac, ao) = await RunAsync("netsh", "wlan", "add", "profile", $"filename={tmp}");
                    if (ac != 0) return (false, Trim(ao));
                }
                finally { try { File.Delete(tmp); } catch { } }
            }
            var (code, o) = await RunAsync("netsh", "wlan", "connect", $"name={ssid}");
            return (code == 0, code == 0 ? $"Connecting to {ssid}…" : Trim(o));
        }
        OpenSystemSettings("wifi");
        return (false, "Opened system network settings.");
    }

    public static async Task<(bool Ok, string Message)> DisconnectWifiAsync()
    {
        if (IsLinux)
        {
            var (code, o) = await RunAsync("nmcli", "dev", "disconnect", "wlan0");
            return (code == 0, code == 0 ? "Disconnected." : Trim(o));
        }
        if (IsWindows)
        {
            var (code, o) = await RunAsync("netsh", "wlan", "disconnect");
            return (code == 0, code == 0 ? "Disconnected." : Trim(o));
        }
        return (false, "Not supported on this platform.");
    }

    // ── Bluetooth ─────────────────────────────────────────────────────────
    public static async Task<List<BluetoothDeviceInfo>> ListBluetoothAsync()
    {
        var list = new List<BluetoothDeviceInfo>();
        if (IsLinux)
        {
            var (code, o) = await RunAsync("bluetoothctl", "devices");
            if (code != 0) return list;
            foreach (var line in o.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var parts = line.Trim().Split(' ', 3);
                if (parts.Length < 3 || parts[0] != "Device") continue;
                var (_, info) = await RunAsync("bluetoothctl", "info", parts[1]);
                list.Add(new BluetoothDeviceInfo(parts[2], parts[1], info.Contains("Connected: yes")));
            }
        }
        else if (IsWindows)
        {
            var (code, o) = await PowerShellAsync("Get-PnpDevice -Class Bluetooth -PresentOnly | Where-Object { $_.FriendlyName } | Select-Object FriendlyName,InstanceId,Status | ConvertTo-Json -Compress");
            if (code != 0 || string.IsNullOrWhiteSpace(o)) return list;
            try
            {
                using var doc = JsonDocument.Parse(o);
                var items = doc.RootElement.ValueKind == JsonValueKind.Array ? doc.RootElement.EnumerateArray().ToList() : new List<JsonElement> { doc.RootElement };
                foreach (var e in items)
                {
                    string name = e.GetProperty("FriendlyName").GetString() ?? "";
                    if (name.Contains("Enumerator", StringComparison.OrdinalIgnoreCase) || name.Contains("Radio", StringComparison.OrdinalIgnoreCase)) continue;
                    list.Add(new BluetoothDeviceInfo(name, e.GetProperty("InstanceId").GetString() ?? "", e.GetProperty("Status").GetString() == "OK"));
                }
            }
            catch { }
        }
        return list;
    }

    public static async Task<(bool Ok, string Message)> SetBluetoothConnectedAsync(BluetoothDeviceInfo dev, bool connect)
    {
        if (IsLinux)
        {
            var (code, o) = await RunAsync("bluetoothctl", connect ? "connect" : "disconnect", dev.Address);
            return (code == 0, code == 0 ? (connect ? $"Connected to {dev.Name}." : $"Disconnected {dev.Name}.") : Trim(o));
        }
        OpenSystemSettings("bluetooth");
        return (false, "Pair or connect devices in the system Bluetooth settings that just opened.");
    }

    // ── VPN ───────────────────────────────────────────────────────────────
    public static async Task<List<VpnProfileInfo>> ListVpnAsync()
    {
        var list = new List<VpnProfileInfo>();
        if (IsLinux)
        {
            var (code, o) = await RunAsync("nmcli", "-t", "-f", "NAME,TYPE,ACTIVE", "con", "show");
            if (code != 0) return list;
            foreach (var line in o.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var f = SplitNmcli(line);
                if (f.Count >= 3 && (f[1] == "vpn" || f[1] == "wireguard"))
                    list.Add(new VpnProfileInfo(f[0], f[2] == "yes"));
            }
        }
        else if (IsWindows)
        {
            var (code, o) = await PowerShellAsync("Get-VpnConnection | Select-Object Name,ConnectionStatus | ConvertTo-Json -Compress");
            if (code != 0 || string.IsNullOrWhiteSpace(o)) return list;
            try
            {
                using var doc = JsonDocument.Parse(o);
                var items = doc.RootElement.ValueKind == JsonValueKind.Array ? doc.RootElement.EnumerateArray().ToList() : new List<JsonElement> { doc.RootElement };
                foreach (var e in items)
                    list.Add(new VpnProfileInfo(e.GetProperty("Name").GetString() ?? "", e.GetProperty("ConnectionStatus").ToString() is "Connected" or "2"));
            }
            catch { }
        }
        return list;
    }

    public static async Task<(bool Ok, string Message)> SetVpnAsync(string name, bool up)
    {
        if (IsLinux)
        {
            var (code, o) = await RunAsync("nmcli", "con", up ? "up" : "down", "id", name);
            return (code == 0, code == 0 ? (up ? $"VPN {name} connected." : $"VPN {name} disconnected.") : Trim(o));
        }
        if (IsWindows)
        {
            var (code, o) = up ? await RunAsync("rasdial", name) : await RunAsync("rasdial", name, "/disconnect");
            return (code == 0, code == 0 ? (up ? $"VPN {name} connected." : $"VPN {name} disconnected.") : Trim(o));
        }
        OpenSystemSettings("vpn");
        return (false, "Opened system network settings.");
    }

    // ── System settings fallback ──────────────────────────────────────────
    public static void OpenSystemSettings(string page)
    {
        try
        {
            if (IsWindows)
            {
                string uri = page switch { "bluetooth" => "ms-settings:bluetooth", "vpn" => "ms-settings:network-vpn", _ => "ms-settings:network-wifi" };
                Process.Start(new ProcessStartInfo(uri) { UseShellExecute = true });
            }
            else if (IsMac)
                Process.Start(new ProcessStartInfo("open", page == "bluetooth" ? "x-apple.systempreferences:com.apple.BluetoothSettings" : "x-apple.systempreferences:com.apple.Network-Settings.extension") { UseShellExecute = false });
            else
            {
                string tool = page == "bluetooth" ? "gnome-control-center bluetooth" : "gnome-control-center network";
                var parts = tool.Split(' ');
                Process.Start(new ProcessStartInfo(parts[0], parts[1]) { UseShellExecute = false });
            }
        }
        catch { /* best effort */ }
    }

    // nmcli -t escapes ':' inside values as '\:'.
    private static List<string> SplitNmcli(string line)
    {
        var res = new List<string>(); var sb = new StringBuilder();
        for (int i = 0; i < line.Length; i++)
        {
            if (line[i] == '\\' && i + 1 < line.Length) { sb.Append(line[++i]); }
            else if (line[i] == ':') { res.Add(sb.ToString()); sb.Clear(); }
            else sb.Append(line[i]);
        }
        res.Add(sb.ToString());
        return res;
    }

    private static string Trim(string s)
    {
        s = (s ?? "").Trim();
        return s.Length == 0 ? "Operation failed." : s.Length > 160 ? s[..160] + "…" : s;
    }
}
