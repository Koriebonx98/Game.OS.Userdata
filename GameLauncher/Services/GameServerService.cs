using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Threading.Tasks;
using GameLauncher.Models;

namespace GameLauncher.Services
{
    /// <summary>Runs a game's saved servers (scripts/exes switched on in Game Settings) while its Group/LFG room is hosted.</summary>
    public static class GameServerService
    {
        private static readonly ConcurrentDictionary<string, Process> Running = new(StringComparer.OrdinalIgnoreCase);
        private static readonly ConcurrentDictionary<string, string> ServerAddresses = new(StringComparer.OrdinalIgnoreCase);

        private static string Key(string game, string id) => game + "\u001f" + id;

        private static System.Collections.Generic.List<GameServerEntry> Enabled(string game) =>
            GameSettingsService.Load(game).Servers.Where(e => e.Enabled && !string.IsNullOrWhiteSpace(e.File)).ToList();

        /// <summary>True when the game has at least one saved server switched on.</summary>
        public static bool HasEnabled(string game) => Enabled(game).Count > 0;

        public static bool IsRunning(string game) =>
            Running.Any(kv => kv.Key.StartsWith(game + "\u001f", StringComparison.OrdinalIgnoreCase) && !kv.Value.HasExited);

        private static bool PortOpen(int port)
        {
            try
            {
                var ip = IPGlobalProperties.GetIPGlobalProperties();
                return ip.GetActiveUdpListeners().Any(e => e.Port == port) || ip.GetActiveTcpListeners().Any(e => e.Port == port);
            }
            catch { return false; }
        }

        private static bool EntryReady(string game, GameServerEntry e) =>
            Running.TryGetValue(Key(game, e.Id), out var p) && !p.HasExited && (e.Port <= 0 || PortOpen(e.Port));

        /// <summary>Every enabled server is alive and, when a port is configured, listening on it.</summary>
        public static bool IsReady(string game)
        {
            var list = Enabled(game);
            return list.Count > 0 && list.All(e => EntryReady(game, e));
        }

        /// <summary>Waits until the enabled servers listen on their ports (or, with no port set, survive a short startup grace).</summary>
        public static async Task<bool> WaitUntilReadyAsync(string game, TimeSpan timeout)
        {
            var list = Enabled(game);
            var end = DateTime.UtcNow + timeout;
            if (list.All(e => e.Port <= 0)) { await Task.Delay(TimeSpan.FromSeconds(4)); return IsRunning(game); }
            while (DateTime.UtcNow < end)
            {
                if (!IsRunning(game)) return false;
                if (list.All(e => EntryReady(game, e))) return true;
                await Task.Delay(500);
            }
            return false;
        }

        /// <summary>Starts every enabled server for the game. Returns false when none is enabled or one failed to start.</summary>
        public static bool TryStart(string game, string address, out string message, bool force = false)
        {
            message = "";
            var list = Enabled(game);
            if (list.Count == 0) return false;
            var messages = new System.Collections.Generic.List<string>();
            bool ok = true;
            foreach (var e in list)
            {
                ok &= TryStartOne(game, e, address, out var m);
                messages.Add($"{e.Name}: {m}");
            }
            message = string.Join("; ", messages);
            return ok;
        }

        private static bool TryStartOne(string game, GameServerEntry e, string address, out string message)
        {
            string key = Key(game, e.Id);
            if (!File.Exists(e.File)) { message = "file not found"; return false; }
            if (Running.TryGetValue(key, out var existing) && !existing.HasExited)
            {
                if (!ServerAddresses.TryGetValue(key, out var runningAddress)
                    || !string.Equals(runningAddress, address, StringComparison.OrdinalIgnoreCase))
                { message = "already running with a different address; stop it and start the room again"; return false; }
                message = "already running";
                return true;
            }
            try
            {
                string args = RoomConnectionService.ExpandAddress(e.Args ?? "", address)
                    .Replace("$PORT", e.Port.ToString(), StringComparison.OrdinalIgnoreCase);
                string ext = Path.GetExtension(e.File).ToLowerInvariant();
                var psi = ext == ".ps1"
                    ? new ProcessStartInfo(OperatingSystem.IsWindows() ? "powershell.exe" : "pwsh",
                        $"-NoProfile -ExecutionPolicy Bypass -File \"{e.File}\" {args}")
                    : ext is ".bat" or ".cmd" && OperatingSystem.IsWindows()
                    ? new ProcessStartInfo("cmd.exe", $"/c \"{e.File}\" {args}")
                    : new ProcessStartInfo(e.File, args);
                psi.WorkingDirectory = Path.GetDirectoryName(e.File) ?? "";
                psi.UseShellExecute = ext is not (".exe" or ".bat" or ".cmd" or ".ps1");
                var proc = Process.Start(psi);
                if (proc == null) { message = "could not start"; return false; }
                Running[key] = proc;
                ServerAddresses[key] = address;
                message = "started";
                return true;
            }
            catch (Exception ex) { message = "could not start: " + ex.Message; return false; }
        }

        public static void Stop(string game)
        {
            foreach (var key in Running.Keys.Where(k => k.StartsWith(game + "\u001f", StringComparison.OrdinalIgnoreCase)).ToList())
            {
                ServerAddresses.TryRemove(key, out _);
                if (!Running.TryRemove(key, out var p)) continue;
                try { if (!p.HasExited) p.Kill(true); } catch { }
                p.Dispose();
            }
        }
    }
}
