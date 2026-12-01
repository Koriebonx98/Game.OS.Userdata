using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace GameLauncher.Services
{
    /// <summary>
    /// Makes Goldberg-style Steam emulators (Goldberg, GBE) find room members over the Game.OS virtual LAN.
    /// These emulators discover peers with UDP broadcasts on port 47584 and also read extra targets from
    /// <c>steam_settings/custom_broadcasts.txt</c>, so listing the room's addresses there means games that have
    /// no "connect" command still see each other, like they do on Radmin VPN.
    /// </summary>
    public static class SteamEmuLanService
    {
        private const string BeginMarker = "# >>> Game.OS virtual LAN (managed) >>>";
        private const string EndMarker = "# <<< Game.OS virtual LAN <<<";

        /// <summary>Addresses to broadcast to: the subnet broadcast plus every other room member.</summary>
        public static IReadOnlyList<string> BuildTargets(int subnet, int ownVip, IEnumerable<int> peerVips)
        {
            var list = new List<string> { $"10.77.{subnet}.255" };
            foreach (var v in peerVips.Distinct().OrderBy(v => v))
                if (v is >= 1 and <= 254 && v != ownVip) list.Add($"10.77.{subnet}.{v}");
            return list;
        }

        /// <summary>Finds the game's <c>steam_settings</c> folder next to the exe (or one level up); null when it is not an emulated game.</summary>
        public static string? FindSettingsDir(string exePath)
        {
            string? dir = Path.GetDirectoryName(exePath);
            for (int i = 0; i < 2 && !string.IsNullOrEmpty(dir); i++, dir = Path.GetDirectoryName(dir))
            {
                string candidate = Path.Combine(dir, "steam_settings");
                if (Directory.Exists(candidate)) return candidate;
            }
            return null;
        }

        /// <summary>Writes the room addresses into <c>custom_broadcasts.txt</c>, keeping any lines the user added. Returns false when the game has no steam_settings.</summary>
        public static bool TryApply(string exePath, IEnumerable<string> targets)
        {
            try
            {
                var dir = FindSettingsDir(exePath);
                if (dir == null) return false;
                string file = Path.Combine(dir, "custom_broadcasts.txt");
                var kept = File.Exists(file) ? StripManaged(File.ReadAllLines(file)) : new List<string>();
                kept.Add(BeginMarker);
                kept.AddRange(targets);
                kept.Add(EndMarker);
                File.WriteAllLines(file, kept);
                return true;
            }
            catch (Exception ex)
            {
                DevLogService.Log("[SteamEmuLan] " + ex.Message);
                return false;
            }
        }

        /// <summary>Removes the Game.OS block so stale room addresses are not broadcast to later.</summary>
        public static void Clear(string exePath)
        {
            try
            {
                var dir = FindSettingsDir(exePath);
                string? file = dir == null ? null : Path.Combine(dir, "custom_broadcasts.txt");
                if (file == null || !File.Exists(file)) return;
                var kept = StripManaged(File.ReadAllLines(file));
                if (kept.Count == 0) File.Delete(file); else File.WriteAllLines(file, kept);
            }
            catch { /* best-effort */ }
        }

        internal static List<string> StripManaged(IEnumerable<string> lines)
        {
            var result = new List<string>();
            bool inside = false;
            foreach (var l in lines)
            {
                if (l.Trim() == BeginMarker) { inside = true; continue; }
                if (l.Trim() == EndMarker) { inside = false; continue; }
                if (!inside) result.Add(l);
            }
            return result;
        }
    }
}
