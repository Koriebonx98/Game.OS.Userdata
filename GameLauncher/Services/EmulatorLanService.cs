using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace GameLauncher.Services
{
    /// <summary>Points emulator LAN play at the Game.OS virtual LAN adapter so room members find each other.</summary>
    public static class EmulatorLanService
    {
        /// <summary>True for emulators whose LAN adapter Game.OS can set before launch (Ryujinx/Ryubing, Yuzu family).</summary>
        public static bool IsSupported(string emulatorPath) => Kind(emulatorPath) != null;

        private static string? Kind(string emulatorPath)
        {
            string n = Path.GetFileNameWithoutExtension(emulatorPath ?? "").ToLowerInvariant();
            if (n.StartsWith("ryujinx") || n.StartsWith("ryubing")) return "ryujinx";
            if (n.StartsWith("yuzu") || n.StartsWith("eden") || n.StartsWith("suyu") || n.StartsWith("sudachi") || n.StartsWith("citron")) return "yuzu";
            return null;
        }

        /// <summary>Emulator's config folder (portable folder first, then AppData), or null when unknown.</summary>
        public static string? ConfigFolder(string emulatorPath)
        {
            string dir = Path.GetDirectoryName(emulatorPath) ?? "";
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            switch (Kind(emulatorPath))
            {
                case "ryujinx":
                    string portable = Path.Combine(dir, "portable");
                    return Directory.Exists(portable) ? portable : Path.Combine(appData, "Ryujinx");
                case "yuzu":
                    string user = Path.Combine(dir, "user");
                    return Directory.Exists(user) ? user : Path.Combine(appData, Path.GetFileNameWithoutExtension(emulatorPath));
                default: return Directory.Exists(dir) ? dir : null;
            }
        }

        /// <summary>True when Ryujinx's multiplayer mode is set to LAN (LdnMitm). Other emulators have no separate mode.</summary>
        public static bool IsLanModeOn(string emulatorPath)
        {
            if (Kind(emulatorPath) != "ryujinx") return true;
            try
            {
                string file = Path.Combine(ConfigFolder(emulatorPath) ?? "", "Config.json");
                if (!File.Exists(file) || JsonNode.Parse(File.ReadAllText(file)) is not JsonObject cfg) return false;
                var m = cfg["multiplayer_mode"];
                if (m == null) return false;
                if (m.GetValueKind() == JsonValueKind.Number) return m.GetValue<int>() != 0;
                return !string.Equals(m.ToString(), "Disabled", StringComparison.OrdinalIgnoreCase);
            }
            catch { return false; }
        }

        /// <summary>Turns Ryujinx's LAN multiplayer mode on or off, keeping the value's existing number/string form.</summary>
        public static bool TrySetLanMode(string emulatorPath, bool on, out string error)
        {
            error = "";
            if (Kind(emulatorPath) != "ryujinx") return true;
            try
            {
                string file = Path.Combine(ConfigFolder(emulatorPath) ?? "", "Config.json");
                if (!File.Exists(file)) { error = "Ryujinx Config.json not found. Open Ryujinx once, then try again."; return false; }
                if (JsonNode.Parse(File.ReadAllText(file)) is not JsonObject cfg)
                { error = "Ryujinx Config.json is not a JSON object."; return false; }
                var cur = cfg["multiplayer_mode"];
                bool asString = cur != null && cur.GetValueKind() == JsonValueKind.String;
                cfg["multiplayer_mode"] = asString ? (on ? "LdnMitm" : "Disabled") : (on ? 1 : 0);
                File.WriteAllText(file, cfg.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
                return true;
            }
            catch (Exception ex) { error = "Could not update Ryujinx: " + ex.Message; return false; }
        }

        /// <summary>Points the emulator at the virtual LAN adapter. Returns true (with no error) when the emulator has no LAN setting to change.</summary>
        public static bool TryApplyVirtualLan(string emulatorPath, string interfaceId, out string error)
        {
            error = "";
            switch (Kind(emulatorPath))
            {
                case "ryujinx":
                    return TrySetRyujinxLanInterface(emulatorPath, interfaceId, out error)
                        && TrySetLanMode(emulatorPath, true, out error);
                case "yuzu": return TrySetYuzuNetworkInterface(emulatorPath, interfaceId, out error);
                default: return true;
            }
        }

        /// <summary>Sets Yuzu-family "network_interface" (adapter name) in qt-config.ini, portable "user" folder first, then AppData.</summary>
        private static bool TrySetYuzuNetworkInterface(string emulatorPath, string interfaceId, out string error)
        {
            error = "";
            try
            {
                string? name = System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
                    .FirstOrDefault(n => n.Id == interfaceId)?.Name;
                if (name == null) { error = "The Game.OS virtual network adapter could not be found."; return false; }
                string dir = Path.GetDirectoryName(emulatorPath) ?? "";
                string emu = Path.GetFileNameWithoutExtension(emulatorPath);
                var candidates = new[]
                {
                    Path.Combine(dir, "user", "config", "qt-config.ini"),
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), emu, "config", "qt-config.ini"),
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "yuzu", "config", "qt-config.ini"),
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "eden", "config", "qt-config.ini"),
                };
                string? file = candidates.FirstOrDefault(File.Exists);
                if (file == null) { error = emu + " qt-config.ini not found. Open the emulator once, then try again."; return false; }
                var lines = File.ReadAllLines(file).ToList();
                int svc = lines.FindIndex(l => l.Trim().Equals("[Services]", StringComparison.OrdinalIgnoreCase));
                if (svc < 0) { lines.Add("[Services]"); svc = lines.Count - 1; }
                int end = lines.FindIndex(svc + 1, l => l.TrimStart().StartsWith("["));
                if (end < 0) end = lines.Count;
                                for (int i = end - 1; i > svc; i--)
                    if (lines[i].StartsWith("network_interface")) lines.RemoveAt(i);
                lines.InsertRange(svc + 1, new[] { "network_interface\\default=false", "network_interface=" + name });
                File.WriteAllLines(file, lines);
                return true;
            }
            catch (Exception ex)
            {
                error = "Could not configure the emulator: " + ex.Message;
                DevLogService.Log("[EmulatorLan] " + error);
                return false;
            }
        }

        /// <summary>Sets Ryujinx's "multiplayer_lan_interface_id" in its Config.json (portable folder first, then AppData).</summary>
        public static bool TrySetRyujinxLanInterface(string emulatorPath, string interfaceId, out string error)
        {
            error = "";
            try
            {
                string dir = Path.GetDirectoryName(emulatorPath) ?? "";
                string appData = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Ryujinx");
                string portable = Path.Combine(dir, "portable");
                string file = Path.Combine(Directory.Exists(portable) ? portable : appData, "Config.json");
                if (!File.Exists(file)) { error = "Ryujinx Config.json not found. Open Ryujinx once, then try again."; return false; }
                if (JsonNode.Parse(File.ReadAllText(file)) is not JsonObject cfg)
                { error = "Ryujinx Config.json is not a JSON object."; return false; }
                if (cfg["multiplayer_lan_interface_id"]?.GetValue<string>() == interfaceId) return true;
                cfg["multiplayer_lan_interface_id"] = interfaceId;
                File.WriteAllText(file, cfg.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
                return true;
            }
            catch (Exception ex)
            {
                error = "Could not configure Ryujinx: " + ex.Message;
                DevLogService.Log("[EmulatorLan] " + error);
                return false;
            }
        }
    }
}
