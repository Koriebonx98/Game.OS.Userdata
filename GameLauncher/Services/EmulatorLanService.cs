using System;
using System.IO;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace GameLauncher.Services
{
    /// <summary>Points emulator LAN play at the Game.OS virtual LAN adapter so room members find each other.</summary>
    public static class EmulatorLanService
    {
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
