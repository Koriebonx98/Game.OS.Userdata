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
        public static bool TrySetRyujinxLanInterface(string emulatorPath, string interfaceId)
        {
            try
            {
                string dir = Path.GetDirectoryName(emulatorPath) ?? "";
                string appData = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Ryujinx");
                foreach (var folder in new[] { Path.Combine(dir, "portable"), appData })
                {
                    string file = Path.Combine(folder, "Config.json");
                    if (!File.Exists(file)) continue;
                    if (JsonNode.Parse(File.ReadAllText(file)) is not JsonObject cfg) continue;
                    if (cfg["multiplayer_lan_interface_id"]?.GetValue<string>() == interfaceId) return true;
                    cfg["multiplayer_lan_interface_id"] = interfaceId;
                    File.WriteAllText(file, cfg.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
                    return true;
                }
            }
            catch (Exception ex) { DevLogService.Log("[EmulatorLan] " + ex.Message); }
            return false;
        }
    }
}
