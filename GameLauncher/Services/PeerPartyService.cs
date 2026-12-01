using System;
using System.Diagnostics;
using System.IO;
using GameLauncher.Models;

namespace GameLauncher.Services
{
    /// <summary>Starts the bundled PeerParty (Windows) as a fallback for games the Game.OS virtual LAN cannot connect.</summary>
    public static class PeerPartyService
    {
        public static string ExePath => Path.Combine(AppContext.BaseDirectory, "Online", "gameos-online.exe");

        public static bool IsAvailable => OperatingSystem.IsWindows() && File.Exists(ExePath);

        public static readonly string[] Layouts = { "horizontal", "vertical", "top2", "bottom2", "grid" };
        public static readonly string[] InputKinds = { "auto", "kbm", "pad" };

        /// <summary>Turns off the helper's own overlay, Guide hotkey, toasts, first-run setup and update checks so Game OS is the only UI (Guide opens the Game OS quick menu).</summary>
        public static void PrepareHeadless()
        {
            try
            {
                string dir = Path.Combine(Environment.GetEnvironmentVariable("LOCALAPPDATA") ?? Path.GetTempPath(), "peerparty");
                string file = Path.Combine(dir, "ui.json");
                var root = File.Exists(file) ? System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(file)) as System.Text.Json.Nodes.JsonObject : new System.Text.Json.Nodes.JsonObject();
                if (root == null) return;
                var prefs = root["prefs"] as System.Text.Json.Nodes.JsonObject ?? new System.Text.Json.Nodes.JsonObject();
                var hotkeys = prefs["hotkeys"] as System.Text.Json.Nodes.JsonObject ?? new System.Text.Json.Nodes.JsonObject();
                hotkeys["guide"] = false; hotkeys["shift_tab"] = false; hotkeys["shift_f3"] = false;
                prefs["hotkeys"] = hotkeys; prefs["overlay"] = false; prefs["toasts"] = false; prefs["guide_tip_shown"] = true;
                root["prefs"] = prefs; root["onboarded"] = true; root["check_updates"] = false;
                Directory.CreateDirectory(dir);
                string tmp = file + ".gameos";
                File.WriteAllText(tmp, root.ToJsonString());
                File.Move(tmp, file, overwrite: true);
            }
            catch (Exception ex) { DevLogService.Log("[Online] could not prepare helper settings: " + ex.Message); }
        }

        /// <summary>True when the game's saved settings ask to run through PeerParty (other services or split screen).</summary>
        public static bool WantsWrap(GameSettings s) => s.OtherServices || s.SplitScreen.Enabled;

        /// <summary>PeerParty command line that starts <paramref name="exe"/> with the saved online/split-screen options.</summary>
        public static string BuildArguments(GameSettings s, string exe, string? gameArgs)
        {
            var parts = new System.Collections.Generic.List<string>();
            var ss = s.SplitScreen;
            if (ss.Enabled)
            {
                int players = Math.Clamp(ss.Players, 2, 4);
                string layout = Array.Exists(Layouts, l => l == ss.Layout) ? ss.Layout : Layouts[0];
                var inputs = new System.Collections.Generic.List<string>();
                for (int i = 0; i < players; i++)
                {
                    string v = i < ss.Inputs.Count ? ss.Inputs[i] : "auto";
                    inputs.Add(Array.Exists(InputKinds, k => k == v) ? v : "auto");
                }
                parts.Add("--split-screen");
                parts.Add($"--instances {players}");
                parts.Add($"--layout {layout}");
                parts.Add($"--monitor {Math.Max(1, ss.Monitor)}");
                parts.Add($"--inputs {string.Join(",", inputs)}");
                if (ss.NoKbm) parts.Add("--no-kbm");
            }
            parts.Add("\"" + exe + "\"");
            if (!string.IsNullOrWhiteSpace(gameArgs)) parts.Add(gameArgs);
            return string.Join(" ", parts);
        }
    }
}
