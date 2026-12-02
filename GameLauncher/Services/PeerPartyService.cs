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

        static string Clean(string? n) => (n ?? "").Replace(",", " ").Replace("\"", "").Trim();

        public static readonly string[] Layers =
        {
            "steam", "eos", "party", "pfmp", "playfab", "galaxy", "photon", "ugs", "rallyhere", "vivox", "xboxlive", "xgameui",
            "invite", "padblock", "present", "ipfwd", "vlan", "swap", "dns",
        };

        /// <summary>Environment the helper reads for this game's online options.</summary>
        public static System.Collections.Generic.Dictionary<string, string> BuildEnvironment(GameSettings s)
        {
            var env = new System.Collections.Generic.Dictionary<string, string>();
            if (s.OfficialServers) env["PEERPARTY_NETWORK"] = "official";
            if (!string.IsNullOrWhiteSpace(s.GameKey)) env["PEERPARTY_GAME"] = s.GameKey.Trim();
            var skip = s.SkipLayers.FindAll(l => Array.Exists(Layers, x => x == l));
            if (skip.Count > 0) env["PEERPARTY_SKIP"] = string.Join(",", skip);
            if (s.SplitScreen.Enabled && s.SplitScreen.SharedSaves) env["PEERPARTY_SEPARATE_SAVES"] = "0";
            return env;
        }

        /// <summary>"A=B,Start=Back" from a profile's "Pad:X" press actions; the game keeps seeing an Xbox pad.</summary>
        public static string BuildPadMap(Models.ControllerProfile? profile)
        {
            if (profile == null) return "";
            var parts = new System.Collections.Generic.List<string>();
            foreach (var kv in profile.Mappings)
            {
                string a = kv.Value?.Press ?? "";
                if (a.StartsWith("Pad:", StringComparison.OrdinalIgnoreCase) && a.Length > 4)
                    parts.Add(kv.Key + "=" + a[4..].Trim());
            }
            return string.Join(",", parts);
        }

        /// <summary>True when the game's saved settings ask to run through PeerParty (other services or split screen).</summary>
        public static bool WantsWrap(GameSettings s) => s.OtherServices || s.SplitScreen.Enabled || s.OfficialServers;

        /// <summary>PeerParty command line that starts <paramref name="exe"/> with the saved online/split-screen options.</summary>
        public static string BuildArguments(GameSettings s, string exe, string? gameArgs, string? playerOne = null)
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
                var names = new System.Collections.Generic.List<string> { Clean(playerOne) };
                for (int i = 1; i < players; i++)
                {
                    string p = i - 1 < ss.Profiles.Count ? ss.Profiles[i - 1] : "";
                    names.Add(Clean(string.IsNullOrWhiteSpace(p) ? (i == 1 ? "Guest" : "Guest " + i) : p));
                }
                if (names[0].Length > 0) parts.Add($"--names \"{string.Join(",", names)}\"");
                string stagger = (ss.Stagger ?? "").Trim();
                if (stagger == "0" || (int.TryParse(stagger, out int sec) && sec is >= 1 and <= 60)) parts.Add($"--stagger {stagger}");
                if (ss.NoSync) parts.Add("--no-sync");
                if (ss.RenderScale is >= 50 and < 100) parts.Add($"--render-scale {ss.RenderScale}");
                if (ss.NoUpscale) parts.Add("--no-upscale");
                string fps = (ss.Fps ?? "").Trim();
                if (fps == "1/2" || fps == "1/3" || (int.TryParse(fps, out int cap) && cap is >= 15 and <= 240)) parts.Add($"--fps {fps}");
                if (ss.NoVramBudget) parts.Add("--no-vram-budget");
                if (ss.NoCpuBalance) parts.Add("--no-cpu-balance");
            }
            parts.Add("\"" + exe + "\"");
            if (!string.IsNullOrWhiteSpace(gameArgs)) parts.Add(gameArgs);
            return string.Join(" ", parts);
        }
    }
}
