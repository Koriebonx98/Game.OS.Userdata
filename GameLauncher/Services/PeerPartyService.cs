using System;
using System.Diagnostics;
using System.IO;
using GameLauncher.Models;

namespace GameLauncher.Services
{
    /// <summary>Starts the bundled PeerParty (Windows) as a fallback for games the Game.OS virtual LAN cannot connect.</summary>
    public static class PeerPartyService
    {
        public static string ExePath => Path.Combine(AppContext.BaseDirectory, "PeerParty", "peerparty.exe");

        public static bool IsAvailable => OperatingSystem.IsWindows() && File.Exists(ExePath);

        public static readonly string[] Layouts = { "horizontal", "vertical", "top2", "bottom2", "grid" };
        public static readonly string[] InputKinds = { "auto", "kbm", "pad" };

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
