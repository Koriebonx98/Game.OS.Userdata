using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;

namespace GameLauncher.Services
{
    public sealed record SplitPlayer(int N, string State, string Input);
    public sealed record SplitState(string Layout, bool Zoomed, int Focus, IReadOnlyList<SplitPlayer> Players);

    /// <summary>Steers a running split-screen session (the Quick Guide's split-screen actions): commands go to a file the
    /// helper polls, and it writes its state back, so the guide shows who is playing and what layout they have.</summary>
    public static class SplitScreenControlService
    {
        public const string EnvName = "GAMEOS_SESSION_CONTROL";
        public static readonly string[] Layouts = { "horizontal", "vertical", "grid2x2", "top2", "bottom2" };

        public static string Dir { get; } = Path.Combine(Path.GetTempPath(), "GameOS-Session-" + Environment.ProcessId);

        /// <summary>Marks the start of a split-screen session: stale state from an earlier one is cleared.</summary>
        public static void Begin()
        {
            try
            {
                Directory.CreateDirectory(Dir);
                foreach (var f in new[] { "state.json", "commands.txt" })
                    if (File.Exists(Path.Combine(Dir, f))) File.Delete(Path.Combine(Dir, f));
            }
            catch { }
        }

        public static void Send(string command)
        {
            try
            {
                Directory.CreateDirectory(Dir);
                File.AppendAllText(Path.Combine(Dir, "commands.txt"), command + "\n");
            }
            catch { }
        }

        public static void Layout(string name) => Send("layout " + name);
        public static void Drop(int player) => Send("drop " + player);
        public static void Rejoin(int player) => Send("rejoin " + player);
        public static void Zoom() => Send("zoom");

        private static System.Threading.Timer? _guideLease;

        /// <summary>While the Quick Guide is open the game's controllers read at rest; the lease is renewed until it closes.</summary>
        public static void GuideOpen(bool open)
        {
            _guideLease?.Dispose();
            _guideLease = null;
            if (!open) { Send("unblock"); return; }
            Send("block");
            _guideLease = new System.Threading.Timer(_ => Send("block"), null, 2000, 2000);
        }

        /// <summary>The session's state, or null when no split-screen session is running (the file is stale after 10 s).</summary>
        public static SplitState? ReadState()
        {
            try
            {
                var path = Path.Combine(Dir, "state.json");
                if (!File.Exists(path)) return null;
                if (DateTime.UtcNow - File.GetLastWriteTimeUtc(path) > TimeSpan.FromSeconds(10) && !IsFresh(path)) return null;
                return Parse(File.ReadAllText(path));
            }
            catch { return null; }
        }

        // The helper only rewrites the file when something changes, so age alone doesn't mean it stopped.
        private static bool IsFresh(string path) => Directory.Exists(Dir) && System.Diagnostics.Process.GetProcessesByName("gameos-online").Length > 0;

        public static SplitState? Parse(string json)
        {
            using var doc = JsonDocument.Parse(json);
            var r = doc.RootElement;
            var players = new List<SplitPlayer>();
            if (r.TryGetProperty("players", out var arr))
                foreach (var p in arr.EnumerateArray())
                    players.Add(new SplitPlayer(p.GetProperty("n").GetInt32(), p.GetProperty("state").GetString() ?? "", p.GetProperty("input").GetString() ?? ""));
            return new SplitState(r.GetProperty("layout").GetString() ?? "", r.GetProperty("zoomed").GetBoolean(), r.GetProperty("focus").GetInt32(), players);
        }
    }
}
