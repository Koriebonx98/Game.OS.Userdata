using System;
using System.IO;
using System.Text;

namespace GameLauncher.Services
{
    /// <summary>
    /// Keeps a Game OS account's saves for a game when it plays as player 2-4 in split screen:
    /// copied into the online helper's player folder before launch and back to the account after.
    /// </summary>
    public static class ProfileSavesService
    {
        /// <summary>The helper's id for a game's saves (exe name + FNV-1a of the lower-cased path).</summary>
        public static string GameId(string exePath)
        {
            string norm = exePath.Trim().Replace('/', '\\').ToLowerInvariant();
            string stem = norm.Substring(norm.LastIndexOf('\\') + 1);
            int dot = stem.LastIndexOf('.');
            if (dot >= 0) stem = stem.Substring(0, dot);
            var sb = new StringBuilder();
            foreach (char c in stem) sb.Append(c < 128 && char.IsLetterOrDigit(c) ? c : '-');
            string slug = sb.ToString();
            while (slug.Contains("--")) slug = slug.Replace("--", "-");
            slug = slug.Trim('-');
            if (slug.Length > 32) slug = slug.Substring(0, 32);
            slug = slug.TrimEnd('-');
            if (slug.Length == 0) slug = "game";
            uint h = 0x811c9dc5;
            foreach (byte b in Encoding.UTF8.GetBytes(norm)) { h ^= b; h *= 0x01000193; }
            return $"{slug}-{h:x8}";
        }

        public static string HelperPlayerDir(string gameId, int player)
        {
            string data = Environment.GetEnvironmentVariable("PEERPARTY_DATA_DIR");
            if (string.IsNullOrEmpty(data) || !Path.IsPathRooted(data))
                data = Path.Combine(Environment.GetEnvironmentVariable("LOCALAPPDATA") ?? Path.GetTempPath(), "peerparty");
            return Path.Combine(data, "saves", gameId, $"player-{player}");
        }

        public static string ProfileDir(string username, string gameId) =>
            Path.Combine(UserDataService.DataRoot, UserDataService.SanitiseFolderName(username), "PlayerSaves", gameId);

        /// <summary>Puts the account's kept saves in the helper's folder for <paramref name="player"/> (2-4). Returns false when there is nothing to restore.</summary>
        public static bool Restore(string username, string exePath, int player)
        {
            try
            {
                string id = GameId(exePath);
                string src = ProfileDir(username, id);
                if (!Directory.Exists(src)) return false;
                string dst = HelperPlayerDir(id, player);
                ReplaceContents(src, dst);
                return true;
            }
            catch (Exception ex) { DevLogService.Log("[Online] could not restore profile saves: " + ex.Message); return false; }
        }

        /// <summary>Keeps the helper's saves for <paramref name="player"/> in the account.</summary>
        public static bool Keep(string username, string exePath, int player)
        {
            try
            {
                string id = GameId(exePath);
                string src = HelperPlayerDir(id, player);
                if (!Directory.Exists(src)) return false;
                ReplaceContents(src, ProfileDir(username, id));
                return true;
            }
            catch (Exception ex) { DevLogService.Log("[Online] could not keep profile saves: " + ex.Message); return false; }
        }

        // The helper's own backups of a player stay with the helper.
        static void ReplaceContents(string src, string dst)
        {
            string tmp = dst + ".gameos-new";
            if (Directory.Exists(tmp)) Directory.Delete(tmp, true);
            Copy(src, tmp, top: true);
            if (Directory.Exists(dst)) Directory.Delete(dst, true);
            Directory.CreateDirectory(Path.GetDirectoryName(dst)!);
            Directory.Move(tmp, dst);
        }

        static void Copy(string src, string dst, bool top)
        {
            Directory.CreateDirectory(dst);
            foreach (var f in Directory.GetFiles(src)) File.Copy(f, Path.Combine(dst, Path.GetFileName(f)), true);
            foreach (var d in Directory.GetDirectories(src))
            {
                var info = new DirectoryInfo(d);
                if (info.Attributes.HasFlag(FileAttributes.ReparsePoint)) continue;
                if (top && string.Equals(info.Name, "backups", StringComparison.OrdinalIgnoreCase)) continue;
                Copy(d, Path.Combine(dst, info.Name), false);
            }
        }
    }
}
