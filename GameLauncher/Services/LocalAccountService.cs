using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using GameLauncher.Models;

namespace GameLauncher.Services
{
    /// <summary>
    /// Offline (local-only) accounts. They exist only on this PC until the user activates them
    /// in Settings, which registers the account on the site and syncs the local data to it.
    /// </summary>
    public static class LocalAccountService
    {
        public sealed class LocalAccount
        {
            public string Username  { get; set; } = "";
            public string CreatedAt { get; set; } = "";
        }

        /// <summary>Overridable root so tests don't touch the real AppData folder.</summary>
        internal static string Root { get; set; } = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "GameOS");

        private static readonly object Lock = new();
        private static string RegistryFile => Path.Combine(Root, "local-accounts.json");

        public static IReadOnlyList<LocalAccount> All()
        {
            lock (Lock) return Read();
        }

        public static bool IsLocal(string? username)
        {
            if (string.IsNullOrWhiteSpace(username)) return false;
            lock (Lock) return Read().Any(a => Same(a.Username, username));
        }

        /// <summary>Validates a username the same way for creating and for activating an account.</summary>
        public static string? ValidateUsername(string? username)
        {
            string name = (username ?? "").Trim();
            if (name.Length < 3) return "Username must be at least 3 characters.";
            if (name.Length > 32) return "Username must be 32 characters or fewer.";
            if (name.Any(c => char.IsControl(c) || Path.GetInvalidFileNameChars().Contains(c) || c == '@' || char.IsWhiteSpace(c)))
                return "Username can't contain spaces, '@' or special characters.";
            return null;
        }

        /// <summary>Creates the local account and an empty offline profile for it. Returns an error message or null.</summary>
        public static string? Create(string username, OfflineDataCacheService cache, IEnumerable<string> takenNames)
        {
            string? invalid = ValidateUsername(username);
            if (invalid != null) return invalid;
            string name = username.Trim();
            lock (Lock)
            {
                var list = Read();
                if (list.Any(a => Same(a.Username, name)) || takenNames.Any(n => Same(n, name)))
                    return "That username is already used on this PC.";
                string now = DateTime.UtcNow.ToString("o");
                list.Add(new LocalAccount { Username = name, CreatedAt = now });
                Write(list);
                cache.Save(name, new UserProfile { Username = name, CreatedAt = now }, new List<Game>(), new List<Achievement>());
            }
            return null;
        }

        /// <summary>Stops treating <paramref name="username"/> as local (after it was activated on the site).</summary>
        public static void Remove(string username)
        {
            lock (Lock)
            {
                var list = Read();
                if (list.RemoveAll(a => Same(a.Username, username)) > 0) Write(list);
            }
        }

        /// <summary>Moves this account's local folders to a new username (activation with a different name).</summary>
        public static void RenameData(string oldName, string newName, string dataRoot)
        {
            if (Same(oldName, newName)) return;
            MoveDir(Path.Combine(dataRoot, UserDataService.SanitiseFolderName(oldName)), Path.Combine(dataRoot, UserDataService.SanitiseFolderName(newName)));
            MoveDir(Path.Combine(Root, StorageHelpers.SanitiseName(oldName)), Path.Combine(Root, StorageHelpers.SanitiseName(newName)));
            MoveDir(Path.Combine(Root, "Users", oldName), Path.Combine(Root, "Users", newName));
        }

        private static void MoveDir(string from, string to)
        {
            try
            {
                if (!Directory.Exists(from) || Directory.Exists(to)) return;
                Directory.CreateDirectory(Path.GetDirectoryName(to)!);
                Directory.Move(from, to);
            }
            catch (Exception ex) { DevLogService.Log($"[LocalAccount] Couldn't move '{from}': {ex.Message}"); }
        }

        private static bool Same(string a, string b) => string.Equals(a.Trim(), b.Trim(), StringComparison.OrdinalIgnoreCase);

        private static List<LocalAccount> Read()
        {
            try
            {
                if (File.Exists(RegistryFile))
                    return JsonSerializer.Deserialize<List<LocalAccount>>(File.ReadAllText(RegistryFile)) ?? new();
            }
            catch { }
            return new();
        }

        private static void Write(List<LocalAccount> list)
        {
            Directory.CreateDirectory(Root);
            File.WriteAllText(RegistryFile, JsonSerializer.Serialize(list, new JsonSerializerOptions { WriteIndented = true }));
        }
    }
}
