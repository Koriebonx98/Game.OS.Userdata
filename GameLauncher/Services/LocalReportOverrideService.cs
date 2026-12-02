using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace GameLauncher.Services;

/// <summary>What the user corrected through a report, kept on this device so the fix shows up immediately.</summary>
public sealed class LocalReportOverride
{
    public string? Name { get; set; }
    public string? Description { get; set; }
    public string? Trailer { get; set; }
    public long SteamAppId { get; set; }
    /// <summary>Store name -> id / page URL chosen in the report (Steam, GOG, Epic Games).</summary>
    public Dictionary<string, StoreRef> Stores { get; set; } = new();
}

public sealed class StoreRef
{
    public string Store { get; set; } = "";
    public string Id { get; set; } = "";
    public string Url { get; set; } = "";
}

/// <summary>Per-account, per-device store for <see cref="LocalReportOverride"/> (same layout as <see cref="LocalCoverService"/>).</summary>
public static class LocalReportOverrideService
{
    private static readonly object Gate = new();
    private static string? _loadedUser;
    private static Dictionary<string, LocalReportOverride> _items = new(StringComparer.OrdinalIgnoreCase);

    private static string Key(string platform, string title) => $"{platform.Trim()}||{title.Trim()}";

    private static string GetPath(string user)
    {
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(user.Trim().ToLowerInvariant())));
        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "GameOS", "ReportOverrides", hash + ".json");
    }

    private static void LoadUser(string user)
    {
        if (string.Equals(_loadedUser, user, StringComparison.OrdinalIgnoreCase)) return;
        var path = GetPath(user);
        var loaded = File.Exists(path)
            ? JsonSerializer.Deserialize<Dictionary<string, LocalReportOverride>>(File.ReadAllText(path))
              ?? throw new InvalidDataException("Report overrides file is empty.")
            : new Dictionary<string, LocalReportOverride>();
        _items = new Dictionary<string, LocalReportOverride>(loaded, StringComparer.OrdinalIgnoreCase);
        _loadedUser = user;
    }

    public static LocalReportOverride? Get(string user, string platform, string title)
    {
        if (string.IsNullOrWhiteSpace(user) || string.IsNullOrWhiteSpace(platform) || string.IsNullOrWhiteSpace(title)) return null;
        lock (Gate)
        {
            LoadUser(user);
            return _items.TryGetValue(Key(platform, title), out var o) ? o : null;
        }
    }

    /// <summary>Applies <paramref name="change"/> to the stored override for this game and saves it.</summary>
    public static void Update(string user, string platform, string title, Action<LocalReportOverride> change)
    {
        if (string.IsNullOrWhiteSpace(user) || string.IsNullOrWhiteSpace(platform) || string.IsNullOrWhiteSpace(title)) return;
        lock (Gate)
        {
            LoadUser(user);
            var updated = new Dictionary<string, LocalReportOverride>(_items, StringComparer.OrdinalIgnoreCase);
            var o = updated.TryGetValue(Key(platform, title), out var cur) ? cur : new LocalReportOverride();
            change(o);
            updated[Key(platform, title)] = o;
            var path = GetPath(user);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            var temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                File.WriteAllText(temp, JsonSerializer.Serialize(updated));
                File.Move(temp, path, true);
                _items = updated;
            }
            finally { if (File.Exists(temp)) File.Delete(temp); }
        }
    }
}
