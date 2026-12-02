using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace GameLauncher.Services;

/// <summary>Local, account-specific cover selections; never uploaded with library data.</summary>
public static class LocalCoverService
{
    private static readonly object Gate = new();
    private static string? _loadedUser;
    private static Dictionary<string, string> _covers = new(StringComparer.OrdinalIgnoreCase);

    private static string Key(string platform, string title) => $"{platform.Trim()}||{title.Trim()}";

    private static string GetPath(string user)
    {
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(user.Trim().ToLowerInvariant())));
        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "GameOS", "CoverOverrides", hash + ".json");
    }

    private static void LoadUser(string user)
    {
        if (string.Equals(_loadedUser, user, StringComparison.OrdinalIgnoreCase)) return;
        var path = GetPath(user);
        var loaded = File.Exists(path)
            ? JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(path))
              ?? throw new InvalidDataException("Cover selections file is empty.")
            : new Dictionary<string, string>();
        _covers = new Dictionary<string, string>(loaded, StringComparer.OrdinalIgnoreCase);
        _loadedUser = user;
    }

    public static string? Get(string user, string platform, string title)
    {
        if (string.IsNullOrWhiteSpace(user) || string.IsNullOrWhiteSpace(platform) || string.IsNullOrWhiteSpace(title))
            return null;
        lock (Gate)
        {
            LoadUser(user);
            return _covers.TryGetValue(Key(platform, title), out var url) ? url : null;
        }
    }

    public static void Set(string user, string platform, string title, string url)
    {
        if (string.IsNullOrWhiteSpace(user)) throw new InvalidOperationException("Sign in to save a cover.");
        if (string.IsNullOrWhiteSpace(platform) || string.IsNullOrWhiteSpace(title))
            throw new InvalidOperationException("The game has no platform or title.");
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
            throw new ArgumentException("Enter an HTTP or HTTPS image link.");

        lock (Gate)
        {
            LoadUser(user);
            var updated = new Dictionary<string, string>(_covers, StringComparer.OrdinalIgnoreCase)
            {
                [Key(platform, title)] = url
            };
            var path = GetPath(user);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            var temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                File.WriteAllText(temp, JsonSerializer.Serialize(updated));
                File.Move(temp, path, true);
                _covers = updated;
            }
            finally
            {
                if (File.Exists(temp)) File.Delete(temp);
            }
        }
    }
}
