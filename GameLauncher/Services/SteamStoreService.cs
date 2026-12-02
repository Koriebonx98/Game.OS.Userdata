using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using GameLauncher.Models;

namespace GameLauncher.Services;

/// <summary>One trailer to choose from (Steam store movie or YouTube search hit).</summary>
public sealed class TrailerOption
{
    public string Url { get; set; } = "";
    public string ThumbUrl { get; set; } = "";
    public string Title { get; set; } = "";
    /// <summary>"Steam" or "YouTube".</summary>
    public string Source { get; set; } = "";
}

/// <summary>What the Steam store knows about a game; used only when the Game OS database has nothing yet.</summary>
public sealed class SteamStoreInfo
{
    public string Description { get; set; } = "";
    public List<TrailerOption> Trailers { get; set; } = new();
    public List<Achievement> Achievements { get; set; } = new();
}

/// <summary>Steam store descriptions, trailers and achievements, plus YouTube trailer search (no keys needed except for the full achievement list).</summary>
public static class SteamStoreService
{
    private static readonly HttpClient Http = CreateHttp();
    private static readonly Dictionary<long, SteamStoreInfo?> Cache = new();

    private static HttpClient CreateHttp()
    {
        var c = new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
        c.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0 GameOS-Launcher/1.0");
        c.DefaultRequestHeaders.AcceptLanguage.ParseAdd("en");
        return c;
    }

    public static async Task<SteamStoreInfo?> GetAsync(long appId, string steamApiKey, CancellationToken ct = default)
    {
        if (appId <= 0) return null;
        lock (Cache) { if (Cache.TryGetValue(appId, out var hit)) return hit; }
        SteamStoreInfo? info = null;
        try
        {
            string json = await Http.GetStringAsync($"https://store.steampowered.com/api/appdetails?appids={appId}&l=english", ct);
            info = ParseAppDetails(json, appId);
            if (info != null && !string.IsNullOrWhiteSpace(steamApiKey))
            {
                var schema = await SteamGameImportService.FetchSchemaForGameAsync(steamApiKey, (int)appId);
                if (schema.Count > 0) info.Achievements = schema.Select(FromSchema).ToList();
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) { DevLogService.Log($"[SteamStore] {appId}: {ex.Message}"); return null; }
        lock (Cache) Cache[appId] = info;
        return info;
    }

    private static Achievement FromSchema(SteamSchemaAchievement s) => new()
    {
        AchievementId = s.ApiName, Name = s.DisplayName, Description = s.Description,
        IconUrl = string.IsNullOrEmpty(s.Icon) ? null : s.Icon,
    };

    /// <summary>Parses a store appdetails response; the achievement list is only the "highlighted" ones here.</summary>
    public static SteamStoreInfo? ParseAppDetails(string json, long appId)
    {
        using var doc = JsonDocument.Parse(json);
        if (!doc.RootElement.TryGetProperty(appId.ToString(), out var root)
            || !root.TryGetProperty("success", out var ok) || !ok.GetBoolean()
            || !root.TryGetProperty("data", out var d)) return null;

        var info = new SteamStoreInfo
        {
            Description = d.TryGetProperty("short_description", out var sd) ? System.Net.WebUtility.HtmlDecode(sd.GetString() ?? "").Trim() : "",
        };
        if (d.TryGetProperty("movies", out var movies) && movies.ValueKind == JsonValueKind.Array)
            foreach (var m in movies.EnumerateArray())
            {
                string url = "";
                if (m.TryGetProperty("mp4", out var mp4) && mp4.ValueKind == JsonValueKind.Object)
                    url = (mp4.TryGetProperty("max", out var mx) ? mx.GetString() : null) ?? (mp4.TryGetProperty("480", out var m480) ? m480.GetString() : null) ?? "";
                if (url == "" && m.TryGetProperty("webm", out var webm) && webm.ValueKind == JsonValueKind.Object)
                    url = (webm.TryGetProperty("max", out var wm) ? wm.GetString() : null) ?? "";
                if (!url.StartsWith("http", StringComparison.OrdinalIgnoreCase)) continue;
                info.Trailers.Add(new TrailerOption
                {
                    Url = url.Replace("http://", "https://"),
                    ThumbUrl = m.TryGetProperty("thumbnail", out var th) ? th.GetString() ?? "" : "",
                    Title = m.TryGetProperty("name", out var nm) ? nm.GetString() ?? "Trailer" : "Trailer",
                    Source = "Steam",
                });
            }
        if (d.TryGetProperty("achievements", out var ach) && ach.TryGetProperty("highlighted", out var hl) && hl.ValueKind == JsonValueKind.Array)
            foreach (var a in hl.EnumerateArray())
            {
                string name = a.TryGetProperty("name", out var n) ? n.GetString() ?? "" : "";
                if (name == "") continue;
                info.Achievements.Add(new Achievement { AchievementId = name, Name = name, IconUrl = a.TryGetProperty("path", out var p) ? p.GetString() : null });
            }
        return info;
    }

    private static readonly Regex YtHit = new("\"videoRenderer\":\\{\"videoId\":\"([\\w-]{11})\".*?\"title\":\\{\"runs\":\\[\\{\"text\":\"((?:[^\"\\\\]|\\\\.)*)\"", RegexOptions.Compiled | RegexOptions.Singleline);

    /// <summary>Parses a YouTube results page into trailer options (first video of each hit, de-duplicated).</summary>
    public static List<TrailerOption> ParseYouTube(string html, int max = 8)
    {
        var list = new List<TrailerOption>();
        var seen = new HashSet<string>();
        foreach (Match m in YtHit.Matches(html))
        {
            string id = m.Groups[1].Value;
            if (!seen.Add(id)) continue;
            string title;
            try { title = JsonSerializer.Deserialize<string>("\"" + m.Groups[2].Value + "\"") ?? ""; } catch { title = m.Groups[2].Value; }
            list.Add(new TrailerOption { Url = "https://www.youtube.com/watch?v=" + id, ThumbUrl = $"https://i.ytimg.com/vi/{id}/mqdefault.jpg", Title = title, Source = "YouTube" });
            if (list.Count >= max) break;
        }
        return list;
    }

    public static async Task<List<TrailerOption>> SearchYouTubeAsync(string title, CancellationToken ct = default)
    {
        string q = Uri.EscapeDataString(title + " official trailer");
        string html = await Http.GetStringAsync($"https://www.youtube.com/results?search_query={q}&sp=EgIQAQ%3D%3D", ct);
        return ParseYouTube(html);
    }

    /// <summary>Trailer choices: Steam's own videos first (when an AppId is known), then YouTube results.</summary>
    public static async Task<List<TrailerOption>> FindTrailersAsync(string title, long appId, string steamApiKey = "", CancellationToken ct = default)
    {
        var all = new List<TrailerOption>();
        if (appId > 0)
        {
            var info = await GetAsync(appId, steamApiKey, ct);
            if (info != null) all.AddRange(info.Trailers);
        }
        try { all.AddRange(await SearchYouTubeAsync(title, ct)); }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) { DevLogService.Log($"[YouTube] search failed for '{title}': {ex.Message}"); }
        return all;
    }
}
