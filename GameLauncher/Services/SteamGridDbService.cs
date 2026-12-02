using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace GameLauncher.Services;

/// <summary>One selectable picture (cover) for a game.</summary>
public sealed class PictureOption
{
    public string Url { get; set; } = "";
    public string ThumbUrl { get; set; } = "";
    /// <summary>"SteamGridDB" or "Steam".</summary>
    public string Source { get; set; } = "";
    public string Author { get; set; } = "";
}

/// <summary>Lists cover choices for the "Wrong picture" report: SteamGridDB grids (key needed) plus Steam's own art.</summary>
public static class SteamGridDbService
{
    private static readonly HttpClient Http = CreateHttp();
    private const int MaxOptions = 24;

    private static HttpClient CreateHttp()
    {
        var c = new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
        c.DefaultRequestHeaders.UserAgent.ParseAdd("GameOS-Launcher/1.0");
        return c;
    }

    /// <summary>Steam's CDN covers for a known AppId; they need no key.</summary>
    public static List<PictureOption> SteamOptions(long appId)
    {
        if (appId <= 0) return new();
        string b = $"https://cdn.akamai.steamstatic.com/steam/apps/{appId}/";
        return new()
        {
            new() { Url = b + "library_600x900.jpg", ThumbUrl = b + "library_600x900.jpg", Source = "Steam" },
            new() { Url = b + "library_600x900_2x.jpg", ThumbUrl = b + "library_600x900.jpg", Source = "Steam" },
            new() { Url = b + "header.jpg", ThumbUrl = b + "header.jpg", Source = "Steam" },
        };
    }

    /// <summary>Parses a SteamGridDB <c>grids</c> response; only https images are kept.</summary>
    public static List<PictureOption> ParseGrids(string json)
    {
        var list = new List<PictureOption>();
        using var doc = JsonDocument.Parse(json);
        if (!doc.RootElement.TryGetProperty("data", out var data) || data.ValueKind != JsonValueKind.Array) return list;
        foreach (var g in data.EnumerateArray())
        {
            string url = g.TryGetProperty("url", out var u) ? u.GetString() ?? "" : "";
            if (!url.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) continue;
            string thumb = g.TryGetProperty("thumb", out var t) ? t.GetString() ?? "" : "";
            string author = g.TryGetProperty("author", out var a) && a.TryGetProperty("name", out var n) ? n.GetString() ?? "" : "";
            list.Add(new PictureOption { Url = url, ThumbUrl = thumb.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ? thumb : url, Source = "SteamGridDB", Author = author });
            if (list.Count >= MaxOptions) break;
        }
        return list;
    }

    private static async Task<string?> GetAsync(string url, string apiKey, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiKey);
        using var resp = await Http.SendAsync(req, ct);
        return resp.IsSuccessStatusCode ? await resp.Content.ReadAsStringAsync(ct) : null;
    }

    /// <summary>SteamGridDB portrait covers: by Steam AppId when known, otherwise by title search.</summary>
    public static async Task<List<PictureOption>> FindGridsAsync(string title, long steamAppId, string apiKey, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(apiKey)) return new();
        const string dims = "?dimensions=600x900,342x482,660x930&types=static";
        string? json;
        if (steamAppId > 0)
        {
            json = await GetAsync($"https://www.steamgriddb.com/api/v2/grids/steam/{steamAppId}{dims}", apiKey, ct);
            if (json != null && ParseGrids(json) is { Count: > 0 } byApp) return byApp;
        }
        string? search = await GetAsync($"https://www.steamgriddb.com/api/v2/search/autocomplete/{Uri.EscapeDataString(title)}", apiKey, ct);
        if (search == null) return new();
        using var doc = JsonDocument.Parse(search);
        if (!doc.RootElement.TryGetProperty("data", out var hits) || hits.ValueKind != JsonValueKind.Array) return new();
        var games = hits.EnumerateArray()
            .Select(x => (id: x.GetProperty("id").GetInt64(), name: x.GetProperty("name").GetString() ?? "")).ToList();
        int bi = GameMetadataResolver.BestIndex(title, games.Select(g => g.name).ToList());
        if (bi < 0) return new();
        json = await GetAsync($"https://www.steamgriddb.com/api/v2/grids/game/{games[bi].id}{dims}", apiKey, ct);
        return json == null ? new() : ParseGrids(json);
    }

    /// <summary>All choices: SteamGridDB first (when a key is set), then Steam's own art.</summary>
    public static async Task<List<PictureOption>> FindAsync(string title, long steamAppId, string apiKey, CancellationToken ct = default)
    {
        var all = new List<PictureOption>();
        try { all.AddRange(await FindGridsAsync(title, steamAppId, apiKey, ct)); }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) { DevLogService.Log($"[SteamGridDB] picture search failed for '{title}': {ex.Message}"); }
        all.AddRange(SteamOptions(steamAppId));
        return all;
    }
}
