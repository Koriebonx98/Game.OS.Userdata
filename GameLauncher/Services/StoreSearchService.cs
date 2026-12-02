using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using GameLauncher.Models;

namespace GameLauncher.Services;

/// <summary>A game found in a store's public catalogue.</summary>
public sealed class StoreHit
{
    public string Store { get; set; } = "";
    /// <summary>Steam AppId, GOG product id or Epic catalog id.</summary>
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Url { get; set; } = "";
    public string ThumbUrl { get; set; } = "";
    public long SteamAppId => Store == StoreSearchService.Steam && long.TryParse(Id, out var id) ? id : 0;
}

/// <summary>Key-free store lookups used by the report menu to find a game's store ids and page links.</summary>
public static class StoreSearchService
{
    public const string Steam = "Steam";
    public const string Gog = "GOG";
    public const string Epic = "Epic Games";
    public const string All = "All stores";
    public static readonly string[] Stores = { Steam, Gog, Epic };
    public static readonly string[] Sources = { All, Steam, Gog, Epic };

    private static readonly HttpClient Http = CreateHttp();

    private static HttpClient CreateHttp()
    {
        var h = new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
        h.DefaultRequestHeaders.UserAgent.ParseAdd("GameOS-Launcher/1.0");
        return h;
    }

    public static Task<List<StoreHit>> SearchAsync(string store, string query, CancellationToken ct = default)
    {
        query = (query ?? "").Trim();
        if (query.Length == 0) return Task.FromResult(new List<StoreHit>());
        return store switch
        {
            Gog => SearchGogAsync(query, ct),
            Epic => SearchEpicAsync(query, ct),
            _ => SearchSteamAsync(query, ct),
        };
    }

    /// <summary>Searches every store and keeps the best title match per store (exact or prefix match only).</summary>
    public static async Task<List<StoreHit>> FindBestPerStoreAsync(string title, CancellationToken ct = default)
    {
        var tasks = Stores.Select(async s =>
        {
            try { return PickBest(title, await SearchAsync(s, title, ct)); }
            catch (Exception ex) when (ex is not OperationCanceledException) { DevLogService.Log($"[StoreSearch] {s}: {ex.Message}"); return null; }
        }).ToList();
        var hits = await Task.WhenAll(tasks);
        return hits.Where(h => h != null).Select(h => h!).ToList();
    }

    public static StoreHit? PickBest(string title, IEnumerable<StoreHit> hits)
    {
        string want = PlatformHelper.NormalizeTitleForComparison(title);
        if (want.Length == 0) return null;
        StoreHit? prefix = null;
        foreach (var h in hits)
        {
            string got = PlatformHelper.NormalizeTitleForComparison(h.Name);
            if (got == want) return h;
            if (prefix == null && got.Length > 0 && (got.StartsWith(want, StringComparison.Ordinal) || want.StartsWith(got, StringComparison.Ordinal))) prefix = h;
        }
        return prefix;
    }

    private static async Task<List<StoreHit>> SearchSteamAsync(string query, CancellationToken ct)
    {
        string json = await Http.GetStringAsync($"https://store.steampowered.com/api/storesearch/?term={Uri.EscapeDataString(query)}&l=english&cc=us", ct);
        return ParseSteam(json);
    }

    internal static List<StoreHit> ParseSteam(string json)
    {
        var list = new List<StoreHit>();
        using var doc = JsonDocument.Parse(json);
        if (!doc.RootElement.TryGetProperty("items", out var items)) return list;
        foreach (var it in items.EnumerateArray())
        {
            if (!it.TryGetProperty("id", out var id) || !it.TryGetProperty("name", out var name)) continue;
            string sid = id.GetRawText();
            list.Add(new StoreHit
            {
                Store = Steam, Id = sid, Name = name.GetString() ?? "", Url = $"https://store.steampowered.com/app/{sid}/",
                ThumbUrl = it.TryGetProperty("tiny_image", out var img) ? img.GetString() ?? "" : "",
            });
        }
        return list;
    }

    private static async Task<List<StoreHit>> SearchGogAsync(string query, CancellationToken ct)
    {
        string json = await Http.GetStringAsync($"https://embed.gog.com/games/ajax/filtered?mediaType=game&search={Uri.EscapeDataString(query)}&limit=20", ct);
        return ParseGog(json);
    }

    internal static List<StoreHit> ParseGog(string json)
    {
        var list = new List<StoreHit>();
        using var doc = JsonDocument.Parse(json);
        if (!doc.RootElement.TryGetProperty("products", out var products)) return list;
        foreach (var p in products.EnumerateArray())
        {
            string id = p.TryGetProperty("id", out var i) ? i.GetRawText().Trim('"') : "";
            string title = p.TryGetProperty("title", out var t) ? t.GetString() ?? "" : "";
            string path = p.TryGetProperty("url", out var u) ? u.GetString() ?? "" : "";
            if (id == "" || title == "") continue;
            string img = p.TryGetProperty("image", out var im) ? im.GetString() ?? "" : "";
            list.Add(new StoreHit
            {
                Store = Gog, Id = id, Name = title,
                Url = path.StartsWith("/") ? "https://www.gog.com" + path : $"https://www.gog.com/game/{id}",
                ThumbUrl = img == "" ? "" : "https:" + img + "_product_card_v2_mobile_slider_432.jpg",
            });
        }
        return list;
    }

    private static async Task<List<StoreHit>> SearchEpicAsync(string query, CancellationToken ct)
    {
        const string gql = "query($k:String){Catalog{searchStore(keywords:$k,count:20,country:\"US\",locale:\"en-US\",category:\"games/edition/base|bundles/games|editors\"){elements{title id urlSlug productSlug offerMappings{pageSlug} catalogNs{mappings(pageType:\"productHome\"){pageSlug}} keyImages{type url}}}}}";
        var body = JsonSerializer.Serialize(new { query = gql, variables = new { k = query } });
        using var req = new HttpRequestMessage(HttpMethod.Post, "https://store.epicgames.com/graphql") { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        using var resp = await Http.SendAsync(req, ct);
        resp.EnsureSuccessStatusCode();
        return ParseEpic(await resp.Content.ReadAsStringAsync(ct));
    }

    internal static List<StoreHit> ParseEpic(string json)
    {
        var list = new List<StoreHit>();
        using var doc = JsonDocument.Parse(json);
        if (!doc.RootElement.TryGetProperty("data", out var d) || d.ValueKind != JsonValueKind.Object
            || !d.TryGetProperty("Catalog", out var c) || c.ValueKind != JsonValueKind.Object
            || !c.TryGetProperty("searchStore", out var s) || s.ValueKind != JsonValueKind.Object
            || !s.TryGetProperty("elements", out var els)) return list;
        foreach (var e in els.EnumerateArray())
        {
            string title = e.TryGetProperty("title", out var t) ? t.GetString() ?? "" : "";
            string id = e.TryGetProperty("id", out var i) ? i.GetString() ?? "" : "";
            if (title == "" || id == "") continue;
            string slug = FirstSlug(e);
            string thumb = "";
            if (e.TryGetProperty("keyImages", out var imgs) && imgs.ValueKind == JsonValueKind.Array)
                thumb = imgs.EnumerateArray().Select(k => k.TryGetProperty("url", out var u) ? u.GetString() ?? "" : "").FirstOrDefault(u => u != "") ?? "";
            list.Add(new StoreHit
            {
                Store = Epic, Id = id, Name = title, ThumbUrl = thumb,
                Url = slug == "" ? "https://store.epicgames.com/en-US/browse?q=" + Uri.EscapeDataString(title) : $"https://store.epicgames.com/en-US/p/{slug}",
            });
        }
        return list;
    }

    private static string FirstSlug(JsonElement e)
    {
        foreach (var name in new[] { "productSlug", "urlSlug" })
            if (e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(v.GetString()) && v.GetString() != "[]")
                return v.GetString()!.Trim('/');
        foreach (var (outer, inner) in new[] { ("offerMappings", ""), ("catalogNs", "mappings") })
        {
            if (!e.TryGetProperty(outer, out var o)) continue;
            var arr = inner == "" ? o : (o.ValueKind == JsonValueKind.Object && o.TryGetProperty(inner, out var m) ? m : default);
            if (arr.ValueKind != JsonValueKind.Array) continue;
            foreach (var x in arr.EnumerateArray())
                if (x.TryGetProperty("pageSlug", out var ps) && ps.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(ps.GetString()))
                    return ps.GetString()!.Trim('/');
        }
        return "";
    }
}
