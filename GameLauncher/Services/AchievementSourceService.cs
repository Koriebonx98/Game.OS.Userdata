using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace GameLauncher.Services
{
    /// <summary>A game found on an achievement source (Steam or Exophase) that the user can pick.</summary>
    public sealed class AchievementSourceMatch
    {
        public string Source { get; set; } = "";
        public string Name { get; set; } = "";
        /// <summary>Steam AppId (as text) or the Exophase game page URL.</summary>
        public string Key { get; set; } = "";
        public string ThumbUrl { get; set; } = "";
        /// <summary>Store page for non-achievement uses (GOG / Epic matches in the ID report).</summary>
        public string Url { get; set; } = "";
        public int SteamAppId => Source == AchievementSourceService.Steam && int.TryParse(Key, out var id) ? id : 0;
        /// <summary>Public page for the match; sent with the report so maintainers can check it.</summary>
        public string PageUrl => Url != "" ? Url : SteamAppId > 0 ? $"https://store.steampowered.com/app/{SteamAppId}" : Key;
    }

    /// <summary>One achievement in the Games.Database achievements.json format.</summary>
    public sealed class SourcedAchievement
    {
        public string achievementId { get; set; } = "";
        public string name { get; set; } = "";
        public string description { get; set; } = "";
        public string? iconUrl { get; set; }
        public bool? hidden { get; set; }
        public double? percent { get; set; }
        public string source { get; set; } = "";
    }

    /// <summary>Finds a game on Steam or Exophase and builds an achievements.json for it.</summary>
    public static class AchievementSourceService
    {
        public const string Steam = "Steam";
        public const string Exophase = "Exophase";
        public static readonly string[] Sources = { Steam, Exophase };

        private static readonly HttpClient Http = CreateClient();

        private static HttpClient CreateClient()
        {
            var c = new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
            c.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36");
            c.DefaultRequestHeaders.AcceptLanguage.ParseAdd("en-US,en;q=0.9");
            return c;
        }

        public static async Task<List<AchievementSourceMatch>> SearchAsync(string source, string query, CancellationToken ct = default)
        {
            query = (query ?? "").Trim();
            if (query.Length == 0) return new();
            return source == Exophase ? await SearchExophaseAsync(query, ct) : await SearchSteamAsync(query, ct);
        }

        private static async Task<List<AchievementSourceMatch>> SearchSteamAsync(string query, CancellationToken ct)
        {
            var list = new List<AchievementSourceMatch>();
            string json = await Http.GetStringAsync(
                $"https://store.steampowered.com/api/storesearch/?term={Uri.EscapeDataString(query)}&l=english&cc=us", ct);
            using var doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("items", out var items)) return list;
            foreach (var it in items.EnumerateArray())
            {
                if (!it.TryGetProperty("id", out var id) || !it.TryGetProperty("name", out var name)) continue;
                list.Add(new AchievementSourceMatch
                {
                    Source = Steam, Name = name.GetString() ?? "", Key = id.GetRawText(),
                    ThumbUrl = it.TryGetProperty("tiny_image", out var img) ? img.GetString() ?? "" : "",
                });
            }
            return list;
        }

        /// <summary>Exophase answers automated requests with 403; explain the way around it instead of a raw HTTP error.</summary>
        private static async Task<string> GetExophaseAsync(string url, CancellationToken ct)
        {
            try { return await Http.GetStringAsync(url, ct); }
            catch (HttpRequestException ex) when (ex.StatusCode == HttpStatusCode.Forbidden)
            {
                throw new InvalidOperationException("Exophase blocks automated lookups (403). Use “Open Exophase in the built-in browser” below and pick the game yourself, or choose Steam.");
            }
        }

        private static async Task<List<AchievementSourceMatch>> SearchExophaseAsync(string query, CancellationToken ct)
        {
            string html = await GetExophaseAsync($"https://www.exophase.com/games/?q={Uri.EscapeDataString(query)}", ct);
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var list = new List<AchievementSourceMatch>();
            foreach (Match m in Regex.Matches(html, @"<a\b[^>]*href=""(?<u>(?:https://www\.exophase\.com)?/game/[a-z0-9\-]+/?)[^""]*""[^>]*>(?<t>.*?)</a>",
                         RegexOptions.IgnoreCase | RegexOptions.Singleline))
            {
                string url = m.Groups["u"].Value;
                if (url.StartsWith('/')) url = "https://www.exophase.com" + url;
                url = url.TrimEnd('/') + "/";
                string title = Text(m.Groups["t"].Value);
                if (title.Length == 0 || !seen.Add(url)) continue;
                var img = Regex.Match(m.Groups["t"].Value, @"<img\b[^>]*src=""(?<s>[^""]+)""", RegexOptions.IgnoreCase);
                list.Add(new AchievementSourceMatch { Source = Exophase, Name = title, Key = url, ThumbUrl = img.Success ? img.Groups["s"].Value : "" });
                if (list.Count >= 20) break;
            }
            return list;
        }

        /// <summary>Builds the full achievement list for the chosen match; throws with a readable message on failure.</summary>
        public static async Task<List<SourcedAchievement>> FetchAsync(AchievementSourceMatch match, string steamApiKey, CancellationToken ct = default)
        {
            if (match.Source == Steam)
            {
                if (string.IsNullOrWhiteSpace(steamApiKey))
                    throw new InvalidOperationException("Add your Steam API key in Settings to fetch Steam achievements, or choose Exophase.");
                var schema = await SteamGameImportService.FetchSchemaForGameAsync(steamApiKey, match.SteamAppId);
                if (schema.Count == 0) throw new InvalidOperationException("Steam has no achievements for that game.");
                return schema.Select(a => new SourcedAchievement
                {
                    achievementId = a.ApiName,
                    name = string.IsNullOrWhiteSpace(a.DisplayName) ? a.ApiName : a.DisplayName,
                    description = a.Description,
                    iconUrl = string.IsNullOrEmpty(a.Icon) ? null : a.Icon,
                    source = "steam",
                }).ToList();
            }

            if (!Uri.TryCreate(match.Key, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps
                || !(uri.Host == "exophase.com" || uri.Host.EndsWith(".exophase.com", StringComparison.OrdinalIgnoreCase)))
                throw new InvalidOperationException("Only https://exophase.com links are supported.");

            string baseUrl = uri.GetLeftPart(UriPartial.Path);
            // Already a list page; otherwise try the achievements page, then the trophies page (PlayStation).
            var candidates = Regex.IsMatch(baseUrl, @"/(achievements|trophies)/?$", RegexOptions.IgnoreCase)
                ? new[] { baseUrl }
                : new[] { baseUrl.TrimEnd('/') + "/achievements/", baseUrl.TrimEnd('/') + "/trophies/" };
            foreach (var url in candidates)
            {
                try
                {
                    var list = ParseExophase(await GetExophaseAsync(url, ct));
                    if (list.Count > 0) return list;
                }
                catch (HttpRequestException) { /* try the next page variant */ }
            }
            throw new InvalidOperationException("No achievements found on that Exophase page.");
        }

        /// <summary>Port of backend/scrape-exophase-action.js: reads the achievement/trophy list items from an Exophase page.</summary>
        internal static List<SourcedAchievement> ParseExophase(string html)
        {
            var result = new List<SourcedAchievement>();
            var lists = Regex.Matches(html, @"<ul\b[^>]*class=""[^""]*\b(?:achievements?|trophy|trophies|challenges?)\b[^""]*""[^>]*>(?<b>.*?)</ul>",
                RegexOptions.IgnoreCase | RegexOptions.Singleline);
            foreach (Match ul in lists)
            {
                foreach (Match li in Regex.Matches(ul.Groups["b"].Value, @"<li\b(?<a>[^>]*)>(?<b>.*?)</li>", RegexOptions.IgnoreCase | RegexOptions.Singleline))
                {
                    string body = li.Groups["b"].Value;
                    var link = Regex.Match(body, @"<a\b[^>]*>(?<t>.*?)</a>", RegexOptions.IgnoreCase | RegexOptions.Singleline);
                    string name = link.Success ? Text(link.Groups["t"].Value) : "";
                    if (name.Length == 0)
                        name = Text(Regex.Match(body, @"<(?:h4|h5)\b[^>]*>(?<t>.*?)</(?:h4|h5)>", RegexOptions.IgnoreCase | RegexOptions.Singleline).Groups["t"].Value);
                    if (name.Length == 0) continue;

                    var desc = Regex.Match(body, @"class=""[^""]*award-description[^""]*""[^>]*>(?<t>.*?)</div>", RegexOptions.IgnoreCase | RegexOptions.Singleline);
                    string icon = Regex.Match(body, @"<img\b[^>]*src=""(?<s>[^""]+)""", RegexOptions.IgnoreCase).Groups["s"].Value;
                    bool iconOk = Uri.TryCreate(icon, UriKind.Absolute, out var iu) && iu.Scheme == Uri.UriSchemeHttps
                        && (iu.Host == "exophase.com" || iu.Host.EndsWith(".exophase.com", StringComparison.OrdinalIgnoreCase));
                    string attrs = li.Groups["a"].Value;
                    var avg = Regex.Match(attrs, @"data-average=""(?<v>[\d.]+)""", RegexOptions.IgnoreCase);
                    result.Add(new SourcedAchievement
                    {
                        achievementId = (result.Count + 1).ToString(),
                        name = name,
                        description = Text(desc.Groups["t"].Value),
                        iconUrl = iconOk ? icon : null,
                        hidden = Regex.IsMatch(attrs, @"class=""[^""]*\bsecret\b", RegexOptions.IgnoreCase) ? true : null,
                        percent = avg.Success && double.TryParse(avg.Groups["v"].Value, System.Globalization.NumberStyles.Float,
                            System.Globalization.CultureInfo.InvariantCulture, out var p) ? p : null,
                        source = "exophase",
                    });
                }
                if (result.Count > 0) break;
            }
            return result;
        }

        private static string Text(string html) =>
            WebUtility.HtmlDecode(Regex.Replace(html ?? "", "<[^>]+>", " ")).Trim() is var t ? Regex.Replace(t, @"\s+", " ") : "";
    }
}
