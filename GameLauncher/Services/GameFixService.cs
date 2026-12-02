using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using GameLauncher.Models;

namespace GameLauncher.Services
{
    /// <summary>A community-reported problem with a game's listing or multiplayer connection.</summary>
    public sealed class GameFixReport
    {
        /// <summary>"name", "picture", "description", "trailer", "achievements", "appid" or "connection".</summary>
        public string Kind { get; set; } = "";
        public string Game { get; set; } = "";
        public string Platform { get; set; } = "";
        public string Reporter { get; set; } = "";
        /// <summary>Suggested title (name) or image URL (picture).</summary>
        public string Suggestion { get; set; } = "";
        public long AppId { get; set; }
        /// <summary>Store listings confirmed in the "game IDs" report (Steam / GOG / Epic).</summary>
        public List<StoreRef> Stores { get; set; } = new();
        /// <summary>Title of the Game OS database entry the user confirmed is this same game (the reported name becomes an alternate name).</summary>
        public string MatchTitle { get; set; } = "";
        public string Exe { get; set; } = "";
        public string ClientType { get; set; } = "";
        public string Template { get; set; } = "";
        public int Port { get; set; }
        public string At { get; set; } = "";
    }

    /// <summary>A reported connection recipe that every user with the same game and client exe receives.</summary>
    public sealed class ConnectionFix
    {
        public string Game { get; set; } = "";
        public string Exe { get; set; } = "";
        public string Template { get; set; } = "";
        public int Port { get; set; }
        public string ReportedBy { get; set; } = "";
        public string At { get; set; } = "";
    }

    /// <summary>
    /// Crowd-sourced fixes kept in the data repo: every report joins a shared queue (fixes/reports.json) and connection
    /// reports are also published as recipes (fixes/connections.json) that other users' launchers apply automatically.
    /// </summary>
    public static class GameFixService
    {
        private const string ReportsPath = "fixes/reports.json";
        private const string ConnectionsPath = "fixes/connections.json";
        private const int MaxReports = 500;
        private static readonly Regex TemplateRe = new(@"^[A-Za-z0-9 _\-+=.:/{}$]{1,120}$", RegexOptions.Compiled);
        private static readonly ConcurrentDictionary<string, ConnectionFix?> Cache = new();

        public static string ExeKey(string? exe) => Path.GetFileNameWithoutExtension((exe ?? "").Trim().Replace('\\', '/').Split('/').Last()).ToLowerInvariant();

        public static string Key(string game, string exe) =>
            PlatformHelper.NormalizeTitleForComparison(game) + "|" + ExeKey(exe);

        /// <summary>Only accepts simple connect arguments that actually use the room address.</summary>
        public static bool IsSafeTemplate(string? t) =>
            !string.IsNullOrWhiteSpace(t) && TemplateRe.IsMatch(t)
            && (t.Contains("{IP}", StringComparison.OrdinalIgnoreCase) || t.Contains("$IP", StringComparison.OrdinalIgnoreCase));

        public static async Task SubmitAsync(GameFixReport report)
        {
            report.At = DateTime.UtcNow.ToString("o");
            if (report.Kind == "connection" && (!IsSafeTemplate(report.Template) || string.IsNullOrWhiteSpace(ExeKey(report.Exe))))
                throw new InvalidOperationException("Enter the client exe and a connection like \"-connect $IP\".");
            if (report.Kind == "appid" && report.Stores.Count == 0 && string.IsNullOrWhiteSpace(report.MatchTitle))
                throw new InvalidOperationException("Pick at least one store listing (Steam, GOG or Epic) first.");
            if (report.Kind == "name" && string.IsNullOrWhiteSpace(report.Suggestion))
                throw new InvalidOperationException("Enter the correct name.");
            if (report.Kind == "description" && (string.IsNullOrWhiteSpace(report.Suggestion) || report.Suggestion.Length > 2000))
                throw new InvalidOperationException("Enter the correct description, or pick the Steam one.");
            if (report.Kind == "trailer" && !(Uri.TryCreate(report.Suggestion, UriKind.Absolute, out var tu) && tu.Scheme is "http" or "https"))
                throw new InvalidOperationException("Pick a trailer or paste an http(s) link.");
            if (report.Kind == "achievements" && !string.IsNullOrWhiteSpace(report.Suggestion)
                && !(Uri.TryCreate(report.Suggestion, UriKind.Absolute, out var au) && au.Scheme is "http" or "https"))
                throw new InvalidOperationException("The achievements link must be an http(s) link.");
            if (report.Kind == "picture" && !string.IsNullOrWhiteSpace(report.Suggestion)
                && !(Uri.TryCreate(report.Suggestion, UriKind.Absolute, out var u) && u.Scheme is "http" or "https"))
                throw new InvalidOperationException("The picture must be an http(s) link.");

            using var svc = new GitHubDataService();
            await EnqueueForGamesDbAsync(svc, report);
            if (report.Kind == "appid" && report.Stores.Count > 0) await QueueStoreGamesAsync(svc, report);
            for (int attempt = 0; ; attempt++)
            {
                try
                {
                    var (reports, sha) = await svc.ReadFileAsync<List<GameFixReport>>(ReportsPath);
                    reports ??= new();
                    reports.RemoveAll(r => r.Reporter == report.Reporter && r.Kind == report.Kind && Key(r.Game, r.Exe) == Key(report.Game, report.Exe));
                    reports.Add(report);
                    if (reports.Count > MaxReports) reports = reports.Skip(reports.Count - MaxReports).ToList();
                    await svc.WriteFileAsync(ReportsPath, reports, $"Fix report: {report.Kind} for {report.Game}", sha);
                    break;
                }
                catch (GameOsException) when (attempt < 2) { await Task.Delay(500); }
            }

            if (report.Kind != "connection") return;
            for (int attempt = 0; ; attempt++)
            {
                try
                {
                    var (map, sha) = await svc.ReadFileAsync<Dictionary<string, ConnectionFix>>(ConnectionsPath);
                    map ??= new();
                    map[Key(report.Game, report.Exe)] = new ConnectionFix
                    {
                        Game = report.Game, Exe = ExeKey(report.Exe), Template = report.Template.Trim(), Port = report.Port,
                        ReportedBy = report.Reporter, At = report.At,
                    };
                    await svc.WriteFileAsync(ConnectionsPath, map, $"Connection fix: {report.Game} / {ExeKey(report.Exe)}", sha);
                    Cache[Key(report.Game, report.Exe)] = map[Key(report.Game, report.Exe)];
                    break;
                }
                catch (GameOsException) when (attempt < 2) { await Task.Delay(500); }
            }
        }

        /// <summary>Drops the report into Games.Database/Queue/Fixes, which the process-db-queue workflow applies to the games DB.</summary>
        private static async Task EnqueueForGamesDbAsync(GitHubDataService svc, GameFixReport report)
        {
            try
            {
                string id = Convert.ToHexString(System.Security.Cryptography.SHA1.HashData(
                    System.Text.Encoding.UTF8.GetBytes($"{report.Kind}|{Key(report.Game, report.Exe)}|{report.Reporter}")))[..16].ToLowerInvariant();
                await svc.WriteGamesDatabaseFileAsync($"Queue/Fixes/{id}.json", report, $"Fix report: {report.Kind} for {report.Game}");
            }
            catch (Exception ex) { DevLogService.Log("[GameFix] queue: " + ex.Message); }
        }

        /// <summary>Queues every confirmed store listing; process-db-queue adds the game when missing (Steam is verified on Steam) and merges the store ids otherwise.</summary>
        private static async Task QueueStoreGamesAsync(GitHubDataService svc, GameFixReport report)
        {
            try
            {
                await svc.SubmitGamesToQueueAsync(report.Stores.Select(s =>
                    new GitHubDataService.QueuedGame($"{s.Store}:{s.Id}", "PC", string.IsNullOrWhiteSpace(report.MatchTitle) ? report.Game : report.MatchTitle, null, null, s.Url, s.Store, s.Id,
                        s.Store == StoreSearchService.Steam && long.TryParse(s.Id, out var a) ? a : 0)).ToList());
            }
            catch (Exception ex) { DevLogService.Log("[GameFix] store queue: " + ex.Message); }
        }

        /// <summary>Downloads the shared connection recipe for this game + client exe into the in-memory cache.</summary>
        public static async Task PrefetchAsync(string game, string exe)
        {
            string key = Key(game, exe);
            if (ExeKey(exe).Length == 0 || Cache.ContainsKey(key)) return;
            try
            {
                using var svc = new GitHubDataService();
                var (map, _) = await svc.ReadFileAsync<Dictionary<string, ConnectionFix>>(ConnectionsPath);
                Cache[key] = map != null && map.TryGetValue(key, out var fix) && IsSafeTemplate(fix.Template) ? fix : null;
            }
            catch (Exception ex) { DevLogService.Log("[GameFix] " + ex.Message); }
        }

        public static ConnectionFix? Cached(string game, string exe) =>
            Cache.TryGetValue(Key(game, exe), out var fix) ? fix : null;
    }
}
