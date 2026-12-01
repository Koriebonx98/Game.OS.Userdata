using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading.Tasks;

namespace GameLauncher.Services;

/// <summary>
/// After a Switch session, uploads one sample per distinct play-report shape (room + fields)
/// to the Game OS log queue so the server-side workflow can discover new achievement data.
/// Shapes already uploaded from this machine are remembered and skipped.
/// </summary>
public static class SwitchLogUploadService
{
    private const int MaxReportsPerUpload = 40;
    private static string MarkerDir => Path.Combine(AppContext.BaseDirectory, "Data", "SwitchLogUploads");

    public static List<(string Shape, SwitchPlayReportService.PlayReport Report)> SelectNew(
        string titleId, IEnumerable<SwitchPlayReportService.PlayReport> reports)
    {
        var known = LoadKnown(titleId);
        var result = new List<(string, SwitchPlayReportService.PlayReport)>();
        var seen = new HashSet<string>();
        foreach (var r in reports)
        {
            if (r.Data == null) continue;
            string shape = SwitchPlayReportService.Shape(r);
            if (known.Contains(shape) || !seen.Add(shape)) continue;
            result.Add((shape, r));
            if (result.Count >= MaxReportsPerUpload) break;
        }
        return result;
    }

    public static async Task UploadAsync(string username, string titleId, string title, string logPath)
    {
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(titleId)) return;
        var fresh = SelectNew(titleId, SwitchPlayReportService.ReadAll(logPath));
        if (fresh.Count == 0) return;

        var arr = new JsonArray();
        foreach (var (_, r) in fresh)
        {
            var copy = (JsonObject)JsonNode.Parse(r.Data!.ToJsonString())!;
            arr.Add(new JsonObject { ["room"] = r.Room, ["data"] = SwitchPlayReportService.Sanitize(copy) });
        }

        string json = arr.ToJsonString();
        string hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(json)))[..12].ToLowerInvariant();
        using var svc = new GitHubDataService();
        await svc.QueueSwitchLogReportsAsync(username, titleId, title, System.Text.Json.JsonSerializer.Deserialize<object>(json)!, hash);
        SaveKnown(titleId, fresh.Select(f => f.Shape));
        DevLogService.Log($"[SwitchLogUpload] Queued {fresh.Count} report shape(s) for {title}.");
    }

    private static string MarkerPath(string titleId) => Path.Combine(MarkerDir, titleId + ".txt");

    private static HashSet<string> LoadKnown(string titleId)
    {
        try { return File.Exists(MarkerPath(titleId)) ? File.ReadAllLines(MarkerPath(titleId)).ToHashSet() : new(); }
        catch { return new(); }
    }

    private static void SaveKnown(string titleId, IEnumerable<string> shapes)
    {
        try { Directory.CreateDirectory(MarkerDir); File.AppendAllLines(MarkerPath(titleId), shapes); }
        catch { }
    }
}
