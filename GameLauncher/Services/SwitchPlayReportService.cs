using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace GameLauncher.Services;

/// <summary>
/// Parses Ryujinx <c>ServicePrepo ProcessPlayReport</c> blocks (the "Room" reports games
/// send to the Switch OS) and de-identifies them so they can be queued for the shared
/// achievement pipeline.
/// </summary>
public static class SwitchPlayReportService
{
    public sealed class PlayReport
    {
        public string Room { get; init; } = "";
        public JsonObject? Data { get; init; }
    }

    private static readonly Regex _ts = new(@"^\d{2}:\d{2}:\d{2}\.\d{3}\s*\|", RegexOptions.Compiled);

    // Personal / per-install identifiers that must never leave the machine.
    private static readonly HashSet<string> _private = new(StringComparer.OrdinalIgnoreCase)
    {
        "session_id", "save_file_id", "save_data_id", "user_id", "userid", "pid", "account_id",
        "player_name", "nickname", "ip", "mac", "serial", "device_id",
    };

    private static readonly Regex _loaded = new(
        @"Application Loaded:\s*(?<name>.*?)\s+v[^\[]*\[(?<id>[0-9A-Fa-f]{16})\]", RegexOptions.Compiled);

    /// <summary>Title ID (and name, when the emulator knows it) from the "Application Loaded" log line.</summary>
    public static (string TitleId, string? Name)? ReadLoadedApplication(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            using var sr = new StreamReader(fs, Encoding.UTF8);
            string? line;
            for (int i = 0; i < 2000 && (line = sr.ReadLine()) != null; i++)
            {
                var m = _loaded.Match(line);
                if (!m.Success) continue;
                string name = m.Groups["name"].Value.Trim();
                return (m.Groups["id"].Value.ToUpperInvariant(),
                        name.Length == 0 || name.StartsWith("<Unknown", StringComparison.OrdinalIgnoreCase) ? null : name);
            }
        }
        catch { }
        return null;
    }

    /// <summary>Reads reports from <paramref name="offset"/> onwards and advances it.</summary>
    public static List<PlayReport> ReadNew(string path, ref long offset)
    {
        var list = new List<PlayReport>();
        if (string.IsNullOrEmpty(path) || !File.Exists(path)) return list;
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            if (offset > fs.Length) offset = 0;
            fs.Seek(offset, SeekOrigin.Begin);
            using var sr = new StreamReader(fs, Encoding.UTF8);
            string text = sr.ReadToEnd();
            // Only consume up to the last complete line so a half-written block is re-read next poll.
            int cut = text.LastIndexOf('\n');
            if (cut < 0) return list;
            offset += Encoding.UTF8.GetByteCount(text.AsSpan(0, cut + 1));
            list.AddRange(Parse(text[..(cut + 1)]));
        }
        catch { /* log may be locked or rotating */ }
        return list;
    }

    public static List<PlayReport> ReadAll(string path)
    {
        long off = 0;
        return ReadNew(path, ref off);
    }

    public static List<PlayReport> Parse(string content)
    {
        var reports = new List<PlayReport>();
        var lines = content.Replace("\0", "").Replace("\r", "").Split('\n');
        for (int i = 0; i < lines.Length; i++)
        {
            if (!lines[i].Contains("ProcessPlayReport", StringComparison.Ordinal)) continue;

            string room = "";
            var json = new StringBuilder();
            bool inReport = false;
            int j = i + 1;
            for (; j < lines.Length && !_ts.IsMatch(lines[j]); j++)
            {
                string l = lines[j];
                if (!inReport)
                {
                    var t = l.Trim();
                    if (t.StartsWith("Room:", StringComparison.OrdinalIgnoreCase))
                        room = t[5..].Trim();
                    else if (t.StartsWith("Report:", StringComparison.OrdinalIgnoreCase))
                    {
                        inReport = true;
                        json.AppendLine(t[7..].Trim());
                    }
                }
                else json.AppendLine(l);
            }
            i = j - 1;
            if (room.Length == 0) continue;

            JsonObject? data = null;
            try { data = JsonNode.Parse(json.ToString(), documentOptions: new JsonDocumentOptions { AllowTrailingCommas = true }) as JsonObject; }
            catch { }
            reports.Add(new PlayReport { Room = room, Data = data });
        }
        return reports;
    }

    /// <summary>Removes identifiers recursively (in place) and returns the node.</summary>
    public static JsonObject Sanitize(JsonObject obj)
    {
        foreach (var key in obj.Select(kv => kv.Key).ToList())
        {
            if (_private.Contains(key)) { obj.Remove(key); continue; }
            if (obj[key] is JsonObject child) Sanitize(child);
            else if (obj[key] is JsonArray arr)
                foreach (var item in arr.OfType<JsonObject>()) Sanitize(item);
        }
        return obj;
    }

    /// <summary>Stable shape signature (room + sorted field names) used for de-duplication.</summary>
    public static string Shape(PlayReport r)
    {
        var keys = r.Data == null ? "" : string.Join(",", r.Data.Select(kv => kv.Key).OrderBy(k => k, StringComparer.Ordinal));
        return r.Room + "|" + keys;
    }

    public static int GetInt(JsonObject? o, string key, int def = 0)
    {
        try { return o != null && o.TryGetPropertyValue(key, out var v) && v != null ? (int)v.GetValue<long>() : def; }
        catch { return def; }
    }
}
