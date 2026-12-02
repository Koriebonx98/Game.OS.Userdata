using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using GameLauncher.Models;

namespace GameLauncher.Services;

/// <summary>
/// Finds, downloads and converts Steam Input controller configurations (<c>.vdf</c>)
/// into Game.OS <see cref="ControllerProfile"/>s.
/// </summary>
public static class SteamControllerConfigService
{
    public sealed record FoundConfig(string Path, string Title, string Origin);

    private static readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(30) };

    // ── Discovery ─────────────────────────────────────────────────────────

    public static IEnumerable<string> SteamRoots()
    {
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var candidates = new List<string>
        {
            Path.Combine(Environment.GetEnvironmentVariable("ProgramFiles(x86)") ?? @"C:\Program Files (x86)", "Steam"),
            Path.Combine(Environment.GetEnvironmentVariable("ProgramFiles") ?? @"C:\Program Files", "Steam"),
            Path.Combine(home, ".steam", "steam"),
            Path.Combine(home, ".local", "share", "Steam"),
            Path.Combine(home, ".var", "app", "com.valvesoftware.Steam", ".local", "share", "Steam"),
        };
        return candidates.Where(Directory.Exists).Distinct();
    }

    /// <summary>Lists every Steam controller config on this PC (downloaded community configs, templates, per-game configs).</summary>
    public static List<FoundConfig> FindLocalConfigs()
    {
        var result = new List<FoundConfig>();
        foreach (var root in SteamRoots())
        {
            var dirs = new List<(string dir, string origin)>
            {
                (Path.Combine(root, "steamapps", "common", "Steam Controller Configs"), "Community / per-game"),
                (Path.Combine(root, "controller_base", "templates"), "Steam template"),
                (Path.Combine(root, "userdata"), "Your Steam configs"),
            };
            foreach (var (dir, origin) in dirs)
            {
                if (!Directory.Exists(dir)) continue;
                try
                {
                    foreach (var f in Directory.EnumerateFiles(dir, "*.vdf", SearchOption.AllDirectories))
                    {
                        var name = System.IO.Path.GetFileName(f);
                        if (!name.StartsWith("controller_", StringComparison.OrdinalIgnoreCase) &&
                            !name.StartsWith("configset_", StringComparison.OrdinalIgnoreCase) &&
                            origin != "Steam template") continue;
                        var title = TryReadTitle(f) ?? System.IO.Path.GetFileNameWithoutExtension(f);
                        result.Add(new FoundConfig(f, title, origin));
                    }
                }
                catch { /* unreadable folder */ }
            }
        }
        return result;
    }

    private static string? TryReadTitle(string path)
    {
        try
        {
            var root = VdfParser.Parse(File.ReadAllText(path));
            return root.Values.OfType<VdfNode>().FirstOrDefault()?.Str("title");
        }
        catch { return null; }
    }

    // ── Download / import ─────────────────────────────────────────────────

    /// <summary>Downloads a config from a direct link (e.g. a raw .vdf URL or a shared file) and converts it.</summary>
    public static async Task<ControllerProfile> DownloadAsync(string url, CancellationToken ct = default)
    {
        if (!Uri.TryCreate(url?.Trim(), UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp))
            throw new InvalidOperationException("Enter a direct http(s) link to a Steam controller config (.vdf).");
        var text = await _http.GetStringAsync(uri, ct);
        return ConvertVdf(text, System.IO.Path.GetFileNameWithoutExtension(uri.AbsolutePath));
    }

    public static ControllerProfile ImportFile(string path) =>
        ConvertVdf(File.ReadAllText(path), System.IO.Path.GetFileNameWithoutExtension(path));

    // ── Conversion ────────────────────────────────────────────────────────

    /// <summary>
    /// Converts a Steam <c>controller_mappings</c> document into a profile. Only the first preset's
    /// button-like inputs are mapped; analog modes (joysticks, trigger pulls) have no Game.OS equivalent.
    /// </summary>
    public static ControllerProfile ConvertVdf(string vdf, string fallbackName = "Steam Config")
    {
        var doc = VdfParser.Parse(vdf);
        var maps = doc.Values.OfType<VdfNode>().FirstOrDefault()
            ?? throw new InvalidOperationException("Not a Steam controller config file.");

        var profile = new ControllerProfile
        {
            ProfileName = Clean(maps.Str("title")) is { Length: > 0 } t ? t : fallbackName,
            Description = Clean(maps.Str("description")),
            Author      = "Steam",
            Source      = "Steam",
            Mappings    = ControllerProfileService.BuildEmptyMappings(),
        };

        // group id → physical source ("button_diamond", "dpad", …) for the first preset.
        var sources = new Dictionary<string, string>();
        var preset = maps.Children("preset").FirstOrDefault();
        var gsb = preset?.Child("group_source_bindings");
        if (gsb != null)
            for (int i = 0; i < gsb.Keys.Count; i++)
            {
                if (gsb.Values[i] is not string v) continue;
                var parts = v.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length >= 2 && parts[^1].Equals("active", StringComparison.OrdinalIgnoreCase))
                    sources[gsb.Keys[i]] = parts[0];
            }

        foreach (var group in maps.Children("group"))
        {
            var id = group.Str("id");
            if (!sources.TryGetValue(id, out var source)) continue;
            var inputs = group.Child("inputs");
            if (inputs == null) continue;

            foreach (var inputKey in inputs.Keys.Distinct())
            {
                var button = ButtonFor(source, inputKey);
                if (button == null) continue;
                var input = inputs.Child(inputKey);
                var acts = input?.Child("activators");
                if (acts == null) continue;

                var action = profile.Mappings[button];
                foreach (var actKey in acts.Keys.Distinct())
                {
                    var binding = acts.Child(actKey)?.Child("bindings")?.Str("binding");
                    var spec = ConvertBinding(binding);
                    if (spec == null) continue;
                    switch (actKey.ToLowerInvariant())
                    {
                        case "full_press":   if (action.Press   == "Empty") action.Press   = spec; break;
                        case "long_press":   if (action.Hold    == "Empty") action.Hold    = spec; break;
                        case "double_press": if (action.Double  == "Empty") action.Double  = spec; break;
                        case "release":      if (action.Release == "Empty") action.Release = spec; break;
                    }
                }
            }
        }
        return profile;
    }

    private static string Clean(string s) => (s ?? "").Replace("#", "").Trim();

    private static string? ButtonFor(string source, string input) => (source.ToLowerInvariant(), input.ToLowerInvariant()) switch
    {
        ("button_diamond", "button_a") => "A",
        ("button_diamond", "button_b") => "B",
        ("button_diamond", "button_x") => "X",
        ("button_diamond", "button_y") => "Y",
        ("dpad", "dpad_north") => "DPadUp",
        ("dpad", "dpad_south") => "DPadDown",
        ("dpad", "dpad_west")  => "DPadLeft",
        ("dpad", "dpad_east")  => "DPadRight",
        ("left_bumper", "click")  => "LeftShoulder",
        ("right_bumper", "click") => "RightShoulder",
        ("left_trigger", "click")  => "LeftTrigger",
        ("right_trigger", "click") => "RightTrigger",
        ("joystick", "click")       => "LeftThumb",
        ("right_joystick", "click") => "RightThumb",
        ("switch", "button_menu")   => "Start",
        ("switch", "button_escape") => "Back",
        _ => null,
    };

    /// <summary>Converts "key_press W, , " / "mouse_button LEFT" into a Game.OS action string.</summary>
    public static string? ConvertBinding(string? binding)
    {
        if (string.IsNullOrWhiteSpace(binding)) return null;
        var first = binding.Split(',')[0].Trim();
        int sp = first.IndexOf(' ');
        if (sp < 0) return null;
        var kind = first[..sp].ToLowerInvariant();
        var arg  = first[(sp + 1)..].Trim();
        switch (kind)
        {
            case "key_press":
                var key = KeyName(arg);
                return key == null ? null : "Key:" + key;
            case "mouse_button":
                return "Mouse:" + char.ToUpperInvariant(arg[0]) + arg[1..].ToLowerInvariant();
            default:
                return null;
        }
    }

    private static readonly Dictionary<string, string> _keyNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ["RETURN"] = "Enter", ["ENTER"] = "Enter", ["ESCAPE"] = "Escape", ["SPACE"] = "Space", ["TAB"] = "Tab",
        ["BACKSPACE"] = "Backspace", ["DELETE"] = "Delete", ["INSERT"] = "Insert", ["HOME"] = "Home", ["END"] = "End",
        ["PAGE_UP"] = "PageUp", ["PAGE_DOWN"] = "PageDown", ["UP_ARROW"] = "Up", ["DOWN_ARROW"] = "Down",
        ["LEFT_ARROW"] = "Left", ["RIGHT_ARROW"] = "Right", ["LEFT_CONTROL"] = "Ctrl", ["RIGHT_CONTROL"] = "RCtrl",
        ["LEFT_SHIFT"] = "Shift", ["RIGHT_SHIFT"] = "RShift", ["LEFT_ALT"] = "Alt", ["RIGHT_ALT"] = "RAlt",
        ["LEFT_WINDOWS"] = "Win", ["PRINTSCREEN"] = "PrintScreen", ["PAUSE"] = "Pause", ["CAPSLOCK"] = "CapsLock",
        ["ZERO"] = "0", ["ONE"] = "1", ["TWO"] = "2", ["THREE"] = "3", ["FOUR"] = "4",
        ["FIVE"] = "5", ["SIX"] = "6", ["SEVEN"] = "7", ["EIGHT"] = "8", ["NINE"] = "9",
    };

    private static string? KeyName(string steamKey)
    {
        if (_keyNames.TryGetValue(steamKey, out var n)) return n;
        if (steamKey.Length == 1 && char.IsLetter(steamKey[0])) return steamKey.ToUpperInvariant();
        if (steamKey.Length is 2 or 3 && (steamKey[0] is 'F' or 'f') && int.TryParse(steamKey[1..], out var f) && f is >= 1 and <= 12)
            return "F" + f;
        return null;
    }
}

/// <summary>Node of a parsed Valve KeyValues (VDF) document; keys may repeat.</summary>
public sealed class VdfNode
{
    public List<string> Keys { get; } = new();
    public List<object> Values { get; } = new(); // string or VdfNode, parallel to Keys

    public string Str(string key)
    {
        int i = Keys.FindIndex(k => k.Equals(key, StringComparison.OrdinalIgnoreCase));
        return i >= 0 && Values[i] is string s ? s : "";
    }

    public VdfNode? Child(string key)
    {
        int i = Keys.FindIndex(k => k.Equals(key, StringComparison.OrdinalIgnoreCase));
        return i >= 0 ? Values[i] as VdfNode : null;
    }

    public IEnumerable<VdfNode> Children(string key)
    {
        for (int i = 0; i < Keys.Count; i++)
            if (Keys[i].Equals(key, StringComparison.OrdinalIgnoreCase) && Values[i] is VdfNode n) yield return n;
    }
}

public static class VdfParser
{
    public static VdfNode Parse(string text)
    {
        int pos = 0;
        var root = new VdfNode();
        ReadBody(text, ref pos, root, topLevel: true);
        return root;
    }

    private static void ReadBody(string t, ref int pos, VdfNode node, bool topLevel)
    {
        while (true)
        {
            var key = NextToken(t, ref pos, out var kind);
            if (kind == 'E') { if (!topLevel) throw new FormatException("Unexpected end of VDF."); return; }
            if (kind == '}') { if (topLevel) throw new FormatException("Unbalanced '}' in VDF."); return; }
            var val = NextToken(t, ref pos, out kind);
            if (kind == '{')
            {
                var child = new VdfNode();
                ReadBody(t, ref pos, child, topLevel: false);
                node.Keys.Add(key!); node.Values.Add(child);
            }
            else if (kind == 'S') { node.Keys.Add(key!); node.Values.Add(val!); }
            else throw new FormatException("Malformed VDF.");
        }
    }

    // kind: 'S' string, '{', '}', 'E' end
    private static string? NextToken(string t, ref int pos, out char kind)
    {
        while (pos < t.Length)
        {
            char c = t[pos];
            if (char.IsWhiteSpace(c)) { pos++; continue; }
            if (c == '/' && pos + 1 < t.Length && t[pos + 1] == '/')
            {
                while (pos < t.Length && t[pos] != '\n') pos++;
                continue;
            }
            break;
        }
        if (pos >= t.Length) { kind = 'E'; return null; }
        char ch = t[pos];
        if (ch == '{' || ch == '}') { pos++; kind = ch; return null; }
        kind = 'S';
        var sb = new System.Text.StringBuilder();
        if (ch == '"')
        {
            pos++;
            while (pos < t.Length && t[pos] != '"')
            {
                if (t[pos] == '\\' && pos + 1 < t.Length) { pos++; sb.Append(t[pos] == 'n' ? '\n' : t[pos]); }
                else sb.Append(t[pos]);
                pos++;
            }
            pos++;
        }
        else
        {
            while (pos < t.Length && !char.IsWhiteSpace(t[pos]) && t[pos] != '{' && t[pos] != '}') sb.Append(t[pos++]);
        }
        return sb.ToString();
    }
}
