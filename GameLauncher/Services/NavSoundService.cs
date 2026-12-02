using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Avalonia.Input;
using NAudio.Wave;

namespace GameLauncher.Services;

/// <summary>
/// Console-style navigation sounds. Sound packs are discovered from folders, so new packs appear
/// without code changes: <c>Sounds/&lt;Pack&gt;/{move,select,back,notify}.wav</c> next to the app (ships with releases)
/// or in <c>%APPDATA%\GameOS\Sounds</c> (user packs). "Off" disables sounds.
/// </summary>
public static class NavSoundService
{
    public const string Off = "Off";
    public const string DefaultPack = "Default";

    private static readonly string[] Roots =
    {
        Path.Combine(AppContext.BaseDirectory, "Sounds"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "GameOS", "Sounds"),
    };

    private static string _pack = DefaultPack;
    private static DateTime _lastMoveUtc;

    /// <summary>Pack names found on disk, prefixed by "Off".</summary>
    public static IReadOnlyList<string> AvailablePacks()
    {
        var names = new List<string> { Off };
        names.AddRange(Roots.Where(Directory.Exists)
            .SelectMany(Directory.GetDirectories)
            .Select(d => Path.GetFileName(d))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(n => n == DefaultPack ? "" : n, StringComparer.OrdinalIgnoreCase));
        return names;
    }

    public static string Normalise(string? pack) =>
        AvailablePacks().FirstOrDefault(p => string.Equals(p, pack, StringComparison.OrdinalIgnoreCase)) ?? DefaultPack;

    public static void SetPack(string? pack) => _pack = Normalise(pack);

    /// <summary>Plays the sound for a navigation key ("move", "select" or "back"); ignores other keys.</summary>
    public static void PlayForKey(Key key)
    {
        switch (key)
        {
            case Key.Up: case Key.Down: case Key.Left: case Key.Right:
            case Key.PageUp: case Key.PageDown: case Key.Tab:
                Play("move"); break;
            case Key.Enter: case Key.Space:
                Play("select"); break;
            case Key.Escape: case Key.BrowserBack:
                Play("back"); break;
        }
    }

    /// <summary>True while a game owns the input; launcher sounds are muted so they don't bleed into it.</summary>
    public static volatile bool GameHasInput;

    public static void Play(string kind)
    {
        if (!OperatingSystem.IsWindows() || _pack == Off || GameHasInput) return;
        // Held arrow keys repeat quickly; keep the clicks from piling up
        if (kind == "move")
        {
            var now = DateTime.UtcNow;
            if ((now - _lastMoveUtc).TotalMilliseconds < 60) return;
            _lastMoveUtc = now;
        }
        try
        {
            string? file = Roots.Select(r => Path.Combine(r, _pack, kind + ".wav")).FirstOrDefault(File.Exists);
            // Packs without a dedicated notify.wav reuse their select sound
            if (file == null && kind == "notify")
                file = Roots.Select(r => Path.Combine(r, _pack, "select.wav")).FirstOrDefault(File.Exists);
            if (file == null) return;
            var reader = new AudioFileReader(file);
            var output = new WaveOutEvent();
            output.PlaybackStopped += (_, _) => { output.Dispose(); reader.Dispose(); };
            output.Init(reader);
            output.Play();
        }
        catch (Exception ex) { DevLogService.Log($"[NavSound] {ex.Message}"); }
    }
}
