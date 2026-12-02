using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Threading;
using AvaloniaWebView;

namespace GameLauncher.Views;

public sealed class ExophaseItem
{
    public string Name { get; set; } = "";
    public string Description { get; set; } = "";
    public string? Icon { get; set; }
    public bool Unlocked { get; set; }
    public string? UnlockedAt { get; set; }
}

/// <summary>
/// Reads an Exophase achievements page with a real (hidden) WebView — the same engine as the built-in browser —
/// so the page's scripts, anti-bot check and per-profile (#id) progress all run as they would for the user.
/// One window is reused for every scrape.
/// </summary>
public static class ExophaseScraper
{
    private static readonly SemaphoreSlim Gate = new(1, 1);
    private static Window? _window;
    private static WebView? _web;

    internal const string Script = @"(function(){
 var items = document.querySelectorAll('ul.achievement > li, ul.trophy > li, ul.challenge > li, ul.achievements > li, ul.trophies > li, ul.challenges > li');
 if (!items.length) items = Array.prototype.filter.call(document.querySelectorAll('li[data-average]'), function(e){return e.querySelector('a,h4,h5,.title,.award-title');});
 var out = [];
 Array.prototype.forEach.call(items, function(li){
  var a = li.querySelector('a'); var h = li.querySelector('h4,h5,.title,.award-title');
  var name = ((a && a.textContent) || (h && h.textContent) || '').trim(); if (!name) return;
  var d = li.querySelector('.award-description p, .award-description, .description');
  var img = li.querySelector('img'); var t = li.querySelector('time');
  var cls = (li.className || '').toLowerCase();
  var attr = (li.getAttribute('data-earned')||li.getAttribute('data-unlocked')||li.getAttribute('data-achieved')||li.getAttribute('data-completed')||'').trim();
  var dt = (t && t.getAttribute('datetime')) || '';
  var un = /\b(unlocked|earned|achieved|completed|done)\b/.test(cls) || /^(1|true|yes|earned|unlocked|achieved|completed|done)$/i.test(attr) || !!dt;
  out.push({name:name, description:(d&&d.textContent||'').trim(), icon:(img&&img.src)||'', unlocked:un, unlockedAt:dt});
 });
 return JSON.stringify(out);
})()";

    /// <summary>Returns the page's achievements, or null when the page never produced a list.</summary>
    public static async Task<List<ExophaseItem>?> ScrapeAsync(string url, CancellationToken ct)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps ||
            !(uri.Host == "exophase.com" || uri.Host.EndsWith(".exophase.com", StringComparison.OrdinalIgnoreCase)))
            return null;

        await Gate.WaitAsync(ct);
        try
        {
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                if (_window == null)
                {
                    _web = new WebView();
                    _window = new Window
                    {
                        Width = 1280, Height = 900, ShowInTaskbar = false, ShowActivated = false,
                        Opacity = 0, SystemDecorations = SystemDecorations.None, CanResize = false,
                        Position = new PixelPoint(-32000, -32000), Content = _web, Title = "Exophase",
                    };
                    _window.Show();
                }
                _web!.Url = uri;
            });

            // The list appears after the page's scripts (and any anti-bot check) finish.
            var deadline = DateTime.UtcNow.AddSeconds(60);
            while (DateTime.UtcNow < deadline && !ct.IsCancellationRequested)
            {
                await Task.Delay(2000, ct);
                string? raw = null;
                try { raw = await Dispatcher.UIThread.InvokeAsync(() => _web!.ExecuteScriptAsync(Script)); } catch { }
                var list = Parse(raw);
                if (list is { Count: > 0 }) return list;
            }
            return null;
        }
        finally { Gate.Release(); }
    }

    internal static List<ExophaseItem>? Parse(string? raw)
    {
        if (string.IsNullOrEmpty(raw)) return null;
        try
        {
            string json = JsonSerializer.Deserialize<string>(raw) ?? "";
            var opts = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
            return JsonSerializer.Deserialize<List<ExophaseItem>>(json, opts);
        }
        catch { return null; }
    }
}
