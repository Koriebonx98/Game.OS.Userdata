using System;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using GameLauncher.Services;

namespace GameLauncher.ViewModels;

/// <summary>One game in Settings → Save Manager with controller-friendly Backup / Restore buttons.</summary>
public partial class SaveManagerRow : ViewModelBase
{
    private readonly Func<string> _username;
    public string Title { get; }
    public string Platform { get; }
    [ObservableProperty] private string _status = "";
    [ObservableProperty] private bool _busy;

    public SaveManagerRow(string title, string platform, Func<string> username)
    { Title = title; Platform = platform; _username = username; }

    private static string Describe(LudusaviService.LudusaviResult r, string ok) => r.Kind switch
    {
        LudusaviService.ResultKind.Synced => ok,
        LudusaviService.ResultKind.NoSaveFound => "No saves found (emulator games: use ☁ on the game page).",
        LudusaviService.ResultKind.NotInstalled => "Ludusavi not found — set the path in Settings.",
        LudusaviService.ResultKind.Cancelled => r.Message,
        _ => "Failed: " + r.Message,
    };

    [RelayCommand]
    private async Task Backup()
    {
        if (Busy) return;
        Busy = true; Status = "Backing up…";
        try { Status = Describe(await LudusaviService.SyncAsync(Platform, Title, _username()), "✓ Backed up"); }
        catch (Exception ex) { Status = "Failed: " + ex.Message; }
        finally { Busy = false; }
    }

    [RelayCommand]
    private async Task Restore()
    {
        if (Busy) return;
        Busy = true; Status = "Restoring…";
        try { Status = Describe(await LudusaviService.RestoreAsync(Platform, Title, _username()), "✓ Restored"); }
        catch (Exception ex) { Status = "Failed: " + ex.Message; }
        finally { Busy = false; }
    }
}
