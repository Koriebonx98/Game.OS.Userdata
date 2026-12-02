using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace GameLauncher.ViewModels;

/// <summary>One row in the built-in file explorer.</summary>
public sealed class BrowserEntryVm
{
    public string Glyph { get; init; } = "";
    public string Name { get; init; } = "";
    public string? Path { get; init; }
    public BrowserEntryKind Kind { get; init; }
}

public enum BrowserEntryKind { UseFolder, Up, Folder, File }

/// <summary>
/// Controller-friendly replacement for the Windows file dialogs: pick a folder or a file with the pad.
/// Up/Down move · A open/select · B up one level (closes at the top) · Y use the current folder.
/// </summary>
public partial class FolderBrowserViewModel : ViewModelBase
{
    [ObservableProperty] private bool _isOpen;
    [ObservableProperty] private string _title = "";
    [ObservableProperty] private string _currentPath = "";
    [ObservableProperty] private int _selectedIndex;
    [ObservableProperty] private string _hint = "";
    [ObservableProperty] private bool _canToggleFilter;
    [ObservableProperty] private bool _isFolderMode;
    [ObservableProperty] private bool _showAllFiles;
    public string FilterLabel => ShowAllFiles ? "Show supported files" : "Show all files";

    partial void OnShowAllFilesChanged(bool value) => OnPropertyChanged(nameof(FilterLabel));

    public ObservableCollection<BrowserEntryVm> Entries { get; } = new();

    private bool _folderMode = true;
    private string[] _extensions = Array.Empty<string>();
    private Action<string>? _onPicked;

    /// <summary>Opens the explorer. <paramref name="extensions"/> (".exe") filters files in file mode.</summary>
    public void Open(string title, bool folderMode, string[]? extensions, Action<string> onPicked, bool allowAllFiles = false)
    {
        Title = title;
        _folderMode = folderMode;
        IsFolderMode = folderMode;
        _extensions = extensions ?? Array.Empty<string>();
        CanToggleFilter = allowAllFiles && !folderMode && _extensions.Length > 0;
        ShowAllFiles = false;
        _onPicked = onPicked;
        Hint = folderMode ? "A Open   Y Use this folder   B Up / Close" :
            CanToggleFilter ? "A Select   X File filter   B Up / Close" : "A Open / Select   B Up / Close";
        Navigate("");
        IsOpen = true;
    }

    private void Navigate(string path, string? selectName = null)
    {
        Entries.Clear();
        CurrentPath = path;
        if (string.IsNullOrEmpty(path))
        {
            foreach (var d in DriveInfo.GetDrives())
            {
                try
                {
                    if (!d.IsReady) continue;
                    string label = string.IsNullOrWhiteSpace(d.VolumeLabel) ? d.Name : $"{d.Name}  ({d.VolumeLabel})";
                    Entries.Add(new BrowserEntryVm { Glyph = "💽", Name = label, Path = d.RootDirectory.FullName, Kind = BrowserEntryKind.Folder });
                }
                catch { }
            }
            if (!OperatingSystem.IsWindows())
                Entries.Add(new BrowserEntryVm { Glyph = "🏠", Name = "Home", Path = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), Kind = BrowserEntryKind.Folder });
        }
        else
        {
            if (_folderMode)
                Entries.Add(new BrowserEntryVm { Glyph = "✔", Name = "Use this folder", Path = path, Kind = BrowserEntryKind.UseFolder });
            Entries.Add(new BrowserEntryVm { Glyph = "⬆", Name = "Up", Kind = BrowserEntryKind.Up });
            try
            {
                foreach (var dir in Directory.EnumerateDirectories(path).OrderBy(Path.GetFileName, StringComparer.OrdinalIgnoreCase))
                {
                    try
                    {
                        var attrs = new DirectoryInfo(dir).Attributes;
                        if (attrs.HasFlag(FileAttributes.Hidden) || attrs.HasFlag(FileAttributes.System)) continue;
                    }
                    catch { continue; }
                    Entries.Add(new BrowserEntryVm { Glyph = "📁", Name = Path.GetFileName(dir), Path = dir, Kind = BrowserEntryKind.Folder });
                }
                if (!_folderMode)
                {
                    foreach (var f in Directory.EnumerateFiles(path).OrderBy(Path.GetFileName, StringComparer.OrdinalIgnoreCase))
                    {
                        if (!ShowAllFiles && _extensions.Length > 0 && !_extensions.Any(e => f.EndsWith(e, StringComparison.OrdinalIgnoreCase))) continue;
                        Entries.Add(new BrowserEntryVm { Glyph = "📄", Name = Path.GetFileName(f), Path = f, Kind = BrowserEntryKind.File });
                    }
                }
            }
            catch (Exception ex)
            {
                Entries.Add(new BrowserEntryVm { Glyph = "⚠", Name = ex.Message, Kind = BrowserEntryKind.Up });
            }
        }

        int idx = 0;
        if (selectName != null)
        {
            int found = Entries.ToList().FindIndex(e => e.Path != null && e.Kind == BrowserEntryKind.Folder &&
                string.Equals(e.Path.TrimEnd(Path.DirectorySeparatorChar), selectName.TrimEnd(Path.DirectorySeparatorChar), StringComparison.OrdinalIgnoreCase));
            if (found >= 0) idx = found;
        }
        else if (Entries.Count > 1 && !string.IsNullOrEmpty(path)) idx = _folderMode && Entries.Count > 2 ? 2 : 1;
        SelectedIndex = Math.Min(idx, Math.Max(0, Entries.Count - 1));
    }

    private void GoUp()
    {
        if (string.IsNullOrEmpty(CurrentPath)) { Close(); return; }
        string trimmed = CurrentPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var parent = Path.GetDirectoryName(trimmed);
        Navigate(string.IsNullOrEmpty(parent) ? "" : parent, CurrentPath);
    }

    [RelayCommand]
    public void Close()
    {
        IsOpen = false;
        _onPicked = null;
    }

    [RelayCommand]
    public void UseCurrentFolder()
    {
        if (!_folderMode || string.IsNullOrEmpty(CurrentPath)) return;
        Pick(CurrentPath);
    }

    [RelayCommand]
    private void ToggleFilter()
    {
        if (!CanToggleFilter) return;
        ShowAllFiles = !ShowAllFiles;
        Navigate(CurrentPath);
    }

    private void Pick(string path)
    {
        var cb = _onPicked;
        Close();
        cb?.Invoke(path);
    }

    [RelayCommand]
    public void Activate()
    {
        if (SelectedIndex < 0 || SelectedIndex >= Entries.Count) return;
        var e = Entries[SelectedIndex];
        switch (e.Kind)
        {
            case BrowserEntryKind.UseFolder: Pick(e.Path!); break;
            case BrowserEntryKind.Up: GoUp(); break;
            case BrowserEntryKind.Folder: Navigate(e.Path!); break;
            case BrowserEntryKind.File: Pick(e.Path!); break;
        }
    }

    /// <summary>Handles a controller/keyboard key; always consumes while open.</summary>
    public bool HandleKey(string name)
    {
        int n = Entries.Count;
        switch (name)
        {
            case "Up": if (n > 0) SelectedIndex = Math.Max(0, SelectedIndex - 1); break;
            case "Down": if (n > 0) SelectedIndex = Math.Min(n - 1, SelectedIndex + 1); break;
            case "PageUp": if (n > 0) SelectedIndex = Math.Max(0, SelectedIndex - 8); break;
            case "PageDown": if (n > 0) SelectedIndex = Math.Min(n - 1, SelectedIndex + 8); break;
            case "A": Activate(); break;
            case "Y": UseCurrentFolder(); break;
            case "X": ToggleFilter(); break;
            case "B": GoUp(); break;
        }
        return true;
    }
}
