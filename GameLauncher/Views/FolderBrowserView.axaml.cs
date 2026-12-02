using Avalonia.Controls;
using GameLauncher.ViewModels;

namespace GameLauncher.Views;

public partial class FolderBrowserView : UserControl
{
    public FolderBrowserView()
    {
        InitializeComponent();
        // Double-click (or tap) a row to open it, like the pad's A button.
        this.FindControl<ListBox>("List")!.DoubleTapped += (_, _) => (DataContext as FolderBrowserViewModel)?.Activate();
    }
}
