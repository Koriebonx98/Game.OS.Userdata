
using System.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Threading;
using Avalonia.VisualTree;
using GameLauncher.ViewModels;

namespace GameLauncher.Views.DashboardLib;

public partial class Ps3Dashboard : UserControl
{
    private DashboardViewModel? _viewModel;

    public Ps3Dashboard()
    {
        InitializeComponent();

        AddHandler(
            PointerMovedEvent,
            OnPointerMoved,
            RoutingStrategies.Bubble,
            handledEventsToo: true);

        DataContextChanged += OnDataContextChanged;
    }

    private void OnDataContextChanged(object? sender, System.EventArgs e)
    {
        if (_viewModel != null)
            _viewModel.Ps5ShelfFocusChanged -= ScrollFocusedGameIntoView;

        _viewModel = DataContext as DashboardViewModel;

        if (_viewModel != null)
            _viewModel.Ps5ShelfFocusChanged += ScrollFocusedGameIntoView;
    }

    private void ScrollFocusedGameIntoView()
    {
        Dispatcher.UIThread.Post(
            () =>
            {
                var focusedButton = this
                    .GetVisualDescendants()
                    .OfType<Button>()
                    .FirstOrDefault(button =>
                        button.IsVisible &&
                        button.Classes.Contains("focused") &&
                        button.DataContext is LocalGameCardVm);

                focusedButton?.BringIntoView();
            },
            DispatcherPriority.Background);
    }

    private void OnPointerMoved(object? sender, PointerEventArgs e)
    {
        if (DataContext is not DashboardViewModel viewModel)
            return;

        var button = (e.Source as Visual)?
            .FindAncestorOfType<Button>(includeSelf: true);

        if (button?.DataContext is not LocalGameCardVm card)
            return;

        var index = viewModel.Ps5RecentGames.IndexOf(card);

        if (index >= 0)
            viewModel.HoverCard(index);
    }

    protected override void OnDetachedFromVisualTree(
        VisualTreeAttachmentEventArgs e)
    {
        if (_viewModel != null)
        {
            _viewModel.Ps5ShelfFocusChanged -= ScrollFocusedGameIntoView;
            _viewModel = null;
        }

        base.OnDetachedFromVisualTree(e);
    }
}

