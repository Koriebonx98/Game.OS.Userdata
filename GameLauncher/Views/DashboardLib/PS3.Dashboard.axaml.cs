using System;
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

        SetActiveCategory("Game");
    }

    private void OnDataContextChanged(object? sender, EventArgs e)
    {
        if (_viewModel != null)
            _viewModel.Ps5ShelfFocusChanged -= ScrollFocusedGameIntoView;

        _viewModel = DataContext as DashboardViewModel;

        if (_viewModel != null)
            _viewModel.Ps5ShelfFocusChanged += ScrollFocusedGameIntoView;
    }

    private void OnCategoryClick(object? sender, RoutedEventArgs e)
    {
        if (sender is not Button button || button.Tag is not string category)
            return;

        SetActiveCategory(category);
    }

    private void SetActiveCategory(string category)
    {
        string[] categories =
        {
            "Users",
            "Settings",
            "Photo",
            "Music",
            "Video",
            "Game",
            "Network",
            "Friends"
        };

        foreach (string name in categories)
        {
            var button = this.FindControl<Button>($"Category{name}");

            if (button != null)
            {
                button.Classes.Remove("selected");

                if (string.Equals(name, category, StringComparison.Ordinal))
                    button.Classes.Add("selected");
            }

            var panel = this.FindControl<Control>($"{name}Panel");

            if (panel != null)
            {
                panel.IsVisible =
                    string.Equals(name, category, StringComparison.Ordinal);
            }
        }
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

        int index = viewModel.Ps5RecentGames.IndexOf(card);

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
