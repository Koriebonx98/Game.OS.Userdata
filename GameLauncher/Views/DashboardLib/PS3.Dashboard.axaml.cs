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
    private DashboardViewModel? _vm;

    public Ps3Dashboard()
    {
        InitializeComponent();

        // Keep the view-model's focused-game preview in sync with pointer selection,
        // matching the interaction used by the PS5 dashboard.
        AddHandler(PointerMovedEvent, OnPointerMoved, RoutingStrategies.Bubble, handledEventsToo: true);

        DataContextChanged += (_, _) =>
        {
            if (_vm != null)
                _vm.Ps5ShelfFocusChanged -= ScrollFocusedGameIntoView;

            _vm = DataContext as DashboardViewModel;

            if (_vm != null)
                _vm.Ps5ShelfFocusChanged += ScrollFocusedGameIntoView;
        };
    }

    private void ScrollFocusedGameIntoView() =>
        Dispatcher.UIThread.Post(() =>
            this.GetVisualDescendants()
                .OfType<Button>()
                .FirstOrDefault(button =>
                    button.IsVisible &&
                    button.Classes.Contains("focused") &&
                    button.DataContext is LocalGameCardVm)
                ?.BringIntoView(),
            DispatcherPriority.Background);

    private void OnPointerMoved(object? sender, PointerEventArgs e)
    {
        if (DataContext is not DashboardViewModel vm)
            return;

        var button = (e.Source as Visual)?.FindAncestorOfType<Button>(includeSelf: true);
        if (button?.DataContext is not LocalGameCardVm card)
            return;

        var index = vm.Ps5RecentGames.IndexOf(card);
        if (index >= 0)
            vm.HoverCard(index);
    }
}
