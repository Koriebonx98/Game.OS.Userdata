using CommunityToolkit.Mvvm.ComponentModel;

namespace GameLauncher.ViewModels
{
    /// <summary>A friend that can be invited to a game's play-together session.</summary>
    public partial class PlayTogetherFriend : ObservableObject
    {
        public string Name { get; }
        [ObservableProperty] private bool _picked;
        public PlayTogetherFriend(string name) { Name = name; }
    }
}
