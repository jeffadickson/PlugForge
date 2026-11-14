using System.Collections.Specialized;
using Avalonia.Controls;
using Avalonia.Input.Platform;
using Avalonia.Platform.Storage;
using PlugForge.Gui.ViewModels;

namespace PlugForge.Gui;

public sealed partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        CardScroll.ScrollChanged += (_, _) => ScrollFade.IsVisible = CardScroll.Extent.Height - CardScroll.Offset.Y - CardScroll.Viewport.Height > 2;
        // Compact density: narrower than 900 or shorter than 600 logical px.
        SizeChanged += (_, e) =>
        {
            bool compact = e.NewSize.Width < 900 || e.NewSize.Height < 600;
            Classes.Set("compact", compact);
            if (DataContext is MainViewModel m) m.IsNarrow = compact;
        };
        DataContextChanged += (_, _) =>
        {
            if (DataContext is not MainViewModel vm) return;
            vm.LogLines.CollectionChanged += OnLogChanged;
            vm.FocusSearchRequested += () => { SearchBox.Focus(); SearchBox.SelectAll(); };
            // A different device starts at the top of the install card (the card list would otherwise drag the scroller to the selection).
            vm.PropertyChanged += (_, e) => { if (e.PropertyName == nameof(MainViewModel.SelectedDevice)) CardScroll.ScrollToHome(); };
        };
    }

    // Keep the newest log line in view.
    private void OnLogChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (e.Action == NotifyCollectionChangedAction.Add && LogList.ItemCount > 0)
            LogList.ScrollIntoView(LogList.ItemCount - 1);
    }

    public async Task<string?> PickFolderAsync(string title)
    {
        IReadOnlyList<IStorageFolder> folders = await StorageProvider.OpenFolderPickerAsync(
            new FolderPickerOpenOptions { Title = title, AllowMultiple = false });
        return folders.Count == 0 ? null : folders[0].TryGetLocalPath();
    }

    public async Task<string?> PickOpenFileAsync(string title, string[] patterns)
    {
        IReadOnlyList<IStorageFile> files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = title,
            AllowMultiple = false,
            FileTypeFilter = [new FilePickerFileType("Configuration") { Patterns = patterns }, FilePickerFileTypes.All],
        });
        return files.Count == 0 ? null : files[0].TryGetLocalPath();
    }

    public async Task<string?> PickSaveFileAsync(string title, string suggestedName)
    {
        IStorageFile? file = await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = title,
            SuggestedFileName = suggestedName,
            DefaultExtension = "csv",
            FileTypeChoices =
            [
                new FilePickerFileType("CSV") { Patterns = ["*.csv"] },
                new FilePickerFileType("JSON") { Patterns = ["*.json"] },
            ],
        });
        return file?.TryGetLocalPath();
    }

    public Task<bool> ConfirmAsync(string title, string message) => ConfirmDialog.ShowAsync(this, title, message);

    /// <summary>Dragging the log drawer's top edge: 100 px up to half the window.</summary>
    private void OnLogResize(object? sender, Avalonia.Input.VectorEventArgs e)
    {
        if (DataContext is not MainViewModel vm) return;
        vm.LogHeight = Math.Clamp(vm.LogHeight - e.Vector.Y, 100, Math.Max(100, Bounds.Height / 2));
    }

    private async void OnCopyLog(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel vm || TopLevel.GetTopLevel(this)?.Clipboard is not { } clipboard) return;
        await clipboard.SetTextAsync(vm.LogAsText());
        vm.StatusText = "Log copied.";
    }

    private async void OnCopyId(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel vm || vm.IdText.Length == 0) return;
        if (TopLevel.GetTopLevel(this)?.Clipboard is { } clipboard)
        {
            await clipboard.SetTextAsync(vm.IdText);
            vm.StatusText = $"Copied {vm.IdText}.";
        }
    }
}
