using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Extensions.Logging;
using PlugForge.Core;

namespace PlugForge.Gui.ViewModels;

/// <summary>One row of the driver store list.</summary>
public sealed record DriverPackageRow(DriverPackage Package)
{
    public string PublishedName => Package.PublishedName;
    public string Provider => Package.Provider ?? "";
    public string ClassName => Package.ClassName ?? "";
    public string Version => Package.Version ?? "";
    public string Date => Package.Date ?? "";
    public string DevicesText => Package.Devices.Count == 0 ? "" : $"{Package.Devices.Count}: {string.Join("; ", Package.Devices)}";
    public bool Own => DriverStore.IsOwnProvider(Package.Provider);
}

/// <summary>Driver store window: lists published packages and removes them through <see cref="PlugForgeOperations.RemoveDriverPackage"/>.</summary>
public sealed partial class DriverStoreViewModel : ObservableObject
{
    private readonly ILogger _logger;
    private IReadOnlyList<DriverPackage> _all = [];

    public DriverStoreViewModel(ILogger logger) => _logger = logger;

    /// <summary>Yes/No dialog supplied by the window.</summary>
    public Func<string, string, Task<bool>>? Confirm { get; set; }

    public ObservableCollection<DriverPackageRow> Packages { get; } = [];

    [ObservableProperty] private string _filter = "";
    [ObservableProperty] private bool _ownOnly;
    [ObservableProperty] private DriverPackageRow? _selected;
    [ObservableProperty] private string _status = "";
    [ObservableProperty] private bool _isBusy;

    public bool CanRemove => !IsBusy && Selected is not null;
    public bool CanRefresh => !IsBusy;

    partial void OnFilterChanged(string value) => ApplyFilter();
    partial void OnOwnOnlyChanged(bool value) => _ = RefreshAsync();
    partial void OnSelectedChanged(DriverPackageRow? value) => RemoveCommand.NotifyCanExecuteChanged();

    partial void OnIsBusyChanged(bool value)
    {
        RemoveCommand.NotifyCanExecuteChanged();
        RefreshCommand.NotifyCanExecuteChanged();
    }

    [RelayCommand(CanExecute = nameof(CanRefresh))]
    public async Task RefreshAsync()
    {
        IsBusy = true;
        Status = "Reading the driver store...";
        try
        {
            bool own = OwnOnly;
            OperationResult r = await Task.Run(() => PlugForgeOperations.Drivers(null, null, own, _logger));
            _all = r.Data as IReadOnlyList<DriverPackage> ?? [];
            ApplyFilter();
            Status = r.Success ? $"Showing {Packages.Count} of {r.Message}." : $"{r.Error}: {r.Message}";     // the message also names packages that could not be read
        }
        finally { IsBusy = false; }
    }

    private void ApplyFilter()
    {
        string f = Filter.Trim();
        string? keepName = Selected?.PublishedName;
        Packages.Clear();
        foreach (DriverPackage p in _all)
        {
            if (f.Length > 0
                && !(p.ClassName?.Contains(f, StringComparison.OrdinalIgnoreCase) ?? false)
                && !(p.Provider?.Contains(f, StringComparison.OrdinalIgnoreCase) ?? false)
                && !p.PublishedName.Contains(f, StringComparison.OrdinalIgnoreCase))
                continue;
            Packages.Add(new DriverPackageRow(p));
        }
        Selected = Packages.FirstOrDefault(p => p.PublishedName == keepName);
        Status = $"{Packages.Count} of {_all.Count} package(s) shown.";
    }

    [RelayCommand(CanExecute = nameof(CanRemove))]
    private async Task RemoveAsync()
    {
        if (Selected is null) return;
        string name = Selected.PublishedName;
        IsBusy = true;
        try
        {
            // Dry run first: shows exactly what will happen and surfaces PolicyDenied reasons verbatim.
            OperationResult preview = await Task.Run(() => PlugForgeOperations.RemoveDriverPackage(name, uninstall: true, force: false, dryRun: true, _logger));
            if (!preview.Success)
            {
                Status = $"{preview.Error}: {preview.Message}";
                return;
            }
            if (Confirm is not null && !await Confirm("Remove driver package", preview.Message.Replace("[dry run] ", "") + "\n\nProceed?"))
            {
                Status = "Cancelled.";
                return;
            }
            OperationResult r = await Task.Run(() => PlugForgeOperations.RemoveDriverPackage(name, uninstall: true, force: false, dryRun: false, _logger));
            Status = r.Success ? r.Message : $"{r.Error}: {r.Message}";
        }
        finally { IsBusy = false; }
        await RefreshAsync();
    }
}

/// <summary>USB hub/device tree window.</summary>
public sealed partial class UsbTreeViewModel : ObservableObject
{
    private readonly ILogger _logger;

    public UsbTreeViewModel(ILogger logger)
    {
        _logger = logger;
        Roots.CollectionChanged += (_, _) => OnPropertyChanged(nameof(HasNodes));
    }

    public System.Collections.ObjectModel.ObservableCollection<UsbTreeNode> Roots { get; } = [];
    public bool HasNodes => Roots.Count > 0;
    [ObservableProperty] private string _status = "";
    [ObservableProperty] private bool _isBusy;
    [ObservableProperty] private string _emptyTitle = "No USB devices found";

    public bool CanRefresh => !IsBusy;

    partial void OnIsBusyChanged(bool value) => RefreshCommand.NotifyCanExecuteChanged();

    [RelayCommand(CanExecute = nameof(CanRefresh))]
    public async Task RefreshAsync()
    {
        IsBusy = true;
        Status = "Building the USB tree...";
        try
        {
            Result<IReadOnlyList<UsbTreeNode>, WdiFailure> built = await Task.Run(() => UsbTree.Build(_logger));
            Roots.Clear();
            EmptyTitle = built.IsOk ? "No USB devices found" : "The USB tree could not be read";
            if (!built.TryGetValue(out IReadOnlyList<UsbTreeNode>? roots, out WdiFailure? failed))
            {
                _logger.LogError("{Message}", failed.Message);
                Status = failed.ToString();
                return;
            }
            foreach (UsbTreeNode n in roots) Roots.Add(n);
            int total = 0;
            void Count(UsbTreeNode n) { total++; foreach (UsbTreeNode c in n.Children) Count(c); }
            foreach (UsbTreeNode n in roots) Count(n);
            Status = $"{roots.Count} root{(roots.Count == 1 ? "" : "s")}, {total} node{(total == 1 ? "" : "s")}.";
        }
        finally { IsBusy = false; }
    }
}
