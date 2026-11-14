using System.Globalization;
using Avalonia.Data.Converters;

namespace PlugForge.Gui.ViewModels;

/// <summary>Rotates the log drawer's chevron: pointing right when closed, down when open.</summary>
public static class LogChevron
{
    public static readonly IValueConverter Angle = new FuncValueConverter<bool, double>(open => open ? 90 : 0);
}
