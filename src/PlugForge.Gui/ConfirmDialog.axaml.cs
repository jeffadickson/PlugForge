using Avalonia.Controls;

namespace PlugForge.Gui;

/// <summary>Cancel / Confirm dialog (Avalonia has no built-in message box). Cancel has the initial focus.</summary>
public sealed partial class ConfirmDialog : Window
{
    public ConfirmDialog()
    {
        InitializeComponent();
        YesButton.Click += (_, _) => Close(true);
        NoButton.Click += (_, _) => Close(false);
        Opened += (_, _) => NoButton.Focus();
    }

    /// <summary>
    /// Fills the dialog: the title becomes the heading; of the message, the first paragraph is the body and a later paragraph that
    /// mentions a certificate becomes the warning block.
    /// </summary>
    public void SetContent(string title, string message, string? confirmText = null)
    {
        Title = title;
        TitleText.Text = title;
        string[] parts = message.Split(["\r\n\r\n", "\n\n"], 2, StringSplitOptions.None);
        MessageText.Text = parts[0];
        if (parts.Length > 1 && parts[1].Contains("certificate", StringComparison.OrdinalIgnoreCase))
        {
            NoteText.Text = parts[1];
            NoteBanner.IsVisible = true;
        }
        else if (parts.Length > 1)
        {
            MessageText.Text = message;
        }
        if (!string.IsNullOrWhiteSpace(confirmText)) YesButton.Content = confirmText;
    }

    public static async Task<bool> ShowAsync(Window owner, string title, string message)
    {
        var dialog = new ConfirmDialog();
        dialog.SetContent(title, message);
        return await dialog.ShowDialog<bool>(owner);
    }
}
