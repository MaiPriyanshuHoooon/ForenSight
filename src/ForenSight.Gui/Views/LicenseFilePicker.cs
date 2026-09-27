using Avalonia;
using Avalonia.Controls;
using Avalonia.Platform.Storage;
using ForenSight.Gui.Models;

namespace ForenSight.Gui.Views;

internal static class LicenseFilePicker
{
    public static async Task<string?> PickLicenceAsync(Visual owner)
    {
        var topLevel = TopLevel.GetTopLevel(owner);
        if (topLevel is null)
            return null;

        var files = await topLevel.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "Choose a licence file — on this computer or a USB drive",
            AllowMultiple = false,
            // The GUI runs elevated, and the panel's own "Desktop" is then root's (/var/root/Desktop) — start
            // in the operator's real one so a licence saved there is visible.
            SuggestedStartLocation = await topLevel.StorageProvider.TryGetFolderFromPathAsync(OperatorPaths.Desktop),
            FileTypeFilter = new[]
            {
                new FilePickerFileType("ForenSight licence (*.forensight)") { Patterns = new[] { "*.forensight" } },
                FilePickerFileTypes.All,
            },
        });

        return files.Count > 0 ? files[0].TryGetLocalPath() : null;
    }
}
