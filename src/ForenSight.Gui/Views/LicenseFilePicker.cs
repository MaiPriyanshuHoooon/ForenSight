using Avalonia;
using Avalonia.Controls;
using Avalonia.Platform.Storage;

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
            Title = "Choose a licence file",
            AllowMultiple = false,
            FileTypeFilter = new[]
            {
                new FilePickerFileType("ForenSight licence (*.forensight)") { Patterns = new[] { "*.forensight" } },
                FilePickerFileTypes.All,
            },
        });

        return files.Count > 0 ? files[0].TryGetLocalPath() : null;
    }
}
