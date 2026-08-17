using System.Runtime.InteropServices;
using Avalonia.Platform;

namespace ForenSight.Gui.Views;

/// <summary>
/// Makes the app's taskbar/Dock tile carry the ForenSight logo, including when the raw build output
/// is launched directly rather than through a packaged bundle.
///
/// Each OS sources that tile differently, and only one of the three is handled by the build:
///
/// <list type="bullet">
/// <item><b>Windows</b> — the icon comes from the Win32 icon resource compiled into the PE by
/// <c>&lt;ApplicationIcon&gt;</c> in the csproj. Explorer, the taskbar and Alt-Tab all read it out of
/// the exe, so nothing is needed here.</item>
/// <item><b>Linux</b> — the icon comes from the window's <c>_NET_WM_ICON</c> property, which Avalonia
/// sets from <c>Window.Icon</c>, so the raw binary is already covered. The desktop MENU entry is a
/// separate thing and needs the .desktop file + hicolor PNGs installed
/// (tools/brand/install-linux-icons.sh); <c>WmClass</c> in Program.cs is what lets the shell match a
/// running window to that entry.</item>
/// <item><b>macOS</b> — the Dock reads the icon ONLY from an .app bundle's Info.plist +
/// Resources/*.icns. It ignores both the executable and <c>Window.Icon</c>, so a bare binary shows
/// the generic placeholder tile no matter how the build is configured. The one runtime override is
/// <c>-[NSApplication setApplicationIconImage:]</c>, which is what this class calls.</item>
/// </list>
/// </summary>
internal static class DesktopIcon
{
    private const string Objc = "/usr/lib/libobjc.dylib";

    [DllImport(Objc, EntryPoint = "objc_getClass")]
    private static extern IntPtr GetClass([MarshalAs(UnmanagedType.LPStr)] string name);

    [DllImport(Objc, EntryPoint = "sel_registerName")]
    private static extern IntPtr Selector([MarshalAs(UnmanagedType.LPStr)] string name);

    [DllImport(Objc, EntryPoint = "objc_msgSend")]
    private static extern IntPtr Send(IntPtr receiver, IntPtr selector);

    [DllImport(Objc, EntryPoint = "objc_msgSend")]
    private static extern IntPtr Send(IntPtr receiver, IntPtr selector, IntPtr arg);

    [DllImport(Objc, EntryPoint = "objc_msgSend")]
    private static extern IntPtr SendBytes(IntPtr receiver, IntPtr selector, IntPtr bytes, nuint length);

    /// <summary>
    /// Sets the macOS Dock tile from the embedded logo. No-op on every other OS, and no-op if the
    /// Objective-C runtime does not answer — a missing Dock icon must never stop the app launching.
    /// Call AFTER Avalonia has initialised, so NSApplication already exists.
    /// </summary>
    internal static void ApplyMacDockIcon()
    {
        if (!OperatingSystem.IsMacOS())
            return;

        try
        {
            using var stream = AssetLoader.Open(new Uri("avares://ForenSight.Gui/Assets/Brand/logo-512.png"));
            using var buffer = new MemoryStream();
            stream.CopyTo(buffer);
            var png = buffer.ToArray();

            // NSApplication is only reachable once Avalonia's native shim has created it; bail
            // quietly rather than throwing if that is somehow not the case.
            var app = Send(GetClass("NSApplication"), Selector("sharedApplication"));
            if (app == IntPtr.Zero)
                return;

            // Pinned for the duration of the call only — initWithBytes:length: copies.
            var handle = GCHandle.Alloc(png, GCHandleType.Pinned);
            try
            {
                var data = SendBytes(
                    Send(GetClass("NSData"), Selector("alloc")),
                    Selector("initWithBytes:length:"),
                    handle.AddrOfPinnedObject(),
                    (nuint)png.Length);
                if (data == IntPtr.Zero)
                    return;

                var image = Send(Send(GetClass("NSImage"), Selector("alloc")), Selector("initWithData:"), data);
                if (image == IntPtr.Zero)
                    return;

                Send(app, Selector("setApplicationIconImage:"), image);
            }
            finally
            {
                handle.Free();
            }
        }
        catch (Exception)
        {
            // Branding is not worth a failed launch on a forensic tool. A bare Dock tile is a
            // cosmetic defect; refusing to start on a seized machine is not.
        }
    }
}
