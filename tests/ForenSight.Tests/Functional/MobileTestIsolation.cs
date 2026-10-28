using System.Runtime.CompilerServices;

namespace ForenSight.Tests.Functional;

/// <summary>Runs once when the test assembly loads: no in-process test may find a real adb or libimobiledevice on PATH and
/// talk to a phone plugged into the developer's machine (it happened once the real tools were installed).</summary>
internal static class MobileTestIsolation
{
    [ModuleInitializer]
    internal static void NoRealPhoneTools() => ForenSight.Modules.Mobile.MobileTools.SearchPath = false;
}
