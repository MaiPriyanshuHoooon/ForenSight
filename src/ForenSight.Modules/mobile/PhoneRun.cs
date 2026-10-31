using System.Runtime.CompilerServices;
using ForenSight.Core;

namespace ForenSight.Modules.Mobile;

/// <summary>
/// State the phone modules of ONE scan share, so siblings can run side by side: the iPhone and Sysdiagnose modules
/// share one crash-report copy, and the two Android modules share one adb server that only the last one out stops.
/// Keyed on <see cref="CollectionContext.ModuleIdsInRun"/>, the one object every module's context copy shares by reference.
/// </summary>
internal static class PhoneRun
{
    private sealed class State
    {
        public Task<(int ExitCode, string StdOut, string StdErr)>? CrashPull;
        public int AdbUsers;
    }

    private static readonly ConditionalWeakTable<IReadOnlySet<string>, State> Runs = new();

    private static State For(CollectionContext context) => Runs.GetValue(context.ModuleIdsInRun, _ => new State());

    /// <summary>The run's single crash-report copy: the first caller starts it, every later caller awaits the same one.</summary>
    public static Task<(int ExitCode, string StdOut, string StdErr)> CrashPull(CollectionContext context, Func<Task<(int, string, string)>> start, out bool started)
    {
        var state = For(context);
        lock (state)
        {
            started = state.CrashPull is null;
            return state.CrashPull ??= start();
        }
    }

    /// <summary>Registers one more Android module using the adb server.</summary>
    public static void EnterAdb(CollectionContext context)
    {
        var state = For(context);
        lock (state)
            state.AdbUsers++;
    }

    /// <summary>True when the caller was the last Android module on the adb server, so it should stop it.</summary>
    public static bool LeaveAdb(CollectionContext context)
    {
        var state = For(context);
        lock (state)
            return --state.AdbUsers <= 0;
    }
}
