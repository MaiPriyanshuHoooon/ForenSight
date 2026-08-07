using Avalonia.Threading;
using Xunit;

namespace ForenSight.Tests.Functional;

public sealed class _DispatcherProbeTests
{
    [Fact]
    public async Task Post_runs_without_an_avalonia_application()
    {
        var ran = false;
        Dispatcher.UIThread.Post(() => ran = true);
        var deadline = DateTime.UtcNow.AddSeconds(3);
        while (!ran && DateTime.UtcNow < deadline)
            await Task.Delay(20);
        Assert.True(ran, "Dispatcher.UIThread.Post never executed the callback");
    }
}
