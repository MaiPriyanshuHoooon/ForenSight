using ForenSight.Core;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Synthetic collector used only to prove ModuleRegistry.ForHost actually filters by OS
/// (rather than, say, always returning everything). Not a real artifact collector.
/// </summary>
internal sealed class FakeWindowsOnlyModule : ICollectorModule
{
    public string Id => "test.windows-only";
    public string DisplayName => "Fake Windows-Only Module (test fixture)";

    public IReadOnlySet<HostOs> SupportedOs { get; } = new HashSet<HostOs> { HostOs.Windows };

    public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        // Same contract every real collector must honor (§4): never throw on the wrong OS,
        // return empty cleanly instead.
        if (!SupportedOs.Contains(context.HostOs))
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());

        throw new InvalidOperationException("Should never run on a non-Windows host in these tests.");
    }
}
