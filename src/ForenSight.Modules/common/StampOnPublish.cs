using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>Rewrites a fact once and hands back that SAME instance on publish and on return, so ScanRunner's by-reference de-dup never stores a pre-rewrite copy (D-DOUBLE-BROWSER).</summary>
internal sealed class StampOnPublish(Func<Fact, Fact> stamp)
{
    private readonly Dictionary<Fact, Fact> _done = new(ReferenceEqualityComparer.Instance);

    public Fact Apply(Fact fact)
    {
        lock (_done)
        {
            if (!_done.TryGetValue(fact, out var stamped))
                _done[fact] = stamped = stamp(fact);
            return stamped;
        }
    }

    public CollectionContext Wrap(CollectionContext context) =>
        context with { PublishFacts = batch => context.PublishFacts(batch.Select(Apply).ToList()) };
}
