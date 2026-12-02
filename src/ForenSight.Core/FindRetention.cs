namespace ForenSight.Core;

/// <summary>Everything the post-analysis retention step needs; the step keeps the files and phone copies whose rows fed a Keys and Secrets item or an operator list hit.</summary>
public sealed record FindRetentionRequest(string OutputDirectory, string Target, bool IsPhone, CollectionContext Context, FootprintLog Footprint, Func<string, bool>? InSelectedVolume, CancellationToken Ct);

/// <summary>The one post-analysis retention seam (Gateway Review 30, Q7 and its laptop extension), injected like <see cref="NoiseClassifierDelegate"/>: Core never references Modules. Returns the facts with <c>export_file</c> set on the rows whose file was kept.</summary>
public delegate IReadOnlyList<Fact> FindRetentionDelegate(IReadOnlyList<Fact> facts, FindRetentionRequest request);
