using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// Shared non-parallel test collection for EVERY out-of-process CLI-integrity fixture
/// (CliScan / KeywordHash / FileCategory / Encryption / EncryptionFileTriage / MultiCollector).
///
/// Each of these fixtures spawns a real child `dotnet triage scan` that creates and then removes
/// its own scratch dirs under the ONE shared OS temp dir. Run in parallel, a sibling's transient
/// temp entries leaked into another fixture's before/after temp snapshot — the flake the blanket
/// "forensight-" snapshot filter was papering over. That filter also blinded the snapshots to the
/// tool's OWN scratch dirs (e.g. forensight-browser-scratch-*), i.e. to exactly the zero-footprint
/// leak the assertion must catch.
///
/// Serializing all of them into this one collection (DisableParallelization) removes the sibling
/// race at the root, so the snapshots no longer need — and no longer have — the blanket filter:
/// a leaked tool scratch dir is once again VISIBLE and fails the test.
/// </summary>
[CollectionDefinition("CliIntegrity", DisableParallelization = true)]
public sealed class CliIntegrityCollection;
