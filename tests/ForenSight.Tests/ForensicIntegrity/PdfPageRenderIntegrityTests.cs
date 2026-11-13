using System.Diagnostics.Tracing;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Tests.Functional;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>Zero-footprint pillar for the PDF page render path (Gateway #16 §A.1): no socket, no target write or timestamp change, nothing left outside thumbs/.</summary>
public sealed class PdfPageRenderIntegrityTests
{
    private sealed class NetListener : EventListener
    {
        public int Events;
        protected override void OnEventSourceCreated(EventSource source)
        {
            if (source.Name.StartsWith("System.Net", StringComparison.Ordinal)) EnableEvents(source, EventLevel.LogAlways, EventKeywords.All);
        }
        protected override void OnEventWritten(EventWrittenEventArgs e) => Interlocked.Increment(ref Events);
    }

    [Fact]
    public void A_signed_render_opens_no_socket_writes_only_thumbs_and_leaves_the_target_untouched()
    {
        if (OperatingSystem.IsWindows()) return; // stub helper is a POSIX shell script
        using var listener = new NetListener();
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        using var scratch = new TempDirectory();
        var slot = PdfRenderFixture.StubSidecar(sidecar.Path, Path.Combine(scratch.Path, "ran.txt"));
        var pdf = PdfRenderFixture.Pdf(target.Path, "evidence.pdf", new[] { "acct 4111111111111111" }, new[] { "page two" });
        var targetBefore = Directory.GetFileSystemEntries(target.Path).ToDictionary(p => p, FileStat.Capture);
        var sidecarBefore = Directory.GetFiles(slot).ToDictionary(p => p, FileStat.Capture);
        var verifier = PdfRenderFixture.DevSignedVerifier(PdfRenderFixture.PinsFor(slot));
        PdfPageRenderDelegate renderer = (q, d, s, fp, w, ct) => PdfPageRender.Render(q, d, s, fp, w, ct, verifier);

        var result = ThumbnailStage.Attach(new[] { PdfRenderFixture.Hit(pdf, "4111111111111111", severity: Severity.High) },
            new FootprintLog(), output.Path, 2, CancellationToken.None, renderer, sidecar.Path, _ => true);

        Assert.Equal(0, listener.Events);
        Assert.True(File.Exists(Path.Combine(output.Path, result[0].Fields[ThumbnailStage.FileField]!)));
        Assert.Equal(new[] { Path.Combine(output.Path, ThumbnailStage.ThumbsFolder) }, Directory.GetFileSystemEntries(output.Path));
        foreach (var (p, before) in targetBefore.Concat(sidecarBefore))
        {
            var after = FileStat.Capture(p);
            Assert.Equal(before.SizeBytes, after.SizeBytes);
            Assert.Equal(before.MtimeEpoch, after.MtimeEpoch);
            Assert.Equal(before.CtimeEpoch, after.CtimeEpoch);
        }
        Assert.Equal(targetBefore.Keys.Order(), Directory.GetFileSystemEntries(target.Path).Order());
    }

    [Fact]
    public void Neither_the_helper_nor_the_render_path_references_a_network_api()
    {
        var root = RepoRoot();
        foreach (var rel in new[] { "tools/pdf-render/Program.cs", "src/ForenSight.Modules/common/PdfPageRender.cs" })
        {
            var text = File.ReadAllText(Path.Combine(root, rel));
            foreach (var banned in new[] { "System.Net", "HttpClient", "Socket", "WebRequest", "TcpClient", "UdpClient", "Dns." })
                Assert.False(text.Contains(banned, StringComparison.Ordinal), $"{rel} references {banned}");
        }
        // The helper is spawned with an argument array, never through a shell.
        var render = File.ReadAllText(Path.Combine(root, "src/ForenSight.Modules/common/PdfPageRender.cs"));
        foreach (var banned in new[] { "/bin/sh", "cmd.exe", "UseShellExecute = true", "Process.Start(" })
            Assert.False(render.Contains(banned, StringComparison.Ordinal), $"PdfPageRender.cs references {banned}");
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ForenSight.sln")))
            dir = dir.Parent;
        return dir?.FullName ?? throw new InvalidOperationException("repo root not found");
    }
}
