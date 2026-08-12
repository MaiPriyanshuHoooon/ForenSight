using ForenSight.Core;
using ForenSight.Modules.Common;
using Xunit;
using Xunit.Abstractions;

namespace ForenSight.Tests;

public sealed class ZzzTempRealHostZipVerify
{
    private readonly ITestOutputHelper _output;
    public ZzzTempRealHostZipVerify(ITestOutputHelper output) => _output = output;

    [Fact]
    public void RealHost_Zip_Verify()
    {
        var footprint = new FootprintLog();
        var candidates = new[]
        {
            "/Users/priyanshu/Downloads/UberClone-master.zip",
            "/Users/priyanshu/Downloads/Poppins.zip",
            "/Users/priyanshu/Downloads/OperaSetup.zip",
        };

        foreach (var path in candidates)
        {
            if (!File.Exists(path))
            {
                _output.WriteLine($"SKIP (not found): {path}");
                continue;
            }

            var fact = ZipEntryScanner.Scan("verify.harness", path, footprint);
            _output.WriteLine($"=== {path} ===");
            if (fact is null)
            {
                _output.WriteLine("  -> null (skipped/no entries)");
                continue;
            }

            foreach (var (k, v) in fact.Fields)
            {
                if (k == "entries")
                    _output.WriteLine($"  entries (first 400 chars) = {v?.Substring(0, Math.Min(400, v.Length))}");
                else
                    _output.WriteLine($"  {k} = {v}");
            }
        }

        _output.WriteLine("");
        _output.WriteLine("Footprint entries:");
        foreach (var e in footprint.Snapshot())
            _output.WriteLine($"  [{e.Kind}] {e.ModuleId}: {e.Detail}");
    }
}
