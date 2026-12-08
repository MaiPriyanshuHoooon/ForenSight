using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>Writes a Hashcat-ready hash line for an encrypted wallet to <c>&lt;output&gt;/wallet-hashes/</c>
/// when no operator password unlocked it, so the lab can crack it. Mirrors the RAM <c>keys/</c> export
/// pattern: only ever writes under the operator's output folder, each write disclosed in the footprint.</summary>
internal static class WalletHashExport
{
    public const string Folder = "wallet-hashes";

    /// <summary>Appends <paramref name="hashLine"/> to <c>&lt;output&gt;/wallet-hashes/&lt;file&gt;</c>; returns the relative path, or null if it could not be written.</summary>
    public static string? Write(CollectionContext ctx, string moduleId, string file, string hashLine, string hashcatMode)
    {
        try
        {
            var dir = Path.Combine(ctx.OutputDirectory, Folder);
            Directory.CreateDirectory(dir);
            // Defence-in-depth: callers pass fixed literals today, but never let a file name carry a
            // directory component or rooted path that would escape <output>/wallet-hashes/.
            var leaf = Path.GetFileName(file);
            if (string.IsNullOrEmpty(leaf) || leaf != file)
            {
                ctx.Footprint.Record(FootprintKind.Other, moduleId,
                    $"A wallet crack-hash was not written: '{file}' is not a plain file name.");
                return null;
            }
            var path = Path.Combine(dir, leaf);
            File.AppendAllText(path, hashLine + "\n");
            var rel = Path.Combine(Folder, file);
            ctx.Footprint.Record(FootprintKind.Other, moduleId,
                $"An encrypted wallet could not be opened on scene (no supplied password matched). A crackable hash was written to {rel} for the lab (Hashcat {hashcatMode}). That file holds material that can unlock a wallet; handle it as evidence.");
            return rel;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ctx.Footprint.Record(FootprintKind.Other, moduleId,
                $"A wallet crack-hash could not be written to {Folder}/{file} — {ex.GetType().Name}: {ex.Message}.");
            return null;
        }
    }
}
