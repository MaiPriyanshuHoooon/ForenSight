namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// Home-relative wallet locations for the CLI-integrity fixtures, resolved by RUNTIME OS so a
/// fixture builds the tree the module is actually looking for on the host running the test.
///
/// These must stay in lockstep with the per-OS <c>relativePath</c> entries in
/// <c>src/ForenSight.Modules/Resources/file-categories.json</c>. Hardcoding the macOS path made both
/// FileCategory CLI-integrity tests and the Bitcoin Core half of the wallet deep-parse test fail on
/// Linux, where Bitcoin Core uses <c>~/.bitcoin</c> and Exodus <c>~/.config/Exodus</c> — the module
/// was right and the fixture was wrong. Electrum needs no switch: the catalog uses
/// <c>.electrum/wallets</c> on both macOS and Linux, which is why it was the only wallet that
/// matched on the Linux VM.
/// </summary>
internal static class WalletFixturePaths
{
    public static string BitcoinCoreRelativePath() =>
        OperatingSystem.IsWindows() ? Path.Combine("AppData", "Roaming", "Bitcoin")
        : OperatingSystem.IsMacOS() ? Path.Combine("Library", "Application Support", "Bitcoin")
        : ".bitcoin";

    public static string EthereumKeystoreRelativePath() =>
        OperatingSystem.IsWindows() ? Path.Combine("AppData", "Roaming", "Ethereum", "keystore")
        : OperatingSystem.IsMacOS() ? Path.Combine("Library", "Ethereum", "keystore")
        : Path.Combine(".ethereum", "keystore");

    public static string ExodusRelativePath() =>
        OperatingSystem.IsWindows() ? Path.Combine("AppData", "Roaming", "Exodus", "exodus.wallet")
        : OperatingSystem.IsMacOS() ? Path.Combine("Library", "Application Support", "Exodus", "exodus.wallet")
        : Path.Combine(".config", "Exodus", "exodus.wallet");
}
