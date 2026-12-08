using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using ForenSight.Modules.Mobile.Ios;
using Xunit;

namespace ForenSight.Tests.Functional;

public sealed class MobileIosKeychainWifiTests
{
    // AES-256-GCM, empty IV, item key 0x42 x32; plaintext is a DER SET with svce AirPort, acct, agrp apple, v_Data, tomb (built independently in Python).
    private const string Home = "2b324be0a97393c1ef03d75c69f713439bc08bc953808186fa2c3f0336dfd022a5b083060827a7bfad5f9c8d920b7a45cf392e4bdc77323eafc8b8756689a29459ffeb50d1406db3a57744511bed6042d6053f689d18334b74a74a2572c7c7680f85a0f1eb";
    private const string Orphan = "2b324be0a97393c1ef03d75c69f713439bc08bc94d808186fa2c3f0338c5da02a49d8e3c5d5e9bb6c03c8f9aec7e1730de253b17ac4b2744f6fa864566f9c8f825feed45cb1373a2a13544511bed6042d6053f689dcfcffbec1d7e4b179fe6cf53e8fcf7dd";
    private const string Gone = "2b304be0a97393c1ef03d75c69f713439bc08bc953808186fa2c3f0336dfd022a5b083060827a7bfad5f9c8d920b7a45cf392e4bda77323eafc8b8756689a09849fdfa41c6166da5e60d785c6386794fb9663c55a6dbd38d6e806e68c47f7d58976539";

    private static string Item(byte[] classKey, uint cls, string hex, byte[]? wrapped = null)
    {
        var w = wrapped ?? IosBackupFixture.Wrap(classKey, Enumerable.Repeat((byte)0x42, 32).ToArray());
        var v = new byte[12].Concat(w).Concat(Convert.FromHexString(hex)).ToArray();
        BinaryPrimitives.WriteUInt32LittleEndian(v, 3);
        BinaryPrimitives.WriteUInt32LittleEndian(v.AsSpan(4), cls);
        BinaryPrimitives.WriteUInt32LittleEndian(v.AsSpan(8), (uint)w.Length);
        return $"<dict><key>v_PersistentRef</key><data>AAAA</data><key>v_Data</key><data>{Convert.ToBase64String(v)}</data></dict>";
    }

    [Fact]
    public void Password_lands_on_the_matching_network_and_the_counts_are_disclosed()
    {
        var dir = Path.Combine(Path.GetTempPath(), "fs-kc-" + Guid.NewGuid().ToString("N"));
        try
        {
            var known = Encoding.UTF8.GetBytes("<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>wifi.network.ssid.TestNet</key><dict><key>AddedAt</key><date>2025-01-01T00:00:00Z</date></dict></dict></plist>");
            IosBackupFixture.Build(Path.Combine(dir, "b"), "pw", extra: new[] { ("SystemPreferencesDomain", "com.apple.wifi.known-networks.plist", known) },
                keychainPlist: ck => Encoding.UTF8.GetBytes("<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>genp</key><array>"
                    + Item(ck, IosBackupFixture.FileClass, Home) + Item(ck, IosBackupFixture.FileClass, Orphan) + Item(ck, IosBackupFixture.FileClass, Gone)
                    + Item(ck, 10, Home, new byte[40]) + "</array></dict></plist>"));
            var backup = IosBackup.Open(Path.Combine(dir, "b"), "pw", Path.Combine(dir, "s"));
            var (facts, line) = IosWifi.Read(backup, "mobile.ios");
            var row = Assert.Single(facts);
            Assert.Equal("hunter2pass", row.Fields["password"]);
            Assert.Contains("1 network with a password, 1 saved password with no matching network, 1 of 4 keychain items not decryptable", line);
            Assert.DoesNotContain("hunter2pass", line);
            Assert.DoesNotContain("orphanpw1", line);
        }
        finally { try { Directory.Delete(dir, true); } catch (IOException) { } }
    }

    [Fact]
    public void Tampered_ciphertext_fails_the_tag_check()
    {
        var ct = Convert.FromHexString(Home);
        var key = Enumerable.Repeat((byte)0x42, 32).ToArray();
        Assert.NotNull(IosKeychainWifi.GcmEmptyIv(key, ct.AsSpan(..^16), ct.AsSpan(^16..)));
        ct[3] ^= 1;
        Assert.Null(IosKeychainWifi.GcmEmptyIv(key, ct.AsSpan(..^16), ct.AsSpan(^16..)));
    }

    [Theory]
    [InlineData("A1B2C3D4E5.io.metamask.MetaMask", "", "MetaMask")]
    [InlineData("", "com.wallet.crypto.trustapp", "Trust Wallet")]
    [InlineData("TEAMID.com.exodus.ios", "", "Exodus")]
    [InlineData("TEAMID.com.apple.AirPort", "AirPort", null)]
    [InlineData("TEAMID.com.whatsapp.WhatsApp", "", null)]
    public void Wallet_app_is_matched_by_access_group_or_service(string agrp, string svce, string? expected)
        => Assert.Equal(expected, IosKeychainWifi.MatchWalletApp(agrp, svce));

    [Theory]
    [InlineData("legal winner thank year wave sausage worth useful legal winner thank yellow", true)]
    [InlineData("0x4c0883a69102937d6231471b5dbb6204fe512961708279f2f3", false)]
    [InlineData("hunter2", false)]
    public void Mnemonic_is_recognised_only_when_it_reads_as_a_word_list(string secret, bool expected)
        => Assert.Equal(expected, IosKeychainWifi.LooksLikeMnemonic(secret));

    // A MetaMask recovery phrase stored as a genp keychain item (access group io.metamask), encrypted
    // with the same empty-IV GCM + item key 0x42x32 as the Wi-Fi items; built independently in Python.
    private const string Wallet = "2be0dadf827be4d6eb14ab5737df5051c6f1ccbd68c9b0c9f020656254ffd43cb08d8d5c754fdfda81599d96ae111731de36280fc56c592d84edb46074e6848a4de4f3418e1f73b7bb6b1a3174d94121bd11622dfc92e92f773ab098d06e25158ee05bcc713842c24894115074e7d8a7f4406310271beee813781d5fb0144e2565c06d092b9e040a74fe875c7aedce925c77ab7ba8e1417fbb1cd368ee9716d00247ecbf9f913a59dfad0e3982ad5fa5189a5e75";
    private const string WalletMnemonic = "legal winner thank year wave sausage worth useful legal winner thank yellow";

    [Fact]
    public void Metamask_recovery_phrase_in_the_keychain_is_surfaced_as_a_wallet_contents_fact()
    {
        var dir = Path.Combine(Path.GetTempPath(), "fs-kc-wallet-" + Guid.NewGuid().ToString("N"));
        try
        {
            IosBackupFixture.Build(Path.Combine(dir, "b"), "pw",
                keychainPlist: ck => Encoding.UTF8.GetBytes("<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>genp</key><array>"
                    + Item(ck, IosBackupFixture.FileClass, Wallet) + "</array></dict></plist>"));
            var backup = IosBackup.Open(Path.Combine(dir, "b"), "pw", Path.Combine(dir, "s"));
            var (facts, line) = IosWifi.Read(backup, "mobile.ios");
            var row = Assert.Single(facts, f => f.SubArtifact == "Wallet Contents");
            Assert.Equal("MetaMask", row.Fields["app"]);
            Assert.Equal("ios_keychain", row.Fields["wallet_format"]);
            Assert.Equal(WalletMnemonic, row.Fields["seed_phrase"]);
            Assert.Contains("1 wallet-app keychain item", line);
        }
        finally { try { Directory.Delete(dir, true); } catch (IOException) { } }
    }
}
