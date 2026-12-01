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
}
