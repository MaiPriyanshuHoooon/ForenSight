using System.Text;
using ForenSight.Modules.MacOS;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Decrypts a synthetic Apple keychain offline, proving the file-format parser + 3DES unwrap recover a
/// cleartext generic password without `security` and without any dialog. The fixture is a real
/// `security create-keychain` container (password "TestPass123") holding one item, plus a synthetic
/// SystemKey UNLOCK_BLOB wrapping the same master — so BOTH master-key sources are exercised offline.
/// The System keychain's SystemKey path is otherwise only reachable on a real host with root.
/// </summary>
public class MacKeychainDecryptorTests
{
    private static string Resource(string name) =>
        Path.Combine(AppContext.BaseDirectory, "Resources", name);

    private static byte[] Keychain() => File.ReadAllBytes(Resource("mac-keychain-fixture.keychain"));

    [Fact]
    public void Recovers_generic_password_via_keychain_password()
    {
        var buffer = Keychain();
        var salt = MacKeychainDecryptor.ReadSalt(buffer);
        Assert.NotNull(salt);
        var master = MacKeychainDecryptor.MasterKeyFromPassword("TestPass123", salt!);

        var items = MacKeychainDecryptor.DecryptGenericPasswords(buffer, master);

        var item = Assert.Single(items);
        Assert.Equal("MyWifiSSID", item.Account);
        Assert.Equal("AirPort", item.Service);
        Assert.Equal("SuperSecretWifiKey!", Encoding.UTF8.GetString(item.Secret!));
    }

    [Fact]
    public void Recovers_generic_password_via_systemkey_unlock_blob()
    {
        var buffer = Keychain();
        var systemKey = File.ReadAllBytes(Resource("mac-keychain-fixture.systemkey"));
        var master = MacKeychainDecryptor.MasterKeyFromSystemKey(systemKey);
        Assert.NotNull(master);

        var items = MacKeychainDecryptor.DecryptGenericPasswords(buffer, master!);

        var item = Assert.Single(items);
        Assert.Equal("SuperSecretWifiKey!", Encoding.UTF8.GetString(item.Secret!));
    }

    [Fact]
    public void Wrong_master_key_recovers_no_secret_and_does_not_throw()
    {
        var buffer = Keychain();
        var items = MacKeychainDecryptor.DecryptGenericPasswords(buffer, new byte[24]);
        // The item is still enumerated (its metadata is cleartext) but the secret must not decrypt.
        Assert.All(items, i => Assert.Null(i.Secret));
    }

    [Fact]
    public void Garbage_buffer_returns_empty_and_does_not_throw()
    {
        Assert.Empty(MacKeychainDecryptor.DecryptGenericPasswords(new byte[] { 1, 2, 3, 4 }, new byte[24]));
        Assert.Null(MacKeychainDecryptor.ReadSalt(new byte[] { 1, 2, 3, 4 }));
    }
}
