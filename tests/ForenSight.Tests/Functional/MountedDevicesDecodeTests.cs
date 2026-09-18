using System.Text;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Windows;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// D-MACHEX: MountedDevices' REG_BINARY value for a removable device is the UTF-16LE encoding of
/// its PnP interface path, which the "Registry" library renders as a hex dump ("5F-00-3F-00-...").
/// Every 6-byte window of that dump then LOOKS like a MAC address to a shape-only regex -- MEASURED
/// on the real Windows sweep: 146 MAC_ADDRESS PII hits, every one from this field.
/// docs/ANALYSIS-WINDOWS-NOISE-R2.md §3.
/// </summary>
public sealed class MountedDevicesDecodeTests
{
    private const string DeviceSignature =
        @"\??\STORAGE#RemovableMedia#7&2a341d9d&0&RM#{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}";

    [Fact]
    public void A_removable_device_signature_decodes_to_its_real_text()
    {
        var raw = Encoding.Unicode.GetBytes(DeviceSignature); // no trailing NUL
        var decoded = UsbRegistryCollector.DecodeMountedDeviceValue(raw, "5F-00-3F-00-3F-00-5C-00");

        Assert.Equal(DeviceSignature, decoded);
    }

    [Fact]
    public void A_trailing_NUL_terminator_is_stripped_before_decoding()
    {
        var raw = Encoding.Unicode.GetBytes(DeviceSignature + '\0');
        var decoded = UsbRegistryCollector.DecodeMountedDeviceValue(raw, "fallback-hex");

        Assert.Equal(DeviceSignature, decoded);
    }

    [Fact]
    public void Genuinely_binary_data_keeps_the_librarys_hex_formatting()
    {
        // A fixed-disk MountedDevices value: disk signature + partition byte offset, not text.
        byte[] diskSignature = { 0x1E, 0x86, 0x6E, 0x8B, 0x00, 0x00, 0x08, 0x00 };
        var decoded = UsbRegistryCollector.DecodeMountedDeviceValue(diskSignature, "1E-86-6E-8B-00-00-08-00");

        Assert.Equal("1E-86-6E-8B-00-00-08-00", decoded);
    }

    [Fact]
    public void Null_or_empty_raw_bytes_fall_back_to_the_library_formatting()
    {
        Assert.Equal("fallback", UsbRegistryCollector.DecodeMountedDeviceValue(null, "fallback"));
        Assert.Equal("fallback", UsbRegistryCollector.DecodeMountedDeviceValue(Array.Empty<byte>(), "fallback"));
    }

    /// <summary>The end-to-end proof: the hex dump the library previously emitted for this exact
    /// device signature really does trip the MAC-address detector, and the decoded text does not.</summary>
    [Fact]
    public void The_decoded_text_no_longer_trips_the_MAC_address_detector_where_the_hex_dump_did()
    {
        var hexDump = string.Join('-', Encoding.Unicode.GetBytes(DeviceSignature).Select(b => b.ToString("X2")));

        Assert.Contains(PiiEngine.FindMatches("value_data", hexDump), h => h.Kind == PiiKind.MacAddress);
        Assert.DoesNotContain(PiiEngine.FindMatches("value_data", DeviceSignature), h => h.Kind == PiiKind.MacAddress);
    }
}
