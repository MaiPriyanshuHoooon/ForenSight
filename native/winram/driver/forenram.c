// ForenSight physical-memory acquisition driver.
// WDM, not KMDF: this driver owns no hardware and has no PnP or power surface, so KMDF would only add
// a wdfldr import and coinstaller version pinning for nothing.

#include <ntddk.h>
#include <wdmsec.h>
#include "../include/forenram_ioctl.h"

DRIVER_INITIALIZE DriverEntry;
static DRIVER_UNLOAD ForenRamUnload;
static DRIVER_DISPATCH ForenRamCreateClose;
static DRIVER_DISPATCH ForenRamDeviceControl;

static PDEVICE_OBJECT g_Device;

// Snapshot taken once at load, not per request: the whole capture must be described by one consistent
// layout, and Phase 4 validates every read against this exact list. Pool-allocated, freed at unload.
static PPHYSICAL_MEMORY_RANGE g_Ranges;
static ULONG g_RangeCount;
static ULONGLONG g_TotalBytes;

static NTSTATUS Complete(_In_ PIRP Irp, _In_ NTSTATUS Status, _In_ ULONG_PTR Information)
{
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = Information;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return Status;
}

_Use_decl_annotations_
static NTSTATUS ForenRamCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    return Complete(Irp, STATUS_SUCCESS, 0);
}

_Use_decl_annotations_
static NTSTATUS ForenRamDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    const ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
    const ULONG outLen = stack->Parameters.DeviceIoControl.OutputBufferLength;

    switch (code) {
    case IOCTL_FORENRAM_PING: {
        if (outLen < sizeof(FORENRAM_PING))
            return Complete(Irp, STATUS_BUFFER_TOO_SMALL, 0);

        FORENRAM_PING* out = (FORENRAM_PING*)Irp->AssociatedIrp.SystemBuffer;
        out->Version = FORENRAM_PROTOCOL_VERSION;
        out->RangeCount = g_RangeCount;
        out->TotalBytes = g_TotalBytes;
        return Complete(Irp, STATUS_SUCCESS, sizeof(FORENRAM_PING));
    }

    case IOCTL_FORENRAM_RANGES: {
        const ULONG need = g_RangeCount * sizeof(FORENRAM_RANGE);
        if (outLen < need)
            return Complete(Irp, STATUS_BUFFER_TOO_SMALL, 0);

        FORENRAM_RANGE* out = (FORENRAM_RANGE*)Irp->AssociatedIrp.SystemBuffer;
        for (ULONG i = 0; i < g_RangeCount; i++) {
            out[i].Base = (ULONG64)g_Ranges[i].BaseAddress.QuadPart;
            out[i].Length = (ULONG64)g_Ranges[i].NumberOfBytes.QuadPart;
        }
        return Complete(Irp, STATUS_SUCCESS, need);
    }
    default:
        return Complete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    }
}

_Use_decl_annotations_
static VOID ForenRamUnload(PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);

    UNICODE_STRING link;
    RtlInitUnicodeString(&link, FORENRAM_LINK_NAME);
    IoDeleteSymbolicLink(&link);

    if (g_Device) {
        IoDeleteDevice(g_Device);
        g_Device = NULL;
    }
    if (g_Ranges) {
        ExFreePool(g_Ranges);
        g_Ranges = NULL;
    }
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "forenram: unload\n");
}

_Use_decl_annotations_
NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);

    UNICODE_STRING deviceName, linkName;
    RtlInitUnicodeString(&deviceName, FORENRAM_DEVICE_NAME);
    RtlInitUnicodeString(&linkName, FORENRAM_LINK_NAME);

    // This device hands out every byte of physical RAM, so the ACL is explicit -- SYSTEM and the local
    // Administrators group only. A default-ACL device would let any logged-on user read all of memory.
    // FILE_DEVICE_SECURE_OPEN extends that ACL to names opened beneath the device, not just the device.
    NTSTATUS status = IoCreateDeviceSecure(DriverObject, 0, &deviceName, FILE_DEVICE_UNKNOWN,
                                           FILE_DEVICE_SECURE_OPEN, FALSE,
                                           &SDDL_DEVOBJ_SYS_ALL_ADM_ALL, NULL, &g_Device);
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "forenram: IoCreateDeviceSecure %08X\n", status);
        return status;
    }

    status = IoCreateSymbolicLink(&linkName, &deviceName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(g_Device);
        g_Device = NULL;
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "forenram: IoCreateSymbolicLink %08X\n", status);
        return status;
    }

    // MmGetPhysicalMemoryRanges returns a pool array the caller owns, terminated by a zeroed entry.
    g_Ranges = MmGetPhysicalMemoryRanges();
    if (!g_Ranges) {
        IoDeleteSymbolicLink(&linkName);
        IoDeleteDevice(g_Device);
        g_Device = NULL;
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "forenram: MmGetPhysicalMemoryRanges failed\n");
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    for (ULONG i = 0; g_Ranges[i].BaseAddress.QuadPart || g_Ranges[i].NumberOfBytes.QuadPart; i++) {
        g_RangeCount++;
        g_TotalBytes += (ULONGLONG)g_Ranges[i].NumberOfBytes.QuadPart;
    }

    DriverObject->MajorFunction[IRP_MJ_CREATE] = ForenRamCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = ForenRamCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = ForenRamDeviceControl;

    // Without an unload routine the SCM refuses to stop the service, so the driver would be stuck
    // resident until reboot -- unacceptable for a triage tool that must leave the host as it found it.
    DriverObject->DriverUnload = ForenRamUnload;

    // IoCreateDevice leaves this set; the I/O manager rejects opens until it is cleared.
    g_Device->Flags &= ~DO_DEVICE_INITIALIZING;

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
                "forenram: load, %lu ranges, %llu bytes\n", g_RangeCount, g_TotalBytes);
    return STATUS_SUCCESS;
}
