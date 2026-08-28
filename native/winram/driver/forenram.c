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

// A request must sit wholly inside ONE range from the load-time snapshot. Spanning two ranges would
// mean crossing the hole between them, and those holes are MMIO or firmware-reserved -- mapping one
// can hang the bus or bugcheck the machine, which on a live seized host destroys the evidence.
static BOOLEAN RangeCovers(_In_ ULONG64 Base, _In_ ULONG64 Length)
{
    if (Length == 0 || Base > MAXULONG64 - Length)
        return FALSE;

    for (ULONG i = 0; i < g_RangeCount; i++) {
        const ULONG64 rBase = (ULONG64)g_Ranges[i].BaseAddress.QuadPart;
        const ULONG64 rEnd = rBase + (ULONG64)g_Ranges[i].NumberOfBytes.QuadPart;
        if (Base >= rBase && Base + Length <= rEnd)
            return TRUE;
    }
    return FALSE;
}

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
    case IOCTL_FORENRAM_READ: {
        // MmCopyMemory requires <= APC_LEVEL. True for any user-mode DeviceIoControl, but the device
        // ACL cannot exclude a kernel caller, and being wrong here is a bugcheck on a seized host.
        if (KeGetCurrentIrql() > APC_LEVEL)
            return Complete(Irp, STATUS_INVALID_DEVICE_STATE, 0);

        if (stack->Parameters.DeviceIoControl.InputBufferLength < sizeof(FORENRAM_READ))
            return Complete(Irp, STATUS_INVALID_PARAMETER, 0);

        // Copied once, before any validation. The I/O manager has already staged this into non-paged
        // system memory for METHOD_OUT_DIRECT so user mode cannot race it -- but validating one read
        // and acting on a second would be a double-fetch regardless, so the value is fetched once.
        const FORENRAM_READ req = *(const FORENRAM_READ*)Irp->AssociatedIrp.SystemBuffer;

        if (req.Length == 0 || req.Length > FORENRAM_MAX_READ || outLen < req.Length)
            return Complete(Irp, STATUS_INVALID_PARAMETER, 0);
        if ((req.Base & (PAGE_SIZE - 1)) != 0)
            return Complete(Irp, STATUS_INVALID_PARAMETER, 0);
        if (!RangeCovers(req.Base, req.Length))
            return Complete(Irp, STATUS_INVALID_ADDRESS, 0);

        // Unreachable while req.Length >= 1 forces outLen >= 1, but this path has taken the machine
        // down three times already, so the NULL is checked rather than assumed.
        if (!Irp->MdlAddress)
            return Complete(Irp, STATUS_INVALID_PARAMETER, 0);

        PVOID dest = MmGetSystemAddressForMdlSafe(Irp->MdlAddress,
                                                  NormalPagePriority | MdlMappingNoExecute);
        if (!dest)
            return Complete(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);

        // MmCopyMemory is the supported API for reading physical memory, and it is the ONLY one of the
        // three we tried that does not take the machine down. It maps internally, with the memory
        // manager's own accounting, and returns a status for a bad address instead of bugchecking.
        //
        // Both alternatives bugchecked this host with MEMORY_MANAGEMENT 0x1A (0x1233), because both
        // create a SECOND mapping of pages the memory manager already tracks:
        //   - MmMapIoSpaceEx  -- for device I/O space, not system RAM. Died ~600 MB into a capture.
        //   - a hand-built MDL + MmMapLockedPagesSpecifyCache -- MDL_PAGES_LOCKED set by hand means
        //     MmUnmapLockedPages releases PFN references that were never taken. Died in the same way.
        // WinPmem's "PTE remapping" is a fourth approach that edits a PTE directly and bypasses the
        // memory manager entirely; it is architecture-specific and undocumented, and MmCopyMemory
        // makes it unnecessary (docs/gateways/ram-acquisition.md:66).
        MM_COPY_ADDRESS source;
        source.PhysicalAddress.QuadPart = (LONGLONG)req.Base;

        SIZE_T copied = 0;
        NTSTATUS copyStatus = MmCopyMemory(dest, source, (SIZE_T)req.Length,
                                           MM_COPY_MEMORY_PHYSICAL, &copied);

        // A short copy would leave stale buffer contents masquerading as evidence, so it is a failure.
        if (NT_SUCCESS(copyStatus) && copied != req.Length)
            copyStatus = STATUS_PARTIAL_COPY;

        return Complete(Irp, copyStatus, NT_SUCCESS(copyStatus) ? (ULONG_PTR)copied : 0);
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
    #if DBG

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "forenram: unload\n");
#endif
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
    // Exclusive=TRUE: only one handle at a time. On a live seized machine anything already running as
    // SYSTEM could otherwise open us alongside the capture and read all of memory through our driver,
    // using none of its own -- and a second holder also makes our own service stop fail on the way out.
    NTSTATUS status = IoCreateDeviceSecure(DriverObject, 0, &deviceName, FILE_DEVICE_UNKNOWN,
                                           FILE_DEVICE_SECURE_OPEN, TRUE,
                                           &SDDL_DEVOBJ_SYS_ALL_ADM_ALL, NULL, &g_Device);
    if (!NT_SUCCESS(status)) {
        #if DBG

        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "forenram: IoCreateDeviceSecure %08X\n", status);
#endif
        return status;
    }

    status = IoCreateSymbolicLink(&linkName, &deviceName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(g_Device);
        g_Device = NULL;
        #if DBG

        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "forenram: IoCreateSymbolicLink %08X\n", status);
#endif
        return status;
    }

    // MmGetPhysicalMemoryRanges returns a pool array the caller owns, terminated by a zeroed entry.
    g_Ranges = MmGetPhysicalMemoryRanges();
    if (!g_Ranges) {
        IoDeleteSymbolicLink(&linkName);
        IoDeleteDevice(g_Device);
        g_Device = NULL;
        #if DBG

        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "forenram: MmGetPhysicalMemoryRanges failed\n");
#endif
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

    #if DBG


    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
                "forenram: load, %lu ranges, %llu bytes\n", g_RangeCount, g_TotalBytes);
#endif
    return STATUS_SUCCESS;
}
