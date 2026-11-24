// ForenSight physical-memory acquisition driver.
// WDM, not KMDF: this driver owns no hardware and has no PnP or power surface, so KMDF would only add
// a wdfldr import and coinstaller version pinning for nothing.

#include <ntddk.h>
#include <wdmsec.h>
#include <bcrypt.h>
#include "../include/forenram_pub.h"
#include "../include/forenram_ioctl.h"

DRIVER_INITIALIZE DriverEntry;
static DRIVER_UNLOAD ForenRamUnload;
static DRIVER_DISPATCH ForenRamCreate;
static DRIVER_DISPATCH ForenRamClose;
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

// Per-open state. Held on FILE_OBJECT->FsContext so one handle's authentication can never be
// borrowed by another -- each open must complete its own challenge.
typedef struct _FORENRAM_SESSION {
    UCHAR Nonce[FORENRAM_NONCE_BYTES];
    BOOLEAN NonceIssued;
    BOOLEAN Authenticated;
} FORENRAM_SESSION;

#define FORENRAM_POOL_TAG 'mRnF'

// SHA-256 the nonce, then check the caller's signature over it with the embedded PUBLIC key. The
// driver holds no secret: everything in this binary is safe to leak, which is the entire design.
static NTSTATUS VerifyNonceSignature(_In_ const UCHAR* Nonce, _In_reads_(SigLen) const UCHAR* Signature,
                                     _In_ ULONG SigLen)
{
    BCRYPT_ALG_HANDLE hashAlg = NULL, signAlg = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    BCRYPT_KEY_HANDLE key = NULL;
    UCHAR digest[32];
    NTSTATUS status;

    status = BCryptOpenAlgorithmProvider(&hashAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0);
    if (!NT_SUCCESS(status)) goto done;

    // The one-shot BCryptHash is not exported to kernel mode; only the create/hash/finish form is.
    status = BCryptCreateHash(hashAlg, &hash, NULL, 0, NULL, 0, 0);
    if (!NT_SUCCESS(status)) goto done;

    status = BCryptHashData(hash, (PUCHAR)Nonce, FORENRAM_NONCE_BYTES, 0);
    if (!NT_SUCCESS(status)) goto done;

    status = BCryptFinishHash(hash, digest, sizeof(digest), 0);
    if (!NT_SUCCESS(status)) goto done;

    status = BCryptOpenAlgorithmProvider(&signAlg, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0);
    if (!NT_SUCCESS(status)) goto done;

    status = BCryptImportKeyPair(signAlg, NULL, BCRYPT_ECCPUBLIC_BLOB, &key,
                                 (PUCHAR)kForenRamPublicKeyBlob, sizeof(kForenRamPublicKeyBlob), 0);
    if (!NT_SUCCESS(status)) goto done;

    status = BCryptVerifySignature(key, NULL, digest, sizeof(digest), (PUCHAR)Signature, SigLen, 0);

done:
    if (key) BCryptDestroyKey(key);
    if (hash) BCryptDestroyHash(hash);
    if (signAlg) BCryptCloseAlgorithmProvider(signAlg, 0);
    if (hashAlg) BCryptCloseAlgorithmProvider(hashAlg, 0);
    return status;
}

static NTSTATUS Complete(_In_ PIRP Irp, _In_ NTSTATUS Status, _In_ ULONG_PTR Information)
{
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = Information;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return Status;
}

_Use_decl_annotations_
static NTSTATUS ForenRamCreate(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    FORENRAM_SESSION* session = (FORENRAM_SESSION*)ExAllocatePool2(
        POOL_FLAG_NON_PAGED, sizeof(FORENRAM_SESSION), FORENRAM_POOL_TAG);
    if (!session)
        return Complete(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);

    stack->FileObject->FsContext = session;
    return Complete(Irp, STATUS_SUCCESS, 0);
}

_Use_decl_annotations_
static NTSTATUS ForenRamClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    if (stack->FileObject && stack->FileObject->FsContext) {
        ExFreePoolWithTag(stack->FileObject->FsContext, FORENRAM_POOL_TAG);
        stack->FileObject->FsContext = NULL;
    }
    return Complete(Irp, STATUS_SUCCESS, 0);
}

_Use_decl_annotations_
static NTSTATUS ForenRamDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    const ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
    const ULONG outLen = stack->Parameters.DeviceIoControl.OutputBufferLength;
    const ULONG inLen = stack->Parameters.DeviceIoControl.InputBufferLength;
    FORENRAM_SESSION* session =
        stack->FileObject ? (FORENRAM_SESSION*)stack->FileObject->FsContext : NULL;
    if (!session)
        return Complete(Irp, STATUS_INVALID_DEVICE_STATE, 0);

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
    case IOCTL_FORENRAM_CHALLENGE: {
        if (outLen < FORENRAM_NONCE_BYTES)
            return Complete(Irp, STATUS_BUFFER_TOO_SMALL, 0);

        // Fresh nonce per request, and issuing a new one drops any authentication already earned on
        // this handle -- so a caller cannot bank a valid session and then replay an old signature.
        NTSTATUS status = BCryptGenRandom(NULL, session->Nonce, FORENRAM_NONCE_BYTES,
                                          BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (!NT_SUCCESS(status))
            return Complete(Irp, status, 0);

        session->NonceIssued = TRUE;
        session->Authenticated = FALSE;
        RtlCopyMemory(Irp->AssociatedIrp.SystemBuffer, session->Nonce, FORENRAM_NONCE_BYTES);
        return Complete(Irp, STATUS_SUCCESS, FORENRAM_NONCE_BYTES);
    }

    case IOCTL_FORENRAM_AUTH: {
        if (!session->NonceIssued)
            return Complete(Irp, STATUS_INVALID_DEVICE_STATE, 0);
        if (inLen < FORENRAM_SIGNATURE_BYTES)
            return Complete(Irp, STATUS_INVALID_PARAMETER, 0);

        NTSTATUS status = VerifyNonceSignature(session->Nonce,
                                               (const UCHAR*)Irp->AssociatedIrp.SystemBuffer,
                                               FORENRAM_SIGNATURE_BYTES);

        // Single-use either way: a rejected signature burns the nonce, so a leaked driver cannot be
        // brute-forced by hammering AUTH against one challenge.
        session->NonceIssued = FALSE;
        if (!NT_SUCCESS(status))
            return Complete(Irp, STATUS_ACCESS_DENIED, 0);

        session->Authenticated = TRUE;
        return Complete(Irp, STATUS_SUCCESS, 0);
    }

    case IOCTL_FORENRAM_READ: {
        // The gate. Everything above this point leaks only the memory LAYOUT; this is the one that
        // hands out contents, so it is the one that requires proof of the private key.
        if (!session->Authenticated)
            return Complete(Irp, STATUS_ACCESS_DENIED, 0);

        // MmCopyMemory requires <= APC_LEVEL. True for any user-mode DeviceIoControl, but the device
        // ACL cannot exclude a kernel caller, and being wrong here is a bugcheck on a seized host.
        if (KeGetCurrentIrql() > APC_LEVEL)
            return Complete(Irp, STATUS_INVALID_DEVICE_STATE, 0);

        if (inLen < sizeof(FORENRAM_READ))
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
        // makes it unnecessary (docs/decisions/ram-acquisition.md:66).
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

    DriverObject->MajorFunction[IRP_MJ_CREATE] = ForenRamCreate;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = ForenRamClose;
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
