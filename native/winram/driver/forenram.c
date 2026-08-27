// ForenSight physical-memory acquisition driver. Phase 1: load and unload only, no device object yet.
// WDM, not KMDF: this driver owns no hardware and has no PnP or power surface, so KMDF would only add
// a wdfldr import and coinstaller version pinning for nothing.

#include <ntddk.h>

DRIVER_INITIALIZE DriverEntry;
static DRIVER_UNLOAD ForenRamUnload;

_Use_decl_annotations_
static VOID ForenRamUnload(PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "forenram: unload\n");
}

_Use_decl_annotations_
NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);

    // Without an unload routine the SCM refuses to stop the service, so the driver would be stuck
    // resident until reboot -- unacceptable for a triage tool that must leave the host as it found it.
    DriverObject->DriverUnload = ForenRamUnload;

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "forenram: load\n");
    return STATUS_SUCCESS;
}
