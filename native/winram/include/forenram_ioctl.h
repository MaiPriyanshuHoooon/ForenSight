// Shared IOCTL contract between the ForenRam kernel driver and its user-mode loader.
// Included from both sides: kernel gets CTL_CODE from wdm.h, user mode from winioctl.h.

#ifndef FORENRAM_IOCTL_H
#define FORENRAM_IOCTL_H

#define FORENRAM_DEVICE_NAME L"\\Device\\forenram"
#define FORENRAM_LINK_NAME   L"\\DosDevices\\forenram"
#define FORENRAM_USER_PATH   L"\\\\.\\forenram"

// Bumped whenever a struct below changes, so a stale loader is rejected instead of misreading bytes.
#define FORENRAM_PROTOCOL_VERSION 1

#define IOCTL_FORENRAM_PING CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_READ_ACCESS)

typedef struct _FORENRAM_PING {
    unsigned long Version;
} FORENRAM_PING;

#endif  // FORENRAM_IOCTL_H
