// Shared IOCTL contract between the ForenRam kernel driver and its user-mode loader.
// Included from both sides: kernel gets CTL_CODE from wdm.h, user mode from winioctl.h.

#ifndef FORENRAM_IOCTL_H
#define FORENRAM_IOCTL_H

#define FORENRAM_DEVICE_NAME L"\\Device\\forenram"
#define FORENRAM_LINK_NAME   L"\\DosDevices\\forenram"
#define FORENRAM_USER_PATH   L"\\\\.\\forenram"

// Bumped whenever a struct below changes, so a stale loader is rejected instead of misreading bytes.
#define FORENRAM_PROTOCOL_VERSION 2

#define IOCTL_FORENRAM_PING   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_FORENRAM_RANGES CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_READ_ACCESS)

typedef struct _FORENRAM_PING {
    unsigned long Version;
    unsigned long RangeCount;      // entries IOCTL_FORENRAM_RANGES will return
    unsigned __int64 TotalBytes;   // sum of the range lengths, i.e. the exact .raw image size
} FORENRAM_PING;

// One usable physical RAM span. Gaps between consecutive ranges are MMIO or firmware-reserved and
// must never be mapped -- they are absent from this list precisely because touching them is unsafe.
typedef struct _FORENRAM_RANGE {
    unsigned __int64 Base;    // physical byte address
    unsigned __int64 Length;  // bytes
} FORENRAM_RANGE;

#endif  // FORENRAM_IOCTL_H
