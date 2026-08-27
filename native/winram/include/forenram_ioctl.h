// Shared IOCTL contract between the ForenRam kernel driver and its user-mode loader.
// Included from both sides: kernel gets CTL_CODE from wdm.h, user mode from winioctl.h.

#ifndef FORENRAM_IOCTL_H
#define FORENRAM_IOCTL_H

#define FORENRAM_DEVICE_NAME L"\\Device\\forenram"
#define FORENRAM_LINK_NAME   L"\\DosDevices\\forenram"
#define FORENRAM_USER_PATH   L"\\\\.\\forenram"

// Bumped whenever a struct below changes, so a stale loader is rejected instead of misreading bytes.
#define FORENRAM_PROTOCOL_VERSION 3

#define IOCTL_FORENRAM_PING   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_FORENRAM_RANGES CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_READ_ACCESS)

// METHOD_OUT_DIRECT, not METHOD_BUFFERED: the payload is the whole of RAM, and buffered I/O would
// bounce every byte through a nonpaged pool allocation the kernel makes and frees per request.
#define IOCTL_FORENRAM_READ   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_OUT_DIRECT, FILE_READ_ACCESS)

// Per-IRP ceiling. Large enough that the syscall cost disappears against the copy, small enough that
// one mapping never pins a big contiguous PTE run.
#define FORENRAM_MAX_READ (1024u * 1024u)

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

typedef struct _FORENRAM_READ {
    unsigned __int64 Base;    // physical byte address, must be page aligned
    unsigned __int64 Length;  // bytes, 1..FORENRAM_MAX_READ, must lie wholly inside one range
} FORENRAM_READ;

#endif  // FORENRAM_IOCTL_H
