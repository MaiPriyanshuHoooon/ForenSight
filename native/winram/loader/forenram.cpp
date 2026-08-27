// ForenRam user-mode loader. Phase 1: install, start, stop and delete the kernel service.
// Drives the SCM API directly rather than shelling out to sc.exe -- ForenSight forbids building
// process command lines by string concatenation (CLAUDE.md), and the shipped tool has to do this
// from inside its own binary anyway.

#include <windows.h>
#include <winioctl.h>
#include <cstdio>
#include <string>
#include <vector>
#include <algorithm>

#include "../include/forenram_ioctl.h"

namespace {

constexpr wchar_t kServiceName[] = L"forenram";

// Wraps a SC_HANDLE so every early return still closes it.
struct ScHandle {
    SC_HANDLE h{};
    explicit ScHandle(SC_HANDLE handle) : h(handle) {}
    ~ScHandle() { if (h) CloseServiceHandle(h); }
    ScHandle(const ScHandle&) = delete;
    ScHandle& operator=(const ScHandle&) = delete;
    explicit operator bool() const { return h != nullptr; }
};

// Wraps a kernel handle from CreateFileW the same way ScHandle wraps SCM handles.
struct FileHandle {
    HANDLE h{INVALID_HANDLE_VALUE};
    explicit FileHandle(HANDLE handle) : h(handle) {}
    ~FileHandle() { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    FileHandle(const FileHandle&) = delete;
    FileHandle& operator=(const FileHandle&) = delete;
    explicit operator bool() const { return h != INVALID_HANDLE_VALUE; }
};

void Fail(const char* what)
{
    std::fprintf(stderr, "forenram: %s failed, win32 error %lu\n", what, GetLastError());
}

// Where the embedded driver gets written. Deliberately not "forenram.sys" -- that is the build
// output's name, and this file is created and deleted on every run.
bool DriverPath(std::wstring& out)
{
    wchar_t exe[MAX_PATH]{};
    const DWORD n = GetModuleFileNameW(nullptr, exe, MAX_PATH);
    if (n == 0 || n == MAX_PATH) { Fail("GetModuleFileName"); return false; }

    std::wstring path(exe, n);
    const size_t slash = path.find_last_of(L'\\');
    if (slash == std::wstring::npos) return false;

    out = path.substr(0, slash + 1) + L"forenram_drv.sys";
    return true;
}

// Unpacks the driver carried in this exe's resources. Always rewrites it, so a stale or swapped .sys
// left in the working directory can never be the thing that gets loaded into the kernel.
bool ExtractDriver(const std::wstring& sysPath)
{
    HRSRC res = FindResourceW(nullptr, L"FORENRAM_SYS", RT_RCDATA);
    if (!res) { Fail("FindResource(FORENRAM_SYS)"); return false; }

    const DWORD size = SizeofResource(nullptr, res);
    HGLOBAL loaded = LoadResource(nullptr, res);
    const void* data = loaded ? LockResource(loaded) : nullptr;
    if (!data || size == 0) { Fail("LoadResource(FORENRAM_SYS)"); return false; }

    FileHandle sys(CreateFileW(sysPath.c_str(), GENERIC_WRITE, 0, nullptr,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!sys) { Fail("CreateFile(driver)"); return false; }

    DWORD written = 0;
    if (!WriteFile(sys.h, data, size, &written, nullptr) || written != size) {
        Fail("WriteFile(driver)");
        return false;
    }
    return true;
}

int Load()
{
    std::wstring sys;
    if (!DriverPath(sys) || !ExtractDriver(sys)) return 1;

    ScHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE));
    if (!scm) { Fail("OpenSCManager"); return 1; }

    ScHandle svc(CreateServiceW(scm.h, kServiceName, kServiceName,
                                SERVICE_START | SERVICE_STOP | DELETE,
                                SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START,
                                SERVICE_ERROR_NORMAL, sys.c_str(),
                                nullptr, nullptr, nullptr, nullptr, nullptr));

    // A leftover registration from a crashed run is normal; adopt it instead of refusing to start.
    if (!svc.h && GetLastError() == ERROR_SERVICE_EXISTS)
        svc.h = OpenServiceW(scm.h, kServiceName, SERVICE_START | SERVICE_STOP | DELETE);

    if (!svc) { Fail("CreateService"); return 1; }

    if (!StartServiceW(svc.h, 0, nullptr) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING) {
        Fail("StartService");
        DeleteService(svc.h);
        return 1;
    }

    std::wprintf(L"forenram: loaded from %s\n", sys.c_str());
    return 0;
}

bool OpenDevice(FileHandle& dev)
{
    dev.h = CreateFileW(FORENRAM_USER_PATH, GENERIC_READ, 0, nullptr,
                        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (!dev) { Fail("CreateFile(\\\\.\\forenram)"); return false; }
    return true;
}

bool Handshake(const FileHandle& dev, FORENRAM_PING& ping)
{
    DWORD returned = 0;
    if (!DeviceIoControl(dev.h, IOCTL_FORENRAM_PING, nullptr, 0,
                         &ping, sizeof(ping), &returned, nullptr)) {
        Fail("DeviceIoControl(PING)");
        return false;
    }
    if (returned != sizeof(ping)) {
        std::fprintf(stderr, "forenram: PING returned %lu bytes, expected %zu\n", returned, sizeof(ping));
        return false;
    }
    // A driver from a different build would misinterpret every later struct, so refuse rather than guess.
    if (ping.Version != FORENRAM_PROTOCOL_VERSION) {
        std::fprintf(stderr, "forenram: driver protocol v%lu, loader expects v%u\n",
                     ping.Version, FORENRAM_PROTOCOL_VERSION);
        return false;
    }
    return true;
}

bool FetchRanges(const FileHandle& dev, const FORENRAM_PING& ping, std::vector<FORENRAM_RANGE>& ranges)
{
    if (ping.RangeCount == 0) {
        std::fprintf(stderr, "forenram: driver reported zero physical ranges\n");
        return false;
    }
    ranges.resize(ping.RangeCount);

    const DWORD bytes = static_cast<DWORD>(ranges.size() * sizeof(FORENRAM_RANGE));
    DWORD returned = 0;
    if (!DeviceIoControl(dev.h, IOCTL_FORENRAM_RANGES, nullptr, 0,
                         ranges.data(), bytes, &returned, nullptr)) {
        Fail("DeviceIoControl(RANGES)");
        return false;
    }
    if (returned != bytes) {
        std::fprintf(stderr, "forenram: RANGES returned %lu bytes, expected %lu\n", returned, bytes);
        return false;
    }
    return true;
}

// Returns bytes read, or -1. Never partial: the driver either fills the whole chunk or fails it.
long long ReadChunk(const FileHandle& dev, unsigned long long base, unsigned long length, void* out)
{
    FORENRAM_READ req{base, length};
    DWORD returned = 0;
    if (!DeviceIoControl(dev.h, IOCTL_FORENRAM_READ, &req, sizeof(req),
                         out, length, &returned, nullptr))
        return -1;
    return returned == length ? static_cast<long long>(length) : -1;
}

int Read(unsigned long long base, unsigned long length)
{
    FileHandle dev(INVALID_HANDLE_VALUE);
    FORENRAM_PING ping{};
    if (!OpenDevice(dev) || !Handshake(dev, ping)) return 1;

    std::vector<unsigned char> buf(length);
    if (ReadChunk(dev, base, length, buf.data()) < 0) {
        // STATUS_INVALID_ADDRESS maps to win32 59, which prints as "unexpected network error" -- name
        // the real cause instead, since "outside the range list" is a normal, expected rejection.
        const DWORD err = GetLastError();
        const char* why = err == ERROR_UNEXP_NET_ERR ? "outside the driver's physical range list"
                        : err == ERROR_INVALID_PARAMETER ? "malformed request (alignment, zero, or over the 1 MiB cap)"
                        : "see win32 error";
        std::fprintf(stderr, "forenram: read 0x%llx +%lu refused -- %s (win32 %lu)\n",
                     base, length, why, err);
        return 1;
    }

    unsigned long long nonZero = 0;
    for (unsigned char c : buf) if (c) nonZero++;

    for (unsigned long off = 0; off < length && off < 128; off += 16) {
        std::printf("%08llx  ", base + off);
        for (int i = 0; i < 16; i++) std::printf("%02x ", buf[off + i]);
        std::printf(" |");
        for (int i = 0; i < 16; i++) {
            const unsigned char c = buf[off + i];
            std::printf("%c", (c >= 0x20 && c < 0x7f) ? c : '.');
        }
        std::printf("|\n");
    }
    std::printf("\nread %lu bytes at 0x%llx, %llu non-zero (%.1f%%)\n",
                length, base, nonZero, 100.0 * static_cast<double>(nonZero) / length);
    return 0;
}

int Ping()
{
    FileHandle dev(INVALID_HANDLE_VALUE);
    FORENRAM_PING ping{};
    if (!OpenDevice(dev) || !Handshake(dev, ping)) return 1;

    std::printf("forenram: ping ok, protocol v%lu, %lu ranges, %llu bytes\n",
                ping.Version, ping.RangeCount, ping.TotalBytes);
    return 0;
}

int Ranges()
{
    FileHandle dev(INVALID_HANDLE_VALUE);
    FORENRAM_PING ping{};
    std::vector<FORENRAM_RANGE> ranges;
    if (!OpenDevice(dev) || !Handshake(dev, ping) || !FetchRanges(dev, ping, ranges)) return 1;

    std::printf("%-4s %-20s %-20s %14s\n", "#", "base", "end", "length");
    unsigned long long total = 0, gaps = 0, prevEnd = 0;
    for (size_t i = 0; i < ranges.size(); i++) {
        const auto& r = ranges[i];
        std::printf("%-4zu 0x%016llx   0x%016llx   %14llu\n", i, r.Base, r.Base + r.Length, r.Length);
        if (i > 0) gaps += r.Base - prevEnd;
        prevEnd = r.Base + r.Length;
        total += r.Length;
    }
    // The gap total is the hardware/firmware hole that Phase 4 must never map -- printed so the
    // operator sees it rather than wondering why the image is smaller than installed RAM.
    std::printf("\ntotal usable %llu bytes (%.2f GiB) in %zu ranges; %llu bytes of interior holes skipped\n",
                total, static_cast<double>(total) / (1024.0 * 1024.0 * 1024.0), ranges.size(), gaps);

    ULONGLONG installedKb = 0;
    if (GetPhysicallyInstalledSystemMemory(&installedKb))
        std::printf("installed (SMBIOS)  %llu bytes (%.2f GiB)\n", installedKb * 1024,
                    static_cast<double>(installedKb) / (1024.0 * 1024.0));
    return 0;
}

int Unload()
{
    ScHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!scm) { Fail("OpenSCManager"); return 1; }

    ScHandle svc(OpenServiceW(scm.h, kServiceName, SERVICE_STOP | DELETE));
    if (!svc) { Fail("OpenService"); return 1; }

    SERVICE_STATUS status{};
    if (!ControlService(svc.h, SERVICE_CONTROL_STOP, &status) &&
        GetLastError() != ERROR_SERVICE_NOT_ACTIVE) {
        Fail("ControlService(STOP)");
        return 1;
    }

    // Deregistering matters more than stopping: a stopped-but-registered service is a permanent
    // artifact left on the target, which is exactly what zero-footprint triage must not do.
    if (!DeleteService(svc.h)) { Fail("DeleteService"); return 1; }

    // The unpacked driver is scratch, not evidence -- it goes with the service registration.
    std::wstring sys;
    if (DriverPath(sys)) DeleteFileW(sys.c_str());

    std::wprintf(L"forenram: unloaded and deregistered\n");
    return 0;
}

// Rejects a destination that physically cannot hold the image. FAT32 caps a file at 4 GiB and would
// silently truncate a real capture into a short, quietly-wrong image -- the worst possible failure.
bool DestinationUsable(const wchar_t* path, unsigned long long imageSize)
{
    wchar_t root[MAX_PATH]{};
    if (!GetVolumePathNameW(path, root, MAX_PATH)) { Fail("GetVolumePathName"); return false; }

    wchar_t fs[MAX_PATH]{};
    if (!GetVolumeInformationW(root, nullptr, 0, nullptr, nullptr, nullptr, fs, MAX_PATH)) {
        Fail("GetVolumeInformation");
        return false;
    }
    if (std::wstring(fs).compare(0, 3, L"FAT") == 0) {
        std::fwprintf(stderr, L"forenram: destination %s is %s -- refused. A memory image needs NTFS or "
                              L"exFAT; FAT caps a file at 4 GiB and would truncate the capture.\n", root, fs);
        return false;
    }

    ULARGE_INTEGER freeBytes{};
    if (!GetDiskFreeSpaceExW(root, &freeBytes, nullptr, nullptr)) { Fail("GetDiskFreeSpaceEx"); return false; }
    if (freeBytes.QuadPart < imageSize) {
        std::fwprintf(stderr, L"forenram: destination %s has %llu bytes free, image needs %llu -- refused "
                              L"before writing anything, never start-and-fail.\n",
                      root, freeBytes.QuadPart, imageSize);
        return false;
    }
    std::wprintf(L"forenram: destination %s (%s), %llu bytes free\n", root, fs, freeBytes.QuadPart);
    return true;
}

int Dump(const wchar_t* path)
{
    if (Load() != 0) return 1;
    // Unloads on every exit path, including a failed write -- the driver must never outlive the capture.
    struct Unloader { ~Unloader() { Unload(); } } unloader;

    FileHandle dev(INVALID_HANDLE_VALUE);
    FORENRAM_PING ping{};
    std::vector<FORENRAM_RANGE> ranges;
    if (!OpenDevice(dev) || !Handshake(dev, ping) || !FetchRanges(dev, ping, ranges)) return 1;

    // Offset in the file IS the physical address, holes zero-filled. Volatility and Rekall's raw layer
    // assume exactly that; a packed image would be smaller but unreadable by every downstream tool.
    // ponytail: not sparse, so the holes really occupy disk. On x64 that is a few hundred MB; on ARM64,
    // where RAM starts at 2 GiB, it is the whole 2 GiB below it. Add FSCTL_SET_SPARSE if that bites.
    const unsigned long long imageSize = ranges.back().Base + ranges.back().Length;
    std::wprintf(L"forenram: %lu ranges, %llu usable bytes, %llu byte image (offset = physical address)\n",
                 ping.RangeCount, ping.TotalBytes, imageSize);

    if (!DestinationUsable(path, imageSize)) return 1;

    // CREATE_NEW, never CREATE_ALWAYS: refuse to overwrite a file that may already be evidence.
    FileHandle out(CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                               FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (!out) { Fail("CreateFile(output)"); return 1; }

    // Mark sparse before the first write. The image starts at the lowest physical address, which on
    // ARM64 is 2 GiB, and without this NTFS synchronously zero-fills that whole gap before the first
    // byte of evidence lands. Holes still read back as zeros, so the image and its hash are identical.
    DWORD ignored = 0;
    if (!DeviceIoControl(out.h, FSCTL_SET_SPARSE, nullptr, 0, nullptr, 0, &ignored, nullptr))
        std::wprintf(L"forenram: note -- sparse not supported here, holes will be written out in full\n");

    std::vector<unsigned char> buf(FORENRAM_MAX_READ);
    unsigned long long done = 0, failedBytes = 0;
    unsigned long failedChunks = 0;
    int lastPercent = -1;
    const ULONGLONG startTick = GetTickCount64();

    for (const auto& r : ranges) {
        for (unsigned long long off = 0; off < r.Length;) {
            const unsigned long chunk =
                static_cast<unsigned long>(std::min<unsigned long long>(FORENRAM_MAX_READ, r.Length - off));
            const unsigned long long phys = r.Base + off;

            if (ReadChunk(dev, phys, chunk, buf.data()) < 0) {
                // A page the range list called RAM but that faulted anyway. Zero-fill and keep going --
                // then say so. Aborting would throw away the rest of a one-shot volatile capture.
                std::fill_n(buf.begin(), chunk, static_cast<unsigned char>(0));
                failedBytes += chunk;
                failedChunks++;
            }

            LARGE_INTEGER pos;
            pos.QuadPart = static_cast<LONGLONG>(phys);
            DWORD written = 0;
            if (!SetFilePointerEx(out.h, pos, nullptr, FILE_BEGIN) ||
                !WriteFile(out.h, buf.data(), chunk, &written, nullptr) || written != chunk) {
                Fail("WriteFile");
                return 1;
            }

            off += chunk;
            done += chunk;
            const int percent = static_cast<int>(done * 100 / ping.TotalBytes);
            if (percent != lastPercent && percent % 5 == 0) {
                std::wprintf(L"  %3d%%  %llu / %llu bytes\n", percent, done, ping.TotalBytes);
                lastPercent = percent;
            }
        }
    }

    const double seconds = static_cast<double>(GetTickCount64() - startTick) / 1000.0;
    std::wprintf(L"forenram: wrote %s -- %llu bytes in %.1fs (%.1f MiB/s)\n",
                 path, imageSize, seconds,
                 static_cast<double>(done) / (1024.0 * 1024.0) / (seconds > 0 ? seconds : 1));
    if (failedChunks) {
        std::wprintf(L"forenram: WARNING %lu chunks (%llu bytes) were unreadable and are zero-filled\n",
                     failedChunks, failedBytes);
    }
    return 0;
}

}  // namespace

int wmain(int argc, wchar_t** argv)
{
    // Redirected stdout is block-buffered by default, so an abnormal exit silently discards progress
    // and error lines. That cost two whole debugging cycles; the C# runner captures this output too.
    setvbuf(stdout, nullptr, _IONBF, 0);
    setvbuf(stderr, nullptr, _IONBF, 0);

    if (argc == 2 && std::wstring(argv[1]) == L"load")   return Load();
    if (argc == 2 && std::wstring(argv[1]) == L"unload") return Unload();
    if (argc == 2 && std::wstring(argv[1]) == L"ping")   return Ping();
    if (argc == 2 && std::wstring(argv[1]) == L"ranges") return Ranges();
    if (argc == 4 && std::wstring(argv[1]) == L"read")
        return Read(std::wcstoull(argv[2], nullptr, 0), std::wcstoul(argv[3], nullptr, 0));
    if (argc == 3 && std::wstring(argv[1]) == L"dump")   return Dump(argv[2]);

    std::fwprintf(stderr, L"usage: %s load|unload|ping|ranges|read <base> <len>|dump <path.raw>\n", argc > 0 ? argv[0] : L"forenram.exe");
    return 2;
}
