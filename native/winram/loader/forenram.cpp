// ForenRam user-mode loader. Phase 1: install, start, stop and delete the kernel service.
// Drives the SCM API directly rather than shelling out to sc.exe -- ForenSight forbids building
// process command lines by string concatenation (CLAUDE.md), and the shipped tool has to do this
// from inside its own binary anyway.

#include <windows.h>
#include <winioctl.h>
#include <sddl.h>
#include <bcrypt.h>

#include "../include/forenram_priv.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <stdexcept>
#include <vector>
#include <algorithm>
#include <condition_variable>
#include <mutex>
#include <thread>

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
bool ExtractDriver(const std::wstring& sysPath, FileHandle& out)
{
    HRSRC res = FindResourceW(nullptr, L"FORENRAM_SYS", RT_RCDATA);
    if (!res) { Fail("FindResource(FORENRAM_SYS)"); return false; }

    const DWORD size = SizeofResource(nullptr, res);
    HGLOBAL loaded = LoadResource(nullptr, res);
    const void* data = loaded ? LockResource(loaded) : nullptr;
    if (!data || size == 0) { Fail("LoadResource(FORENRAM_SYS)"); return false; }

    {
        FileHandle w(CreateFileW(sysPath.c_str(), GENERIC_WRITE, 0, nullptr,
                                 CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
        if (!w) { Fail("CreateFile(driver)"); return false; }

        DWORD written = 0;
        if (!WriteFile(w.h, data, size, &written, nullptr) || written != size) {
            Fail("WriteFile(driver)");
            return false;
        }
        FlushFileBuffers(w.h);
    }

    // Reopen DENY-WRITE and hand the caller a handle it holds across CreateService/StartService.
    // From this point the file cannot be modified or deleted by anyone. GENERIC_READ, not WRITE:
    // a write handle makes the kernel's own open of the image fail ERROR_SHARING_VIOLATION.
    out.h = CreateFileW(sysPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (!out) { Fail("CreateFile(driver, deny-write)"); return false; }

    // Re-verify through the now-locked handle. This is what actually closes the swap window: on
    // evidence media with permissive ACLs (exFAT carries none at all) a local non-admin could
    // replace this .sys between the write above and the lock, and we would otherwise register and
    // start THEIR driver as SYSTEM. Comparing against the resource we just wrote detects that.
    LARGE_INTEGER onDiskSize{};
    std::vector<unsigned char> onDisk(size);
    DWORD got = 0;
    if (!GetFileSizeEx(out.h, &onDiskSize) || onDiskSize.QuadPart != static_cast<LONGLONG>(size) ||
        !ReadFile(out.h, onDisk.data(), size, &got, nullptr) || got != size ||
        std::memcmp(onDisk.data(), data, size) != 0) {
        std::fwprintf(stderr, L"forenram: the unpacked driver on disk does not match the one embedded in "
                              L"this binary -- it was modified after being written. Refusing to load it.\n");
        return false;
    }
    return true;
}

int Load()
{
    std::wstring sys;
    if (!DriverPath(sys)) return 1;

    FileHandle held(INVALID_HANDLE_VALUE);
    if (!ExtractDriver(sys, held)) { DeleteFileW(sys.c_str()); return 1; }

    // Every failure below must take the unpacked driver with it -- otherwise a failed load leaves a
    // .sys behind on the operator's media, which on the retained-work-dir path is never swept.
    struct SysCleanup {
        const std::wstring& path; bool armed = true;
        ~SysCleanup() { if (armed) DeleteFileW(path.c_str()); }
    } sysCleanup{ sys };

    // SC_MANAGER_CONNECT as well as CREATE_SERVICE: OpenService needs CONNECT on the SCM handle, and
    // CREATE_SERVICE (0x0002) does not imply CONNECT (0x0001).
    ScHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE));
    if (!scm) { Fail("OpenSCManager"); return 1; }

    ScHandle svc(CreateServiceW(scm.h, kServiceName, kServiceName,
                                SERVICE_START | SERVICE_STOP | DELETE | SERVICE_QUERY_CONFIG,
                                SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START,
                                SERVICE_ERROR_NORMAL, sys.c_str(),
                                nullptr, nullptr, nullptr, nullptr, nullptr));

    // A pre-existing 'forenram' service is NEVER adopted. Adopting it would start whatever driver its
    // ImagePath names -- not the binary we just wrote and whose digest the signed acquirer manifest
    // pinned. Someone anticipating seizure could pre-register the name and have the examiner's own
    // tool load their driver, and our Unload would then delete a registration that was already there.
    // A stale registration from a crashed run points into a per-run work dir that no longer exists,
    // so it cannot be reused either. Refuse and say why.
    if (!svc.h && GetLastError() == ERROR_SERVICE_EXISTS) {
        std::fwprintf(stderr, L"forenram: a kernel service named '%s' already exists and was NOT adopted "
                              L"-- it may point at a driver that is not ours. Remove it with "
                              L"'sc delete %s' after confirming what it is.\n", kServiceName, kServiceName);
        return 1;
    }
    if (!svc) { Fail("CreateService"); return 1; }

    if (!StartServiceW(svc.h, 0, nullptr) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING) {
        Fail("StartService");
        DeleteService(svc.h);
        return 1;
    }

    // Loaded: the kernel has its own reference now, so the deny-write handle and the file itself
    // are Unload's problem from here.
    sysCleanup.armed = false;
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

// Proves to the driver that we hold the private half of its embedded key. Without this the driver
// refuses every READ -- so a leaked .sys is inert in anyone else's hands, which is the point.
bool Authenticate(const FileHandle& dev)
{
    unsigned char nonce[FORENRAM_NONCE_BYTES]{};
    DWORD returned = 0;
    if (!DeviceIoControl(dev.h, IOCTL_FORENRAM_CHALLENGE, nullptr, 0,
                         nonce, sizeof(nonce), &returned, nullptr) || returned != sizeof(nonce)) {
        Fail("DeviceIoControl(CHALLENGE)");
        return false;
    }

    BCRYPT_ALG_HANDLE hashAlg = nullptr, signAlg = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;
    unsigned char digest[32]{};
    unsigned char sig[FORENRAM_SIGNATURE_BYTES]{};
    ULONG sigLen = 0;
    bool ok = false;

    if (BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hashAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0)) &&
        BCRYPT_SUCCESS(BCryptHash(hashAlg, nullptr, 0, nonce, sizeof(nonce), digest, sizeof(digest))) &&
        BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&signAlg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0)) &&
        BCRYPT_SUCCESS(BCryptImportKeyPair(signAlg, nullptr, BCRYPT_ECCPRIVATE_BLOB, &key,
                                           const_cast<PUCHAR>(kForenRamPrivateKeyBlob),
                                           sizeof(kForenRamPrivateKeyBlob), 0)) &&
        BCRYPT_SUCCESS(BCryptSignHash(key, nullptr, digest, sizeof(digest), sig, sizeof(sig), &sigLen, 0)) &&
        sigLen == sizeof(sig)) {
        ok = true;
    }

    if (key) BCryptDestroyKey(key);
    if (signAlg) BCryptCloseAlgorithmProvider(signAlg, 0);
    if (hashAlg) BCryptCloseAlgorithmProvider(hashAlg, 0);

    if (!ok) { std::fwprintf(stderr, L"forenram: could not sign the driver's challenge\n"); return false; }

    if (!DeviceIoControl(dev.h, IOCTL_FORENRAM_AUTH, sig, sizeof(sig), nullptr, 0, &returned, nullptr)) {
        Fail("DeviceIoControl(AUTH)");
        return false;
    }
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

    if (!Authenticate(dev)) return 1;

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
        // Clamped: the driver only requires Length to be a page MULTIPLE, not >= 16, so `read <a> 8`
        // allocates 8 bytes. Printing a fixed 16 walked off the end of the vector.
        const unsigned long n = static_cast<unsigned long>(std::min<unsigned long long>(16, length - off));
        for (unsigned long i = 0; i < 16; i++)
            if (i < n) std::printf("%02x ", buf[off + i]); else std::printf("   ");
        std::printf(" |");
        for (unsigned long i = 0; i < n; i++) {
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
    // Single cleanup path with no early returns before the driver file is removed. Previously every
    // failure here (SCM, OpenService, a stop refused because something else held the device) skipped
    // BOTH DeleteService and DeleteFileW -- while the module's disclosure asserted unconditionally
    // that the service is deregistered and the driver deleted. Failures are now accumulated and
    // reported, and the .sys is removed regardless.
    int failures = 0;
    {
        ScHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
        if (!scm) {
            Fail("OpenSCManager");
            failures++;
        } else {
            ScHandle svc(OpenServiceW(scm.h, kServiceName, SERVICE_STOP | DELETE));
            if (!svc) {
                // Already gone is the normal shape after a clean run, not a failure.
                if (GetLastError() != ERROR_SERVICE_DOES_NOT_EXIST) { Fail("OpenService"); failures++; }
            } else {
                SERVICE_STATUS status{};
                if (!ControlService(svc.h, SERVICE_CONTROL_STOP, &status) &&
                    GetLastError() != ERROR_SERVICE_NOT_ACTIVE) {
                    Fail("ControlService(STOP)");
                    failures++;
                }
                // Attempted even when the stop failed: a registered-but-stopped service is permanent
                // residue on a seized machine, so deregistration is never skipped.
                if (!DeleteService(svc.h)) { Fail("DeleteService"); failures++; }
            }
        }
    }

    // The unpacked driver is scratch, not evidence -- it goes whatever happened above.
    std::wstring sys;
    if (DriverPath(sys) && !DeleteFileW(sys.c_str()) && GetLastError() != ERROR_FILE_NOT_FOUND) {
        Fail("DeleteFile(driver)");
        failures++;
    }

    if (failures) {
        std::fwprintf(stderr, L"forenram: UNLOAD INCOMPLETE -- %d step(s) failed; a kernel service "
                              L"and/or the unpacked driver may still be present on this machine.\n", failures);
        return 1;
    }
    std::wprintf(L"forenram: unloaded and deregistered\n");
    return 0;
}

// Resolves the destination volume and rejects one that structurally cannot hold a memory image.
// Driver-independent ON PURPOSE: it runs BEFORE any kernel code is loaded, so a doomed capture never
// costs the target a driver load. FAT caps a file at 4 GiB and would truncate the capture into a
// short image that still looks valid. Returns the volume root and whether it can carry ACLs.
bool DestinationPreflight(const wchar_t* path, std::wstring& root, bool& carriesAcls)
{
    wchar_t rootBuf[MAX_PATH]{};
    if (!GetVolumePathNameW(path, rootBuf, MAX_PATH)) { Fail("GetVolumePathName"); return false; }
    root = rootBuf;

    wchar_t fs[MAX_PATH]{};
    DWORD flags = 0;
    if (!GetVolumeInformationW(root.c_str(), nullptr, 0, nullptr, nullptr, &flags, fs, MAX_PATH)) {
        Fail("GetVolumeInformation");
        return false;
    }
    if (std::wstring(fs).compare(0, 3, L"FAT") == 0) {
        std::fwprintf(stderr, L"forenram: destination %s is %s -- refused. A memory image needs NTFS or "
                              L"exFAT; FAT caps a file at 4 GiB and would truncate the capture.\n",
                      root.c_str(), fs);
        return false;
    }

    carriesAcls = (flags & FILE_PERSISTENT_ACLS) != 0;
    std::wprintf(L"forenram: destination %s (%s)%s\n", root.c_str(), fs,
                 carriesAcls ? L"" : L" -- WARNING: this filesystem carries no ACLs, so the image "
                                     L"will be readable by anyone with access to the media");
    return true;
}

// Exact free-space check. Needs imageSize, which needs the range list, which needs the driver -- so
// this necessarily runs after the load, unlike DestinationPreflight above.
bool DestinationHasRoom(const std::wstring& root, unsigned long long imageSize)
{
    ULARGE_INTEGER freeBytes{};
    if (!GetDiskFreeSpaceExW(root.c_str(), &freeBytes, nullptr, nullptr)) {
        Fail("GetDiskFreeSpaceEx");
        return false;
    }
    if (freeBytes.QuadPart < imageSize) {
        std::fwprintf(stderr, L"forenram: destination %s has %llu bytes free, image needs %llu -- refused "
                              L"before writing anything, never start-and-fail.\n",
                      root.c_str(), freeBytes.QuadPart, imageSize);
        return false;
    }
    std::wprintf(L"forenram: %llu bytes free, image needs %llu\n", freeBytes.QuadPart, imageSize);
    return true;
}

// Seconds on the QPC clock, for per-stage busy-time accounting.
double Now()
{
    static const double freq = [] { LARGE_INTEGER f{}; QueryPerformanceFrequency(&f); return static_cast<double>(f.QuadPart); }();
    LARGE_INTEGER t{};
    QueryPerformanceCounter(&t);
    return static_cast<double>(t.QuadPart) / freq;
}

std::wstring Hex(const unsigned char* p, size_t n)
{
    static const wchar_t digits[] = L"0123456789abcdef";
    std::wstring s;
    for (size_t i = 0; i < n; i++) { s += digits[p[i] >> 4]; s += digits[p[i] & 0xF]; }
    return s;
}

// One <= 1 MiB step of the image in file order: a chunk read from RAM, or a hole the file holds as zeros.
struct Item {
    unsigned long long offset;
    unsigned long length;
    bool hole;
};

// Progress counters (items done) shared by the reader, the writer and the two hashers.
struct Pipe {
    std::mutex m;
    std::condition_variable cv;
    size_t produced = 0, written = 0, hashed[2] = { 0, 0 };
    bool abort = false;
};

struct Hasher {
    const wchar_t* alg;
    ULONG digestLen;
    unsigned char digest[32]{};
    bool ok = false;
    double busy = 0;
    unsigned long long bytes = 0;
};

int Dump(const wchar_t* path)
{
    // Everything that can refuse the destination WITHOUT the driver runs first. Loading kernel code
    // into a seized host is the least-reversible thing this tool does; it must never happen for a
    // capture that was already impossible.
    std::wstring root;
    bool carriesAcls = false;
    if (!DestinationPreflight(path, root, carriesAcls)) return 1;

    if (Load() != 0) return 1;
    // Unloads on every exit path, including a failed write. Its result is kept: an incomplete unload
    // means a kernel service may still be registered, and the caller has to hear about that.
    struct Unloader { int result = 0; ~Unloader() { result = Unload(); } } unloader;

    int captureStatus = 0;
    {
        FileHandle dev(INVALID_HANDLE_VALUE);
        FORENRAM_PING ping{};
        std::vector<FORENRAM_RANGE> ranges;
        if (!OpenDevice(dev) || !Handshake(dev, ping) || !Authenticate(dev) ||
            !FetchRanges(dev, ping, ranges)) return 1;
        if (ping.TotalBytes == 0) {
            std::fwprintf(stderr, L"forenram: driver reported zero usable bytes\n");
            return 1;
        }

        // Offset in the file IS the physical address, holes zero-filled. Volatility and Rekall's raw
        // layer assume exactly that; a packed image would be smaller but unreadable downstream.
        // Sorted rather than assumed sorted: imageSize below is the top of the LAST range, and an
        // unordered list would silently under-size the image and the free-space check.
        // Empty ranges are dropped so the last range really ends the file: imageSize is exactly where the last write ends.
        ranges.erase(std::remove_if(ranges.begin(), ranges.end(), [](const FORENRAM_RANGE& r) { return r.Length == 0; }),
                     ranges.end());
        if (ranges.empty()) {
            std::fwprintf(stderr, L"forenram: driver reported only empty ranges\n");
            return 1;
        }
        std::sort(ranges.begin(), ranges.end(),
                  [](const FORENRAM_RANGE& a, const FORENRAM_RANGE& b) { return a.Base < b.Base; });
        const unsigned long long imageSize = ranges.back().Base + ranges.back().Length;
        std::wprintf(L"forenram: %lu ranges, %llu usable bytes, %llu byte image (offset = physical address)\n",
                     ping.RangeCount, ping.TotalBytes, imageSize);

        if (!DestinationHasRoom(root, imageSize)) return 1;

        // The image in file order as 1 MiB steps; holes are hashed as zeros and skipped by the writer.
        std::vector<Item> items;
        unsigned long long cursor = 0;
        for (const auto& r : ranges) {
            // Unbuffered writes need page-multiple offsets and lengths; MmGetPhysicalMemoryRanges is page-granular.
            if (r.Base < cursor || ((r.Base | r.Length) & 0xFFFull) != 0) {
                std::fwprintf(stderr, L"forenram: range 0x%llx +%llu overlaps the previous one or is not page "
                                      L"aligned -- refused before writing anything.\n", r.Base, r.Length);
                return 1;
            }
            for (int pass = 0; pass < 2; pass++) {
                const unsigned long long from = pass == 0 ? cursor : r.Base;
                const unsigned long long to = pass == 0 ? r.Base : r.Base + r.Length;
                for (unsigned long long off = from; off < to;) {
                    const unsigned long len =
                        static_cast<unsigned long>(std::min<unsigned long long>(FORENRAM_MAX_READ, to - off));
                    items.push_back(Item{off, len, pass == 0});
                    off += len;
                }
            }
            cursor = r.Base + r.Length;
        }

        // kSlots read buffers plus one never-written zero buffer for holes. VirtualAlloc: page-aligned, as NO_BUFFERING requires.
        constexpr size_t kSlots = 8;
        struct Ring {
            unsigned char* p;
            ~Ring() { if (p) VirtualFree(p, 0, MEM_RELEASE); }
        } ring{ static_cast<unsigned char*>(VirtualAlloc(nullptr, (kSlots + 1) * size_t{FORENRAM_MAX_READ},
                                                         MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)) };
        if (!ring.p) { Fail("VirtualAlloc"); return 1; }
        unsigned char* const zeros = ring.p + kSlots * size_t{FORENRAM_MAX_READ};
        auto slot = [&](size_t i) { return ring.p + (i % kSlots) * size_t{FORENRAM_MAX_READ}; };

        // Explicit DACL: SYSTEM and Administrators only. Without it the image inherits the destination
        // directory's ACL, and a physical memory image holds every credential and key on the machine.
        // Ignored by a filesystem with no ACLs (exFAT) -- hence the preflight warning.
        SECURITY_ATTRIBUTES sa{ sizeof(sa), nullptr, FALSE };
        PSECURITY_DESCRIPTOR sd = nullptr;
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"D:P(A;;FA;;;SY)(A;;FA;;;BA)", SDDL_REVISION_1, &sd, nullptr))
            sa.lpSecurityDescriptor = sd;

        // CREATE_NEW refuses to overwrite evidence; NO_BUFFERING keeps the stream out of the target's file cache.
        FileHandle out(CreateFileW(path, GENERIC_WRITE, 0, sa.lpSecurityDescriptor ? &sa : nullptr,
                                   CREATE_NEW, FILE_FLAG_NO_BUFFERING, nullptr));
        if (sd) LocalFree(sd);
        if (!out) { Fail("CreateFile(output)"); return 1; }

        // Sparse before the first write: the image starts at the lowest physical address, which on
        // ARM64 is 2 GiB, and NTFS would otherwise zero-fill that whole gap synchronously first.
        // Holes still read back as zeros, so the image and its hash are unchanged either way.
        DWORD ignored = 0;
        if (!DeviceIoControl(out.h, FSCTL_SET_SPARSE, nullptr, 0, nullptr, 0, &ignored, nullptr))
            std::wprintf(L"forenram: note -- sparse not supported here, holes will be written out in full\n");

        // Reader (this thread) -> writer + SHA-256 + MD5 threads. A slot is refilled only once all three are past it.
        Pipe pipe;
        Hasher sha{ BCRYPT_SHA256_ALGORITHM, 32 };
        Hasher md5{ BCRYPT_MD5_ALGORITHM, 16 };
        unsigned long long done = 0, failedBytes = 0;
        unsigned long failedChunks = 0;
        double readBusy = 0, writeBusy = 0;

        auto waitProduced = [&](size_t i) {
            std::unique_lock<std::mutex> lk(pipe.m);
            pipe.cv.wait(lk, [&] { return pipe.abort || pipe.produced > i; });
            return !pipe.abort;
        };
        auto advance = [&](size_t& counter, size_t value) {
            { std::lock_guard<std::mutex> lk(pipe.m); counter = value; }
            pipe.cv.notify_all();
        };
        // Any abort (write failure or a worker throw) fails the capture; the reader and other workers stop waiting.
        auto abortAll = [&] {
            { std::lock_guard<std::mutex> lk(pipe.m); pipe.abort = true; }
            pipe.cv.notify_all();
        };

        auto writeLoop = [&] {
          try {
            int lastPercent = -1;
            for (size_t i = 0; i < items.size(); i++) {
                if (!waitProduced(i)) return;
                const Item& it = items[i];
                if (!it.hole) {
                    const double t0 = Now();
                    LARGE_INTEGER pos;
                    pos.QuadPart = static_cast<LONGLONG>(it.offset);
                    DWORD written = 0;
                    if (!SetFilePointerEx(out.h, pos, nullptr, FILE_BEGIN) ||
                        !WriteFile(out.h, slot(i), it.length, &written, nullptr) || written != it.length) {
                        Fail("WriteFile");
                        abortAll();
                        return;
                    }
                    writeBusy += Now() - t0;
                    done += it.length;
                    const int percent = static_cast<int>(done * 100 / ping.TotalBytes);
                    if (percent != lastPercent && percent % 5 == 0) {
                        std::wprintf(L"  %3d%%  %llu / %llu bytes\n", percent, done, ping.TotalBytes);
                        lastPercent = percent;
                    }
                }
                advance(pipe.written, i + 1);
            }
          } catch (...) { abortAll(); }
        };

        // Hashes the image exactly as the file reads back: chunk bytes as written, holes and unreadable chunks as zeros.
        auto hashLoop = [&](Hasher& h, size_t k) {
            BCRYPT_ALG_HANDLE alg = nullptr;
            BCRYPT_HASH_HANDLE hash = nullptr;
            bool ok = BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, h.alg, nullptr, 0)) &&
                      BCRYPT_SUCCESS(BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0));
          try {
            for (size_t i = 0; i < items.size(); i++) {
                if (!waitProduced(i)) break;
                const Item& it = items[i];
                const double t0 = Now();
                // A failed digest stops hashing but keeps advancing, so it can never stall or cost the capture.
                if (ok) ok = BCRYPT_SUCCESS(BCryptHashData(hash, it.hole ? zeros : slot(i), it.length, 0));
                h.busy += Now() - t0;
                if (ok) h.bytes += it.length;
                advance(pipe.hashed[k], i + 1);
            }
          } catch (...) { ok = false; abortAll(); }
            h.ok = ok && h.bytes == imageSize && BCRYPT_SUCCESS(BCryptFinishHash(hash, h.digest, h.digestLen, 0));
            if (hash) BCryptDestroyHash(hash);
            if (alg) BCryptCloseAlgorithmProvider(alg, 0);
        };

        const double start = Now();
        std::vector<std::thread> threads;
        // Any exit from here (including a throw) aborts the pipeline and joins every thread before out/ring close.
        struct Joiner {
            Pipe* p;
            std::vector<std::thread>* t;
            ~Joiner() {
                { std::lock_guard<std::mutex> lk(p->m); p->abort = true; }
                p->cv.notify_all();
                for (auto& th : *t) if (th.joinable()) th.join();
            }
        } joiner{ &pipe, &threads };
        threads.emplace_back(writeLoop);
        threads.emplace_back([&] { hashLoop(sha, 0); });
        threads.emplace_back([&] { hashLoop(md5, 1); });

        for (size_t i = 0; i < items.size(); i++) {
            {
                std::unique_lock<std::mutex> lk(pipe.m);
                pipe.cv.wait(lk, [&] {
                    return pipe.abort ||
                           std::min<size_t>({ pipe.written, pipe.hashed[0], pipe.hashed[1] }) + kSlots > i;
                });
                if (pipe.abort) break;
            }
            const Item& it = items[i];
            if (!it.hole) {
                const double t0 = Now();
                const bool got = ReadChunk(dev, it.offset, it.length, slot(i)) >= 0;
                readBusy += Now() - t0;
                if (!got) {
                    // A page the range list called RAM but that could not be read -- VBS/HVCI keeps
                    // VTL1 pages out of reach, for one. Zero-fill and keep going, because a partial
                    // image beats abandoning a one-shot volatile capture. But it is NEVER silent:
                    // see the stderr report below, which is what marks the image degraded.
                    std::memset(slot(i), 0, it.length);
                    failedBytes += it.length;
                    failedChunks++;
                }
            }
            advance(pipe.produced, i + 1);
        }
        for (auto& th : threads) th.join();
        const double seconds = Now() - start;

        if (pipe.abort) return 1;

        // Flushed before the size check and the hash line, so the digest is never printed for data still in flight.
        if (!FlushFileBuffers(out.h)) { Fail("FlushFileBuffers"); return 1; }

        // The hashed length must equal the file length; the last non-empty range ends the file, so this is a backstop.
        LARGE_INTEGER size{};
        if (!GetFileSizeEx(out.h, &size)) { Fail("GetFileSizeEx"); return 1; }
        if (static_cast<unsigned long long>(size.QuadPart) != imageSize) {
            std::fwprintf(stderr, L"forenram: image file is %lld bytes, expected %llu -- the file does not match "
                                  L"the image that was hashed. Refused.\n", size.QuadPart, imageSize);
            return 1;
        }

        const double mib = static_cast<double>(done) / (1024.0 * 1024.0);
        // done, not imageSize: imageSize includes holes that were never transferred.
        std::wprintf(L"forenram: wrote %s -- %llu of %llu bytes read, %llu byte image, in %.1fs (%.1f MiB/s)\n",
                     path, done, ping.TotalBytes, imageSize, seconds, mib / (seconds > 0 ? seconds : 1));
        // Busy seconds per stage: whichever is closest to wall is the bottleneck.
        std::wprintf(L"forenram: timing read_busy=%.1fs write_busy=%.1fs sha256_busy=%.1fs md5_busy=%.1fs "
                     L"wall=%.1fs read_mib_s=%.1f write_mib_s=%.1f\n",
                     readBusy, writeBusy, sha.busy, md5.busy, seconds,
                     mib / (readBusy > 0 ? readBusy : 1), mib / (writeBusy > 0 ? writeBusy : 1));
        if (sha.ok && md5.ok)
            std::wprintf(L"forenram: hash sha256=%s md5=%s bytes=%llu\n",
                         Hex(sha.digest, 32).c_str(), Hex(md5.digest, 16).c_str(), imageSize);
        else
            std::wprintf(L"forenram: in-stream hash unavailable (BCrypt failure) -- the caller must hash the file\n");

        if (failedChunks) {
            // STDERR and a distinct exit code, so the runner never reports fabricated zeros as a clean capture.
            std::fwprintf(stderr, L"forenram: DEGRADED -- %lu chunk(s), %llu bytes, were unreadable and "
                                  L"are ZERO-FILLED in the image. The image is incomplete.\n",
                          failedChunks, failedBytes);
            captureStatus = 3;
        }
    }

    if (unloader.result != 0 && captureStatus == 0)
        captureStatus = 4;
    return captureStatus;
}

}  // namespace

int wmain(int argc, wchar_t** argv)
{
    // Redirected stdout is block-buffered by default, so an abnormal exit silently discards progress
    // and error lines. That cost two whole debugging cycles; the C# runner captures this output too.
    setvbuf(stdout, nullptr, _IONBF, 0);
    setvbuf(stderr, nullptr, _IONBF, 0);

    // No WER dump, no error dialog. An unhandled throw (bad_alloc on a multi-GB allocation, say) would
    // otherwise write a crash dump under C:\ProgramData\...\WER on what may be the TARGET disk and log
    // Application event 1000 -- an undisclosed target write from a tool that claims it makes none.
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    // std::terminate/abort() must not raise a WER report on the target either.
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);

    try {
    if (argc == 2 && std::wstring(argv[1]) == L"load")   return Load();
    if (argc == 2 && std::wstring(argv[1]) == L"unload") return Unload();
    if (argc == 2 && std::wstring(argv[1]) == L"ping")   return Ping();
    if (argc == 2 && std::wstring(argv[1]) == L"ranges") return Ranges();
    if (argc == 4 && std::wstring(argv[1]) == L"read")
        return Read(std::wcstoull(argv[2], nullptr, 0), std::wcstoul(argv[3], nullptr, 0));
    if (argc == 3 && std::wstring(argv[1]) == L"dump")   return Dump(argv[2]);

    std::fwprintf(stderr, L"usage: %s load|unload|ping|ranges|read <base> <len>|dump <path.raw>\n", argc > 0 ? argv[0] : L"forenram.exe");
    return 2;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "forenram: unhandled exception: %s\n", e.what());
        return 5;
    } catch (...) {
        std::fprintf(stderr, "forenram: unhandled non-standard exception\n");
        return 5;
    }
}
