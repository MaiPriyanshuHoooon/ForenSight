// ForenRam user-mode loader. Phase 1: install, start, stop and delete the kernel service.
// Drives the SCM API directly rather than shelling out to sc.exe -- ForenSight forbids building
// process command lines by string concatenation (CLAUDE.md), and the shipped tool has to do this
// from inside its own binary anyway.

#include <windows.h>
#include <winioctl.h>
#include <cstdio>
#include <string>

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

// Resolves the .sys sitting next to this exe; CreateService rejects a relative path.
bool DriverPath(std::wstring& out)
{
    wchar_t exe[MAX_PATH]{};
    const DWORD n = GetModuleFileNameW(nullptr, exe, MAX_PATH);
    if (n == 0 || n == MAX_PATH) { Fail("GetModuleFileName"); return false; }

    std::wstring path(exe, n);
    const size_t slash = path.find_last_of(L'\\');
    if (slash == std::wstring::npos) return false;

    out = path.substr(0, slash + 1) + L"forenram.sys";
    if (GetFileAttributesW(out.c_str()) == INVALID_FILE_ATTRIBUTES) {
        std::fwprintf(stderr, L"forenram: driver not found at %s\n", out.c_str());
        return false;
    }
    return true;
}

int Load()
{
    std::wstring sys;
    if (!DriverPath(sys)) return 1;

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

int Ping()
{
    FileHandle dev(CreateFileW(FORENRAM_USER_PATH, GENERIC_READ, 0, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!dev) { Fail("CreateFile(\\\\.\\forenram)"); return 1; }

    FORENRAM_PING ping{};
    DWORD returned = 0;
    if (!DeviceIoControl(dev.h, IOCTL_FORENRAM_PING, nullptr, 0,
                         &ping, sizeof(ping), &returned, nullptr)) {
        Fail("DeviceIoControl(PING)");
        return 1;
    }
    if (returned != sizeof(ping)) {
        std::fprintf(stderr, "forenram: PING returned %lu bytes, expected %zu\n", returned, sizeof(ping));
        return 1;
    }
    // A driver from a different build would misinterpret every later struct, so refuse rather than guess.
    if (ping.Version != FORENRAM_PROTOCOL_VERSION) {
        std::fprintf(stderr, "forenram: driver protocol v%lu, loader expects v%u\n",
                     ping.Version, FORENRAM_PROTOCOL_VERSION);
        return 1;
    }

    std::printf("forenram: ping ok, protocol v%lu\n", ping.Version);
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

    std::wprintf(L"forenram: unloaded and deregistered\n");
    return 0;
}

}  // namespace

int wmain(int argc, wchar_t** argv)
{
    if (argc == 2 && std::wstring(argv[1]) == L"load")   return Load();
    if (argc == 2 && std::wstring(argv[1]) == L"unload") return Unload();
    if (argc == 2 && std::wstring(argv[1]) == L"ping")   return Ping();

    std::fwprintf(stderr, L"usage: %s load|unload|ping\n", argc > 0 ? argv[0] : L"forenram.exe");
    return 2;
}
