#include "PrivacyScreen.h"
#include <windows.h>
#include <wtsapi32.h>
#include <atomic>
#include <memory>
#include <mutex>
#include <thread>

#ifndef WDA_EXCLUDEFROMCAPTURE
#define WDA_EXCLUDEFROMCAPTURE 0x00000011
#endif

namespace tv::privacy {
namespace {
// Time a dropped viewer has to come back before the PC is locked.
constexpr ULONGLONG kReconnectGraceMs = 10000;
// Asking again while the lock screen is still opening would restart it.
constexpr ULONGLONG kLockRetryMs = 5000;
constexpr wchar_t kCoverClass[] = L"TailRemote.PrivacyCover";

void placeCover(HWND window) {
    SetWindowPos(window, HWND_TOPMOST, GetSystemMetrics(SM_XVIRTUALSCREEN), GetSystemMetrics(SM_YVIRTUALSCREEN),
                 GetSystemMetrics(SM_CXVIRTUALSCREEN), GetSystemMetrics(SM_CYVIRTUALSCREEN), SWP_NOACTIVATE);
}

LRESULT CALLBACK coverProc(HWND window, UINT message, WPARAM wp, LPARAM lp) {
    // The timer keeps the cover above windows that become topmost later.
    if (message == WM_TIMER || message == WM_DISPLAYCHANGE) {
        placeCover(window);
        return 0;
    }
    if (message == WM_CLOSE) return 0;
    return DefWindowProcW(window, message, wp, lp);
}

// One window over every monitor of one desktop. Windows belong to a single desktop, so UAC and sign-in need their own.
class Cover {
public:
    explicit Cover(const wchar_t* desktop) {
        ready_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!ready_) return;
        thread_ = std::thread([this, desktop] { run(desktop); });
        WaitForSingleObject(ready_, INFINITE);
    }
    ~Cover() {
        if (thread_.joinable()) {
            PostThreadMessageW(GetThreadId(thread_.native_handle()), WM_QUIT, 0, 0);
            thread_.join();
        }
        if (desktop_) CloseDesktop(desktop_); // Fails while the thread still uses it.
        if (ready_) CloseHandle(ready_);
    }
    Cover(const Cover&) = delete;
    Cover& operator=(const Cover&) = delete;
    bool shown() const { return shown_.load(std::memory_order_acquire); }

private:
    void run(const wchar_t* desktopName) {
        desktop_ = OpenDesktopW(desktopName, 0, FALSE, GENERIC_ALL);
        HWND window = desktop_ && SetThreadDesktop(desktop_) ? create() : nullptr;
        shown_.store(window != nullptr, std::memory_order_release);
        MSG message;
        PeekMessageW(&message, nullptr, 0, 0, PM_NOREMOVE); // Creates the queue that WM_QUIT is posted to.
        SetEvent(ready_);
        while (GetMessageW(&message, nullptr, 0, 0) > 0) DispatchMessageW(&message);
        shown_.store(false, std::memory_order_release);
        if (window) DestroyWindow(window);
    }

    static HWND create() {
        SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        WNDCLASSW cls{};
        cls.lpfnWndProc = coverProc;
        cls.hInstance = GetModuleHandleW(nullptr);
        cls.hbrBackground = static_cast<HBRUSH>(GetStockObject(BLACK_BRUSH));
        cls.lpszClassName = kCoverClass;
        RegisterClassW(&cls);
        // Layered and transparent: clicks from the viewer pass through to the windows below.
        HWND window = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_LAYERED | WS_EX_TRANSPARENT,
                                      kCoverClass, L"", WS_POPUP, 0, 0, 0, 0, nullptr, nullptr, cls.hInstance, nullptr);
        if (!window) return nullptr;
        // Never show a cover that viewers would see too.
        if (!SetLayeredWindowAttributes(window, 0, 255, LWA_ALPHA) ||
            !SetWindowDisplayAffinity(window, WDA_EXCLUDEFROMCAPTURE) ||
            !SetTimer(window, 1, 250, nullptr)) {
            DestroyWindow(window);
            return nullptr;
        }
        placeCover(window);
        ShowWindow(window, SW_SHOWNOACTIVATE);
        return window;
    }

    HANDLE ready_ = nullptr;
    HDESK desktop_ = nullptr;
    std::atomic_bool shown_ = false;
    std::thread thread_;
};

struct Covers {
    Cover desktop{L"Default"};
    Cover secureDesktop{L"Winlogon"};
};

std::mutex gMutex;
std::unique_ptr<Covers> gCovers;
std::optional<State> gLastTold = State::Off;
ULONGLONG gIdleSince = 0;
ULONGLONG gLockAskedAt = 0;

// The service keeps this event, so the next host it starts can cover the monitors right away.
void remember(bool on) {
    if (HANDLE event = OpenEventW(EVENT_MODIFY_STATE, FALSE, kEventName)) {
        if (on) SetEvent(event); else ResetEvent(event);
        CloseHandle(event);
    }
}

State stateLocked() {
    if (!gCovers) return State::Off;
    return gCovers->desktop.shown() && gCovers->secureDesktop.shown() ? State::On : State::PartlyVisible;
}

// The Remote Unlock service starts the host with UI access. Without it the lock screen is drawn above the cover.
bool hasUiAccess() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    DWORD uiAccess = 0, size = 0;
    const bool ok = GetTokenInformation(token, TokenUIAccess, &uiAccess, sizeof(uiAccess), &size) && uiAccess != 0;
    CloseHandle(token);
    return ok;
}

// Locked, at the sign-in screen, or no longer on the console. Unknown means no.
bool sessionSecured() {
    DWORD own = 0;
    const DWORD console = WTSGetActiveConsoleSessionId();
    if (console != 0xFFFFFFFF && ProcessIdToSessionId(GetCurrentProcessId(), &own) && own != console) return true;
    WTSINFOEXW* info = nullptr;
    DWORD size = 0;
    if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSSessionInfoEx,
                                     reinterpret_cast<LPWSTR*>(&info), &size) || !info) return false;
    const auto& session = info->Data.WTSInfoExLevel1;
    const bool secured = size >= sizeof(WTSINFOEXW) && info->Level == 1 &&
        (session.SessionFlags == WTS_SESSIONSTATE_LOCK || session.SessionState == WTSConnected ||
         session.SessionState == WTSDisconnected);
    WTSFreeMemory(info);
    return secured;
}
} // namespace

bool supported() {
    static const bool ok = [] {
        OSVERSIONINFOW version{sizeof(version)};
        const auto query = reinterpret_cast<LONG(WINAPI*)(OSVERSIONINFOW*)>(
            GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion"));
        return query && query(&version) == 0 && version.dwBuildNumber >= 19041;
    }();
    return ok;
}

State state() {
    std::lock_guard lock(gMutex);
    return stateLocked();
}

State set(bool on) {
    std::lock_guard lock(gMutex);
    if (on == (gCovers != nullptr)) return stateLocked();
    if (on) {
        if (!hasUiAccess()) return State::NeedsRemoteUnlock;
        gCovers = std::make_unique<Covers>();
        gIdleSince = gLockAskedAt = 0;
    } else {
        gCovers.reset();
    }
    remember(on);
    gLastTold.reset(); // Every viewer hears about it, even if it is undone before the next tick.
    return stateLocked();
}

void resume() {
    HANDLE event = OpenEventW(SYNCHRONIZE, FALSE, kEventName);
    if (!event) return;
    const bool on = WaitForSingleObject(event, 0) == WAIT_OBJECT_0;
    CloseHandle(event);
    if (on) set(true);
}

std::optional<State> tick(bool hasViewers) {
    std::lock_guard lock(gMutex);
    if (gCovers) {
        const ULONGLONG now = GetTickCount64();
        if (hasViewers) gIdleSince = gLockAskedAt = 0;
        else if (gIdleSince == 0) gIdleSince = now;
        else if (now - gIdleSince >= kReconnectGraceMs) {
            // The covers stay until the lock is confirmed, so the desktop is never shown.
            if (sessionSecured()) {
                gCovers.reset();
                remember(false);
            } else if (gLockAskedAt == 0 || now - gLockAskedAt >= kLockRetryMs) {
                gLockAskedAt = now;
                LockWorkStation();
            }
        }
    }
    const State current = stateLocked();
    if (current == gLastTold) return std::nullopt;
    gLastTold = current;
    return current;
}

void lockBeforeQuit() {
    std::lock_guard lock(gMutex);
    if (!gCovers) return;
    if (!sessionSecured()) LockWorkStation();
    for (int i = 0; i < 20 && !sessionSecured(); ++i) Sleep(100);
    gCovers.reset();
}
}
