#pragma once
#include <cstdint>
#include <optional>

// Blacks out the physical monitors while a viewer works. The cover windows are excluded from capture, so viewers
// still see the desktop, UAC prompts and the lock screen. Windows removes the covers if the host crashes, and the
// host that the service starts next puts them back.
namespace tv::privacy {
inline constexpr wchar_t kEventName[] = L"Global\\TailRemote.PrivacyScreen";
// Second byte of the 0x18 control frame.
enum class State : uint8_t { Off = 0, On = 1, NeedsRemoteUnlock = 2, PartlyVisible = 3 };

// Capture exclusion needs Windows 10 version 2004.
bool supported();
State state();
// Returns the state to report to the viewer that asked.
State set(bool on);
// Covers the monitors again if the previous host in this service left them covered.
void resume();
// Locks the PC and removes the covers once every viewer has been gone for a while.
// Returns the state when it changed since the last call.
std::optional<State> tick(bool hasViewers);
// Quitting removes the covers, so lock first.
void lockBeforeQuit();
}
