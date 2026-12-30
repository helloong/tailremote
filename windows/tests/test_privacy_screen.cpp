#include "PrivacyScreen.h"
#include <cstdio>

// The covers and the lock need the Remote Unlock service, so only the refusal can be checked here.
int main() {
    using namespace tv::privacy;
    int failures = 0;
    auto check = [&](bool ok, const char* what) {
        if (!ok) { std::fprintf(stderr, "FAIL: %s\n", what); ++failures; }
    };
    check(set(true) == State::NeedsRemoteUnlock, "a process without UI access is refused");
    check(state() == State::Off, "a refusal leaves the screen on");
    check(!tick(false), "nothing changed, so nothing is reported");
    lockBeforeQuit(); // Must not lock this PC.
    check(set(false) == State::Off, "turning off while off");
    return failures;
}
