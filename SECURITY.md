# Security Policy

## Security Model

TailRemote is designed around peer-to-peer, end-to-end encrypted remote access:

- **Tailscale mode (default)**: All signaling and media run directly over your private Tailscale WireGuard tailnet via Tailscale Serve HTTPS (`7443`) and WebRTC DTLS/SRTP, with no third-party relay servers and no TailRemote account.
- **Direct Mode (LAN / VPN)**: Serves the web UI, authentication, and signaling over plain HTTP (no built-in TLS) using a host-generated access token, per-IP rate limiting, and `HttpOnly`/`SameSite` session cookies, with WebRTC DTLS/SRTP for media and data. Because HTTP authentication and WebRTC signaling are unencrypted, an active or passive attacker on an untrusted LAN can intercept the access token or session cookie, or perform a man-in-the-middle attack on signaling SDP (including DTLS fingerprints). Use Direct Mode only on a trusted private LAN or inside an encrypted VPN/mesh tunnel, and never expose the Direct Mode port to the public internet or untrusted networks.
- **Connection password (optional)**: When one is set on the host, every viewer has to enter it before the host returns its status, its page data, a video offer, files, or the clipboard. This applies in both modes. In Direct Mode it comes after the access token, so a device without the token cannot try passwords.
  - The host stores only a salted PBKDF2-HMAC-SHA256 record (600,000 rounds) in `access.key`, a private file next to `settings.json`. If that file is damaged, viewers stay locked out until the password is set again on the host.
  - Five wrong tries from one address within a minute are refused until the minute is over. A correct password gives the browser an `HttpOnly` session cookie, which ends when the browser closes, the host restarts, the password changes, or the viewer has been disconnected for 10 minutes. Changing the password disconnects every viewer.
  - Four routes stay open without it, because hosts call them on each other: device discovery (`/api/device`), ending your own sessions (`/api/control-state`), the wake relay (`/api/wake`), and sign-in itself (`/api/auth`). Tailscale or the Direct Mode token still protects them.
  - The password can be set or removed only on the host itself, so that is also how to recover from a forgotten one.
  - Direct Mode sends it over plain HTTP like the access token, so it does not make an untrusted LAN safe.
- **Privileged input (Remote Unlock)**: On macOS, uses a minimal local-only `SMAppService` LaunchDaemon that accepts input only from the authenticated local host process for the active console user. On Windows, runs via a `LocalSystem` Windows Service that launches the host in the active console session for Session 0, lock-screen capture, and SAS (`Ctrl+Alt+Del`) access, and requires a protected admin-only installation directory (such as the standard installer). The service also gives that host process UI access (`uiAccess`), which **Black out host screen** needs to cover the lock screen.
- **Black out host screen**: Hides the picture on the host's monitors from people near it; it does not block the host's keyboard or mouse. If the last viewer drops while it is on, the host stays black for 10 seconds, locks, and shows its screen again only once the lock is confirmed. Quitting the app locks first. A crashed or killed host shows its screen again without locking; on Windows the service restarts it and it covers the monitors again after about a second.

## Explicitly Out of Scope

The following are intentional design boundaries and are not treated as security vulnerabilities:

- **Tailnet peer trust**: In Tailscale mode, access control is delegated to Tailscale ACLs and node sharing. TailRemote is designed for unattended access and intentionally does not add per-session approval prompts or secondary account matching on top of Tailscale. If tailnet access alone is not enough for a host, set a connection password on it.
- **Direct Mode transport and short codes**: Direct Mode is for trusted LAN/VPN networks only (plain HTTP signaling with a 6-character code and per-source exponential backoff).
- **Authorized viewer actions**: Once a viewer is authorized to control the remote desktop, normal desktop actions (such as file uploads, clipboard sync, or triggering an official signed host update) are expected behavior, not privilege escalation.
- **Personal file transfers**: Files transferred between your own devices intentionally omit forced Mark-of-the-Web or quarantine attributes.
- **Update checks, locale packs, and unsigned test builds**: Periodic update checks contact `https://updates.tailremote.com/latest.json` and non-English web UI locale packs are fetched on demand from `https://dl.tailremote.com` and cached locally (no analytics or user tracking). Self-built or unsigned development builds intentionally skip release signature pinning.
- **Unverified static/automated scans**: Reports must include a concrete, reproducible proof of concept against a running current release rather than unverified static-analysis or automated checklist output.

## Release Integrity & Privacy

- Official published releases on `github.com/LewisOrton/tailremote/releases` are built directly from public source on GitHub-hosted Actions runners and ship with SHA-256 checksums (`SHA256SUMS.txt`), GitHub build provenance attestations, and OS code signatures (Apple Developer ID signing and notarization on macOS; Authenticode EV on Windows when signing is configured; unsigned CI or fork builds are for testing only).
- TailRemote collects zero telemetry, analytics, or user data (aside from standard HTTPS requests to `https://updates.tailremote.com/latest.json` for update checks and `https://dl.tailremote.com` for cached non-English web UI locale packs). All video, audio, and input stays peer-to-peer on your own network.

## Supported Versions

Security fixes are released for the latest version of TailRemote.

| Version | Supported |
| :--- | :--- |
| Latest release | Yes |
| Older releases | No (please update to the latest release) |

## Crash Dump & Diagnostic Privacy

- **Do not attach `.dmp` process/memory dumps or public cloud-drive dump links to public GitHub issues**, as memory dumps may contain private paths, clipboard contents, or session data.
- For public bug reports, share only redacted `tailremote status` output, `Copy for AI` diagnostics, or plain-text stack traces.
- If a raw crash dump is requested for investigation, send it privately to **`hello@lewiso.com`** (prefer minimal thread/stack minidumps over full memory dumps). Dumps are deleted immediately after investigation.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, use **[GitHub Private Vulnerability Reporting (Security Advisories)](https://github.com/LewisOrton/tailremote/security/advisories/new)** to send a private report directly to Lewis Orton.

Please include:
- A clear description of the vulnerability and potential impact
- Steps to reproduce or a minimal proof of concept
- Affected platform (macOS, Windows, Linux / Omarchy, or Web viewer) and TailRemote version

I aim to acknowledge reports within 48 hours and coordinate a fix before public disclosure.

## Security Acknowledgments

Thanks to the following community members for responsibly reporting security improvements:

- **v2.3.0**: @ATTILA-KRB, @BenjaminJornet, @gavinmcfall, @imateusdev, @Laertees, @Liam-G, @sancri430-dev, @stilwellj1983, @sudoBrandino
