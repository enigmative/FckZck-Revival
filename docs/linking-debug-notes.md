# WhatsApp linking debug (iPhone 6 / iOS 12.5.8)

Handoff note for continuing this investigation in a new conversation.

## Setup
- **Primary (account owner):** iPhone 16, WhatsApp version `26.48.76`.
- **Companion target:** iPhone 6 (jailbroken, Chimera, iOS 12.5.8), WhatsApp `2.25.1.83` (last iOS 12 build).
- **Tweak fork:** `enigmative/FckZck-Revival` (this repo). Base was v1.32; diagnostic build v1.33 was built via GitHub Actions.
- **iPhone 6 plist:** `/var/mobile/Library/Preferences/com.ifilipis.fckzck.plist`  
  - Must set `version` = `26.48.76` (or `2.26.48.76`) after each reinstall/respring. Default in repo is older (`2.26.38.74`).
- **On-device logs:** `.../Documents/fckzck.log` inside the WhatsApp app container (UUID path changes after reinstall). Find with Filza search `fckzck.log` (pick newest modified). Also `fckzck-conn-classes.txt` / `fckzck-history-classes.txt`.

## What is confirmed working
- FckZck loads and hooks correctly (`FckZck 1.32/1.33` lines present).
- Version spoof is applied: log shows `spoofing version 2.26.48.76 ...` and bundle spoof to `26.48.76`.
- WA on iPhone 6 is the expected `2.25.1.83`.

## Current blocker (reproducible)
Companion linking fails on the iPhone 6 during registration/handshake:

- `companion-registration/CompanionRegistrationViewcontroller/startRegistrationHandler`
- `connection/new_server_static_key/error, Failed to save server static key`  
  (`_WCCConnectionDefaultDataStoreSaveServerStaticPublicKeyCompletion [Line 2070]`)
- No pairing/sync progress after that.

Reproduced multiple times, including after:
- bumping spoof version to match iPhone 16 (`26.48.76`)
- respring / reboot + re-jailbreak
- clean reinstall of WhatsApp 2.25.1.83 + reinstall FckZck + re-set plist version

Local PC log copies (evidence): `C:\Users\HP\Downloads\fckzck (1).log`, `fckzck (2).log`, `fckzck (3).log`.

## iPhone 16 side effect
- iPhone 16 shows **"Can't link new devices right now / try again later"** after failed attempts.
- This is treated as primary-account/server cooldown/rate-limit. Do **not** retry linking while cooldown is active (it resets/extends it). Confirm cooldown is cleared by linking `web.whatsapp.com` (or another device) once from iPhone 16.

## Diagnostic build 1.33 (latest log: `fckzck (3).log`)
Changes in `Tweak.xm` (diagnostic only):
- Keychain hooks: Add/Update/CopyMatching + **Delete**; logs `status/class/service/group/account/accessible/sync` (values masked). Logs first 200 Add/Update successes/fails.
- WCC symbol probe at startup (`FZProbeWCCSymbols`) for `SaveServerStaticPublicKey*` and in-app images.

Observed in `fckzck (3).log`:
- `FckZck 1.33: keychain failure logging installed (+Delete, +class/accessible)`
- `FckZck 1.33: WCC symbol probe done (found=0)`
- Only image logged by probe: `/System/Library/PrivateFrameworks/PersistentConnection.framework/PersistentConnection`
- **No `FckZck: Keychain ...` line anywhere around the failure** (and none in the log).  
  => The "save server static key" failure is not being observed as a failing SecItem call via current hooks; likely in a WCC/C path not covered, or using a different mechanism.

`fckzck-conn-classes.txt` shows `WCCConnectionDefault`, `WCCAuthKeyStore`, `WCCCompanionRegContext` etc. as MCFObject (no ObjC selectors dumped). The failing symbol is a C function.

## Build / release notes
- GitHub Actions workflow was moved to Linux for reliability (`ubuntu-22.04`) with Theos + iOS toolchain (`iOSToolchain-x86_64.tar.xz`) because macOS Intel lost Homebrew bottles and macOS ARM runners hit capacity (`job was not acquired`). See `.github/workflows/build.yml`.
- After installing a new `.deb`: respring/re-jailbreak, re-set plist `version=26.48.76`, open WA once, verify log shows expected build + spoof, then test link once (only after cooldown clears).

## Next steps (planned)
1. **Extend WCC symbol probe** in `Tweak.xm`:
   - Log all in-app bundle images (`appDir` match) to identify where WCC/WAMSYS lives.
   - Look up symbols with both `MSFindSymbol` and `dlsym(RTLD_DEFAULT)`.
   - Try name variants (`_` / `__` prefixes) for `WCCConnectionDefaultDataStoreSaveServerStaticPublicKey` and `...Completion`.
2. **If symbol found:** hook the save/completion C function with the correct signature to log return/error/status (do not guess signature blindly).
3. **If no symbol / still no keychain line:** add targeted logging around companion registration/connection path (and consider logging SecItem success for keys whose service/group/account contains static/server/noise/wcc) to locate where the failure is produced.
4. Rebuild `.deb` via Actions, install, wait for cooldown clear, test one link attempt, collect new `fckzck.log`.

## Prompt to resume in a new OpenCode session
> Read `docs/linking-debug-notes.md`. Continue debugging why WhatsApp 2.25.1.83 (iOS 12.5.8, companion) fails to link with `Failed to save server static key` (`_WCCConnectionDefaultDataStoreSaveServerStaticPublicKeyCompletion`) when using this FckZck fork (spoof 26.48.76). Start by extending the WCC symbol probe in `Tweak.xm` (log in-app images + dlsym/RTLD_DEFAULT + name variants) and prepare the patch.
