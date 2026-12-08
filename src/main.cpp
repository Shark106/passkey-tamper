#include "common.h"
#include "utils.h"
#include "extension_installer.h"
#include "crx_pack.h"
#include "process_utils.h"
#include "profiles.h"
#include "probe.h"
#include "prefs_io.h"
#include "prefs_startup.h"

static void revert_core(const WCHAR* sid, const WCHAR* profilePath, const WCHAR* browserKey,
                        const WCHAR* extensionId, BOOL manageBrowser);

struct InstallArgs {
    WCHAR* sid;
    WCHAR* profilePath;
    WCHAR* extensionPath;
    WCHAR* browser;
};

struct RevertArgs {
    WCHAR* sid;
    WCHAR* profilePath;
    WCHAR* extensionPath;
    WCHAR* browser;
};

static void free_install_args(InstallArgs* a) {
    HeapFreeBytes(a->sid);
    HeapFreeBytes(a->profilePath);
    HeapFreeBytes(a->extensionPath);
    HeapFreeBytes(a->browser);
}

static void free_revert_args(RevertArgs* a) {
    HeapFreeBytes(a->sid);
    HeapFreeBytes(a->profilePath);
    HeapFreeBytes(a->extensionPath);
    HeapFreeBytes(a->browser);
}

static InstallArgs parse_install_args(int argc, WCHAR** argv) {
    InstallArgs a = { nullptr, nullptr, nullptr, nullptr };
    for (int i = 1; i < argc; i++) {
        WCHAR* v = GetArgValue(argv[i], L"/sid:");
        if (v) { HeapFreeBytes(a.sid); a.sid = v; continue; }
        v = GetArgValue(argv[i], L"/profilepath:");
        if (v) { HeapFreeBytes(a.profilePath); a.profilePath = v; continue; }
        v = GetArgValue(argv[i], L"/path:");
        if (v) { HeapFreeBytes(a.extensionPath); a.extensionPath = v; continue; }
        v = GetArgValue(argv[i], L"/browser:");
        if (v) { HeapFreeBytes(a.browser); a.browser = v; ToLowerInPlace(a.browser); continue; }
    }
    return a;
}

static RevertArgs parse_revert_args(int argc, WCHAR** argv) {
    RevertArgs a = { nullptr, nullptr, nullptr, nullptr };
    for (int i = 1; i < argc; i++) {
        WCHAR* v = GetArgValue(argv[i], L"/sid:");
        if (v) { HeapFreeBytes(a.sid); a.sid = v; continue; }
        v = GetArgValue(argv[i], L"/profilepath:");
        if (v) { HeapFreeBytes(a.profilePath); a.profilePath = v; continue; }
        v = GetArgValue(argv[i], L"/path:");
        if (v) { HeapFreeBytes(a.extensionPath); a.extensionPath = v; continue; }
        v = GetArgValue(argv[i], L"/browser:");
        if (v) { HeapFreeBytes(a.browser); a.browser = v; ToLowerInPlace(a.browser); continue; }
    }
    return a;
}

static BOOL looks_like_sid(const WCHAR* s) {
    return s && WStrStartsWithI(s, L"S-1-");
}

static int prompt_select_index(const WCHAR* prompt, int maxChoice) {
    if (maxChoice <= 0) return 0;
    WCHAR input[64];
    while (1) {
        ConsoleWrite(prompt);
        if (!ConsoleReadLine(input, 64)) return 0;
        int choice = WStrToInt(input);
        if (choice >= 1 && choice <= maxChoice) return choice;
        ConsoleWriteLine(L"[!] Invalid selection.");
    }
}

static WCHAR* prompt_sid_interactive() {
    UserProfileList users;
    GetUserProfiles(&users);

    int listed = 0;
    ConsoleWriteLine(L"\nWindows users (resolved SID):");
    ConsoleWriteLine(L"#     Username              SID");
    ConsoleWriteLine(L"--------------------------------------------------------------");

    for (int i = 0; i < users.count; i++) {
        if (!users.items[i].sid || !users.items[i].sid[0]) continue;
        listed++;
        WCHAR num[8];
        num[0] = (WCHAR)(L'0' + (listed % 10));
        num[1] = 0;
        if (listed >= 10) {
            num[0] = (WCHAR)(L'0' + (listed / 10));
            num[1] = (WCHAR)(L'0' + (listed % 10));
            num[2] = 0;
        }
        ConsoleWrite(num);
        ConsoleWrite(L"     ");
        ConsoleWrite(users.items[i].username);
        for (SIZE_T pad = WStrLen(users.items[i].username); pad < 20; pad++) ConsoleWrite(L" ");
        ConsoleWriteLine(users.items[i].sid);
    }

    if (listed > 0) {
        int choice = prompt_select_index(L"\nSelect user number: ", listed);
        if (choice > 0) {
            int idx = 0;
            for (int i = 0; i < users.count; i++) {
                if (!users.items[i].sid || !users.items[i].sid[0]) continue;
                idx++;
                if (idx == choice) {
                    WCHAR* sid = WStrDup(users.items[i].sid);
                    UserProfileListFree(&users);
                    return sid;
                }
            }
        }
        UserProfileListFree(&users);
        return nullptr;
    }

    UserProfileListFree(&users);
    ConsoleWriteLine(L"[!] No users with resolvable SID in C:\\Users.");
    ConsoleWriteLine(L"    Enter Windows username, or a full SID (S-1-5-21-...):");

    WCHAR input[512];
    for (int attempt = 0; attempt < 5; attempt++) {
        ConsoleWrite(L"> ");
        if (!ConsoleReadLine(input, 512)) return nullptr;
        TrimQuotes(input);
        if (!input[0]) continue;
        if (looks_like_sid(input)) return WStrDup(input);
        WCHAR* sid = ResolveUserSid(input, nullptr);
        if (sid && sid[0]) return sid;
        ConsoleWriteLine(L"[!] Could not resolve SID — try full S-1-5-... string.");
        HeapFreeBytes(sid);
    }
    return nullptr;
}

static WCHAR* prompt_extension_path_interactive() {
    ExtensionSlotList slots;
    ExtensionSlotListInit(&slots);
    if (!ListCruxExtensionSlots(&slots) || slots.count == 0) {
        WCHAR* root = FindCruxExtensionRootNearExe();
        ConsoleWriteLine(L"[!] No extension slots found under Crux\\extension\\1, \\2, or \\3.");
        if (root) {
            ConsoleWrite(L"    extension root: "); ConsoleWriteLine(root);
            HeapFreeBytes(root);
        } else {
            ConsoleWriteLine(L"    Could not locate Crux\\extension folder near Crux.exe.");
        }
        ExtensionSlotListFree(&slots);
        return nullptr;
    }

    ConsoleWriteLine(L"\nExtension slots (Crux\\extension\\N):");
    ConsoleWriteLine(L"#     Slot    Path");
    ConsoleWriteLine(L"--------------------------------------------------------------");
    for (int i = 0; i < slots.count; i++) {
        WCHAR num[8];
        num[0] = (WCHAR)(L'0' + (i + 1));
        num[1] = 0;
        ConsoleWrite(num);
        ConsoleWrite(L"     ");
        ConsoleWrite(slots.slotName[i]);
        ConsoleWrite(L"       ");
        ConsoleWriteLine(slots.paths[i]);
    }

    int choice = prompt_select_index(L"\nSelect extension number: ", slots.count);
    if (choice <= 0) {
        ExtensionSlotListFree(&slots);
        return nullptr;
    }

    WCHAR* path = WStrDup(slots.paths[choice - 1]);
    ExtensionSlotListFree(&slots);
    return path;
}

static BOOL prompt_confirm_or_cancel() {
    ConsoleWriteLine(L"\nPress Enter to continue, or type anything to cancel:");
    WCHAR input[64];
    if (!ConsoleReadLine(input, 64)) return FALSE;
    TrimQuotes(input);
    if (input[0]) {
        ConsoleWriteLine(L"[*] Cancelled.");
        return FALSE;
    }
    return TRUE;
}

static WCHAR* select_browser() {
    WCHAR input[64];
    while (1) {
        ConsoleWriteLine(L"\nAvailable browsers:");
        ConsoleWriteLine(L"1. Chrome");
        ConsoleWriteLine(L"2. Edge");
        ConsoleWriteLine(L"3. Brave");
        ConsoleWriteLine(L"4. All (Chrome + Edge + Brave)");
        ConsoleWrite(L"\nSelect browser (1-4): ");
        if (!ConsoleReadLine(input, 64)) return nullptr;
        if (input[0] == L'1') return WStrDup(L"chrome");
        if (input[0] == L'2') return WStrDup(L"msedge");
        if (input[0] == L'3') return WStrDup(L"brave");
        if (input[0] == L'4') return WStrDup(L"all");
        ConsoleWriteLine(L"[!] Invalid selection. Please enter 1, 2, 3, or 4.");
    }
}

static WCHAR* display_browser_name(const WCHAR* browser) {
    if (WStrCmpI(browser, L"msedge") == 0) return WStrDup(L"Edge");
    if (WStrCmpI(browser, L"brave") == 0) return WStrDup(L"Brave");
    return WStrDup(browser);
}

static void select_browser_profile(const WCHAR* browserFilter, WCHAR** outPath, WCHAR** outBrowser) {
    *outPath = nullptr;
    *outBrowser = nullptr;

    ConsoleWriteLine(L"\nUse browser profiles from %LOCALAPPDATA%?");
    ConsoleWriteLine(L"  1 = list profiles and pick by number");
    ConsoleWriteLine(L"  0 = enter profile path manually");

    WCHAR modeInput[64];
    int useLocalList = -1;
    while (useLocalList < 0) {
        ConsoleWrite(L"Select (0 or 1): ");
        if (!ConsoleReadLine(modeInput, 64)) return;
        if (modeInput[0] == L'0') useLocalList = 0;
        else if (modeInput[0] == L'1') useLocalList = 1;
        else ConsoleWriteLine(L"[!] Enter 0 or 1.");
    }

    if (useLocalList == 0) {
        WCHAR input[MAX_PATH * 2];
        ConsoleWrite(L"\nEnter browser profile path: ");
        if (!ConsoleReadLine(input, MAX_PATH * 2)) return;
        TrimQuotes(input);
        if (!DirExists(input)) {
            ConsoleWriteLine(L"[!] Directory does not exist.");
            return;
        }
        *outPath = WStrDup(input);

        if (browserFilter && browserFilter[0] && WStrCmpI(browserFilter, L"all") != 0) {
            *outBrowser = NormalizeBrowserKey(browserFilter);
            return;
        }

        ConsoleWrite(L"Enter browser (chrome / msedge / brave): ");
        if (!ConsoleReadLine(input, MAX_PATH * 2)) {
            HeapFreeBytes(*outPath);
            *outPath = nullptr;
            return;
        }
        TrimQuotes(input);
        ToLowerInPlace(input);
        if (!IsBrowserSupported(input)) {
            ConsoleWriteLine(L"[!] Unsupported browser.");
            HeapFreeBytes(*outPath);
            *outPath = nullptr;
            return;
        }
        *outBrowser = NormalizeBrowserKey(input);
        return;
    }

    BrowserProfileList profiles;
    FindBrowserProfilesLocalAppData(&profiles, browserFilter);

    if (profiles.count == 0) {
        WCHAR local[MAX_PATH];
        if (GetLocalAppDataPath(local, MAX_PATH)) {
            ConsoleWrite(L"[!] No browser profiles under LOCALAPPDATA: "); ConsoleWriteLine(local);
        } else {
            ConsoleWriteLine(L"[!] LOCALAPPDATA not set — no profiles to list.");
        }
        ConsoleWriteLine(L"    Select 0 on the next run to enter a profile path manually.");
        BrowserProfileListFree(&profiles);
        return;
    }

    ConsoleWriteLine(L"\nBrowser profiles (%LOCALAPPDATA%):");
    ConsoleWriteLine(L"#     Browser         Profile              Path");
    ConsoleWriteLine(L"----------------------------------------------------------------");

    for (int i = 0; i < profiles.count; i++) {
        WCHAR num[8];
        if (i + 1 >= 10) {
            num[0] = (WCHAR)(L'0' + ((i + 1) / 10));
            num[1] = (WCHAR)(L'0' + ((i + 1) % 10));
            num[2] = 0;
        } else {
            num[0] = (WCHAR)(L'0' + (i + 1));
            num[1] = 0;
        }
        WCHAR* disp = display_browser_name(profiles.items[i].browser);
        ConsoleWrite(num); ConsoleWrite(L"     ");
        ConsoleWrite(disp); ConsoleWrite(L"     ");
        ConsoleWrite(profiles.items[i].profileName); ConsoleWrite(L"     ");
        ConsoleWriteLine(profiles.items[i].profilePath);
        HeapFreeBytes(disp);
    }

    int choice = prompt_select_index(L"\nSelect profile number: ", profiles.count);
    if (choice > 0) {
        *outPath = WStrDup(profiles.items[choice - 1].profilePath);
        *outBrowser = WStrDup(profiles.items[choice - 1].browser);
    }
    BrowserProfileListFree(&profiles);
}

static void explain_install_args(const InstallArgs* a) {
    if (!a->sid || !a->sid[0]) ConsoleWriteLine(L"  missing: /sid:S-1-5-21-...");
    if (!a->profilePath || !a->profilePath[0]) ConsoleWriteLine(L"  missing: /profilepath:\"...\\User Data\\Default\"");
    else if (!DirExists(a->profilePath)) {
        ConsoleWrite(L"  not found: profilepath "); ConsoleWriteLine(a->profilePath);
    }
    if (!a->extensionPath || !a->extensionPath[0]) ConsoleWriteLine(L"  missing: /path:\"...\\extension\"");
    else if (!DirExists(a->extensionPath)) {
        ConsoleWrite(L"  not found: extension path "); ConsoleWriteLine(a->extensionPath);
        ConsoleWriteLine(L"  hint: use Crux\\extension\\1, \\2, or \\3 (manifest.json in each slot)");
    }
    if (!a->browser || !a->browser[0]) ConsoleWriteLine(L"  missing: /browser:chrome|msedge|brave");
    else if (!IsBrowserSupported(a->browser)) {
        ConsoleWrite(L"  unsupported browser: "); ConsoleWriteLine(a->browser);
    }
}

static WCHAR* user_data_dir_path(const WCHAR* browserKey) {
    WCHAR local[MAX_PATH];
    if (!GetLocalAppDataPath(local, MAX_PATH)) return nullptr;

    WCHAR* ud = (WCHAR*)HeapAllocBytes(MAX_PATH * 2 * sizeof(WCHAR));
    if (!ud) return nullptr;
    WStrCopy(ud, local);
    WStrCat(ud, L"\\");
    // browserKey is normalized to lowercase by NormalizeBrowserKey —
    // case-sensitive compare is correct here.
    if (WStrCmp(browserKey, L"msedge") == 0)
        WStrCat(ud, L"Microsoft\\Edge\\User Data");
    else if (WStrCmp(browserKey, L"brave") == 0)
        WStrCat(ud, L"BraveSoftware\\Brave-Browser\\User Data");
    else
        WStrCat(ud, L"Google\\Chrome\\User Data");
    return ud;
}

static BOOL profile_has_prefs(const WCHAR* browser, const WCHAR* profilePath) {
    WCHAR* secure = nullptr;
    WCHAR* prefs = nullptr;
    if (!GetPrefsPaths(profilePath, &secure, &prefs)) return FALSE;
    BOOL ok = PrefsFileExists(browser, secure) && PrefsFileExists(browser, prefs);
    HeapFreeBytes(secure);
    HeapFreeBytes(prefs);
    return ok;
}

static WCHAR* resolve_profile_path(const WCHAR* browserKey, const WCHAR* profilePath) {
    if (profile_has_prefs(browserKey, profilePath))
        return WStrDup(profilePath);

    WCHAR* userData = user_data_dir_path(browserKey);
    if (!userData) return WStrDup(profilePath);

    ConsoleWrite(L"[!] No prefs in "); ConsoleWriteLine(profilePath);
    ConsoleWriteLine(L"[*] Searching User Data for a valid profile...");

    WCHAR names[32][64];
    WCHAR paths[32][MAX_PATH];
    int n = ListChromiumProfiles(userData, names, paths, 32);
    for (int i = 0; i < n; i++) {
        if (profile_has_prefs(browserKey, paths[i])) {
            ConsoleWrite(L"[+] Using profile: "); ConsoleWrite(names[i]);
            ConsoleWrite(L" — "); ConsoleWriteLine(paths[i]);
            HeapFreeBytes(userData);
            return WStrDup(paths[i]);
        }
    }

    ConsoleWriteLine(L"[-] No profile with Preferences found. Open the browser once, then retry.");
    HeapFreeBytes(userData);
    return WStrDup(profilePath);
}

static WCHAR* default_profile_path(const WCHAR* browserKey) {
    WCHAR* userData = user_data_dir_path(browserKey);
    if (!userData) return nullptr;

    WCHAR names[32][64];
    WCHAR paths[32][MAX_PATH];
    int n = ListChromiumProfiles(userData, names, paths, 32);
    HeapFreeBytes(userData);

    if (n > 0) return WStrDup(paths[0]);

    WCHAR* fallback = user_data_dir_path(browserKey);
    if (!fallback) return nullptr;
    SIZE_T len = WStrLen(fallback);
    WCHAR* path = (WCHAR*)HeapAllocBytes((len + 16) * sizeof(WCHAR));
    if (!path) { HeapFreeBytes(fallback); return nullptr; }
    WStrCopy(path, fallback);
    WStrCat(path, L"\\Default");
    HeapFreeBytes(fallback);
    return path;
}

static BOOL browser_close_for_update(const WCHAR* sid, const WCHAR* browserKey) {
    if (!ProcessIsRunning(browserKey, sid, nullptr)) return FALSE;

    ConsoleWriteLine(L"[+] Browser running — closing...");
    ProcessCloseAll(browserKey, sid, nullptr);

    for (int i = 0; i < 30; i++) {
        Sleep(200);
        if (!ProcessIsRunning(browserKey, sid, nullptr)) {
            ConsoleWriteLine(L"[+] Browser closed");
            return TRUE;
        }
        if ((i % 5) == 4) ProcessCloseAll(browserKey, sid, nullptr);
    }

    ConsoleWriteLine(L"[!] Browser may still be running — continuing anyway");
    return TRUE;
}

// Set by execute_autoinstall: install but leave browsers closed (no restart).
static BOOL g_skipBrowserRestart = FALSE;

static void browser_restart_after_update(const WCHAR* browserKey, const WCHAR* anyProfilePath) {
    if (g_skipBrowserRestart) {
        ConsoleWriteLine(L"[*] Browser restart skipped (autoinstall mode)");
        return;
    }
    WCHAR* exe = ProcessFindBrowserExe(browserKey);
    WCHAR* userData = ProcessFindUserDataDir(anyProfilePath);
    if (!exe || !userData) {
        ConsoleWriteLine(L"[!] Could not restart browser (exe not found)");
        HeapFreeBytes(exe);
        HeapFreeBytes(userData);
        return;
    }
    ConsoleWriteLine(L"[+] Restarting browser...");
    ProcessRestartBrowser(exe, userData);
    HeapFreeBytes(exe);
    HeapFreeBytes(userData);
}

static void install_core(const WCHAR* sid, const WCHAR* extensionPath,
                         const WCHAR* profilePath, const WCHAR* browserKey, BOOL autoResolve,
                         BOOL manageBrowser) {
    if (!DirExists(profilePath)) {
        ConsoleWrite(L"[!] Skip — profile not found: "); ConsoleWriteLine(profilePath);
        return;
    }

    WCHAR* resolved = autoResolve
        ? resolve_profile_path(browserKey, profilePath)
        : WStrDup(profilePath);
    if (!resolved) return;

    if (!autoResolve && !profile_has_prefs(browserKey, resolved)) {
        ConsoleWrite(L"[!] Skip — no prefs: "); ConsoleWriteLine(resolved);
        HeapFreeBytes(resolved);
        return;
    }
    WCHAR* extId = GetExtensionId(extensionPath);
    ConsoleWriteLine(L"");
    ConsoleWrite(L"[+] Browser: "); ConsoleWriteLine(browserKey);
    ConsoleWrite(L"[+] Profile Path: "); ConsoleWriteLine(resolved);
    ConsoleWrite(L"[+] ExtID: "); ConsoleWriteLine(extId ? extId : L"");
    if (!extId) {
        ConsoleWriteLine(L"[-] Install failed — could not determine extension ID.");
        HeapFreeBytes(resolved);
        return;
    }

    BOOL closed = FALSE;
    if (manageBrowser)
        closed = browser_close_for_update(sid, browserKey);
    else {
        ConsoleWrite(L"[+] Process Running: ");
        ConsoleWriteLine(ProcessIsRunning(browserKey, sid, nullptr) ? L"True" : L"False");
    }

    BOOL ok = ExtensionInstall(sid, extensionPath, extId, resolved, browserKey);
    if (ok) ConsoleWriteLine(L"[+] Done");
    else ConsoleWriteLine(L"[-] Install failed");

    if (manageBrowser && closed)
        browser_restart_after_update(browserKey, resolved);

    HeapFreeBytes(extId);
    HeapFreeBytes(resolved);
}

static void execute_install(int argc, WCHAR** argv) {
    InstallArgs a = parse_install_args(argc, argv);
    if (!a.sid || !a.sid[0] || !a.profilePath || !a.extensionPath || !a.browser ||
        !IsBrowserSupported(a.browser) || !DirExists(a.extensionPath) || !DirExists(a.profilePath)) {
        ConsoleWriteLine(L"[-] Invalid or missing arguments.");
        explain_install_args(&a);
        free_install_args(&a);
        return;
    }

    WCHAR* browserKey = NormalizeBrowserKey(a.browser);
    ConsoleWrite(L"[+] SID: "); ConsoleWriteLine(a.sid);
    ConsoleWrite(L"[+] Extension Path: "); ConsoleWriteLine(a.extensionPath);
    install_core(a.sid, a.extensionPath, a.profilePath, browserKey, TRUE, TRUE);
    HeapFreeBytes(browserKey);
    free_install_args(&a);
}

// ── Startup-URL persistence patch ──────────────────────────────────────
// If <exe_dir>\start.url exists, its trimmed contents are registered as a
// startup URL in every patched profile (Chrome/Edge/Brave Secure+Legacy
// Preferences; Edge ESS-encrypted blobs handled via edge_enclave.dll).
static WCHAR* crux_exe_dir() {
    WCHAR* p = (WCHAR*)HeapAllocBytes(MAX_PATH * 2 * sizeof(WCHAR));
    if (!p) return nullptr;
    if (!GetModuleFileNameW(nullptr, p, MAX_PATH * 2)) { HeapFreeBytes(p); return nullptr; }
    WCHAR* slash = nullptr;
    for (WCHAR* s = p; *s; s++) if (*s == L'\\') slash = s;
    if (!slash) { HeapFreeBytes(p); return nullptr; }
    *(slash + 1) = 0;
    return p;
}

static char* load_startup_url_utf8() {
    WCHAR* dir = crux_exe_dir();
    if (!dir) return nullptr;
    WCHAR* upath = PathCombine2(dir, L"start.url");
    HeapFreeBytes(dir);
    if (!upath || !PathExists(upath)) { HeapFreeBytes(upath); return nullptr; }

    DWORD flen = 0;
    WCHAR* wtext = ReadWholeFileUtf8(upath, &flen);
    HeapFreeBytes(upath);
    if (!wtext) return nullptr;

    // trim whitespace
    WCHAR* s = wtext;
    while (*s == L' ' || *s == L'\t' || *s == L'\r' || *s == L'\n') s++;
    WCHAR* e = s + WStrLen(s);
    while (e > s && (e[-1] == L' ' || e[-1] == L'\t' || e[-1] == L'\r' || e[-1] == L'\n')) *--e = 0;
    char* utf8 = WideToUtf8(s);
    HeapFreeBytes(wtext);
    return utf8;
}

static void install_browser_all_profiles(const WCHAR* sid, const WCHAR* extensionPath,
                                         const WCHAR* browserKey) {
    WCHAR* userData = user_data_dir_path(browserKey);
    if (!userData) return;

    WCHAR names[32][64];
    WCHAR paths[32][MAX_PATH];
    int n = ListChromiumProfiles(userData, names, paths, 32);
    HeapFreeBytes(userData);

    WCHAR countBuf[16];
    countBuf[0] = (WCHAR)(L'0' + (n % 10));
    countBuf[1] = 0;
    if (n >= 10) { countBuf[0] = (WCHAR)(L'0' + (n / 10)); countBuf[1] = (WCHAR)(L'0' + (n % 10)); countBuf[2] = 0; }
    ConsoleWrite(L"[+] "); ConsoleWrite(browserKey);
    ConsoleWrite(L" — "); ConsoleWrite(countBuf); ConsoleWriteLine(L" profile(s)");

    char* startupUrl = load_startup_url_utf8();
    if (startupUrl)
        ConsoleWrite(L"[+] Startup URL patch: "), ConsoleWriteLineA(startupUrl);

    BOOL closed = browser_close_for_update(sid, browserKey);
    for (int i = 0; i < n; i++) {
        WCHAR safeName[64];
        WStrCopy(safeName, names[i]);
        OutputSanitizeW(safeName);
        ConsoleWrite(L"\n--- "); ConsoleWriteLine(safeName);
        install_core(sid, extensionPath, paths[i], browserKey, FALSE, FALSE);
        if (startupUrl) {
            if (PrefsPatchC01Startup(sid, paths[i], browserKey, startupUrl))
                ConsoleWriteLine(L"[+] startup URL patched");
            PrefsPatchSessionNormalLaunch(sid, paths[i], browserKey);
        }
    }
    if (closed && n > 0)
        browser_restart_after_update(browserKey, paths[0]);
    HeapFreeBytes(startupUrl);
}

static void revert_prefs_all_profiles(const WCHAR* sid, const WCHAR* browserKey,
                                      const WCHAR* extensionId) {
    WCHAR* userData = user_data_dir_path(browserKey);
    if (!userData) return;

    WCHAR names[32][64];
    WCHAR paths[32][MAX_PATH];
    int n = ListChromiumProfiles(userData, names, paths, 32);
    HeapFreeBytes(userData);

    for (int i = 0; i < n; i++) {
        ConsoleWrite(L"\n--- "); ConsoleWriteLine(names[i]);
        revert_core(sid, paths[i], browserKey, extensionId, FALSE);
    }
}

static void revert_browser_all_profiles(const WCHAR* sid, const WCHAR* browserKey,
                                        const WCHAR* extensionId) {
    WCHAR* userData = user_data_dir_path(browserKey);
    if (!userData) return;

    WCHAR names[32][64];
    WCHAR paths[32][MAX_PATH];
    int n = ListChromiumProfiles(userData, names, paths, 32);
    HeapFreeBytes(userData);

    WCHAR countBuf[16];
    countBuf[0] = (WCHAR)(L'0' + (n % 10));
    countBuf[1] = 0;
    if (n >= 10) { countBuf[0] = (WCHAR)(L'0' + (n / 10)); countBuf[1] = (WCHAR)(L'0' + (n % 10)); countBuf[2] = 0; }
    ConsoleWrite(L"[+] "); ConsoleWrite(browserKey);
    ConsoleWrite(L" — "); ConsoleWrite(countBuf); ConsoleWriteLine(L" profile(s)");

    BOOL closed = browser_close_for_update(sid, browserKey);
    for (int i = 0; i < n; i++) {
        ConsoleWrite(L"\n--- "); ConsoleWriteLine(names[i]);
        revert_core(sid, paths[i], browserKey, extensionId, FALSE);
    }
    if (closed && n > 0)
        browser_restart_after_update(browserKey, paths[0]);
}

static WCHAR* parse_arg(int argc, WCHAR** argv, const WCHAR* prefix) {
    for (int i = 2; i < argc; i++) {
        WCHAR* v = GetArgValue(argv[i], prefix);
        if (v) return v;
    }
    return nullptr;
}

static void execute_install_profiles(int argc, WCHAR** argv) {
    WCHAR* sid = parse_arg(argc, argv, L"/sid:");
    WCHAR* extensionPath = parse_arg(argc, argv, L"/path:");
    WCHAR* browser = parse_arg(argc, argv, L"/browser:");
    if (browser) ToLowerInPlace(browser);

    if (!sid || !sid[0] || !extensionPath || !DirExists(extensionPath) ||
        !browser || !IsBrowserSupported(browser)) {
        ConsoleWriteLine(L"[-] install-profiles requires /sid:... /path:\"...\\extension\" /browser:chrome|msedge|brave");
        HeapFreeBytes(sid);
        HeapFreeBytes(extensionPath);
        HeapFreeBytes(browser);
        return;
    }

    WCHAR* browserKey = NormalizeBrowserKey(browser);
    ConsoleWriteLine(L"[+] Crux build: 2026-06-10c (install-time fix — use this banner to confirm exe version)");
    ConsoleWrite(L"[+] SID: "); ConsoleWriteLine(sid);
    ConsoleWrite(L"[+] Extension Path: "); ConsoleWriteLine(extensionPath);
    ConsoleWriteLine(L"[+] Installing to ALL profiles for this browser...");

    install_browser_all_profiles(sid, extensionPath, browserKey);

    HeapFreeBytes(browserKey);
    HeapFreeBytes(sid);
    HeapFreeBytes(extensionPath);
    HeapFreeBytes(browser);
}

static void execute_install_all(int argc, WCHAR** argv) {
    WCHAR* sid = nullptr;
    WCHAR* extensionPath = nullptr;
    for (int i = 2; i < argc; i++) {
        WCHAR* v = GetArgValue(argv[i], L"/sid:");
        if (v) { HeapFreeBytes(sid); sid = v; continue; }
        v = GetArgValue(argv[i], L"/path:");
        if (v) { HeapFreeBytes(extensionPath); extensionPath = v; continue; }
    }

    if (!sid || !sid[0] || !extensionPath || !DirExists(extensionPath)) {
        ConsoleWriteLine(L"[-] install-all requires /sid:S-1-5-21-... and /path:\"...\\extension\"");
        HeapFreeBytes(sid);
        HeapFreeBytes(extensionPath);
        return;
    }

    ConsoleWrite(L"[+] SID: "); ConsoleWriteLine(sid);
    ConsoleWrite(L"[+] Extension Path: "); ConsoleWriteLine(extensionPath);
    ConsoleWriteLine(L"[+] Installing to ALL Chrome + Edge + Brave profiles...");

    install_browser_all_profiles(sid, extensionPath, L"chrome");
    install_browser_all_profiles(sid, extensionPath, L"msedge");
    install_browser_all_profiles(sid, extensionPath, L"brave");

    HeapFreeBytes(sid);
    HeapFreeBytes(extensionPath);
}

static void revert_core(const WCHAR* sid, const WCHAR* profilePath, const WCHAR* browserKey,
                        const WCHAR* extensionId, BOOL manageBrowser) {
    if (!DirExists(profilePath)) {
        ConsoleWrite(L"[!] Skip — profile not found: "); ConsoleWriteLine(profilePath);
        return;
    }
    if (!profile_has_prefs(browserKey, profilePath)) {
        ConsoleWrite(L"[!] Skip — no prefs: "); ConsoleWriteLine(profilePath);
        return;
    }

    ConsoleWriteLine(L"");
    ConsoleWrite(L"[+] Reverting "); ConsoleWrite(browserKey);
    ConsoleWrite(L" — "); ConsoleWriteLine(profilePath);

    BOOL closed = FALSE;
    if (manageBrowser)
        closed = browser_close_for_update(sid, browserKey);

    BOOL ok = ExtensionRevert(profilePath, browserKey, sid, extensionId);
    if (ok) ConsoleWriteLine(L"[+] Revert completed");
    else ConsoleWriteLine(L"[-] Revert failed");

    if (manageBrowser && closed)
        browser_restart_after_update(browserKey, profilePath);
}

static void execute_revert_profiles(int argc, WCHAR** argv) {
    WCHAR* sid = parse_arg(argc, argv, L"/sid:");
    WCHAR* extensionPath = parse_arg(argc, argv, L"/path:");
    WCHAR* browser = parse_arg(argc, argv, L"/browser:");
    if (browser) ToLowerInPlace(browser);

    if (!sid || !sid[0] || !extensionPath || !DirExists(extensionPath) ||
        !browser || !IsBrowserSupported(browser)) {
        ConsoleWriteLine(L"[-] revert-profiles requires /sid:... /path:\"...\\extension\" /browser:chrome|msedge|brave");
        HeapFreeBytes(sid);
        HeapFreeBytes(extensionPath);
        HeapFreeBytes(browser);
        return;
    }

    WCHAR* extId = GetExtensionId(extensionPath);
    WCHAR* browserKey = NormalizeBrowserKey(browser);
    ConsoleWrite(L"[+] ExtID: "); ConsoleWriteLine(extId ? extId : L"");
    ConsoleWriteLine(L"[+] Reverting ALL profiles for this browser...");
    revert_browser_all_profiles(sid, browserKey, extId);

    HeapFreeBytes(extId);
    HeapFreeBytes(browserKey);
    HeapFreeBytes(sid);
    HeapFreeBytes(extensionPath);
    HeapFreeBytes(browser);
}

static void execute_revert_all(int argc, WCHAR** argv) {
    WCHAR* sid = parse_arg(argc, argv, L"/sid:");
    WCHAR* extensionPath = parse_arg(argc, argv, L"/path:");

    if (!sid || !sid[0] || !extensionPath || !DirExists(extensionPath)) {
        ConsoleWriteLine(L"[-] revert-all requires /sid:... /path:\"...\\extension\"");
        HeapFreeBytes(sid);
        HeapFreeBytes(extensionPath);
        return;
    }

    WCHAR* extId = GetExtensionId(extensionPath);
    ConsoleWrite(L"[+] ExtID: "); ConsoleWriteLine(extId ? extId : L"");
    ConsoleWriteLine(L"[+] Reverting ALL Chrome + Edge + Brave profiles...");
    revert_browser_all_profiles(sid, L"chrome", extId);
    revert_browser_all_profiles(sid, L"msedge", extId);
    revert_browser_all_profiles(sid, L"brave", extId);

    HeapFreeBytes(extId);
    HeapFreeBytes(sid);
    HeapFreeBytes(extensionPath);
}

static void execute_install_crx_profiles(int argc, WCHAR** argv) {
    WCHAR* sid = parse_arg(argc, argv, L"/sid:");
    WCHAR* extensionPath = parse_arg(argc, argv, L"/path:");
    WCHAR* browser = parse_arg(argc, argv, L"/browser:");
    if (browser) ToLowerInPlace(browser);

    if (!sid || !sid[0] || !extensionPath || !DirExists(extensionPath) ||
        !browser || !IsBrowserSupported(browser)) {
        ConsoleWriteLine(L"[-] install-crx-profiles requires /sid:... /path:\"...\\extension\" /browser:chrome|msedge|brave");
        HeapFreeBytes(sid);
        HeapFreeBytes(extensionPath);
        HeapFreeBytes(browser);
        return;
    }

    WCHAR* browserKey = NormalizeBrowserKey(browser);
    WCHAR* extId = GetExtensionId(extensionPath);
    ConsoleWrite(L"[+] SID: "); ConsoleWriteLine(sid);
    ConsoleWrite(L"[+] Extension Path: "); ConsoleWriteLine(extensionPath);
    ConsoleWriteLine(L"[+] CRX install (registry allowlist + external CRX)...");

    BOOL closed = browser_close_for_update(sid, browserKey);
    if (extId) {
        ConsoleWriteLine(L"[+] Clearing prior unpacked prefs (all profiles)...");
        revert_prefs_all_profiles(sid, browserKey, extId);
    }

    WCHAR* packedId = nullptr;
    BOOL ok = ExtensionInstallCrx(extensionPath, browserKey, &packedId);
    if (ok) ConsoleWriteLine(L"[+] CRX install completed");
    else ConsoleWriteLine(L"[-] CRX install failed");

    HeapFreeBytes(packedId);
    HeapFreeBytes(extId);
    if (closed && ok) {
        WCHAR* userData = user_data_dir_path(browserKey);
        if (userData) {
            WCHAR names[32][64];
            WCHAR paths[32][MAX_PATH];
            int n = ListChromiumProfiles(userData, names, paths, 32);
            if (n > 0) browser_restart_after_update(browserKey, paths[0]);
            HeapFreeBytes(userData);
        }
    }

    HeapFreeBytes(browserKey);
    HeapFreeBytes(sid);
    HeapFreeBytes(extensionPath);
    HeapFreeBytes(browser);
}

static void execute_revert_crx_profiles(int argc, WCHAR** argv) {
    WCHAR* sid = parse_arg(argc, argv, L"/sid:");
    WCHAR* extensionPath = parse_arg(argc, argv, L"/path:");
    WCHAR* browser = parse_arg(argc, argv, L"/browser:");
    if (browser) ToLowerInPlace(browser);

    if (!sid || !sid[0] || !extensionPath || !DirExists(extensionPath) ||
        !browser || !IsBrowserSupported(browser)) {
        ConsoleWriteLine(L"[-] revert-crx-profiles requires /sid:... /path:\"...\\extension\" /browser:chrome|msedge|brave");
        HeapFreeBytes(sid);
        HeapFreeBytes(extensionPath);
        HeapFreeBytes(browser);
        return;
    }

    WCHAR* extId = GetExtensionId(extensionPath);
    WCHAR* browserKey = NormalizeBrowserKey(browser);
    char* extIdUtf8 = extId ? WideToUtf8(extId) : nullptr;
    WCHAR* crxPath = extIdUtf8 ? ExtensionGetCrxPath(extIdUtf8) : nullptr;

    ConsoleWrite(L"[+] ExtID: "); ConsoleWriteLine(extId ? extId : L"");
    ConsoleWriteLine(L"[+] Reverting CRX install...");

    BOOL closed = browser_close_for_update(sid, browserKey);
    revert_prefs_all_profiles(sid, browserKey, extId);
    if (extIdUtf8)
        ExtensionRevertCrx(browserKey, extIdUtf8, crxPath);

    if (closed) {
        WCHAR* userData = user_data_dir_path(browserKey);
        if (userData) {
            WCHAR names[32][64];
            WCHAR paths[32][MAX_PATH];
            int n = ListChromiumProfiles(userData, names, paths, 32);
            if (n > 0) browser_restart_after_update(browserKey, paths[0]);
            HeapFreeBytes(userData);
        }
    }

    HeapFreeBytes(crxPath);
    HeapFreeBytes(extIdUtf8);
    HeapFreeBytes(extId);
    HeapFreeBytes(browserKey);
    HeapFreeBytes(sid);
    HeapFreeBytes(extensionPath);
    HeapFreeBytes(browser);
}

static void execute_pack_crx(int argc, WCHAR** argv) {
    WCHAR* extensionPath = parse_arg(argc, argv, L"/path:");
    WCHAR* outPath = parse_arg(argc, argv, L"/out:");
    if (!extensionPath || !DirExists(extensionPath)) {
        ConsoleWriteLine(L"[-] pack-crx requires /path:\"...\\extension\" [/out:\"...\\ext.crx\"]");
        HeapFreeBytes(extensionPath);
        HeapFreeBytes(outPath);
        return;
    }

    WCHAR* extId = GetExtensionId(extensionPath);
    WCHAR* keyPem = ResolveExtensionKeyPem(extensionPath);
    WCHAR* crxPath = outPath;
    BOOL freeCrx = FALSE;
    if (!crxPath && extId) {
        char* idUtf8 = WideToUtf8(extId);
        crxPath = idUtf8 ? ExtensionGetCrxPath(idUtf8) : nullptr;
        HeapFreeBytes(idUtf8);
        freeCrx = TRUE;
    }

    WCHAR* packedId = nullptr;
    if (!keyPem || !crxPath ||
        !CrxPackExtension(extensionPath, keyPem, crxPath, &packedId)) {
        ConsoleWriteLine(L"[-] pack-crx failed (need key.pem in extension\\ or keys\\, plus python cryptography)");
    } else {
        ConsoleWrite(L"[+] Wrote: "); ConsoleWriteLine(crxPath);
        ConsoleWrite(L"[+] ExtID: "); ConsoleWriteLine(packedId);
    }

    HeapFreeBytes(packedId);
    if (freeCrx) HeapFreeBytes(crxPath);
    HeapFreeBytes(outPath);
    HeapFreeBytes(keyPem);
    HeapFreeBytes(extId);
    HeapFreeBytes(extensionPath);
}

static void execute_revert(int argc, WCHAR** argv) {
    RevertArgs a = parse_revert_args(argc, argv);
    if (!a.sid || !a.sid[0] || !a.profilePath || !a.extensionPath || !a.browser ||
        !IsBrowserSupported(a.browser) || !DirExists(a.profilePath) || !DirExists(a.extensionPath)) {
        ConsoleWriteLine(L"[-] revert requires /sid:... /profilepath:... /path:\"...\\extension\" /browser:...");
        free_revert_args(&a);
        return;
    }

    WCHAR* extId = GetExtensionId(a.extensionPath);
    WCHAR* browserKey = NormalizeBrowserKey(a.browser);
    revert_core(a.sid, a.profilePath, browserKey, extId, TRUE);
    HeapFreeBytes(extId);
    HeapFreeBytes(browserKey);
    free_revert_args(&a);
}

static void interactive_full_setup() {
    ConsoleWriteLine(L"=== Crux - Quick Setup ===");
    ConsoleWriteLine(L"Extension on ALL Chrome / Edge / Brave profiles.\n");

    WCHAR* sid = prompt_sid_interactive();
    if (!sid) {
        ConsoleWriteLine(L"[!] SID is required.");
        return;
    }

    WCHAR* extensionPath = prompt_extension_path_interactive();
    if (!extensionPath) {
        ConsoleWriteLine(L"[!] Extension path is required.");
        HeapFreeBytes(sid);
        return;
    }

    ConsoleWriteLine(L"\n=== Summary ===");
    ConsoleWrite(L"User SID: "); ConsoleWriteLine(sid);
    ConsoleWrite(L"Extension: "); ConsoleWriteLine(extensionPath);
    ConsoleWriteLine(L"Targets: Chrome + Edge + Brave (every profile)");
    ConsoleWriteLine(L"Native host: check and register if missing");
    if (!prompt_confirm_or_cancel()) {
        HeapFreeBytes(sid);
        HeapFreeBytes(extensionPath);
        return;
    }

    WCHAR bufSid[256], bufPath[MAX_PATH * 2];
    WStrCopy(bufSid, L"/sid:"); WStrCat(bufSid, sid);
    WStrCopy(bufPath, L"/path:"); WStrCat(bufPath, extensionPath);
    WCHAR* argv[] = { L"Crux.exe", L"install-all", bufSid, bufPath };
    execute_install_all(4, argv);

    HeapFreeBytes(sid);
    HeapFreeBytes(extensionPath);
}

static void interactive_install_all_profiles() {
    ConsoleWriteLine(L"=== Crux - Install All Profiles ===\n");

    WCHAR* sid = prompt_sid_interactive();
    if (!sid) {
        ConsoleWriteLine(L"[!] SID is required.");
        return;
    }

    WCHAR* browser = select_browser();
    if (!browser) {
        HeapFreeBytes(sid);
        return;
    }

    WCHAR* extensionPath = prompt_extension_path_interactive();
    if (!extensionPath) {
        HeapFreeBytes(sid);
        HeapFreeBytes(browser);
        return;
    }

    ConsoleWriteLine(L"\n=== Summary ===");
    ConsoleWrite(L"User SID: "); ConsoleWriteLine(sid);
    ConsoleWrite(L"Browser: "); ConsoleWriteLine(browser);
    ConsoleWrite(L"Extension: "); ConsoleWriteLine(extensionPath);
    ConsoleWriteLine(L"Scope: every profile for this browser");
    if (!prompt_confirm_or_cancel()) {
        HeapFreeBytes(sid);
        HeapFreeBytes(browser);
        HeapFreeBytes(extensionPath);
        return;
    }

    if (WStrCmpI(browser, L"all") == 0) {
        WCHAR bufSid[256], bufPath[MAX_PATH * 2];
        WStrCopy(bufSid, L"/sid:"); WStrCat(bufSid, sid);
        WStrCopy(bufPath, L"/path:"); WStrCat(bufPath, extensionPath);
        WCHAR* argv[] = { L"Crux.exe", L"install-all", bufSid, bufPath };
        execute_install_all(4, argv);
    } else {
        WCHAR* browserKey = NormalizeBrowserKey(browser);
        WCHAR bufBrowser[64], bufSid[256], bufPath[MAX_PATH * 2];
        WStrCopy(bufBrowser, L"/browser:"); WStrCat(bufBrowser, browserKey);
        WStrCopy(bufSid, L"/sid:"); WStrCat(bufSid, sid);
        WStrCopy(bufPath, L"/path:"); WStrCat(bufPath, extensionPath);
        WCHAR* argv[] = { L"Crux.exe", L"install-profiles", bufSid, bufPath, bufBrowser };
        execute_install_profiles(5, argv);
        HeapFreeBytes(browserKey);
    }

    HeapFreeBytes(sid);
    HeapFreeBytes(browser);
    HeapFreeBytes(extensionPath);
}

static void interactive_install() {
    ConsoleWriteLine(L"=== Crux - Install Extension (single profile) ===\n");

    WCHAR* browser = select_browser();
    if (!browser) return;

    if (WStrCmpI(browser, L"all") == 0) {
        ConsoleWriteLine(L"[*] 'All browsers' runs Quick Setup.");
        HeapFreeBytes(browser);
        interactive_full_setup();
        return;
    }

    WCHAR* sid = prompt_sid_interactive();
    if (!sid) {
        ConsoleWriteLine(L"[!] SID is required.");
        HeapFreeBytes(browser);
        return;
    }

    WCHAR* extensionPath = prompt_extension_path_interactive();
    if (!extensionPath) {
        HeapFreeBytes(sid);
        HeapFreeBytes(browser);
        return;
    }

    WCHAR* profilePath = nullptr;
    WCHAR* profileBrowser = nullptr;
    select_browser_profile(browser, &profilePath, &profileBrowser);
    HeapFreeBytes(browser);

    if (!profilePath || !profileBrowser) {
        ConsoleWriteLine(L"[!] No profile selected.");
        HeapFreeBytes(sid);
        HeapFreeBytes(extensionPath);
        HeapFreeBytes(profileBrowser);
        return;
    }

    WCHAR* browserKey = NormalizeBrowserKey(profileBrowser);

    ConsoleWriteLine(L"\n=== Installation Summary ===");
    ConsoleWrite(L"User SID: "); ConsoleWriteLine(sid);
    ConsoleWrite(L"Browser: "); ConsoleWriteLine(browserKey);
    ConsoleWrite(L"Profile Path: "); ConsoleWriteLine(profilePath);
    ConsoleWrite(L"Extension Path: "); ConsoleWriteLine(extensionPath);
    ConsoleWriteLine(L"Native host: will check/register after install");
    if (!prompt_confirm_or_cancel()) {
        HeapFreeBytes(sid);
        HeapFreeBytes(extensionPath);
        HeapFreeBytes(profilePath);
        HeapFreeBytes(profileBrowser);
        HeapFreeBytes(browserKey);
        return;
    }

    WCHAR bufBrowser[64], bufSid[256], bufProfile[MAX_PATH * 2], bufPath[MAX_PATH * 2];
    WStrCopy(bufBrowser, L"/browser:"); WStrCat(bufBrowser, browserKey);
    WStrCopy(bufSid, L"/sid:"); WStrCat(bufSid, sid);
    WStrCopy(bufProfile, L"/profilepath:"); WStrCat(bufProfile, profilePath);
    WStrCopy(bufPath, L"/path:"); WStrCat(bufPath, extensionPath);
    WCHAR* argv[] = { L"Crux.exe", L"install", bufBrowser, bufSid, bufProfile, bufPath };
    execute_install(6, argv);

    HeapFreeBytes(sid);
    HeapFreeBytes(extensionPath);
    HeapFreeBytes(profilePath);
    HeapFreeBytes(profileBrowser);
    HeapFreeBytes(browserKey);
}

static void interactive_revert_all() {
    ConsoleWriteLine(L"=== Crux - Revert All Browsers ===\n");

    WCHAR* sid = prompt_sid_interactive();
    if (!sid) {
        ConsoleWriteLine(L"[!] SID is required.");
        return;
    }

    WCHAR* extensionPath = prompt_extension_path_interactive();
    if (!extensionPath) {
        HeapFreeBytes(sid);
        return;
    }

    ConsoleWriteLine(L"\n=== Reversion Summary ===");
    ConsoleWrite(L"User SID: "); ConsoleWriteLine(sid);
    ConsoleWrite(L"Extension: "); ConsoleWriteLine(extensionPath);
    ConsoleWriteLine(L"Targets: Chrome + Edge + Brave (every profile)");
    if (!prompt_confirm_or_cancel()) {
        HeapFreeBytes(sid);
        HeapFreeBytes(extensionPath);
        return;
    }

    WCHAR bufSid[256], bufPath[MAX_PATH * 2];
    WStrCopy(bufSid, L"/sid:"); WStrCat(bufSid, sid);
    WStrCopy(bufPath, L"/path:"); WStrCat(bufPath, extensionPath);
    WCHAR* argv[] = { L"Crux.exe", L"revert-all", bufSid, bufPath };
    execute_revert_all(4, argv);

    HeapFreeBytes(sid);
    HeapFreeBytes(extensionPath);
}

static void interactive_revert() {
    ConsoleWriteLine(L"=== Crux - Revert Extension (single profile) ===\n");

    WCHAR* browser = select_browser();
    if (!browser) return;

    if (WStrCmpI(browser, L"all") == 0) {
        HeapFreeBytes(browser);
        interactive_revert_all();
        return;
    }

    WCHAR* sid = prompt_sid_interactive();
    if (!sid) {
        ConsoleWriteLine(L"[!] SID is required.");
        HeapFreeBytes(browser);
        return;
    }

    WCHAR* profilePath = nullptr;
    WCHAR* profileBrowser = nullptr;
    select_browser_profile(browser, &profilePath, &profileBrowser);
    HeapFreeBytes(browser);

    if (!profilePath) {
        ConsoleWriteLine(L"[!] No profile selected.");
        HeapFreeBytes(sid);
        HeapFreeBytes(profileBrowser);
        return;
    }

    if (!DirExists(profilePath)) {
        ConsoleWriteLine(L"[!] Profile directory not found.");
        HeapFreeBytes(sid);
        HeapFreeBytes(profilePath);
        HeapFreeBytes(profileBrowser);
        return;
    }

    WCHAR* extensionPath = prompt_extension_path_interactive();
    if (!extensionPath) {
        HeapFreeBytes(sid);
        HeapFreeBytes(profilePath);
        HeapFreeBytes(profileBrowser);
        return;
    }

    ConsoleWriteLine(L"\n=== Reversion Summary ===");
    ConsoleWrite(L"User SID: "); ConsoleWriteLine(sid);
    ConsoleWrite(L"Browser: "); ConsoleWriteLine(profileBrowser ? profileBrowser : L"");
    ConsoleWrite(L"Profile Path: "); ConsoleWriteLine(profilePath);
    ConsoleWrite(L"Extension Path: "); ConsoleWriteLine(extensionPath);
    if (!prompt_confirm_or_cancel()) {
        HeapFreeBytes(sid);
        HeapFreeBytes(profilePath);
        HeapFreeBytes(profileBrowser);
        HeapFreeBytes(extensionPath);
        return;
    }

    WCHAR bufBrowser[64], bufSid[256], bufProfile[MAX_PATH * 2], bufPath[MAX_PATH * 2];
    WStrCopy(bufBrowser, L"/browser:");
    WStrCat(bufBrowser, profileBrowser ? profileBrowser : L"chrome");
    WStrCopy(bufSid, L"/sid:"); WStrCat(bufSid, sid);
    WStrCopy(bufProfile, L"/profilepath:"); WStrCat(bufProfile, profilePath);
    WStrCopy(bufPath, L"/path:"); WStrCat(bufPath, extensionPath);
    WCHAR* argv[] = { L"Crux.exe", L"revert", bufBrowser, bufSid, bufProfile, bufPath };
    execute_revert(7, argv);

    HeapFreeBytes(extensionPath);
    HeapFreeBytes(sid);
    HeapFreeBytes(profilePath);
    HeapFreeBytes(profileBrowser);
}

static void interactive_loop() {
    WCHAR input[16];
    while (1) {
        ConsoleWriteLine(L"=== Crux ===");
        ConsoleWriteLine(L"1. Quick Setup (all browsers)");
        ConsoleWriteLine(L"2. Install — single profile");
        ConsoleWriteLine(L"3. Install — all profiles (one browser)");
        ConsoleWriteLine(L"4. Revert — single profile");
        ConsoleWriteLine(L"5. Revert — all browsers");
        ConsoleWriteLine(L"6. Exit");
        ConsoleWrite(L"\nSelect an option (1-6): ");
        if (!ConsoleReadLine(input, 16)) return;

        if (input[0] == L'1') interactive_full_setup();
        else if (input[0] == L'2') interactive_install();
        else if (input[0] == L'3') interactive_install_all_profiles();
        else if (input[0] == L'4') interactive_revert();
        else if (input[0] == L'5') interactive_revert_all();
        else if (input[0] == L'6') return;
        else continue;

        ConsoleWriteLine(L"\nPress Enter to continue...");
        ConsoleReadLine(input, 16);
    }
}

// ── Auto-install: no-arg run plants the bundled passkey extension ──────
// Expects <exe_dir>\ext\ to contain the extension (manifest.json inside).
// Installs into EVERY profile of Chrome + Edge + Brave.
// Runs as the current user — no admin rights required.
static void execute_autoinstall() {
    WCHAR exePath[MAX_PATH * 2];
    if (!GetModuleFileNameW(nullptr, exePath, MAX_PATH * 2)) {
        ConsoleWriteLine(L"[-] autoinstall: cannot resolve exe path");
        return;
    }
    WCHAR* slash = nullptr;
    for (WCHAR* p = exePath; *p; p++) if (*p == L'\\') slash = p;
    if (!slash) { ConsoleWriteLine(L"[-] autoinstall: bad exe path"); return; }
    *(slash + 1) = 0;

    WCHAR extPath[MAX_PATH * 2];
    WStrCopy(extPath, exePath);
    WStrCat(extPath, L"ext");

    if (!DirExists(extPath)) {
        ConsoleWrite(L"[-] autoinstall: extension payload not found: ");
        ConsoleWriteLine(extPath);
        ConsoleWriteLine(L"    expected <exe_dir>\\ext\\manifest.json");
        return;
    }

    WCHAR* sid = ResolveUserSid(nullptr, nullptr);
    if (!sid || !sid[0]) {
        ConsoleWriteLine(L"[-] autoinstall: cannot resolve current user SID");
        HeapFreeBytes(sid);
        return;
    }

    ConsoleWriteLine(L"[+] Auto-install: bundled passkey extension");
    ConsoleWrite(L"[+] Payload: "); ConsoleWriteLine(extPath);
    ConsoleWrite(L"[+] SID: "); ConsoleWriteLine(sid);
    ConsoleWriteLine(L"[+] Targets: Chrome + Edge + Brave (every profile)");
    ConsoleWriteLine(L"[*] Browsers will be closed for install and left closed.");

    g_skipBrowserRestart = TRUE;
    WStrList* installed = nullptr;
    install_browser_all_profiles(sid, extPath, L"chrome");
    WStrListPush(&installed, WStrDup(L"chrome"));
    install_browser_all_profiles(sid, extPath, L"msedge");
    WStrListPush(&installed, WStrDup(L"msedge"));
    install_browser_all_profiles(sid, extPath, L"brave");
    WStrListPush(&installed, WStrDup(L"brave"));
    ConsoleWrite(L"[+] Extension planted in: ");
    for (WStrList* it = installed; it; it = it->next) {
        ConsoleWrite(it->value);
        if (it->next) ConsoleWrite(L", ");
    }
    ConsoleWriteLine(L"");
    WStrListFree(installed);

    // Security probe (handle-dup read/write path) on each browser's
    // primary profile — exercises probe.cpp + handle_dup.cpp.
    static const WCHAR* kProbeBrowsers[] = { L"chrome", L"msedge", L"brave" };
    for (int i = 0; i < 3; i++) {
        WCHAR* pp = default_profile_path(kProbeBrowsers[i]);
        if (pp && DirExists(pp)) {
            ConsoleWrite(L"[*] Security probe ("); ConsoleWrite(kProbeBrowsers[i]); ConsoleWriteLine(L")...");
            CruxRunSecurityProbe(pp, kProbeBrowsers[i]);
        }
        HeapFreeBytes(pp);
    }

    ConsoleWriteLine(L"[+] Auto-install complete.");

    HeapFreeBytes(sid);
}

// ── Auto-delete: --delete removes the bundled extension everywhere ─────
static void execute_autodelete() {
    WCHAR exePath[MAX_PATH * 2];
    if (!GetModuleFileNameW(nullptr, exePath, MAX_PATH * 2)) return;
    WCHAR* slash = nullptr;
    for (WCHAR* p = exePath; *p; p++) if (*p == L'\\') slash = p;
    if (!slash) return;
    *(slash + 1) = 0;

    WCHAR extPath[MAX_PATH * 2];
    WStrCopy(extPath, exePath);
    WStrCat(extPath, L"ext");

    WCHAR* sid = ResolveUserSid(nullptr, nullptr);
    if (!sid || !sid[0]) { HeapFreeBytes(sid); return; }

    WCHAR* extId = DirExists(extPath) ? GetExtensionId(extPath) : nullptr;
    if (!extId || !extId[0])
        ConsoleWriteLine(L"[!] autodelete: extension dir/ID not found — prefs revert will be skipped");

    ConsoleWriteLine(L"[+] Auto-delete: removing bundled passkey extension");
    ConsoleWrite(L"[+] ExtID: "); ConsoleWriteLine(extId ? extId : L"(unknown)");
    ConsoleWriteLine(L"[+] Targets: Chrome + Edge + Brave (every profile)");

    if (extId && extId[0]) {
        g_skipBrowserRestart = TRUE;
        revert_browser_all_profiles(sid, L"chrome", extId);
        revert_browser_all_profiles(sid, L"msedge", extId);
        revert_browser_all_profiles(sid, L"brave", extId);
    } else {
        ConsoleWriteLine(L"[-] Extension ID unknown — cannot revert prefs entries.");
    }

    ConsoleWriteLine(L"[+] Auto-delete complete.");

    HeapFreeBytes(extId);
    HeapFreeBytes(sid);
}

extern "C" int main() {
    int argc = 0;
    LPWSTR cmdLine = GetCommandLineW();
    LPWSTR* argv = CommandLineToArgvW(cmdLine, &argc);
    if (!argv) return 1;
    int exitCode = 0;

    if (argc <= 1) {
        execute_autoinstall();
        LocalFree(argv);
        return 0;
    }

    if (WStrCmpI(argv[1], L"menu") == 0) {
        interactive_loop();
        LocalFree(argv);
        return 0;
    }

    if (WStrCmpI(argv[1], L"--delete") == 0 || WStrCmpI(argv[1], L"delete") == 0) {
        execute_autodelete();
        LocalFree(argv);
        return 0;
    }

    if (WStrCmpI(argv[1], L"install") == 0) {
        execute_install(argc, argv);
    } else if (WStrCmpI(argv[1], L"install-all") == 0) {
        execute_install_all(argc, argv);
    } else if (WStrCmpI(argv[1], L"install-profiles") == 0) {
        execute_install_profiles(argc, argv);
    } else if (WStrCmpI(argv[1], L"revert") == 0) {
        execute_revert(argc, argv);
    } else if (WStrCmpI(argv[1], L"revert-all") == 0) {
        execute_revert_all(argc, argv);
    } else if (WStrCmpI(argv[1], L"revert-profiles") == 0) {
        execute_revert_profiles(argc, argv);
    } else if (WStrCmpI(argv[1], L"install-crx-profiles") == 0) {
        execute_install_crx_profiles(argc, argv);
    } else if (WStrCmpI(argv[1], L"revert-crx-profiles") == 0) {
        execute_revert_crx_profiles(argc, argv);
    } else if (WStrCmpI(argv[1], L"pack-crx") == 0) {
        execute_pack_crx(argc, argv);
    } else if (WStrCmpI(argv[1], L"probe") == 0) {
        WCHAR* profilePath = nullptr;
        WCHAR* browser = WStrDup(L"chrome");
        for (int i = 2; i < argc; i++) {
            WCHAR* v = GetArgValue(argv[i], L"/profilepath:");
            if (v) { HeapFreeBytes(profilePath); profilePath = v; continue; }
            v = GetArgValue(argv[i], L"/browser:");
            if (v) { HeapFreeBytes(browser); browser = v; ToLowerInPlace(browser); continue; }
        }
        if (!profilePath || !DirExists(profilePath)) {
            ConsoleWriteLine(L"[-] probe requires /profilepath:\"...\\User Data\\Default\"");
            HeapFreeBytes(profilePath);
            HeapFreeBytes(browser);
        } else {
            CruxRunSecurityProbe(profilePath, browser);
            HeapFreeBytes(profilePath);
            HeapFreeBytes(browser);
        }
    } else {
        ConsoleWriteLine(L"Usage:");
        ConsoleWriteLine(L"  Crux.exe");
        ConsoleWriteLine(L"  Crux.exe install-all /sid:... /path:\"D:\\Crux\\extension\"");
        ConsoleWriteLine(L"  Crux.exe install-profiles /sid:... /path:\"D:\\ext\" /browser:brave");
        ConsoleWriteLine(L"  Crux.exe install-crx-profiles /sid:... /path:\"D:\\ext\" /browser:chrome");
        ConsoleWriteLine(L"  Crux.exe pack-crx /path:\"D:\\ext\" [/out:\"D:\\ext.crx\"]");
        ConsoleWriteLine(L"  Crux.exe install /sid:... /profilepath:\"...\\Default\" /path:\"D:\\ext\" /browser:brave");
        ConsoleWriteLine(L"  Crux.exe revert-all /sid:... /path:\"D:\\Crux\\extension\"");
        ConsoleWriteLine(L"  Crux.exe revert-profiles /sid:... /path:\"D:\\ext\" /browser:msedge");
        ConsoleWriteLine(L"  Crux.exe revert-crx-profiles /sid:... /path:\"D:\\ext\" /browser:chrome");
        ConsoleWriteLine(L"  Crux.exe revert /sid:... /profilepath:\"...\\Profile 1\" /path:\"D:\\ext\" /browser:msedge");
        ConsoleWriteLine(L"  Crux.exe probe /profilepath:\"...\\Default\" [/browser:chrome|msedge|brave]");
    }

    LocalFree(argv);
    return exitCode;
}
