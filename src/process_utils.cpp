#include "process_utils.h"
#include "utils.h"
#include <TlHelp32.h>

extern "C" BOOL WINAPI ConvertSidToStringSidW(PSID Sid, LPWSTR* StringSid);

static WCHAR* get_username_from_sid(const WCHAR* sid) {
    if (!sid || !*sid) return nullptr;

    typedef BOOL (WINAPI* ConvertStringSidToSidWFn)(LPCWSTR, PSID*);
    typedef BOOL (WINAPI* LookupAccountSidWFn)(LPCWSTR, PSID, LPWSTR, LPDWORD, LPWSTR, LPDWORD, PSID_NAME_USE);
    typedef PVOID (WINAPI* FreeSidFn)(PSID);

    HMODULE adv = LoadLibraryW(L"advapi32.dll");
    if (!adv) return nullptr;

    auto pConvert = (ConvertStringSidToSidWFn)GetProcAddress(adv, "ConvertStringSidToSidW");
    auto pLookup  = (LookupAccountSidWFn)GetProcAddress(adv, "LookupAccountSidW");
    auto pFree    = (FreeSidFn)GetProcAddress(adv, "FreeSid");
    if (!pConvert || !pLookup || !pFree) return nullptr;

    PSID psid = nullptr;
    if (!pConvert(sid, &psid)) return nullptr;

    WCHAR name[256];
    WCHAR domain[256];
    DWORD nameLen = 256;
    DWORD domainLen = 256;
    SID_NAME_USE use;
    WCHAR* result = nullptr;

    if (pLookup(nullptr, psid, name, &nameLen, domain, &domainLen, &use)) {
        result = WStrDup(name);
    }
    pFree(psid);
    return result;
}

static WCHAR* get_username_from_profile(const WCHAR* profilePath) {
    return PathGetFileName(profilePath);
}

static WCHAR* resolve_username(const WCHAR* sid, const WCHAR* profilePath) {
    WCHAR* u = nullptr;
    if (sid && *sid) u = get_username_from_sid(sid);
    if (!u && profilePath) u = get_username_from_profile(profilePath);
    return u;
}

static BOOL sid_matches_token(HANDLE hToken, const WCHAR* targetSid) {
    if (!targetSid || !*targetSid) return FALSE;

    DWORD needed = 0;
    GetTokenInformation(hToken, TokenUser, nullptr, 0, &needed);
    if (needed == 0) return FALSE;

    BYTE* buf = (BYTE*)HeapAllocBytes(needed);
    if (!buf) return FALSE;
    if (!GetTokenInformation(hToken, TokenUser, buf, needed, &needed)) {
        HeapFreeBytes(buf);
        return FALSE;
    }

    TOKEN_USER* tu = (TOKEN_USER*)buf;
    LPWSTR sidStr = nullptr;
    BOOL match = FALSE;
    if (ConvertSidToStringSidW(tu->User.Sid, &sidStr)) {
        match = WStrCmpI(sidStr, targetSid) == 0;
        LocalFree(sidStr);
    }
    HeapFreeBytes(buf);
    return match;
}

static BOOL process_owned_by_user(DWORD pid, const WCHAR* username, const WCHAR* sid) {
    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hProc) return FALSE;

    HANDLE hToken = nullptr;
    if (!OpenProcessToken(hProc, TOKEN_QUERY, &hToken)) {
        CloseHandle(hProc);
        return FALSE;
    }

    BOOL owned = FALSE;
    if (sid && *sid) {
        owned = sid_matches_token(hToken, sid);
    } else if (username) {
        DWORD needed = 0;
        GetTokenInformation(hToken, TokenUser, nullptr, 0, &needed);
        BYTE* buf = (BYTE*)HeapAllocBytes(needed);
        if (buf && GetTokenInformation(hToken, TokenUser, buf, needed, &needed)) {
            TOKEN_USER* tu = (TOKEN_USER*)buf;
            WCHAR name[256];
            WCHAR domain[256];
            DWORD nameLen = 256;
            DWORD domainLen = 256;
            SID_NAME_USE use;
            if (LookupAccountSidW(nullptr, tu->User.Sid, name, &nameLen, domain, &domainLen, &use)) {
                owned = WStrCmpI(name, username) == 0;
            }
        }
        HeapFreeBytes(buf);
    }

    CloseHandle(hToken);
    CloseHandle(hProc);
    return owned;
}

static WCHAR* make_exe_name(const WCHAR* processName) {
    SIZE_T n = WStrLen(processName);
    WCHAR* exe = (WCHAR*)HeapAllocBytes((n + 5) * sizeof(WCHAR));
    if (!exe) return nullptr;
    WStrCopy(exe, processName);
    if (n < 4 || WStrCmpI(exe + n - 4, L".exe") != 0) WStrCat(exe, L".exe");
    return exe;
}

BOOL ProcessIsRunning(const WCHAR* processName, const WCHAR* sid, const WCHAR* profilePath) {
    WCHAR* username = resolve_username(sid, profilePath);
    WCHAR* exeName = make_exe_name(processName);
    if (!exeName) { HeapFreeBytes(username); return FALSE; }

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        HeapFreeBytes(username);
        HeapFreeBytes(exeName);
        return FALSE;
    }

    PROCESSENTRY32W pe;
    pe.dwSize = sizeof(pe);
    BOOL found = FALSE;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (WStrCmpI(pe.szExeFile, exeName) != 0) continue;
            if (process_owned_by_user(pe.th32ProcessID, username, sid)) {
                found = TRUE;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }

    CloseHandle(snap);
    HeapFreeBytes(username);
    HeapFreeBytes(exeName);
    return found;
}

void ProcessCloseAll(const WCHAR* processName, const WCHAR* sid, const WCHAR* profilePath) {
    WCHAR* username = resolve_username(sid, profilePath);
    WCHAR* exeName = make_exe_name(processName);
    if (!exeName) { HeapFreeBytes(username); return; }

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        HeapFreeBytes(username);
        HeapFreeBytes(exeName);
        return;
    }

    PROCESSENTRY32W pe;
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (WStrCmpI(pe.szExeFile, exeName) != 0) continue;
            if (!process_owned_by_user(pe.th32ProcessID, username, sid)) continue;
            HANDLE hProc = OpenProcess(PROCESS_TERMINATE, FALSE, pe.th32ProcessID);
            if (hProc) {
                TerminateProcess(hProc, 0);
                WaitForSingleObject(hProc, 100);
                CloseHandle(hProc);
            }
        } while (Process32NextW(snap, &pe));
    }

    CloseHandle(snap);
    HeapFreeBytes(username);
    HeapFreeBytes(exeName);
}

WCHAR* ProcessFindBrowserExe(const WCHAR* browser) {
    WCHAR* drive = GetSystemDriveRoot();
    const WCHAR* paths[4];
    int count = 0;

    if (WStrCmpI(browser, L"chrome") == 0) {
        paths[count++] = L"\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe";
        paths[count++] = L"\\Program Files\\Google\\Chrome\\Application\\chrome.exe";
        paths[count++] = L"\\Program Files (x86)\\Google\\Application\\chrome.exe";
    } else if (WStrCmpI(browser, L"msedge") == 0) {
        paths[count++] = L"\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe";
        paths[count++] = L"\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe";
    } else if (WStrCmpI(browser, L"brave") == 0) {
        paths[count++] = L"\\Program Files\\BraveSoftware\\Brave-Browser\\Application\\brave.exe";
        paths[count++] = L"\\Program Files (x86)\\BraveSoftware\\Brave-Browser\\Application\\brave.exe";
    } else {
        HeapFreeBytes(drive);
        return nullptr;
    }

    WCHAR* result = nullptr;
    for (int i = 0; i < count; i++) {
        WCHAR* full = (WCHAR*)HeapAllocBytes((WStrLen(drive) + WStrLen(paths[i]) + 1) * sizeof(WCHAR));
        if (!full) continue;
        WStrCopy(full, drive);
        WStrCat(full, paths[i]);
        if (FileExists(full)) {
            result = full;
            break;
        }
        HeapFreeBytes(full);
    }
    HeapFreeBytes(drive);
    return result;
}

WCHAR* ProcessFindUserDataDir(const WCHAR* profilePath) {
    return PathGetParent(profilePath);
}

void ProcessRestartBrowser(const WCHAR* exePath, const WCHAR* userDataDir) {
    if (!exePath || !FileExists(exePath) || !userDataDir) return;

    WCHAR cmd[2048];
    WStrCopy(cmd, L"\"");
    WStrCat(cmd, exePath);
    WStrCat(cmd, L"\" --user-data-dir=\"");
    WStrCat(cmd, userDataDir);
    WStrCat(cmd, L"\" --restore-last-session");

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    MemZero(&si, sizeof(si));
    MemZero(&pi, sizeof(pi));
    si.cb = sizeof(si);

    WCHAR* cmdLine = WStrDup(cmd);
    if (!cmdLine) return;
    if (CreateProcessW(nullptr, cmdLine, nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    HeapFreeBytes(cmdLine);
}
