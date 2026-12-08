#include "crx_pack.h"
#include "utils.h"

static BOOL get_exe_dir(WCHAR* buf, DWORD cap) {
    DWORD n = GetModuleFileNameW(nullptr, buf, cap);
    if (n == 0 || n >= cap) return FALSE;
    for (DWORD i = n; i > 0; i--) {
        if (buf[i - 1] == L'\\' || buf[i - 1] == L'/') {
            buf[i] = 0;
            return TRUE;
        }
    }
    return FALSE;
}

static BOOL find_python(WCHAR* out, DWORD cap) {
    const WCHAR* candidates[] = { L"python.exe", L"py.exe", L"python3.exe" };
    for (int i = 0; i < 3; i++) {
        WCHAR* found = nullptr;
        WCHAR search[MAX_PATH];
        DWORD n = SearchPathW(nullptr, candidates[i], nullptr, cap, search, &found);
        if (n > 0 && n < cap) {
            WStrCopy(out, search);
            return TRUE;
        }
    }
    return FALSE;
}

BOOL CrxPackExtension(const WCHAR* extensionDir, const WCHAR* keyPemPath,
                      const WCHAR* outCrxPath, WCHAR** outExtId) {
    if (!extensionDir || !keyPemPath || !outCrxPath || !outExtId) return FALSE;
    *outExtId = nullptr;

    WCHAR exeDir[MAX_PATH];
    if (!get_exe_dir(exeDir, MAX_PATH)) return FALSE;
    WCHAR* script = PathCombine2(exeDir, L"pack_crx3.py");
    if (!script || !FileExists(script)) {
        HeapFreeBytes(script);
        return FALSE;
    }

    WCHAR python[MAX_PATH];
    if (!find_python(python, MAX_PATH)) {
        HeapFreeBytes(script);
        return FALSE;
    }

    WCHAR* outParent = PathGetParent(outCrxPath);
    if (outParent && !DirExists(outParent))
        CreateDirectoryW(outParent, nullptr);
    HeapFreeBytes(outParent);

    WCHAR cmd[4096];
    WStrCopy(cmd, L"\"");
    WStrCat(cmd, python);
    WStrCat(cmd, L"\" \"");
    WStrCat(cmd, script);
    WStrCat(cmd, L"\" \"");
    WStrCat(cmd, extensionDir);
    WStrCat(cmd, L"\" \"");
    WStrCat(cmd, keyPemPath);
    WStrCat(cmd, L"\" \"");
    WStrCat(cmd, outCrxPath);
    WStrCat(cmd, L"\"");

    SECURITY_ATTRIBUTES sa = {};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE hRead = nullptr, hWrite = nullptr;
    if (!CreatePipe(&hRead, &hWrite, &sa, 0)) {
        HeapFreeBytes(script);
        return FALSE;
    }
    SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.hStdOutput = hWrite;
    si.hStdError = hWrite;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi = {};

    WCHAR* cmdLine = WStrDup(cmd);
    BOOL created = CreateProcessW(nullptr, cmdLine, nullptr, nullptr, TRUE,
                                  CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    HeapFreeBytes(cmdLine);
    CloseHandle(hWrite);

    if (!created) {
        CloseHandle(hRead);
        HeapFreeBytes(script);
        return FALSE;
    }

    char outBuf[128] = {};
    DWORD total = 0;
    DWORD chunk = 0;
    while (total < sizeof(outBuf) - 1) {
        if (!ReadFile(hRead, outBuf + total, (DWORD)(sizeof(outBuf) - 1 - total), &chunk, nullptr) || chunk == 0)
            break;
        total += chunk;
    }
    outBuf[total] = 0;
    CloseHandle(hRead);
    WaitForSingleObject(pi.hProcess, 120000);
    DWORD exitCode = 1;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    HeapFreeBytes(script);

    if (exitCode != 0 || !FileExists(outCrxPath)) return FALSE;

    SIZE_T o = 0;
    while (o < sizeof(outBuf) && outBuf[o] && outBuf[o] != '\r' && outBuf[o] != '\n') o++;
    outBuf[o] = 0;
    if (o < 32) return FALSE;

    *outExtId = Utf8ToWide(outBuf);
    return *outExtId != nullptr;
}
