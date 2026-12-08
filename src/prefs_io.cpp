#include "prefs_io.h"

BOOL PrefsFileExists(const WCHAR* browser, const WCHAR* filePath) {
    (void)browser;
    return FileExists(filePath);
}

BOOL PrefsReadUtf8(const WCHAR* browser, const WCHAR* filePath, char** outUtf8, DWORD* outLen) {
    (void)browser;
    *outUtf8 = nullptr;
    if (outLen) *outLen = 0;

    DWORD rawLen = 0;
    WCHAR* wtext = ReadWholeFileUtf8(filePath, &rawLen);
    if (!wtext) return FALSE;

    char* utf8 = WideToUtf8(wtext);
    HeapFreeBytes(wtext);
    if (!utf8) return FALSE;

    *outUtf8 = utf8;
    if (outLen) *outLen = (DWORD)StrLen(utf8);
    return TRUE;
}

BOOL PrefsWriteUtf8(const WCHAR* browser, const WCHAR* filePath, const char* utf8) {
    (void)browser;
    if (!utf8) return FALSE;
    SIZE_T n = StrLen(utf8);

    if (WriteWholeFileUtf8(filePath, utf8)) return TRUE;

    HANDLE h = CreateFileW(filePath, GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return FALSE;

    DWORD written = 0;
    BOOL ok = WriteFile(h, utf8, (DWORD)n, &written, nullptr);
    CloseHandle(h);
    return ok && written == n;
}

