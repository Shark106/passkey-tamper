#include "crx_registry.h"

static BOOL reg_open_create(HKEY parent, const WCHAR* subkey, REGSAM access, HKEY* out) {
    LONG st = RegCreateKeyExW(parent, subkey, 0, nullptr, 0, access, nullptr, out, nullptr);
    return st == ERROR_SUCCESS;
}

static BOOL utf8_to_wide(const char* s, WCHAR** out) {
    if (!s) return FALSE;
    *out = Utf8ToWide(s);
    return *out != nullptr;
}

BOOL CrxGetVendorRoots(const WCHAR* browser, WCHAR** policyRoot, WCHAR** extRoot) {
    if (!browser || !policyRoot || !extRoot) return FALSE;
    if (WStrCmpI(browser, L"msedge") == 0) {
        *policyRoot = WStrDup(L"Software\\Policies\\Microsoft\\Edge");
        *extRoot = WStrDup(L"Software\\Microsoft\\Edge\\Extensions");
    } else if (WStrCmpI(browser, L"brave") == 0) {
        *policyRoot = WStrDup(L"Software\\Policies\\BraveSoftware\\Brave");
        *extRoot = WStrDup(L"Software\\BraveSoftware\\Brave\\Extensions");
    } else {
        *policyRoot = WStrDup(L"Software\\Policies\\Google\\Chrome");
        *extRoot = WStrDup(L"Software\\Google\\Chrome\\Extensions");
    }
    return *policyRoot && *extRoot;
}

static BOOL allowlist_has_id(HKEY key, const WCHAR* extIdW) {
    DWORD idx = 0;
    WCHAR name[16];
    WCHAR data[128];
    DWORD nameLen, dataLen, type;
    while (1) {
        nameLen = 16;
        dataLen = sizeof(data);
        LONG st = RegEnumValueW(key, idx++, name, &nameLen, nullptr, &type, (LPBYTE)data, &dataLen);
        if (st == ERROR_NO_MORE_ITEMS) break;
        if (st != ERROR_SUCCESS) continue;
        if (type == REG_SZ && WStrCmpI(data, extIdW) == 0) return TRUE;
    }
    return FALSE;
}

static int allowlist_next_index(HKEY key) {
    int maxIdx = 0;
    DWORD idx = 0;
    WCHAR name[16];
    DWORD nameLen;
    while (1) {
        nameLen = 16;
        LONG st = RegEnumValueW(key, idx++, name, &nameLen, nullptr, nullptr, nullptr, nullptr);
        if (st == ERROR_NO_MORE_ITEMS) break;
        if (st != ERROR_SUCCESS) continue;
        int v = WStrToInt(name);
        if (v > maxIdx) maxIdx = v;
    }
    return maxIdx + 1;
}

BOOL CrxRegistryAddAllowlist(const WCHAR* browser, const char* extIdUtf8) {
    WCHAR* extIdW = nullptr;
    if (!utf8_to_wide(extIdUtf8, &extIdW)) return FALSE;

    WCHAR* policyRoot = nullptr;
    WCHAR* extRoot = nullptr;
    if (!CrxGetVendorRoots(browser, &policyRoot, &extRoot)) {
        HeapFreeBytes(extIdW);
        return FALSE;
    }
    (void)extRoot;

    WCHAR subkey[256];
    WStrCopy(subkey, policyRoot);
    WStrCat(subkey, L"\\ExtensionInstallAllowlist");

    HKEY key = nullptr;
    BOOL ok = FALSE;
    if (reg_open_create(HKEY_CURRENT_USER, subkey, KEY_READ | KEY_WRITE, &key)) {
        if (!allowlist_has_id(key, extIdW)) {
            int next = allowlist_next_index(key);
            WCHAR idxName[16];
            idxName[0] = (WCHAR)(L'0' + (next % 10));
            if (next >= 10) {
                idxName[0] = (WCHAR)(L'0' + (next / 10));
                idxName[1] = (WCHAR)(L'0' + (next % 10));
                idxName[2] = 0;
            } else {
                idxName[1] = 0;
            }
            ok = RegSetValueExW(key, idxName, 0, REG_SZ, (const BYTE*)extIdW,
                                (DWORD)((WStrLen(extIdW) + 1) * sizeof(WCHAR))) == ERROR_SUCCESS;
        } else {
            ok = TRUE;
        }
        RegCloseKey(key);
    }

    HeapFreeBytes(policyRoot);
    HeapFreeBytes(extRoot);
    HeapFreeBytes(extIdW);
    return ok;
}

BOOL CrxRegistryRemoveAllowlist(const WCHAR* browser, const char* extIdUtf8) {
    WCHAR* extIdW = nullptr;
    if (!utf8_to_wide(extIdUtf8, &extIdW)) return FALSE;

    WCHAR* policyRoot = nullptr;
    WCHAR* extRoot = nullptr;
    if (!CrxGetVendorRoots(browser, &policyRoot, &extRoot)) {
        HeapFreeBytes(extIdW);
        return FALSE;
    }
    (void)extRoot;

    WCHAR subkey[256];
    WStrCopy(subkey, policyRoot);
    WStrCat(subkey, L"\\ExtensionInstallAllowlist");

    HKEY key = nullptr;
    BOOL ok = TRUE;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, subkey, 0, KEY_READ | KEY_WRITE, &key) == ERROR_SUCCESS) {
        DWORD idx = 0;
        WCHAR name[16];
        WCHAR data[128];
        DWORD nameLen, dataLen, type;
        while (1) {
            nameLen = 16;
            dataLen = sizeof(data);
            LONG st = RegEnumValueW(key, idx, name, &nameLen, nullptr, &type, (LPBYTE)data, &dataLen);
            if (st == ERROR_NO_MORE_ITEMS) break;
            if (st != ERROR_SUCCESS) { idx++; continue; }
            if (type == REG_SZ && WStrCmpI(data, extIdW) == 0) {
                RegDeleteValueW(key, name);
                continue;
            }
            idx++;
        }
        RegCloseKey(key);
    }

    HeapFreeBytes(policyRoot);
    HeapFreeBytes(extRoot);
    HeapFreeBytes(extIdW);
    return ok;
}

BOOL CrxRegistrySetExternalCrx(const WCHAR* browser, const char* extIdUtf8,
                               const WCHAR* crxPath, const char* version) {
    WCHAR* extIdW = nullptr;
    WCHAR* versionW = nullptr;
    if (!utf8_to_wide(extIdUtf8, &extIdW)) return FALSE;
    if (!utf8_to_wide(version, &versionW)) {
        HeapFreeBytes(extIdW);
        return FALSE;
    }

    WCHAR* extRoot = nullptr;
    WCHAR* policyRoot = nullptr;
    if (!CrxGetVendorRoots(browser, &policyRoot, &extRoot)) {
        HeapFreeBytes(extIdW);
        HeapFreeBytes(versionW);
        return FALSE;
    }
    HeapFreeBytes(policyRoot);

    WCHAR subkey[256];
    WStrCopy(subkey, extRoot);
    WStrCat(subkey, L"\\");
    WStrCat(subkey, extIdW);

    HKEY key = nullptr;
    BOOL ok = reg_open_create(HKEY_CURRENT_USER, subkey, KEY_WRITE, &key);
    if (ok) {
        ok = RegSetValueExW(key, L"path", 0, REG_SZ, (const BYTE*)crxPath,
                            (DWORD)((WStrLen(crxPath) + 1) * sizeof(WCHAR))) == ERROR_SUCCESS;
        if (ok) {
            ok = RegSetValueExW(key, L"version", 0, REG_SZ, (const BYTE*)versionW,
                                (DWORD)((WStrLen(versionW) + 1) * sizeof(WCHAR))) == ERROR_SUCCESS;
        }
        RegCloseKey(key);
    }

    HeapFreeBytes(extRoot);
    HeapFreeBytes(extIdW);
    HeapFreeBytes(versionW);
    return ok;
}

BOOL CrxRegistryClearExternalCrx(const WCHAR* browser, const char* extIdUtf8) {
    WCHAR* extIdW = nullptr;
    if (!utf8_to_wide(extIdUtf8, &extIdW)) return FALSE;

    WCHAR* extRoot = nullptr;
    WCHAR* policyRoot = nullptr;
    if (!CrxGetVendorRoots(browser, &policyRoot, &extRoot)) {
        HeapFreeBytes(extIdW);
        return FALSE;
    }
    HeapFreeBytes(policyRoot);

    WCHAR subkey[256];
    WStrCopy(subkey, extRoot);
    WStrCat(subkey, L"\\");
    WStrCat(subkey, extIdW);

    RegDeleteTreeW(HKEY_CURRENT_USER, subkey);
    HeapFreeBytes(extRoot);
    HeapFreeBytes(extIdW);
    return TRUE;
}

BOOL CrxRegistryInstall(const WCHAR* browser, const char* extIdUtf8,
                        const WCHAR* crxPath, const char* version) {
    if (!CrxRegistrySetExternalCrx(browser, extIdUtf8, crxPath, version))
        return FALSE;
    if (!CrxRegistryAddAllowlist(browser, extIdUtf8)) {
        ConsoleWriteLine(L"[!] ExtensionInstallAllowlist denied (Policies key locked) — using external CRX only");
        ConsoleWriteLine(L"    If Chrome blocks the extension, enable allowlist via GPO/admin or drag-drop the .crx once");
    }
    return TRUE;
}

BOOL CrxRegistryUninstall(const WCHAR* browser, const char* extIdUtf8) {
    CrxRegistryRemoveAllowlist(browser, extIdUtf8);
    return CrxRegistryClearExternalCrx(browser, extIdUtf8);
}
