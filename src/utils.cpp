#include "utils.h"
#include "sha256.h"
#include "json.h"
#include <wincrypt.h>

#ifndef SECURITY_MAX_SID_SIZE
#define SECURITY_MAX_SID_SIZE 68
#endif

extern "C" BOOL WINAPI ConvertSidToStringSidW(PSID Sid, LPWSTR* StringSid);

void LogLine(const WCHAR* msg) {
    ConsoleWriteLine(msg);
}

void LogFmt(const WCHAR* prefix, const WCHAR* msg) {
    ConsoleWrite(prefix);
    ConsoleWrite(msg);
    ConsoleWrite(L"\r\n");
}

static WCHAR* extension_id_from_hash_bytes(const unsigned char* hash, SIZE_T hashLen) {
    WCHAR* extId = (WCHAR*)HeapAllocBytes(33 * sizeof(WCHAR));
    if (!extId) return nullptr;
    int idx = 0;
    for (SIZE_T i = 0; i < hashLen && idx < 32; i++) {
        unsigned char b = hash[i];
        extId[idx++] = (WCHAR)(L'a' + ((b >> 4) & 0xF));
        extId[idx++] = (WCHAR)(L'a' + (b & 0xF));
    }
    extId[idx] = 0;
    return extId;
}

static WCHAR* extension_id_from_path_legacy(const WCHAR* path) {
    SIZE_T wlen = WStrLen(path);
    SIZE_T blen = wlen * 2;
    unsigned char* bytes = (unsigned char*)HeapAllocBytes(blen);
    if (!bytes) return nullptr;
    for (SIZE_T i = 0; i < wlen; i++) {
        WCHAR ch = path[i];
        bytes[i * 2]     = (unsigned char)(ch & 0xFF);
        bytes[i * 2 + 1] = (unsigned char)((ch >> 8) & 0xFF);
    }
    Sha256Ctx ctx;
    Sha256Init(&ctx);
    Sha256Update(&ctx, bytes, blen);
    unsigned char hash[32];
    Sha256Final(&ctx, hash);
    HeapFreeBytes(bytes);
    return extension_id_from_hash_bytes(hash, 16);
}

char* ExtensionIdFromManifestKeyUtf8(const char* keyB64) {
    if (!keyB64 || !keyB64[0]) return nullptr;
    DWORD need = 0;
    if (!CryptStringToBinaryA(keyB64, 0, CRYPT_STRING_BASE64, nullptr, &need, nullptr, nullptr))
        return nullptr;
    unsigned char* der = (unsigned char*)HeapAllocBytes(need);
    if (!der) return nullptr;
    if (!CryptStringToBinaryA(keyB64, 0, CRYPT_STRING_BASE64, der, &need, nullptr, nullptr)) {
        HeapFreeBytes(der);
        return nullptr;
    }
    Sha256Ctx ctx;
    Sha256Init(&ctx);
    Sha256Update(&ctx, der, need);
    unsigned char hash[32];
    Sha256Final(&ctx, hash);
    HeapFreeBytes(der);

    char* extId = (char*)HeapAllocBytes(33);
    if (!extId) return nullptr;
    for (int i = 0; i < 16; i++) {
        extId[i * 2]     = (char)('a' + ((hash[i] >> 4) & 0xF));
        extId[i * 2 + 1] = (char)('a' + (hash[i] & 0xF));
    }
    extId[32] = 0;
    return extId;
}

BOOL ReadExtensionManifestJson(const WCHAR* extensionDir, JsonValue** outManifest) {
    if (!extensionDir || !outManifest) return FALSE;
    *outManifest = nullptr;
    WCHAR* manifestPath = PathCombine2(extensionDir, L"manifest.json");
    if (!manifestPath) return FALSE;
    DWORD len = 0;
    WCHAR* wtext = ReadWholeFileUtf8(manifestPath, &len);
    HeapFreeBytes(manifestPath);
    if (!wtext) return FALSE;
    char* text = WideToUtf8(wtext);
    HeapFreeBytes(wtext);
    if (!text) return FALSE;
    JsonValue* root = JsonParse(text);
    HeapFreeBytes(text);
    if (!root || root->type != JT_OBJECT) {
        JsonFree(root);
        return FALSE;
    }
    *outManifest = root;
    return TRUE;
}

BOOL GetExtensionVersion(const WCHAR* extensionDir, char** outVersion) {
    if (!outVersion) return FALSE;
    *outVersion = nullptr;
    JsonValue* manifest = nullptr;
    if (!ReadExtensionManifestJson(extensionDir, &manifest)) return FALSE;
    JsonValue* ver = JsonObjectGet(manifest, "version");
    JsonFree(manifest);
    if (!ver || ver->type != JT_STRING || !ver->string) return FALSE;
    *outVersion = StrDup(ver->string);
    return *outVersion != nullptr;
}

WCHAR* GetExtensionId(const WCHAR* extensionDir) {
    if (!extensionDir) return nullptr;
    /* Unpacked: stable ID from manifest "key"; Chrome needs developer_mode for non-store extensions. */
    JsonValue* manifest = nullptr;
    if (ReadExtensionManifestJson(extensionDir, &manifest)) {
        JsonValue* key = JsonObjectGet(manifest, "key");
        if (key && key->type == JT_STRING && key->string && key->string[0]) {
            char* extIdUtf8 = ExtensionIdFromManifestKeyUtf8(key->string);
            JsonFree(manifest);
            if (extIdUtf8) {
                WCHAR* extId = Utf8ToWide(extIdUtf8);
                HeapFreeBytes(extIdUtf8);
                return extId;
            }
        }
        JsonFree(manifest);
    }
    return extension_id_from_path_legacy(extensionDir);
}

WCHAR* GetExtensionRelativePath(const char* extIdUtf8, const char* version) {
    if (!extIdUtf8 || !version) return nullptr;
    char rel[128];
    SIZE_T idLen = StrLen(extIdUtf8);
    SIZE_T verLen = StrLen(version);
    if (idLen + verLen + 8 > sizeof(rel)) return nullptr;
    MemCopy(rel, extIdUtf8, idLen);
    rel[idLen] = '\\';
    MemCopy(rel + idLen + 1, version, verLen);
    rel[idLen + 1 + verLen] = '_';
    rel[idLen + 2 + verLen] = '0';
    rel[idLen + 3 + verLen] = 0;
    return Utf8ToWide(rel);
}

WCHAR* GetExtensionDeployDir(const WCHAR* profilePath, const char* extIdUtf8, const char* version) {
    if (!profilePath || !extIdUtf8 || !version) return nullptr;
    WCHAR* extIdW = Utf8ToWide(extIdUtf8);
    if (!extIdW) return nullptr;

    char verFolder[64];
    SIZE_T verLen = StrLen(version);
    if (verLen + 4 > sizeof(verFolder)) { HeapFreeBytes(extIdW); return nullptr; }
    MemCopy(verFolder, version, verLen);
    verFolder[verLen] = '_';
    verFolder[verLen + 1] = '0';
    verFolder[verLen + 2] = 0;

    WCHAR* verW = Utf8ToWide(verFolder);
    if (!verW) { HeapFreeBytes(extIdW); return nullptr; }

    WCHAR* extensionsRoot = PathCombine2(profilePath, L"Extensions");
    WCHAR* extDir = extensionsRoot ? PathCombine2(extensionsRoot, extIdW) : nullptr;
    WCHAR* out = extDir ? PathCombine2(extDir, verW) : nullptr;
    HeapFreeBytes(extensionsRoot);
    HeapFreeBytes(extDir);
    HeapFreeBytes(extIdW);
    HeapFreeBytes(verW);
    return out;
}

static BOOL should_skip_deploy_file(const WCHAR* name) {
    if (!name || !name[0]) return TRUE;
    if (WStrCmpI(name, L"key.pem") == 0) return TRUE;
    if (WStrCmpI(name, L".git") == 0) return TRUE;
    return FALSE;
}

WCHAR* ResolveExtensionKeyPem(const WCHAR* extensionPath) {
    if (!extensionPath) return nullptr;

    WCHAR* parent = PathGetParent(extensionPath);
    if (parent) {
        WCHAR* sibling = PathCombine2(parent, L"key.pem");
        if (sibling && FileExists(sibling)) {
            HeapFreeBytes(parent);
            return sibling;
        }
        HeapFreeBytes(sibling);
        WCHAR* keys = PathCombine2(parent, L"keys\\key.pem");
        if (keys && FileExists(keys)) {
            HeapFreeBytes(parent);
            return keys;
        }
        HeapFreeBytes(keys);
        HeapFreeBytes(parent);
    }

    WCHAR* exeDir = GetModuleDirectory();
    if (exeDir) {
        WCHAR* keys = PathCombine2(exeDir, L"keys\\key.pem");
        if (keys && FileExists(keys)) {
            HeapFreeBytes(exeDir);
            return keys;
        }
        HeapFreeBytes(keys);
        WCHAR* extKey = PathCombine2(exeDir, L"extension\\key.pem");
        if (extKey && FileExists(extKey)) {
            HeapFreeBytes(exeDir);
            return extKey;
        }
        HeapFreeBytes(extKey);
        HeapFreeBytes(exeDir);
    }
    return nullptr;
}

BOOL EnsureDirectoryTree(const WCHAR* path) {
    if (!path || !path[0]) return FALSE;
    if (DirExists(path)) return TRUE;

    WCHAR* dup = WStrDup(path);
    if (!dup) return FALSE;

    WCHAR* lastSlash = nullptr;
    for (WCHAR* p = dup; *p; p++) {
        if (*p == L'\\' || *p == L'/')
            lastSlash = p;
    }

    if (lastSlash && lastSlash > dup) {
        *lastSlash = 0;
        if (!EnsureDirectoryTree(dup)) {
            HeapFreeBytes(dup);
            return FALSE;
        }
    }

    BOOL ok = CreateDirectoryW(path, nullptr) != 0;
    if (!ok && GetLastError() != ERROR_ALREADY_EXISTS) {
        HeapFreeBytes(dup);
        return FALSE;
    }

    HeapFreeBytes(dup);
    return DirExists(path);
}

BOOL CopyDirectoryRecursive(const WCHAR* src, const WCHAR* dst) {
    if (!src || !dst) return FALSE;
    if (!EnsureDirectoryTree(dst)) return FALSE;

    WCHAR* search = PathCombine2(src, L"*");
    if (!search) return FALSE;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(search, &fd);
    HeapFreeBytes(search);
    if (h == INVALID_HANDLE_VALUE) return FALSE;

    BOOL ok = TRUE;
    do {
        if (fd.cFileName[0] == L'.' &&
            (fd.cFileName[1] == 0 || (fd.cFileName[1] == L'.' && fd.cFileName[2] == 0)))
            continue;
        if (should_skip_deploy_file(fd.cFileName)) continue;

        WCHAR* srcChild = PathCombine2(src, fd.cFileName);
        WCHAR* dstChild = PathCombine2(dst, fd.cFileName);
        if (!srcChild || !dstChild) { ok = FALSE; break; }

        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (!CopyDirectoryRecursive(srcChild, dstChild)) ok = FALSE;
        } else {
            if (!CopyFileOverwrite(srcChild, dstChild)) ok = FALSE;
        }
        HeapFreeBytes(srcChild);
        HeapFreeBytes(dstChild);
        if (!ok) break;
    } while (FindNextFileW(h, &fd));

    FindClose(h);
    return ok;
}

BOOL RemoveDirectoryRecursive(const WCHAR* path) {
    if (!path || !DirExists(path)) return TRUE;

    WCHAR* search = PathCombine2(path, L"*");
    if (!search) return FALSE;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(search, &fd);
    HeapFreeBytes(search);
    if (h == INVALID_HANDLE_VALUE) return FALSE;

    BOOL ok = TRUE;
    do {
        if (fd.cFileName[0] == L'.' &&
            (fd.cFileName[1] == 0 || (fd.cFileName[1] == L'.' && fd.cFileName[2] == 0)))
            continue;
        WCHAR* child = PathCombine2(path, fd.cFileName);
        if (!child) { ok = FALSE; break; }
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (!RemoveDirectoryRecursive(child)) ok = FALSE;
        } else if (!DeleteFileW(child)) {
            ok = FALSE;
        }
        HeapFreeBytes(child);
        if (!ok) break;
    } while (FindNextFileW(h, &fd));

    FindClose(h);
    if (!ok) return FALSE;
    return RemoveDirectoryW(path);
}

BOOL GetPrefsPaths(const WCHAR* profilePath, WCHAR** securePrefs, WCHAR** prefs) {
    if (!profilePath) return FALSE;
    *securePrefs = PathCombine2(profilePath, L"Secure Preferences");
    *prefs = PathCombine2(profilePath, L"Preferences");
    return *securePrefs && *prefs;
}

static WCHAR* get_users_root() {
    WCHAR userProfile[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(L"USERPROFILE", userProfile, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        WCHAR* parent = PathGetParent(userProfile);
        if (parent && DirExists(parent)) return parent;
        HeapFreeBytes(parent);
    }

    WCHAR sysDrive[16];
    if (GetEnvironmentVariableW(L"SystemDrive", sysDrive, 16) == 0)
        WStrCopy(sysDrive, L"C:");
    WCHAR* root = (WCHAR*)HeapAllocBytes(32 * sizeof(WCHAR));
    if (!root) return nullptr;
    WStrCopy(root, sysDrive);
    WStrCat(root, L"\\Users");
    return root;
}

static BOOL is_skipped_users_dir(const WCHAR* name) {
    if (!name || !name[0] || name[0] == L'.') return TRUE;
    static const WCHAR* skip[] = {
        L"Public", L"Default", L"Default User", L"All Users",
        L"DefaultAccount", L"WDAGUtilityAccount"
    };
    for (int i = 0; i < (int)(sizeof(skip) / sizeof(skip[0])); i++) {
        if (WStrCmpI(name, skip[i]) == 0) return TRUE;
    }
    return FALSE;
}

static BOOL is_accessible_user_profile(const WCHAR* profilePath) {
    WCHAR* appData = PathCombine2(profilePath, L"AppData");
    WCHAR* ntuser = PathCombine2(profilePath, L"NTUSER.DAT");
    BOOL ok = (appData && DirExists(appData)) || (ntuser && FileExists(ntuser));
    HeapFreeBytes(appData);
    HeapFreeBytes(ntuser);
    return ok;
}

static WCHAR* lookup_sid_for_username(const WCHAR* username) {
    if (!username || !username[0]) return nullptr;

    BYTE sidBuf[SECURITY_MAX_SID_SIZE];
    PSID psid = (PSID)sidBuf;
    DWORD sidLen = sizeof(sidBuf);
    WCHAR domain[256];
    DWORD domainLen = 256;
    SID_NAME_USE use;

    WCHAR dotted[300];
    WCHAR qualified[300];
    WCHAR machine[256];
    DWORD machineLen = 256;
    const WCHAR* attempts[3];
    int attemptCount = 2;
    attempts[0] = username;
    WStrCopy(dotted, L".\\");
    WStrCat(dotted, username);
    attempts[1] = dotted;
    if (GetComputerNameW(machine, &machineLen)) {
        WStrCopy(qualified, machine);
        WStrCat(qualified, L"\\");
        WStrCat(qualified, username);
        attempts[2] = qualified;
        attemptCount = 3;
    }

    for (int i = 0; i < attemptCount; i++) {
        if (!attempts[i]) continue;
        sidLen = sizeof(sidBuf);
        domainLen = 256;
        if (!LookupAccountNameW(nullptr, attempts[i], psid, &sidLen, domain, &domainLen, &use))
            continue;
        LPWSTR sidStr = nullptr;
        if (!ConvertSidToStringSidW(psid, &sidStr)) continue;
        WCHAR* out = WStrDup(sidStr);
        LocalFree(sidStr);
        return out;
    }
    return nullptr;
}

static WCHAR* sid_from_current_token() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return nullptr;
    DWORD needed = 0;
    GetTokenInformation(tok, TokenUser, nullptr, 0, &needed);
    BYTE* buf = (BYTE*)HeapAllocBytes(needed);
    WCHAR* out = nullptr;
    if (buf && GetTokenInformation(tok, TokenUser, buf, needed, &needed)) {
        TOKEN_USER* tu = (TOKEN_USER*)buf;
        LPWSTR sidStr = nullptr;
        if (ConvertSidToStringSidW(tu->User.Sid, &sidStr)) {
            out = WStrDup(sidStr);
            LocalFree(sidStr);
        }
    }
    HeapFreeBytes(buf);
    CloseHandle(tok);
    return out;
}

WCHAR* ResolveUserSid(const WCHAR* username, const WCHAR* existingSid) {
    if (existingSid && existingSid[0]) return WStrDup(existingSid);
    if (username && username[0]) {
        WCHAR* sid = lookup_sid_for_username(username);
        if (sid && sid[0]) return sid;
        HeapFreeBytes(sid);
        WCHAR* current = GetCurrentUserName();
        BOOL sameUser = current && WStrCmpI(current, username) == 0;
        HeapFreeBytes(current);
        if (sameUser) {
            WCHAR* tokSid = sid_from_current_token();
            if (tokSid && tokSid[0]) return tokSid;
            HeapFreeBytes(tokSid);
        }
        return WStrDup(L"");
    }
    WCHAR* tokSid = sid_from_current_token();
    return tokSid ? tokSid : WStrDup(L"");
}

void GetUserProfiles(UserProfileList* out) {
    UserProfileListInit(out);

    WCHAR* usersRoot = get_users_root();
    if (!usersRoot) return;

    WCHAR search[MAX_PATH];
    WStrCopy(search, usersRoot);
    WStrCat(search, L"\\*");

    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(search, &fd);
    if (hFind == INVALID_HANDLE_VALUE) {
        HeapFreeBytes(usersRoot);
        return;
    }

    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (is_skipped_users_dir(fd.cFileName)) continue;

        WCHAR* profilePath = PathCombine2(usersRoot, fd.cFileName);
        if (!profilePath) continue;
        if (!is_accessible_user_profile(profilePath)) {
            HeapFreeBytes(profilePath);
            continue;
        }

        WCHAR* sid = lookup_sid_for_username(fd.cFileName);
        if (!sid) sid = WStrDup(L"");

        UserProfile p;
        p.sid = sid;
        p.username = WStrDup(fd.cFileName);
        p.profilePath = profilePath;
        if (!UserProfileListPush(out, p)) {
            HeapFreeBytes(p.sid);
            HeapFreeBytes(p.username);
            HeapFreeBytes(p.profilePath);
        }
    } while (FindNextFileW(hFind, &fd));

    FindClose(hFind);
    HeapFreeBytes(usersRoot);
}

BOOL IsBrowserSupported(const WCHAR* browser) {
    if (!browser) return FALSE;
    if (WStrCmpI(browser, L"chrome") == 0 || WStrCmpI(browser, L"msedge") == 0 ||
        WStrCmpI(browser, L"brave") == 0)
        return TRUE;
    if (WStrCmpI(browser, L"all") == 0) return TRUE;
    if (WStrStrI(browser, L"edge")) return TRUE;
    if (WStrStrI(browser, L"brave")) return TRUE;
    if (WStrStrI(browser, L"chrome")) return TRUE;
    return FALSE;
}

WCHAR* NormalizeBrowserKey(const WCHAR* browser) {
    if (!browser) return WStrDup(L"chrome");
    if (WStrStrI(browser, L"edge")) return WStrDup(L"msedge");
    if (WStrStrI(browser, L"brave")) return WStrDup(L"brave");
    return WStrDup(L"chrome");
}

WCHAR* GetModuleDirectory() {
    WCHAR path[MAX_PATH];
    DWORD n = GetModuleFileNameW(nullptr, path, MAX_PATH);
    if (!n || n >= MAX_PATH) return nullptr;
    while (n > 0 && path[n - 1] != L'\\' && path[n - 1] != L'/') n--;
    if (n > 0) path[n - 1] = 0;
    return WStrDup(path);
}

static BOOL is_extension_directory(const WCHAR* path) {
    if (!path || !DirExists(path)) return FALSE;
    WCHAR* manifest = PathCombine2(path, L"manifest.json");
    BOOL ok = manifest && FileExists(manifest);
    HeapFreeBytes(manifest);
    return ok;
}

static BOOL should_skip_search_dir(const WCHAR* name) {
    if (!name || !name[0]) return TRUE;
    if (name[0] == L'.') return TRUE;
    if (WStrCmpI(name, L"node_modules") == 0) return TRUE;
    if (WStrCmpI(name, L"Windows") == 0) return TRUE;
    if (WStrCmpI(name, L"Program Files") == 0) return TRUE;
    if (WStrCmpI(name, L"Program Files (x86)") == 0) return TRUE;
    return FALSE;
}

static WCHAR* search_folder_named_extension(const WCHAR* root, int depth, int maxDepth) {
    if (!root || depth > maxDepth) return nullptr;

    WCHAR search[MAX_PATH * 2];
    WStrCopy(search, root);
    WStrCat(search, L"\\*");

    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(search, &fd);
    if (hFind == INVALID_HANDLE_VALUE) return nullptr;

    WCHAR* found = nullptr;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (should_skip_search_dir(fd.cFileName)) continue;

        WCHAR* sub = PathCombine2(root, fd.cFileName);
        if (!sub) continue;

        if (WStrCmpI(fd.cFileName, L"extension") == 0 && DirExists(sub)) {
            found = sub;
            break;
        }

        if (depth < maxDepth) {
            found = search_folder_named_extension(sub, depth + 1, maxDepth);
            if (found) {
                HeapFreeBytes(sub);
                break;
            }
        }
        HeapFreeBytes(sub);
    } while (FindNextFileW(hFind, &fd));

    FindClose(hFind);
    return found;
}

WCHAR* FindCruxExtensionRootNearExe() {
    WCHAR* exeDir = GetModuleDirectory();
    if (!exeDir) return nullptr;

    WCHAR* cur = WStrDup(exeDir);
    for (int level = 0; level < 8 && cur; level++) {
        WCHAR* found = search_folder_named_extension(cur, 0, 6);
        if (found) {
            HeapFreeBytes(exeDir);
            if (level > 0) HeapFreeBytes(cur);
            return found;
        }
        WCHAR* parent = PathGetParent(cur);
        if (level > 0) HeapFreeBytes(cur);
        cur = parent;
    }

    HeapFreeBytes(exeDir);
    HeapFreeBytes(cur);
    return nullptr;
}

void ExtensionSlotListInit(ExtensionSlotList* list) {
    if (!list) return;
    MemZero(list, sizeof(ExtensionSlotList));
}

void ExtensionSlotListFree(ExtensionSlotList* list) {
    if (!list) return;
    for (int i = 0; i < list->count; i++)
        HeapFreeBytes(list->paths[i]);
    ExtensionSlotListInit(list);
}

BOOL ListCruxExtensionSlots(ExtensionSlotList* out) {
    if (!out) return FALSE;
    ExtensionSlotListInit(out);

    WCHAR* root = FindCruxExtensionRootNearExe();
    if (!root) return FALSE;

    static const WCHAR* slots[] = { L"1", L"2", L"3" };
    for (int i = 0; i < CRUX_EXTENSION_SLOT_MAX; i++) {
        WCHAR* slotPath = PathCombine2(root, slots[i]);
        if (!slotPath || !is_extension_directory(slotPath)) {
            HeapFreeBytes(slotPath);
            continue;
        }
        out->paths[out->count] = slotPath;
        WStrCopy(out->slotName[out->count], slots[i]);
        out->count++;
    }

    HeapFreeBytes(root);
    return out->count > 0;
}

WCHAR* GetFirstCruxExtensionSlotPath() {
    ExtensionSlotList slots;
    ExtensionSlotListInit(&slots);
    if (!ListCruxExtensionSlots(&slots) || slots.count == 0) {
        ExtensionSlotListFree(&slots);
        return nullptr;
    }
    WCHAR* path = WStrDup(slots.paths[0]);
    ExtensionSlotListFree(&slots);
    return path;
}
