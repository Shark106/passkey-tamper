#pragma once

#include "common.h"

struct JsonValue;

void LogLine(const WCHAR* msg);
void LogFmt(const WCHAR* prefix, const WCHAR* msg);

WCHAR* GetExtensionId(const WCHAR* extensionDir);
BOOL GetExtensionVersion(const WCHAR* extensionDir, char** outVersion);
BOOL ReadExtensionManifestJson(const WCHAR* extensionDir, JsonValue** outManifest);
char* ExtensionIdFromManifestKeyUtf8(const char* keyB64);
WCHAR* GetExtensionRelativePath(const char* extIdUtf8, const char* version);
WCHAR* GetExtensionDeployDir(const WCHAR* profilePath, const char* extIdUtf8, const char* version);
BOOL EnsureDirectoryTree(const WCHAR* path);
BOOL CopyDirectoryRecursive(const WCHAR* src, const WCHAR* dst);
BOOL RemoveDirectoryRecursive(const WCHAR* path);
WCHAR* ResolveExtensionKeyPem(const WCHAR* extensionPath);
BOOL GetPrefsPaths(const WCHAR* profilePath, WCHAR** securePrefs, WCHAR** prefs);

void GetUserProfiles(UserProfileList* out);
WCHAR* ResolveUserSid(const WCHAR* username, const WCHAR* existingSid);
BOOL IsBrowserSupported(const WCHAR* browser);
WCHAR* NormalizeBrowserKey(const WCHAR* browser);

WCHAR* GetModuleDirectory();
WCHAR* FindCruxExtensionRootNearExe();

#define CRUX_EXTENSION_SLOT_MAX 3

struct ExtensionSlotList {
    WCHAR* paths[CRUX_EXTENSION_SLOT_MAX];
    WCHAR slotName[CRUX_EXTENSION_SLOT_MAX][8];
    int count;
};

void ExtensionSlotListInit(ExtensionSlotList* list);
void ExtensionSlotListFree(ExtensionSlotList* list);
BOOL ListCruxExtensionSlots(ExtensionSlotList* out);
WCHAR* GetFirstCruxExtensionSlotPath();
