#pragma once

#include "common.h"

BOOL PrefsReadUtf8(const WCHAR* browser, const WCHAR* filePath, char** outUtf8, DWORD* outLen);
BOOL PrefsWriteUtf8(const WCHAR* browser, const WCHAR* filePath, const char* utf8);
BOOL PrefsFileExists(const WCHAR* browser, const WCHAR* filePath);
