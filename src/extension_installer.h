#pragma once

#include "common.h"

BOOL ExtensionInstall(const WCHAR* sid, const WCHAR* extensionPath, const WCHAR* extensionId,
                      const WCHAR* profilePath, const WCHAR* browser);
BOOL ExtensionRevert(const WCHAR* profilePath, const WCHAR* browser,
                     const WCHAR* sid, const WCHAR* extensionId);
BOOL ExtensionInstallCrx(const WCHAR* extensionPath, const WCHAR* browser, WCHAR** outExtId);
BOOL ExtensionRevertCrx(const WCHAR* browser, const char* extIdUtf8, const WCHAR* crxPath);
WCHAR* ExtensionGetCrxPath(const char* extIdUtf8);
