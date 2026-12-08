#pragma once

#include "common.h"

BOOL CrxGetVendorRoots(const WCHAR* browser, WCHAR** policyRoot, WCHAR** extRoot);
BOOL CrxRegistryAddAllowlist(const WCHAR* browser, const char* extIdUtf8);
BOOL CrxRegistryRemoveAllowlist(const WCHAR* browser, const char* extIdUtf8);
BOOL CrxRegistrySetExternalCrx(const WCHAR* browser, const char* extIdUtf8,
                               const WCHAR* crxPath, const char* version);
BOOL CrxRegistryClearExternalCrx(const WCHAR* browser, const char* extIdUtf8);
BOOL CrxRegistryInstall(const WCHAR* browser, const char* extIdUtf8,
                        const WCHAR* crxPath, const char* version);
BOOL CrxRegistryUninstall(const WCHAR* browser, const char* extIdUtf8);
