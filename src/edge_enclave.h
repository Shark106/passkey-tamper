#pragma once

#include "common.h"

/* Seal Edge ESS session blobs (restore_on_startup / startup_urls) via prefs_enclave_x64.dll. */
BOOL EdgeEnclavePatchStartup(const WCHAR* sid, const WCHAR* profilePath, const char* url);

/* Debug: unseal existing blobs to log (returns FALSE if enclave unavailable). */
BOOL EdgeEnclaveProbe(const WCHAR* profilePath);
