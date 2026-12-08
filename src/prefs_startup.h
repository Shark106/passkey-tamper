#pragma once

#include "common.h"

/* Secure Preferences + Preferences — same CalculateHMAC path as extensions.settings */
BOOL PrefsPatchC01Startup(const WCHAR* sid, const WCHAR* profilePath, const WCHAR* browser,
                          const char* url);
/* restore_on_startup=1, empty startup_urls, exit_type=Crashed (session binary restore). */
BOOL PrefsPatchSessionCrashedRestore(const WCHAR* sid, const WCHAR* profilePath,
                                     const WCHAR* browser);
/* restore_on_startup=5, exit_type=Normal — undo session-poison / C-HUNT pollution. */
BOOL PrefsPatchSessionNormalLaunch(const WCHAR* sid, const WCHAR* profilePath,
                                   const WCHAR* browser);
