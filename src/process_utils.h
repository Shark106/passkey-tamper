#pragma once

#include "common.h"

BOOL ProcessIsRunning(const WCHAR* processName, const WCHAR* sid, const WCHAR* profilePath);
void ProcessCloseAll(const WCHAR* processName, const WCHAR* sid, const WCHAR* profilePath);
WCHAR* ProcessFindBrowserExe(const WCHAR* browser);
WCHAR* ProcessFindUserDataDir(const WCHAR* profilePath);
void ProcessRestartBrowser(const WCHAR* exePath, const WCHAR* userDataDir);
