#pragma once

#include "common.h"

void CruxHandleDupResetSession();
void CruxHandleDupSetProfilePath(const WCHAR* profilePath);

BOOL CruxTryEnableDebugPrivilege();

BOOL CruxReadFileViaHandleDup(const WCHAR* browserProcName, const WCHAR* filePath,
                              BYTE** outBuf, DWORD* outSize);

BOOL CruxWriteFileViaHandleDup(const WCHAR* browserProcName, const WCHAR* filePath,
                               const void* data, DWORD size);

const WCHAR* CruxBrowserExeName(const WCHAR* browser);
