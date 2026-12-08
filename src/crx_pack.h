#pragma once

#include "common.h"

BOOL CrxPackExtension(const WCHAR* extensionDir, const WCHAR* keyPemPath,
                      const WCHAR* outCrxPath, WCHAR** outExtId);
