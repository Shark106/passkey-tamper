#pragma once

#include "common.h"

BOOL GetLocalAppDataPath(WCHAR* out, SIZE_T cap);
void FindBrowserProfilesLocalAppData(BrowserProfileList* out, const WCHAR* browserFilter);
int ListChromiumProfiles(const WCHAR* userDataDir, WCHAR names[][64], WCHAR paths[][MAX_PATH], int maxCount);
