#include "profiles.h"



BOOL GetLocalAppDataPath(WCHAR* out, SIZE_T cap) {

    if (!out || cap < 2) return FALSE;

    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", out, (DWORD)cap);

    if (n > 0 && n < cap) return TRUE;

    n = ExpandEnvironmentStringsW(L"%LOCALAPPDATA%", out, (DWORD)cap);

    return n > 0 && n < cap;

}



static BOOL path_is_dir(const WCHAR* path) {

    if (!path || !path[0]) return FALSE;

    DWORD attr = GetFileAttributesW(path);

    if (attr == INVALID_FILE_ATTRIBUTES) return FALSE;

    return (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;

}



static BOOL path_is_file(const WCHAR* path) {

    if (!path || !path[0]) return FALSE;

    DWORD attr = GetFileAttributesW(path);

    if (attr == INVALID_FILE_ATTRIBUTES) return FALSE;

    return (attr & FILE_ATTRIBUTE_DIRECTORY) == 0;

}



static void path_join3(WCHAR* out, const WCHAR* a, const WCHAR* b, const WCHAR* c) {

    WStrCopy(out, a);

    SIZE_T len = WStrLen(out);

    if (len > 0 && out[len - 1] != L'\\') WStrCat(out, L"\\");

    WStrCat(out, b);

    if (c && c[0]) {

        len = WStrLen(out);

        if (len > 0 && out[len - 1] != L'\\') WStrCat(out, L"\\");

        WStrCat(out, c);

    }

}



static BOOL profile_dir_valid(const WCHAR* profilePath) {

    if (!path_is_dir(profilePath)) return FALSE;



    WCHAR probe[MAX_PATH * 2];

    static const WCHAR* files[] = {

        L"Preferences", L"Secure Preferences", L"Login Data",

        L"Network\\Cookies", L"Cookies", L"History", L"Web Data",

    };

    for (int i = 0; i < (int)(sizeof(files) / sizeof(files[0])); i++) {

        path_join3(probe, profilePath, files[i], nullptr);

        if (path_is_file(probe)) return TRUE;

    }

    return FALSE;

}



static BOOL is_excluded_subdir(const WCHAR* name) {

    if (!name || !name[0] || name[0] == L'.') return TRUE;

    static const WCHAR* skip[] = {

        L"AutofillStates", L"BrowserMetrics", L"CertificateRevocation",

        L"component_crx_cache", L"Crash Reports", L"Crashpad", L"CrashpadMetrics",

        L"extensions", L"File System", L"GCM Store", L"GPUCache", L"GrShaderCache",

        L"hyphen-data", L"Local Extension Settings", L"MEIPreload",

        L"Notification Resources", L"OnDeviceHeadSuggestModel", L"OpenCookieDatabase",

        L"OptGuideOnDeviceModel", L"OptimizationGuide", L"Origin Trials",

        L"Platform Notifications", L"Safe Browsing", L"SafetyTips",

        L"segmentation_platform", L"ShaderCache", L"SSLErrorAssistant",

        L"Subresource Filter", L"SwReporter", L"ThirdPartyModuleList",

        L"TpcdMetadata", L"TrustTokenKeyCommitments", L"Webstore Downloads",

        L"WidevineCdm", L"RecoveryImproved", L"PKIMetadata", L"FirstPartySetsPreloaded",

        L"ClientSidePhishing", L"DesktopSharingHub", L"Download Service",

        L"ElevationDiagnostics", L"First Run", L"lockfile",

        L"ActorSafetyLists", L"AmountExtractionHeuristicRegexes", L"CaptchaProviders",

        L"Crowd Deny", L"DeferredBrowserMetrics", L"extensions_crx_cache",

        L"FileTypePolicies", L"GPUPersistentCache", L"OptGuideOnDeviceClassifierModel",

        L"OptimizationHints", L"optimization_guide_model_store",

        L"PlatformExperienceHelperMetrics", L"PrivacySandboxAttestationsPreloaded",

        L"WasmTtsEngine", L"ZxcvbnData",

        L"System Profile", L"Guest Profile",

    };

    for (int i = 0; i < (int)(sizeof(skip) / sizeof(skip[0])); i++) {

        if (WStrCmpI(name, skip[i]) == 0) return TRUE;

    }

    return FALSE;

}



static BOOL already_listed(const WCHAR paths[][MAX_PATH], int count, const WCHAR* path) {

    for (int i = 0; i < count; i++) {

        if (WStrCmpI(paths[i], path) == 0) return TRUE;

    }

    return FALSE;

}



static void try_add_profile(const WCHAR* userDataDir, const WCHAR* folderName,

                            WCHAR names[][64], WCHAR paths[][MAX_PATH], int& count, int maxCount) {

    if (count >= maxCount || !userDataDir || !folderName || !folderName[0]) return;

    if (is_excluded_subdir(folderName)) return;



    WCHAR pPath[MAX_PATH * 2];

    path_join3(pPath, userDataDir, folderName, nullptr);

    if (already_listed(paths, count, pPath)) return;

    if (!profile_dir_valid(pPath)) return;



    WStrCopy(paths[count], pPath);

    WStrCopy(names[count], folderName);

    count++;

}



int ListChromiumProfiles(const WCHAR* userDataDir, WCHAR names[][64], WCHAR paths[][MAX_PATH], int maxCount) {

    int count = 0;

    if (!userDataDir || !userDataDir[0] || maxCount <= 0) return 0;

    if (!path_is_dir(userDataDir)) return 0;



    try_add_profile(userDataDir, L"Default", names, paths, count, maxCount);



    WCHAR search[MAX_PATH * 2];

    WStrCopy(search, userDataDir);

    WStrCat(search, L"\\*");



    WIN32_FIND_DATAW fd;

    HANDLE h = FindFirstFileW(search, &fd);

    if (h != INVALID_HANDLE_VALUE) {

        do {

            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;

            if (fd.cFileName[0] == L'.') continue;

            if (WStrCmpI(fd.cFileName, L"Default") == 0) continue;

            try_add_profile(userDataDir, fd.cFileName, names, paths, count, maxCount);

        } while (FindNextFileW(h, &fd));

        FindClose(h);

    }



    return count;

}



static void scan_user_data_dir(const WCHAR* browserName, const WCHAR* userDataDir, BrowserProfileList* out) {

    if (!path_is_dir(userDataDir)) return;



    WCHAR names[32][64];

    WCHAR paths[32][MAX_PATH];

    int n = ListChromiumProfiles(userDataDir, names, paths, 32);

    for (int i = 0; i < n; i++) {

        BrowserProfile bp;

        bp.browser = WStrDup(browserName);

        bp.profileName = WStrDup(names[i]);

        bp.profilePath = WStrDup(paths[i]);

        if (!BrowserProfileListPush(out, bp)) {

            HeapFreeBytes(bp.browser);

            HeapFreeBytes(bp.profileName);

            HeapFreeBytes(bp.profilePath);

            break;

        }

    }

}



static BOOL browser_filter_match(const WCHAR* browserName, const WCHAR* filter) {

    if (!filter || !filter[0] || WStrCmpI(filter, L"all") == 0) return TRUE;

    if (WStrCmpI(filter, L"edge") == 0 || WStrCmpI(filter, L"msedge") == 0)

        return WStrStrI(browserName, L"edge") != nullptr;

    if (WStrCmpI(filter, L"chrome") == 0)

        return WStrStrI(browserName, L"chrome") != nullptr;

    if (WStrCmpI(filter, L"brave") == 0)

        return WStrStrI(browserName, L"brave") != nullptr;

    return WStrCmpI(browserName, filter) == 0;

}



void FindBrowserProfilesLocalAppData(BrowserProfileList* out, const WCHAR* browserFilter) {

    BrowserProfileListInit(out);



    WCHAR local[MAX_PATH];

    if (!GetLocalAppDataPath(local, MAX_PATH)) return;



    WCHAR ud[MAX_PATH * 2];



    if (browser_filter_match(L"chrome", browserFilter)) {

        path_join3(ud, local, L"Google", L"Chrome\\User Data");

        scan_user_data_dir(L"chrome", ud, out);

    }

    if (browser_filter_match(L"chrome beta", browserFilter)) {

        path_join3(ud, local, L"Google", L"Chrome SxS\\User Data");

        scan_user_data_dir(L"chrome beta", ud, out);

    }

    if (browser_filter_match(L"msedge", browserFilter)) {

        path_join3(ud, local, L"Microsoft", L"Edge\\User Data");

        scan_user_data_dir(L"msedge", ud, out);

    }

    if (browser_filter_match(L"msedge beta", browserFilter)) {

        path_join3(ud, local, L"Microsoft", L"Edge SxS\\User Data");

        scan_user_data_dir(L"msedge beta", ud, out);

    }

    if (browser_filter_match(L"brave", browserFilter)) {

        path_join3(ud, local, L"BraveSoftware", L"Brave-Browser\\User Data");

        scan_user_data_dir(L"brave", ud, out);

    }

}


