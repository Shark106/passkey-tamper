#pragma once

#include <Windows.h>

extern "C" void* memset(void* dst, int val, size_t count);
extern "C" void* memcpy(void* dst, const void* src, size_t count);
extern "C" void* memmove(void* dst, const void* src, size_t count);
extern "C" int   memcmp(const void* a, const void* b, size_t count);

static inline void* MemZero(void* p, size_t n) { return memset(p, 0, n); }
static inline void* MemCopy(void* d, const void* s, size_t n) { return memcpy(d, s, n); }

static inline void* HeapAllocBytes(SIZE_T n) {
    return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n);
}

static inline void HeapFreeBytes(void* p) {
    if (p) HeapFree(GetProcessHeap(), 0, p);
}

static inline void* HeapReallocBytes(void* p, SIZE_T n) {
    HANDLE heap = GetProcessHeap();
    if (!p) return HeapAlloc(heap, HEAP_ZERO_MEMORY, n);
    return HeapReAlloc(heap, HEAP_ZERO_MEMORY, p, n);
}

static inline SIZE_T WStrLen(const WCHAR* s) {
    if (!s) return 0;
    SIZE_T n = 0;
    while (s[n]) n++;
    return n;
}

static inline SIZE_T StrLen(const char* s) {
    if (!s) return 0;
    SIZE_T n = 0;
    while (s[n]) n++;
    return n;
}

static inline void WStrCopy(WCHAR* dst, const WCHAR* src) {
    if (!dst || !src) return;
    while (*src) *dst++ = *src++;
    *dst = 0;
}

static inline void WStrCat(WCHAR* dst, const WCHAR* src) {
    if (!dst || !src) return;
    dst += WStrLen(dst);
    while (*src) *dst++ = *src++;
    *dst = 0;
}

static inline int WStrCmp(const WCHAR* a, const WCHAR* b) {
    if (!a && !b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    while (*a && *b && *a == *b) { a++; b++; }
    return (int)*a - (int)*b;
}

static inline WCHAR WLower(WCHAR c) {
    if (c >= L'A' && c <= L'Z') return c + 32;
    return c;
}

static inline int WStrCmpI(const WCHAR* a, const WCHAR* b) {
    if (!a && !b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    while (*a && *b) {
        WCHAR ca = WLower(*a);
        WCHAR cb = WLower(*b);
        if (ca != cb) return (int)ca - (int)cb;
        a++; b++;
    }
    return (int)WLower(*a) - (int)WLower(*b);
}

static inline int WStrStartsWithI(const WCHAR* s, const WCHAR* prefix) {
    while (*prefix) {
        if (WLower(*s++) != WLower(*prefix++)) return 0;
    }
    return 1;
}

static inline WCHAR* WStrDup(const WCHAR* s) {
    SIZE_T n = WStrLen(s);
    WCHAR* d = (WCHAR*)HeapAllocBytes((n + 1) * sizeof(WCHAR));
    if (d) WStrCopy(d, s);
    return d;
}

static inline char* StrDup(const char* s) {
    SIZE_T n = StrLen(s);
    char* d = (char*)HeapAllocBytes(n + 1);
    if (d) {
        MemCopy(d, s, n);
        d[n] = 0;
    }
    return d;
}

/* Grow-safe replace; caller HeapFreeBytes() the result. */
static inline char* ReplaceAllAAlloc(const char* src, const char* from, const char* to) {
    if (!src) return nullptr;
    SIZE_T fl = StrLen(from);
    SIZE_T tl = StrLen(to);
    if (!fl) return StrDup(src);
    SIZE_T cap = StrLen(src) + 1;
    char* out = (char*)HeapAllocBytes(cap);
    if (!out) return nullptr;
    const char* r = src;
    char* w = out;
    while (*r) {
        if (!memcmp(r, from, fl)) {
            SIZE_T used = (SIZE_T)(w - out);
            SIZE_T need = used + tl + 1;
            if (need > cap) {
                SIZE_T ncap = need * 2;
                char* nb = (char*)HeapReallocBytes(out, ncap);
                if (!nb) {
                    HeapFreeBytes(out);
                    return nullptr;
                }
                out = nb;
                cap = ncap;
                w = out + used;
            }
            MemCopy(w, to, tl);
            w += tl;
            r += fl;
        } else {
            SIZE_T used = (SIZE_T)(w - out);
            if (used + 2 > cap) {
                SIZE_T ncap = cap * 2;
                char* nb = (char*)HeapReallocBytes(out, ncap);
                if (!nb) {
                    HeapFreeBytes(out);
                    return nullptr;
                }
                out = nb;
                cap = ncap;
                w = out + used;
            }
            *w++ = *r++;
        }
    }
    *w = 0;
    return out;
}

static inline WCHAR* WStrNDup(const WCHAR* s, SIZE_T n) {
    WCHAR* d = (WCHAR*)HeapAllocBytes((n + 1) * sizeof(WCHAR));
    if (d) {
        MemCopy(d, s, n * sizeof(WCHAR));
        d[n] = 0;
    }
    return d;
}

static inline void ToLowerInPlace(WCHAR* s) {
    while (*s) { *s = WLower(*s); s++; }
}

static inline int WStrToInt(const WCHAR* s) {
    int sign = 1;
    int val = 0;
    if (!s) return 0;
    while (*s == L' ' || *s == L'\t') s++;
    if (*s == L'-') { sign = -1; s++; }
    else if (*s == L'+') s++;
    while (*s >= L'0' && *s <= L'9') {
        val = val * 10 + (*s - L'0');
        s++;
    }
    return sign * val;
}

static inline WCHAR* Utf8ToWide(const char* utf8) {
    if (!utf8 || !*utf8) return WStrDup(L"");
    int need = MultiByteToWideChar(CP_UTF8, 0, utf8, -1, nullptr, 0);
    if (need <= 0) return nullptr;
    WCHAR* w = (WCHAR*)HeapAllocBytes((SIZE_T)need * sizeof(WCHAR));
    if (!w) return nullptr;
    MultiByteToWideChar(CP_UTF8, 0, utf8, -1, w, need);
    return w;
}

static inline char* WideToUtf8(const WCHAR* w) {
    if (!w || !*w) return StrDup("");
    int need = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (need <= 0) return nullptr;
    char* s = (char*)HeapAllocBytes((SIZE_T)need);
    if (!s) return nullptr;
    WideCharToMultiByte(CP_UTF8, 0, w, -1, s, need, nullptr, nullptr);
    return s;
}

static inline void ConsoleWrite(const WCHAR* s) {
    if (!s) return;
    DWORD n = (DWORD)WStrLen(s);
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD written = 0;
    if (WriteConsoleW(h, s, n, &written, nullptr) && written > 0) return;
    char* utf8 = WideToUtf8(s);
    if (!utf8) return;
    DWORD blen = (DWORD)StrLen(utf8);
    WriteFile(h, utf8, blen, &written, nullptr);
    HeapFreeBytes(utf8);
}

static inline void ConsoleWriteLine(const WCHAR* s) {
    ConsoleWrite(s);
    ConsoleWrite(L"\r\n");
}

static inline void ConsoleWriteA(const char* s) {
    WCHAR* w = Utf8ToWide(s);
    if (w) { ConsoleWrite(w); HeapFreeBytes(w); }
}

static inline void ConsoleWriteLineA(const char* s) {
    ConsoleWriteA(s);
    ConsoleWrite(L"\r\n");
}

static inline BOOL ConsoleReadLine(WCHAR* buf, DWORD cap) {
    if (!buf || cap < 2) return FALSE;
    DWORD read = 0;
    HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
    /* If stdin is redirected (pipe/file), use ReadFile instead of ReadConsoleW */
    DWORD mode = 0;
    if (!GetConsoleMode(h, &mode)) {
        /* Redirected stdin: read and buffer, return one line at a time */
        static char s_linebuf[4096];
        static DWORD s_linepos = 0;
        static DWORD s_linelen = 0;
        DWORD outLen = 0;
        buf[0] = 0;
        while (1) {
            /* If buffer exhausted, refill */
            if (s_linepos >= s_linelen) {
                s_linepos = 0;
                s_linelen = 0;
                if (!ReadFile(h, s_linebuf, sizeof(s_linebuf) - 1, &s_linelen, nullptr) || s_linelen == 0)
                    return outLen > 0;
                s_linebuf[s_linelen] = 0;
            }
            /* Extract one line */
            BOOL foundNL = FALSE;
            DWORD start = s_linepos;
            while (s_linepos < s_linelen) {
                if (s_linebuf[s_linepos] == '\n') { foundNL = TRUE; s_linepos++; break; }
                if (s_linebuf[s_linepos] == '\r') { s_linepos++; continue; }
                s_linepos++;
            }
            DWORD lineLen = s_linepos - start;
            if (foundNL) lineLen--;  /* exclude the \n */
            /* Also exclude trailing \r if present */
            while (lineLen > 0 && (s_linebuf[start + lineLen - 1] == '\r' || s_linebuf[start + lineLen - 1] == '\n')) lineLen--;
            /* Convert this line to wide */
            if (lineLen > 0) {
                int wlen = MultiByteToWideChar(CP_UTF8, 0, s_linebuf + start, (int)lineLen, buf + outLen, (int)cap - (int)outLen - 1);
                if (wlen > 0) outLen += (DWORD)wlen;
            }
            buf[outLen] = 0;
            return TRUE;
        }
    }
    if (!ReadConsoleW(h, buf, cap - 1, &read, nullptr)) return FALSE;
    if (read > 0 && buf[read - 1] == L'\n') read--;
    if (read > 0 && buf[read - 1] == L'\r') read--;
    buf[read] = 0;
    return TRUE;
}

static inline void TrimQuotes(WCHAR* s) {
    SIZE_T n = WStrLen(s);
    while (n > 0 && s[n - 1] == L' ') { s[--n] = 0; }
    SIZE_T i = 0;
    while (s[i] == L' ') i++;
    if (i > 0) WStrCopy(s, s + i);
    n = WStrLen(s);
    if (n >= 2 && s[0] == L'"' && s[n - 1] == L'"') {
        s[n - 1] = 0;
        WStrCopy(s, s + 1);
    }
}

static inline BOOL PathExists(const WCHAR* path) {
    DWORD attr = GetFileAttributesW(path);
    return attr != INVALID_FILE_ATTRIBUTES;
}

static inline BOOL DirExists(const WCHAR* path) {
    DWORD attr = GetFileAttributesW(path);
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY);
}

static inline BOOL FileExists(const WCHAR* path) {
    DWORD attr = GetFileAttributesW(path);
    return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

static inline WCHAR* PathCombine2(const WCHAR* a, const WCHAR* b) {
    SIZE_T la = WStrLen(a);
    SIZE_T lb = WStrLen(b);
    SIZE_T extra = (la > 0 && a[la - 1] != L'\\') ? 1 : 0;
    WCHAR* out = (WCHAR*)HeapAllocBytes((la + lb + extra + 1) * sizeof(WCHAR));
    if (!out) return nullptr;
    WStrCopy(out, a);
    if (extra) WStrCat(out, L"\\");
    WStrCat(out, b);
    return out;
}

static inline WCHAR* PathGetFileName(const WCHAR* path) {
    if (!path) return WStrDup(L"");
    const WCHAR* last = path;
    for (const WCHAR* p = path; *p; p++) {
        if (*p == L'\\' || *p == L'/') last = p + 1;
    }
    return WStrDup(last);
}

static inline WCHAR* PathGetParent(const WCHAR* path) {
    if (!path) return nullptr;
    SIZE_T n = WStrLen(path);
    WCHAR* tmp = WStrNDup(path, n);
    if (!tmp) return nullptr;
    while (n > 0 && (tmp[n - 1] == L'\\' || tmp[n - 1] == L'/')) tmp[--n] = 0;
    for (SIZE_T i = n; i > 0; i--) {
        if (tmp[i - 1] == L'\\' || tmp[i - 1] == L'/') {
            tmp[i - 1] = 0;
            return tmp;
        }
    }
    HeapFreeBytes(tmp);
    return nullptr;
}

static inline WCHAR* ReadWholeFileUtf8(const WCHAR* path, DWORD* outLen) {
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return nullptr;
    DWORD size = GetFileSize(h, nullptr);
    if (size == INVALID_FILE_SIZE) { CloseHandle(h); return nullptr; }
    char* raw = (char*)HeapAllocBytes(size + 1);
    if (!raw) { CloseHandle(h); return nullptr; }
    DWORD read = 0;
    BOOL ok = ReadFile(h, raw, size, &read, nullptr);
    CloseHandle(h);
    if (!ok) { HeapFreeBytes(raw); return nullptr; }
    raw[read] = 0;
    if (outLen) *outLen = read;
    WCHAR* w = Utf8ToWide(raw);
    HeapFreeBytes(raw);
    return w;
}

static inline BOOL WriteWholeFileUtf8(const WCHAR* path, const char* utf8) {
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    SIZE_T n = StrLen(utf8);
    DWORD written = 0;
    BOOL ok = WriteFile(h, utf8, (DWORD)n, &written, nullptr);
    CloseHandle(h);
    return ok && written == n;
}

static inline BOOL CopyFileOverwrite(const WCHAR* src, const WCHAR* dst) {
    return CopyFileW(src, dst, FALSE);
}

static inline BOOL DeleteFileIfExists(const WCHAR* path) {
    if (!FileExists(path)) return TRUE;
    return DeleteFileW(path);
}

static inline WCHAR* GetArgValue(const WCHAR* arg, const WCHAR* prefix) {
    SIZE_T plen = WStrLen(prefix);
    if (!WStrStartsWithI(arg, prefix)) return nullptr;
    WCHAR* v = WStrDup(arg + plen);
    if (v) TrimQuotes(v);
    return v;
}

static inline WCHAR* GetSystemDriveRoot() {
    WCHAR sysDir[MAX_PATH];
    UINT n = GetSystemDirectoryW(sysDir, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return WStrDup(L"C:");
    for (UINT i = 0; i < n; i++) {
        if (sysDir[i] == L'\\') {
            return WStrNDup(sysDir, i);
        }
    }
    return WStrDup(L"C:");
}

static inline WCHAR* GetCurrentUserName() {
    WCHAR buf[256];
    DWORD sz = 256;
    if (!GetUserNameW(buf, &sz)) return WStrDup(L"");
    return WStrDup(buf);
}

static inline WCHAR* WStrStrI(const WCHAR* hay, const WCHAR* needle) {
    if (!hay || !needle || !*needle) return (WCHAR*)hay;
    SIZE_T nlen = WStrLen(needle);
    for (const WCHAR* p = hay; *p; p++) {
        SIZE_T i = 0;
        for (; i < nlen && p[i]; i++) {
            if (WLower(p[i]) != WLower(needle[i])) break;
        }
        if (i == nlen) return (WCHAR*)p;
    }
    return nullptr;
}

static inline WCHAR* TrimSidForHmac(const WCHAR* sid) {
    if (!sid) return nullptr;
    const WCHAR* last = nullptr;
    for (const WCHAR* p = sid; *p; p++) {
        if (*p == L'-') last = p;
    }
    if (!last) return WStrDup(sid);
    return WStrNDup(sid, (SIZE_T)(last - sid));
}

struct WStrList {
    WCHAR* value;
    WStrList* next;
};

static inline void WStrListPush(WStrList** head, WCHAR* value) {
    WStrList* n = (WStrList*)HeapAllocBytes(sizeof(WStrList));
    if (!n) { HeapFreeBytes(value); return; }
    n->value = value;
    n->next = *head;
    *head = n;
}

static inline void WStrListFree(WStrList* head) {
    while (head) {
        WStrList* n = head->next;
        HeapFreeBytes(head->value);
        HeapFreeBytes(head);
        head = n;
    }
}

struct UserProfile {
    WCHAR* sid;
    WCHAR* username;
    WCHAR* profilePath;
};

struct UserProfileList {
    UserProfile* items;
    int count;
    int cap;
};

static inline void UserProfileListInit(UserProfileList* l) {
    l->items = nullptr;
    l->count = 0;
    l->cap = 0;
}

static inline BOOL UserProfileListPush(UserProfileList* l, UserProfile p) {
    if (l->count >= l->cap) {
        int nc = l->cap ? l->cap * 2 : 8;
        UserProfile* ni = (UserProfile*)HeapReallocBytes(l->items, (SIZE_T)nc * sizeof(UserProfile));
        if (!ni) return FALSE;
        l->items = ni;
        l->cap = nc;
    }
    l->items[l->count++] = p;
    return TRUE;
}

static inline void UserProfileListFree(UserProfileList* l) {
    for (int i = 0; i < l->count; i++) {
        HeapFreeBytes(l->items[i].sid);
        HeapFreeBytes(l->items[i].username);
        HeapFreeBytes(l->items[i].profilePath);
    }
    HeapFreeBytes(l->items);
    l->items = nullptr;
    l->count = 0;
    l->cap = 0;
}

struct BrowserProfile {
    WCHAR* browser;
    WCHAR* profileName;
    WCHAR* profilePath;
};

struct BrowserProfileList {
    BrowserProfile* items;
    int count;
    int cap;
};

static inline void BrowserProfileListInit(BrowserProfileList* l) {
    l->items = nullptr;
    l->count = 0;
    l->cap = 0;
}

static inline BOOL BrowserProfileListPush(BrowserProfileList* l, BrowserProfile p) {
    if (l->count >= l->cap) {
        int nc = l->cap ? l->cap * 2 : 8;
        BrowserProfile* ni = (BrowserProfile*)HeapReallocBytes(l->items, (SIZE_T)nc * sizeof(BrowserProfile));
        if (!ni) return FALSE;
        l->items = ni;
        l->cap = nc;
    }
    l->items[l->count++] = p;
    return TRUE;
}

static inline void BrowserProfileListFree(BrowserProfileList* l) {
    for (int i = 0; i < l->count; i++) {
        HeapFreeBytes(l->items[i].browser);
        HeapFreeBytes(l->items[i].profileName);
        HeapFreeBytes(l->items[i].profilePath);
    }
    HeapFreeBytes(l->items);
    l->items = nullptr;
    l->count = 0;
    l->cap = 0;
}

static inline BOOL OutputIsHangul(WCHAR c) {
    return (c >= 0xAC00 && c <= 0xD7A3) || (c >= 0x1100 && c <= 0x11FF) ||
           (c >= 0x3131 && c <= 0x318E);
}

static inline BOOL OutputIsAllowedAscii(WCHAR c) {
    if (c >= L'0' && c <= L'9') return TRUE;
    if (c >= L'A' && c <= L'Z') return TRUE;
    if (c >= L'a' && c <= L'z') return TRUE;
    if (c == L' ' || c == L'\t' || c == L'\n' || c == L'\r') return TRUE;
    switch (c) {
    case L'.': case L',': case L':': case L';': case L'!': case L'?':
    case L'-': case L'_': case L'/': case L'\\': case L'(': case L')':
    case L'[': case L']': case L'=': case L'+': case L'*': case L'#':
    case L'@': case L'%': case L'&': case L'\'': case L'"': case L'`':
    case L'|': case L'<': case L'>':
        return TRUE;
    default:
        return FALSE;
    }
}

static inline WCHAR OutputMapSpecial(WCHAR c) {
    switch (c) {
    case L'\u2014': case L'\u2013': case L'\u2212': return L'-';
    case L'\u2192': return L'>';
    case L'\u2190': return L'<';
    case L'\u2191': case L'\u2193': return L' ';
    case L'\u00B7': case L'\u2022': case L'\u25CF': return L' ';
    case L'\u25A0': case L'\u25A1': case L'\u25AA': case L'\u25AB': return L' ';
    case L'\u2500': case L'\u2501': case L'\u2502': case L'\u2503': return L'-';
    case L'\u2026': return L'.';
    default: return c;
    }
}

static inline void OutputSanitizeW(WCHAR* s) {
    if (!s) return;
    WCHAR* dst = s;
    for (const WCHAR* p = s; *p; p++) {
        if (*p == L'\u2026') {
            *dst++ = L'.';
            *dst++ = L'.';
            *dst++ = L'.';
            continue;
        }
        WCHAR c = OutputMapSpecial(*p);
        if (OutputIsAllowedAscii(c) || OutputIsHangul(c))
            *dst++ = c;
    }
    *dst = 0;
    for (WCHAR* p = s; *p; p++) {
        if (*p == L' ' && p > s && p[-1] == L' ') {
            WStrCopy(p, p + 1);
            p--;
        }
    }
}
