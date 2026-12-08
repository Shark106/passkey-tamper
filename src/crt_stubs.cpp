#include <Windows.h>
#include <stdarg.h>

#pragma function(memset, memcpy, memmove, memcmp, strlen, strncpy, strcmp, strncmp)
#pragma optimize("", off)

extern "C" void* memset(void* dst, int val, size_t count) {
    unsigned char* d = (unsigned char*)dst;
    unsigned char  v = (unsigned char)val;
    for (size_t i = 0; i < count; i++) d[i] = v;
    return dst;
}

extern "C" void* memcpy(void* dst, const void* src, size_t count) {
    if (!dst || !src || count == 0) return dst;
    unsigned char*       d = (unsigned char*)dst;
    const unsigned char* s = (const unsigned char*)src;
    for (size_t i = 0; i < count; i++) d[i] = s[i];
    return dst;
}

extern "C" void* memmove(void* dst, const void* src, size_t count) {
    unsigned char*       d = (unsigned char*)dst;
    const unsigned char* s = (const unsigned char*)src;
    if (d < s) {
        for (size_t i = 0; i < count; i++) d[i] = s[i];
    } else if (d > s) {
        for (size_t i = count; i > 0; i--) d[i - 1] = s[i - 1];
    }
    return dst;
}

extern "C" int memcmp(const void* a, const void* b, size_t count) {
    const unsigned char* pa = (const unsigned char*)a;
    const unsigned char* pb = (const unsigned char*)b;
    for (size_t i = 0; i < count; i++) {
        if (pa[i] != pb[i]) return (int)pa[i] - (int)pb[i];
    }
    return 0;
}

#pragma optimize("", on)

extern "C" int _fltused = 0;

static void StubAppend(char* out, int cap, int* pos, char c) {
    if (*pos + 1 < cap) out[(*pos)++] = c;
}

static void StubAppendStr(char* out, int cap, int* pos, const char* s) {
    if (!s) s = "(null)";
    while (*s && *pos + 1 < cap) out[(*pos)++] = *s++;
}

extern "C" int vsnprintf(char* out, size_t cap, const char* fmt, va_list ap) {
    if (!out || cap == 0) return 0;
    int pos = 0;
    if (!fmt) { out[0] = 0; return 0; }
    for (const char* p = fmt; *p; p++) {
        if (*p != '%') { StubAppend(out, (int)cap, &pos, *p); continue; }
        p++;
        if (*p == 's') StubAppendStr(out, (int)cap, &pos, va_arg(ap, const char*));
        else if (*p == 'd') {
            int v = va_arg(ap, int);
            char tmp[16]; int n = 0;
            unsigned u = (unsigned)(v < 0 ? -v : v);
            if (v == 0) tmp[n++] = '0';
            else while (u) { tmp[n++] = (char)('0' + (u % 10)); u /= 10; }
            if (v < 0) StubAppend(out, (int)cap, &pos, '-');
            for (int i = n - 1; i >= 0; i--) StubAppend(out, (int)cap, &pos, tmp[i]);
        } else if (*p == 'l' && p[1] == 'u') {
            p++;
            unsigned long v = va_arg(ap, unsigned long);
            char tmp[24]; int n = 0;
            if (v == 0) tmp[n++] = '0';
            else while (v) { tmp[n++] = (char)('0' + (v % 10)); v /= 10; }
            for (int i = n - 1; i >= 0; i--) StubAppend(out, (int)cap, &pos, tmp[i]);
        } else if (*p == '%') StubAppend(out, (int)cap, &pos, '%');
    }
    if (pos < (int)cap) out[pos] = 0; else out[cap - 1] = 0;
    return pos;
}

extern "C" size_t strlen(const char* s) {
    size_t n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

extern "C" char* strncpy(char* d, const char* s, size_t n) {
    if (!d || !s || !n) return d;
    size_t i = 0;
    for (; i < n && s[i]; i++) d[i] = s[i];
    for (; i < n; i++) d[i] = 0;
    return d;
}

extern "C" int strcmp(const char* a, const char* b) {
    if (!a && !b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    while (*a && *b && *a == *b) { a++; b++; }
    return (unsigned char)*a - (unsigned char)*b;
}

extern "C" int strncmp(const char* a, const char* b, size_t n) {
    if (!n) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (ca != cb) return (int)ca - (int)cb;
        if (!ca) break;
    }
    return 0;
}

extern "C" const char* strchr(const char* s, int c) {
    if (!s) return nullptr;
    char ch = (char)c;
    while (*s) { if (*s == ch) return s; s++; }
    return (ch == 0) ? s : nullptr;
}

extern "C" int snprintf(char* out, size_t cap, const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(out, cap, fmt, ap);
    va_end(ap);
    return n;
}
