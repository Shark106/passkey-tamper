#include "hmac_utils.h"
#include "json.h"
#include "prefs_io.h"

void ApplyHmacJsonReplacements(char* json) {
    if (!json) return;
    // Chrome canonical JSON: '<' -> <,  -> € (UTF-8).
    // Sequential global replaces are equivalent to the original single-pass
    // transform (the two patterns cannot overlap).
    char* step1 = ReplaceAllAAlloc(json, "<", "\\u003C");
    if (!step1) return;
    char* step2 = ReplaceAllAAlloc(step1, "\\u2122", "\xE2\x84\xA2");
    HeapFreeBytes(step1);
    if (!step2) return;
    MemCopy(json, step2, StrLen(step2) + 1);
    HeapFreeBytes(step2);
}

char* CalculateHMAC(JsonValue* value, const char* path, const char* sid, const unsigned char* seed, SIZE_T seedLen) {
    if (!value || !path || !sid) return nullptr;
    JsonRemoveEmpty(value);
    JsonSortKeys(value);
    char* json = JsonSerialize(value, 1);
    if (!json) return nullptr;
    ApplyHmacJsonReplacements(json);

    SIZE_T msgLen = StrLen(sid) + StrLen(path) + StrLen(json);
    char* msg = (char*)HeapAllocBytes(msgLen + 1);
    if (!msg) { HeapFreeBytes(json); return nullptr; }
    SIZE_T off = 0;
    MemCopy(msg + off, sid, StrLen(sid)); off += StrLen(sid);
    MemCopy(msg + off, path, StrLen(path)); off += StrLen(path);
    MemCopy(msg + off, json, StrLen(json)); off += StrLen(json);
    msg[off] = 0;

    unsigned char hash[32];
    HmacSha256(seed, seedLen, (const unsigned char*)msg, off, hash);
    char* hex = (char*)HeapAllocBytes(65);
    if (hex) BytesToHexUpper(hash, 32, hex);

    HeapFreeBytes(msg);
    HeapFreeBytes(json);
    return hex;
}

char* CalculateChromeDevMac(const unsigned char* seed, SIZE_T seedLen, const char* sid, const char* prefPath, JsonValue* prefValue) {
    if (!sid || !prefPath || !prefValue) return nullptr;
    char* serialized = JsonSerialize(prefValue, 1);
    if (!serialized) return nullptr;

    SIZE_T msgLen = StrLen(sid) + StrLen(prefPath) + StrLen(serialized);
    char* msg = (char*)HeapAllocBytes(msgLen + 1);
    if (!msg) { HeapFreeBytes(serialized); return nullptr; }
    SIZE_T off = 0;
    MemCopy(msg + off, sid, StrLen(sid)); off += StrLen(sid);
    MemCopy(msg + off, prefPath, StrLen(prefPath)); off += StrLen(prefPath);
    MemCopy(msg + off, serialized, StrLen(serialized)); off += StrLen(serialized);
    msg[off] = 0;

    unsigned char hash[32];
    HmacSha256(seed, seedLen, (const unsigned char*)msg, off, hash);
    char* hex = (char*)HeapAllocBytes(65);
    if (hex) BytesToHexLower(hash, 32, hex);

    HeapFreeBytes(msg);
    HeapFreeBytes(serialized);
    return hex;
}

static char* extract_protection_macs(const char* text) {
    return JsonGetSubtextForKey(text, "protection", "macs");
}

static char* remove_spaces(const char* s) {
    SIZE_T len = StrLen(s);
    char* out = (char*)HeapAllocBytes(len + 1);
    if (!out) return nullptr;
    SIZE_T o = 0;
    for (SIZE_T i = 0; i < len; i++) {
        if (s[i] != ' ') out[o++] = s[i];
    }
    out[o] = 0;
    return out;
}

char* CalcSuperMacFromMacs(JsonValue* macs, const char* sid, const unsigned char* seed, SIZE_T seedLen) {
    if (!macs || macs->type != JT_OBJECT || !sid) return nullptr;

    JsonSortKeys(macs);
    char* macsJson = JsonSerialize(macs, 1);
    if (!macsJson) return nullptr;

    char* compact = remove_spaces(macsJson);
    HeapFreeBytes(macsJson);
    if (!compact) return nullptr;

    SIZE_T msgLen = StrLen(sid) + StrLen(compact);
    char* msg = (char*)HeapAllocBytes(msgLen + 1);
    if (!msg) { HeapFreeBytes(compact); return nullptr; }
    SIZE_T off = 0;
    MemCopy(msg + off, sid, StrLen(sid)); off += StrLen(sid);
    MemCopy(msg + off, compact, StrLen(compact)); off += StrLen(compact);
    msg[off] = 0;

    unsigned char hash[32];
    HmacSha256(seed, seedLen, (const unsigned char*)msg, off, hash);
    char* hex = (char*)HeapAllocBytes(65);
    if (hex) BytesToHexUpper(hash, 32, hex);

    HeapFreeBytes(msg);
    HeapFreeBytes(compact);
    return hex;
}

char* CalcSuperMac(const WCHAR* filePath, const char* sid, const unsigned char* seed, SIZE_T seedLen, const WCHAR* browser) {
    char* text = nullptr;
    if (!PrefsReadUtf8(browser, filePath, &text, nullptr)) {
        DWORD rawLen = 0;
        WCHAR* wtext = ReadWholeFileUtf8(filePath, &rawLen);
        if (!wtext) return nullptr;
        text = WideToUtf8(wtext);
        HeapFreeBytes(wtext);
    }
    if (!text) return nullptr;

    char* macsJson = extract_protection_macs(text);
    HeapFreeBytes(text);
    if (!macsJson) return nullptr;

    /* Parse, sort keys, and re-serialize to match Chrome's base::WriteJson */
    JsonValue* macsObj = JsonParse(macsJson);
    HeapFreeBytes(macsJson);
    if (!macsObj) return nullptr;
    JsonSortKeys(macsObj);
    char* sortedJson = JsonSerialize(macsObj, 1);
    JsonFree(macsObj);
    if (!sortedJson) return nullptr;

    char* compact = remove_spaces(sortedJson);
    HeapFreeBytes(sortedJson);
    if (!compact) return nullptr;

    SIZE_T msgLen = StrLen(sid) + StrLen(compact);
    char* msg = (char*)HeapAllocBytes(msgLen + 1);
    if (!msg) { HeapFreeBytes(compact); return nullptr; }
    SIZE_T off = 0;
    MemCopy(msg + off, sid, StrLen(sid)); off += StrLen(sid);
    MemCopy(msg + off, compact, StrLen(compact)); off += StrLen(compact);
    msg[off] = 0;

    unsigned char hash[32];
    HmacSha256(seed, seedLen, (const unsigned char*)msg, off, hash);
    char* hex = (char*)HeapAllocBytes(65);
    if (hex) BytesToHexUpper(hash, 32, hex);

    HeapFreeBytes(msg);
    HeapFreeBytes(compact);
    return hex;
}
