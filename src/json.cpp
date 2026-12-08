#include "json.h"

static const char* skip_ws(const char* p) {
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    return p;
}

static char* parse_string(const char** pp) {
    const char* p = *pp;
    if (*p != '"') return nullptr;
    p++;
    SIZE_T cap = 64, len = 0;
    char* out = (char*)HeapAllocBytes(cap);
    if (!out) return nullptr;
    while (*p) {
        char c = *p++;
        if (c == '"') {
            out[len] = 0;
            *pp = p;
            return out;
        }
        if (c == '\\') {
            c = *p++;
            if (c == 'u') {
                unsigned int cp = 0;
                for (int i = 0; i < 4; i++) {
                    char h = *p++;
                    cp <<= 4;
                    if (h >= '0' && h <= '9') cp |= (unsigned)(h - '0');
                    else if (h >= 'a' && h <= 'f') cp |= (unsigned)(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F') cp |= (unsigned)(h - 'A' + 10);
                }
                if (cp <= 0x7F) {
                    if (len + 1 >= cap) { cap *= 2; out = (char*)HeapReallocBytes(out, cap); }
                    out[len++] = (char)cp;
                } else if (cp <= 0x7FF) {
                    if (len + 2 >= cap) { cap *= 2; out = (char*)HeapReallocBytes(out, cap); }
                    out[len++] = (char)(0xC0 | (cp >> 6));
                    out[len++] = (char)(0x80 | (cp & 0x3F));
                } else {
                    if (len + 3 >= cap) { cap *= 2; out = (char*)HeapReallocBytes(out, cap); }
                    out[len++] = (char)(0xE0 | (cp >> 12));
                    out[len++] = (char)(0x80 | ((cp >> 6) & 0x3F));
                    out[len++] = (char)(0x80 | (cp & 0x3F));
                }
                continue;
            }
            switch (c) {
                case '"': c = '"'; break;
                case '\\': c = '\\'; break;
                case '/': c = '/'; break;
                case 'b': c = '\b'; break;
                case 'f': c = '\f'; break;
                case 'n': c = '\n'; break;
                case 'r': c = '\r'; break;
                case 't': c = '\t'; break;
                default: break;
            }
        }
        if (len + 1 >= cap) { cap *= 2; out = (char*)HeapReallocBytes(out, cap); }
        out[len++] = c;
    }
    HeapFreeBytes(out);
    return nullptr;
}

static int strcmp_key(const char* a, const char* b) {
    if (!a || !b) return a != b;
    while (*a && *b && *a == *b) { a++; b++; }
    return *a != *b;
}

static const char* strstr_key(const char* hay, const char* needle) {
    SIZE_T nlen = StrLen(needle);
    for (const char* p = hay; *p; p++) {
        int eq = 1;
        for (SIZE_T i = 0; i < nlen; i++) {
            if (p[i] != needle[i]) { eq = 0; break; }
        }
        if (!eq) continue;
        if (p == hay || p[-1] == '"' || p[-1] == '{' || p[-1] == ',' || p[-1] == ' ') {
            char after = p[nlen];
            if (after == '"' || after == ':' || after == ' ') return p;
        }
    }
    return nullptr;
}

static JsonValue* parse_value(const char** pp);

static JsonValue* parse_number(const char** pp) {
    const char* start = *pp;
    if (*start == '-') start++;
    while (*start >= '0' && *start <= '9') start++;
    if (*start == '.') {
        start++;
        while (*start >= '0' && *start <= '9') start++;
    }
    if (*start == 'e' || *start == 'E') {
        start++;
        if (*start == '+' || *start == '-') start++;
        while (*start >= '0' && *start <= '9') start++;
    }
    SIZE_T n = (SIZE_T)(start - *pp);
    char* num = (char*)HeapAllocBytes(n + 1);
    if (!num) return nullptr;
    MemCopy(num, *pp, n);
    num[n] = 0;
    *pp = start;
    JsonValue* v = (JsonValue*)HeapAllocBytes(sizeof(JsonValue));
    if (!v) { HeapFreeBytes(num); return nullptr; }
    MemZero(v, sizeof(JsonValue));
    v->type = JT_NUMBER;
    v->number = num;
    return v;
}

static JsonValue* parse_array(const char** pp) {
    const char* p = *pp;
    if (*p != '[') return nullptr;
    p = skip_ws(p + 1);
    JsonValue* arr = JsonNewArray();
    if (!arr) return nullptr;
    if (*p == ']') { *pp = p + 1; return arr; }
    while (1) {
        JsonValue* item = parse_value(&p);
        if (!item) { JsonFree(arr); return nullptr; }
        JsonArrayPush(arr, item);
        p = skip_ws(p);
        if (*p == ']') { *pp = p + 1; return arr; }
        if (*p != ',') { JsonFree(arr); return nullptr; }
        p = skip_ws(p + 1);
    }
}

static JsonValue* parse_object(const char** pp) {
    const char* p = *pp;
    if (*p != '{') return nullptr;
    p = skip_ws(p + 1);
    JsonValue* obj = JsonNewObject();
    if (!obj) return nullptr;
    if (*p == '}') { *pp = p + 1; return obj; }
    while (1) {
        p = skip_ws(p);
        char* key = parse_string(&p);
        if (!key) { JsonFree(obj); return nullptr; }
        p = skip_ws(p);
        if (*p != ':') { HeapFreeBytes(key); JsonFree(obj); return nullptr; }
        p = skip_ws(p + 1);
        JsonValue* val = parse_value(&p);
        if (!val) { HeapFreeBytes(key); JsonFree(obj); return nullptr; }
        JsonObjectSet(obj, key, val);
        HeapFreeBytes(key);
        p = skip_ws(p);
        if (*p == '}') { *pp = p + 1; return obj; }
        if (*p != ',') { JsonFree(obj); return nullptr; }
        p = skip_ws(p + 1);
    }
}

static JsonValue* parse_value(const char** pp) {
    const char* p = skip_ws(*pp);
    if (*p == '{') {
        JsonValue* v = parse_object(&p);
        if (v) *pp = p;
        return v;
    }
    if (*p == '[') {
        JsonValue* v = parse_array(&p);
        if (v) *pp = p;
        return v;
    }
    if (*p == '"') {
        char* s = parse_string(&p);
        if (!s) return nullptr;
        JsonValue* v = JsonNewString(s);
        HeapFreeBytes(s);
        *pp = p;
        return v;
    }
    if ((*p >= '0' && *p <= '9') || *p == '-') {
        JsonValue* v = parse_number(&p);
        *pp = p;
        return v;
    }
    if (p[0] == 't' && p[1] == 'r' && p[2] == 'u' && p[3] == 'e') {
        *pp = p + 4;
        return JsonNewBool(1);
    }
    if (p[0] == 'f' && p[1] == 'a' && p[2] == 'l' && p[3] == 's' && p[4] == 'e') {
        *pp = p + 5;
        return JsonNewBool(0);
    }
    if (p[0] == 'n' && p[1] == 'u' && p[2] == 'l' && p[3] == 'l') {
        *pp = p + 4;
        return JsonNewNull();
    }
    return nullptr;
}

static const char* g_json_fail_at = nullptr;

const char* JsonParseFailAt(const char* text) {
    g_json_fail_at = nullptr;
    if (!text) return text;
    const char* p = text;
    JsonValue* v = parse_value(&p);
    if (v) { JsonFree(v); return nullptr; }
    return g_json_fail_at ? g_json_fail_at : p;
}

JsonValue* JsonParse(const char* text) {
    if (!text) return nullptr;
    const char* p = text;
    g_json_fail_at = p;
    JsonValue* v = parse_value(&p);
    if (!v) g_json_fail_at = p;
    else g_json_fail_at = nullptr;
    return v;
}

void JsonFree(JsonValue* v) {
    if (!v) return;
    switch (v->type) {
        case JT_NUMBER: HeapFreeBytes(v->number); break;
        case JT_STRING: HeapFreeBytes(v->string); break;
        case JT_OBJECT: {
            JsonPair* p = v->object;
            while (p) {
                JsonPair* n = p->next;
                HeapFreeBytes(p->key);
                JsonFree(p->value);
                HeapFreeBytes(p);
                p = n;
            }
            break;
        }
        case JT_ARRAY: {
            JsonItem* it = v->array;
            while (it) {
                JsonItem* n = it->next;
                JsonFree(it->value);
                HeapFreeBytes(it);
                it = n;
            }
            break;
        }
        default: break;
    }
    HeapFreeBytes(v);
}

JsonValue* JsonNewNull() {
    JsonValue* v = (JsonValue*)HeapAllocBytes(sizeof(JsonValue));
    if (!v) return nullptr;
    MemZero(v, sizeof(JsonValue));
    v->type = JT_NULL;
    return v;
}

JsonValue* JsonNewBool(int b) {
    JsonValue* v = (JsonValue*)HeapAllocBytes(sizeof(JsonValue));
    if (!v) return nullptr;
    MemZero(v, sizeof(JsonValue));
    v->type = JT_BOOL;
    v->boolVal = b ? 1 : 0;
    return v;
}

JsonValue* JsonNewNumber(const char* n) {
    JsonValue* v = (JsonValue*)HeapAllocBytes(sizeof(JsonValue));
    if (!v) return nullptr;
    MemZero(v, sizeof(JsonValue));
    v->type = JT_NUMBER;
    v->number = StrDup(n ? n : "0");
    return v;
}

JsonValue* JsonNewString(const char* s) {
    JsonValue* v = (JsonValue*)HeapAllocBytes(sizeof(JsonValue));
    if (!v) return nullptr;
    MemZero(v, sizeof(JsonValue));
    v->type = JT_STRING;
    v->string = StrDup(s ? s : "");
    return v;
}

JsonValue* JsonNewObject() {
    JsonValue* v = (JsonValue*)HeapAllocBytes(sizeof(JsonValue));
    if (!v) return nullptr;
    MemZero(v, sizeof(JsonValue));
    v->type = JT_OBJECT;
    return v;
}

JsonValue* JsonNewArray() {
    JsonValue* v = (JsonValue*)HeapAllocBytes(sizeof(JsonValue));
    if (!v) return nullptr;
    MemZero(v, sizeof(JsonValue));
    v->type = JT_ARRAY;
    return v;
}

JsonValue* JsonObjectGet(JsonValue* obj, const char* key) {
    if (!obj || obj->type != JT_OBJECT || !key) return nullptr;
    for (JsonPair* p = obj->object; p; p = p->next) {
        if (!strcmp_key(p->key, key)) return p->value;
    }
    return nullptr;
}

BOOL JsonObjectSet(JsonValue* obj, const char* key, JsonValue* val) {
    if (!obj || obj->type != JT_OBJECT || !key || !val) return FALSE;
    for (JsonPair* p = obj->object; p; p = p->next) {
        int eq = 1;
        for (SIZE_T i = 0; ; i++) {
            if ((p->key ? p->key[i] : 0) != key[i]) { eq = 0; break; }
            if (key[i] == 0) break;
        }
        if (eq) {
            JsonFree(p->value);
            p->value = val;
            return TRUE;
        }
    }
    JsonPair* np = (JsonPair*)HeapAllocBytes(sizeof(JsonPair));
    if (!np) return FALSE;
    np->key = StrDup(key);
    np->value = val;
    np->next = nullptr;
    if (!obj->object) {
        obj->object = np;
    } else {
        JsonPair* tail = obj->object;
        while (tail->next) tail = tail->next;
        tail->next = np;
    }
    return TRUE;
}

BOOL JsonObjectDelete(JsonValue* obj, const char* key) {
    if (!obj || obj->type != JT_OBJECT || !key) return FALSE;
    JsonPair** link = &obj->object;
    while (*link) {
        if (!strcmp_key((*link)->key, key)) {
            JsonPair* dead = *link;
            *link = dead->next;
            JsonFree(dead->value);
            HeapFreeBytes(dead->key);
            HeapFreeBytes(dead);
            return TRUE;
        }
        link = &(*link)->next;
    }
    return FALSE;
}

BOOL JsonObjectHas(JsonValue* obj, const char* key) {
    return JsonObjectGet(obj, key) != nullptr;
}

int JsonObjectCount(JsonValue* obj) {
    if (!obj || obj->type != JT_OBJECT) return 0;
    int n = 0;
    for (JsonPair* p = obj->object; p; p = p->next) n++;
    return n;
}

BOOL JsonObjectIsEmpty(JsonValue* obj) {
    return JsonObjectCount(obj) == 0;
}

JsonValue* JsonArrayPush(JsonValue* arr, JsonValue* val) {
    if (!arr || arr->type != JT_ARRAY) return nullptr;
    JsonItem* it = (JsonItem*)HeapAllocBytes(sizeof(JsonItem));
    if (!it) return nullptr;
    it->value = val;
    it->next = nullptr;
    if (!arr->array) {
        arr->array = it;
    } else {
        JsonItem* tail = arr->array;
        while (tail->next) tail = tail->next;
        tail->next = it;
    }
    return val;
}

int JsonArrayCount(JsonValue* arr) {
    if (!arr || arr->type != JT_ARRAY) return 0;
    int n = 0;
    for (JsonItem* it = arr->array; it; it = it->next) n++;
    return n;
}

BOOL JsonArrayIsEmpty(JsonValue* arr) {
    return JsonArrayCount(arr) == 0;
}

BOOL JsonHasValues(const JsonValue* v) {
    if (!v) return FALSE;
    switch (v->type) {
        case JT_NULL: return FALSE;
        case JT_BOOL:
        case JT_NUMBER:
        case JT_STRING: return TRUE;
        case JT_OBJECT: return !JsonObjectIsEmpty((JsonValue*)v);
        case JT_ARRAY: return !JsonArrayIsEmpty((JsonValue*)v);
    }
    return FALSE;
}

void JsonRemoveEmpty(JsonValue* v) {
    if (!v) return;
    if (v->type == JT_OBJECT) {
        JsonPair* prev = nullptr;
        JsonPair* p = v->object;
        while (p) {
            JsonRemoveEmpty(p->value);
            int remove = 0;
            if (p->value->type == JT_OBJECT && JsonObjectIsEmpty(p->value)) remove = 1;
            else if (p->value->type == JT_ARRAY && JsonArrayIsEmpty(p->value)) remove = 1;
            else if (p->value->type == JT_STRING && p->value->string && p->value->string[0] == 0) remove = 1;
            else if (p->value->type == JT_NULL) remove = 1;

            if (remove) {
                JsonPair* dead = p;
                if (prev) prev->next = p->next;
                else v->object = p->next;
                p = p->next;
                HeapFreeBytes(dead->key);
                JsonFree(dead->value);
                HeapFreeBytes(dead);
            } else {
                prev = p;
                p = p->next;
            }
        }
    } else if (v->type == JT_ARRAY) {
        JsonItem* prev = nullptr;
        JsonItem* it = v->array;
        while (it) {
            JsonRemoveEmpty(it->value);
            int remove = 0;
            if (it->value->type == JT_OBJECT && JsonObjectIsEmpty(it->value)) remove = 1;
            else if (it->value->type == JT_ARRAY && JsonArrayIsEmpty(it->value)) remove = 1;
            else if (it->value->type == JT_STRING && it->value->string && it->value->string[0] == 0) remove = 1;
            else if (it->value->type == JT_NULL) remove = 1;

            if (remove) {
                JsonItem* dead = it;
                if (prev) prev->next = it->next;
                else v->array = it->next;
                it = it->next;
                JsonFree(dead->value);
                HeapFreeBytes(dead);
            } else {
                prev = it;
                it = it->next;
            }
        }
    }
}

/* Sort object key-value pairs by key (lexicographic), recursively. */
/* Matches Chromium's base::flat_map ordering used by base::WriteJson. */
void JsonSortKeys(JsonValue* v) {
    if (!v) return;
    if (v->type == JT_OBJECT) {
        /* Collect pairs into array */
        int n = 0;
        for (JsonPair* p = v->object; p; p = p->next) n++;
        if (n > 1) {
            JsonPair** arr = (JsonPair**)HeapAllocBytes(sizeof(JsonPair*) * n);
            if (arr) {
                int i = 0;
                for (JsonPair* p = v->object; p; p = p->next) arr[i++] = p;
                /* Simple insertion sort by key (stable, lexicographic) */
                for (i = 1; i < n; i++) {
                    JsonPair* tmp = arr[i];
                    int j = i - 1;
                    while (j >= 0 && strcmp(arr[j]->key, tmp->key) > 0) {
                        arr[j + 1] = arr[j];
                        j--;
                    }
                    arr[j + 1] = tmp;
                }
                /* Rebuild linked list */
                for (i = 0; i < n - 1; i++) arr[i]->next = arr[i + 1];
                arr[n - 1]->next = nullptr;
                v->object = arr[0];
                HeapFreeBytes(arr);
            }
        }
        /* Recursively sort nested objects/arrays */
        for (JsonPair* p = v->object; p; p = p->next) JsonSortKeys(p->value);
    } else if (v->type == JT_ARRAY) {
        for (JsonItem* it = v->array; it; it = it->next) JsonSortKeys(it->value);
    }
}

static SIZE_T ser_grow(char** buf, SIZE_T* cap, SIZE_T need) {
    if (*cap >= need) return *cap;
    SIZE_T nc = *cap ? *cap * 2 : 256;
    while (nc < need) nc *= 2;
    char* nb = (char*)HeapReallocBytes(*buf, nc);
    if (!nb) return 0;
    *buf = nb;
    *cap = nc;
    return nc;
}

static void ser_append(char** buf, SIZE_T* cap, SIZE_T* len, const char* s) {
    SIZE_T sl = StrLen(s);
    ser_grow(buf, cap, *len + sl + 1);
    MemCopy(*buf + *len, s, sl);
    *len += sl;
    (*buf)[*len] = 0;
}

static void ser_append_ch(char** buf, SIZE_T* cap, SIZE_T* len, char c) {
    ser_grow(buf, cap, *len + 2);
    (*buf)[(*len)++] = c;
    (*buf)[*len] = 0;
}

char* JsonEscapeString(const char* s) {
    SIZE_T cap = 64, len = 0;
    char* out = (char*)HeapAllocBytes(cap);
    if (!out) return nullptr;
    ser_append_ch(&out, &cap, &len, '"');
    for (SIZE_T i = 0; s && s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        const char* esc = nullptr;
        char buf[8];
        if (c == '"') esc = "\\\"";
        else if (c == '<') esc = "\\u003C";
        else if (c == '\\') esc = "\\\\";
        else if (c == '\b') esc = "\\b";
        else if (c == '\f') esc = "\\f";
        else if (c == '\n') esc = "\\n";
        else if (c == '\r') esc = "\\r";
        else if (c == '\t') esc = "\\t";
        else if (c < 0x20) {
            buf[0] = '\\'; buf[1] = 'u'; buf[2] = '0'; buf[3] = '0';
            buf[4] = "0123456789abcdef"[(c >> 4) & 0xF];
            buf[5] = "0123456789abcdef"[c & 0xF];
            buf[6] = 0;
            esc = buf;
        }
        if (esc) ser_append(&out, &cap, &len, esc);
        else ser_append_ch(&out, &cap, &len, (char)c);
    }
    ser_append_ch(&out, &cap, &len, '"');
    return out;
}

static void serialize_value(const JsonValue* v, char** buf, SIZE_T* cap, SIZE_T* len, int compact);

static void serialize_object(const JsonPair* pairs, char** buf, SIZE_T* cap, SIZE_T* len, int compact) {
    ser_append_ch(buf, cap, len, '{');
    int first = 1;
    for (const JsonPair* p = pairs; p; p = p->next) {
        if (!first) ser_append_ch(buf, cap, len, ',');
        first = 0;
        char* ek = JsonEscapeString(p->key);
        if (ek) { ser_append(buf, cap, len, ek); HeapFreeBytes(ek); }
        ser_append_ch(buf, cap, len, ':');
        serialize_value(p->value, buf, cap, len, compact);
    }
    ser_append_ch(buf, cap, len, '}');
}

static void serialize_value(const JsonValue* v, char** buf, SIZE_T* cap, SIZE_T* len, int compact) {
    if (!v) { ser_append(buf, cap, len, "null"); return; }
    switch (v->type) {
        case JT_NULL: ser_append(buf, cap, len, "null"); break;
        case JT_BOOL: ser_append(buf, cap, len, v->boolVal ? "true" : "false"); break;
        case JT_NUMBER: ser_append(buf, cap, len, v->number ? v->number : "0"); break;
        case JT_STRING: {
            char* es = JsonEscapeString(v->string ? v->string : "");
            if (es) { ser_append(buf, cap, len, es); HeapFreeBytes(es); }
            break;
        }
        case JT_OBJECT: serialize_object(v->object, buf, cap, len, compact); break;
        case JT_ARRAY: {
            ser_append_ch(buf, cap, len, '[');
            int first = 1;
            for (JsonItem* it = v->array; it; it = it->next) {
                if (!first) ser_append_ch(buf, cap, len, ',');
                first = 0;
                serialize_value(it->value, buf, cap, len, compact);
            }
            ser_append_ch(buf, cap, len, ']');
            break;
        }
    }
}

char* JsonSerialize(const JsonValue* v, int compact) {
    (void)compact;
    char* buf = (char*)HeapAllocBytes(256);
    if (!buf) return nullptr;
    SIZE_T cap = 256, len = 0;
    buf[0] = 0;
    serialize_value(v, &buf, &cap, &len, 1);
    return buf;
}

char* JsonSerializeObjectPairs(const JsonPair* pairs, int compact) {
    (void)compact;
    char* buf = (char*)HeapAllocBytes(256);
    if (!buf) return nullptr;
    SIZE_T cap = 256, len = 0;
    buf[0] = 0;
    serialize_object(pairs, &buf, &cap, &len, 1);
    return buf;
}

char* JsonGetSubtextForKey(const char* jsonText, const char* parentKey, const char* childKey) {
    if (!jsonText || !parentKey || !childKey) return nullptr;
    SIZE_T pkLen = StrLen(parentKey);
    SIZE_T ckLen = StrLen(childKey);
    const char* p = jsonText;
    while ((p = strstr_key(p, parentKey)) != nullptr) {
        p += pkLen;
        p = skip_ws(p);
        if (*p != ':') continue;
        p = skip_ws(p + 1);
        if (*p != '{') continue;
        const char* objStart = p;
        int depth = 0;
        const char* q = p;
        while (*q) {
            if (*q == '{') depth++;
            else if (*q == '}') {
                depth--;
                if (depth == 0) {
                    const char* inner = strstr_key(objStart, childKey);
                    if (inner && inner < q) {
                        inner += ckLen;
                        inner = skip_ws(inner);
                        if (*inner == ':') {
                            inner = skip_ws(inner + 1);
                            const char* valStart = inner;
                            if (*inner == '{') {
                                int d2 = 0;
                                const char* r = inner;
                                while (*r) {
                                    if (*r == '{') d2++;
                                    else if (*r == '}') {
                                        d2--;
                                        if (d2 == 0) {
                                            SIZE_T n = (SIZE_T)(r - valStart + 1);
                                            char* out = (char*)HeapAllocBytes(n + 1);
                                            if (!out) return nullptr;
                                            MemCopy(out, valStart, n);
                                            out[n] = 0;
                                            return out;
                                        }
                                    }
                                    r++;
                                }
                            }
                        }
                    }
                    break;
                }
            }
            q++;
        }
        p++;
    }
    return nullptr;
}
