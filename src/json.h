#pragma once

#include "common.h"

enum JsonType {
    JT_NULL = 0,
    JT_BOOL,
    JT_NUMBER,
    JT_STRING,
    JT_OBJECT,
    JT_ARRAY
};

struct JsonValue;

struct JsonPair {
    char* key;
    JsonValue* value;
    JsonPair* next;
};

struct JsonItem {
    JsonValue* value;
    JsonItem* next;
};

struct JsonValue {
    JsonType type;
    int boolVal;
    char* number;   /* stored as text for fidelity */
    char* string;
    JsonPair* object;
    JsonItem* array;
};

JsonValue* JsonParse(const char* text);
const char* JsonParseFailAt(const char* text);
void JsonFree(JsonValue* v);

JsonValue* JsonNewNull();
JsonValue* JsonNewBool(int b);
JsonValue* JsonNewNumber(const char* n);
JsonValue* JsonNewString(const char* s);
JsonValue* JsonNewObject();
JsonValue* JsonNewArray();

JsonValue* JsonObjectGet(JsonValue* obj, const char* key);
BOOL JsonObjectSet(JsonValue* obj, const char* key, JsonValue* val);
BOOL JsonObjectDelete(JsonValue* obj, const char* key);
BOOL JsonObjectHas(JsonValue* obj, const char* key);
int JsonObjectCount(JsonValue* obj);
BOOL JsonObjectIsEmpty(JsonValue* obj);

JsonValue* JsonArrayPush(JsonValue* arr, JsonValue* val);
int JsonArrayCount(JsonValue* arr);
BOOL JsonArrayIsEmpty(JsonValue* arr);

char* JsonSerialize(const JsonValue* v, int compact);
char* JsonSerializeObjectPairs(const JsonPair* pairs, int compact);
char* JsonEscapeString(const char* s);

void JsonRemoveEmpty(JsonValue* v);
void JsonSortKeys(JsonValue* v);
BOOL JsonHasValues(const JsonValue* v);

char* JsonGetSubtextForKey(const char* jsonText, const char* parentKey, const char* childKey);
