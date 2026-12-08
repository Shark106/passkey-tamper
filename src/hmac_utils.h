#pragma once

#include "json.h"
#include "sha256.h"

char* CalculateHMAC(JsonValue* value, const char* path, const char* sid, const unsigned char* seed, SIZE_T seedLen);
char* CalculateChromeDevMac(const unsigned char* seed, SIZE_T seedLen, const char* sid, const char* prefPath, JsonValue* prefValue);
char* CalcSuperMac(const WCHAR* filePath, const char* sid, const unsigned char* seed, SIZE_T seedLen, const WCHAR* browser);
char* CalcSuperMacFromMacs(JsonValue* macs, const char* sid, const unsigned char* seed, SIZE_T seedLen);

void ApplyHmacJsonReplacements(char* json);
