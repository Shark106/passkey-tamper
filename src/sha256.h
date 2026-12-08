#pragma once

#include "common.h"

struct Sha256Ctx {
    unsigned int state[8];
    unsigned long long bitlen;
    unsigned char data[64];
    unsigned int datalen;
};

void Sha256Init(Sha256Ctx* ctx);
void Sha256Update(Sha256Ctx* ctx, const unsigned char* data, SIZE_T len);
void Sha256Final(Sha256Ctx* ctx, unsigned char hash[32]);

void HmacSha256(const unsigned char* key, SIZE_T keyLen,
                const unsigned char* msg, SIZE_T msgLen,
                unsigned char out[32]);

void BytesToHexUpper(const unsigned char* bytes, int n, char* out);
void BytesToHexLower(const unsigned char* bytes, int n, char* out);
