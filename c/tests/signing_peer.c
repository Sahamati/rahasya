#include "RahasyaSigning.h"

#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define B64 sodium_base64_VARIANT_URLSAFE_NO_PADDING
static const unsigned char payload[] = { 0, 1, 2, 3, 255 };

static int sign(const RahasyaSigningKey *key, RahasyaSigningPurpose purpose)
{
    if (purpose == RAHASYA_SIGN_JWS) {
        char token[8192];
        if (!rahasya_sign_jws(key, payload, sizeof payload, token, sizeof token)) return 1;
        puts(token);
    } else {
        unsigned char signature[RAHASYA_SIGN_SIGNATURE_BYTES];
        char encoded[8192];
        if (!rahasya_sign_detached(key, payload, sizeof payload, signature)) return 1;
        puts(sodium_bin2base64(encoded, sizeof encoded, signature, sizeof signature, B64));
    }
    return 0;
}

static int verify(const RahasyaSigningKey *key, RahasyaSigningPurpose purpose)
{
    char value[8192];
    if (!fgets(value, sizeof value, stdin)) return 1;
    char *newline = strchr(value, '\n');
    if (!newline) return 1;
    *newline = '\0';
    const unsigned char *public_key = rahasya_signing_public(key);
    if (purpose == RAHASYA_SIGN_JWS) return !rahasya_verify_jws(public_key, value);
    unsigned char signature[RAHASYA_SIGN_SIGNATURE_BYTES];
    size_t length;
    return sodium_base642bin(signature, sizeof signature, value, strlen(value), NULL, &length, NULL, B64)
        || length != sizeof signature || !rahasya_verify_detached(public_key, payload, sizeof payload, signature);
}

int main(int argc, char **argv)
{
    if (argc != 6) return 1;
    RahasyaSigningPurpose purpose;
    if (strcmp(argv[1], "jws") == 0) purpose = RAHASYA_SIGN_JWS;
    else if (strcmp(argv[1], "detached") == 0) purpose = RAHASYA_SIGN_DETACHED;
    else return 1;
    RahasyaSigningKey *key = rahasya_signing_open_file(argv[2], argv[3], purpose, argv[4]);
    if (!key) return 1;
    int status = strcmp(argv[5], "sign") == 0 ? sign(key, purpose)
        : strcmp(argv[5], "verify") == 0 ? verify(key, purpose) : 1;
    rahasya_signing_close(key);
    return status;
}
