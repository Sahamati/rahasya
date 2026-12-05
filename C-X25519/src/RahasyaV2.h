#ifndef RAHASYA_V2_H
#define RAHASYA_V2_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RAHASYA_V2_SUITE_MLKEM1024 "rahasya-hpke-mlkem1024-hkdf-sha512-aes256gcm-pilot-2"
#define RAHASYA_V2_SUITE_XWING "rahasya-hpke-xwing-hkdf-sha256-aes256gcm-pilot-1"
#define RAHASYA_V2_SUITE_X25519 "rahasya-hpke-x25519-hkdf-sha256-aes256gcm-1"

enum {
    RAHASYA_V2_IDENTIFIER_SIZE = 129,
    RAHASYA_V2_MAX_KID_SIZE = 87,
    RAHASYA_V2_MAX_PUBLIC_KEY = 1568,
    RAHASYA_V2_MAX_ENCAPSULATION = 1568,
    RAHASYA_V2_MAX_PLAINTEXT = 1024 * 1024,
    RAHASYA_V2_TAG_SIZE = 16
};

typedef struct RahasyaV2Key RahasyaV2Key;

typedef struct {
    const char *transaction;
    const char *audience;
    const char *purpose;
} RahasyaV2Context;

typedef struct {
    unsigned int version;
    char suite[RAHASYA_V2_IDENTIFIER_SIZE];
    char kid[RAHASYA_V2_IDENTIFIER_SIZE];
    char transaction[RAHASYA_V2_IDENTIFIER_SIZE];
    char audience[RAHASYA_V2_IDENTIFIER_SIZE];
    char purpose[RAHASYA_V2_IDENTIFIER_SIZE];
    char message_id[RAHASYA_V2_IDENTIFIER_SIZE];
    unsigned char enc[RAHASYA_V2_MAX_ENCAPSULATION];
    size_t enc_len;
} RahasyaV2Envelope;

/* The private key stays in this opaque handle. Free it when retired. */
RahasyaV2Key *rahasya_v2_key_generate(const char *suite);
void rahasya_v2_key_free(RahasyaV2Key *key);

/* Return 0 on success and 1 on error. RAHASYA_V2_MAX_KID_SIZE fits all suites, including NUL. */
int rahasya_v2_key_public(const RahasyaV2Key *key, unsigned char *public_key,
                          size_t capacity, size_t *public_key_len, char *kid, size_t kid_capacity);

/* Seal with ML-KEM-1024 or X-Wing using an authenticated descriptor. X25519 is open-only. */
int rahasya_v2_seal(const char *suite, const unsigned char *public_key, size_t public_key_len,
                    const RahasyaV2Context *context, const unsigned char *plaintext,
                    size_t plaintext_len, RahasyaV2Envelope *envelope,
                    unsigned char *ciphertext, size_t capacity, size_t *ciphertext_len);

/* Supply expected context from trusted application state. No plaintext is copied on error. */
int rahasya_v2_open(const RahasyaV2Key *key, const RahasyaV2Context *expected,
                    const RahasyaV2Envelope *envelope, const unsigned char *ciphertext,
                    size_t ciphertext_len, unsigned char *plaintext, size_t capacity,
                    size_t *plaintext_len);

#ifdef __cplusplus
}
#endif

#endif
