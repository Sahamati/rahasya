#include "RahasyaV2.h"

#include <openssl/hpke.h>
#include <openssl/rand.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *id;
    const EVP_HPKE_KEM *(*kem)(void);
    size_t public_key_len;
    size_t enc_len;
} Suite;

static const Suite suites[] = {
    { RAHASYA_V2_SUITE_XWING, EVP_hpke_xwing, 1216, 1120 },
    { RAHASYA_V2_SUITE_X25519, EVP_hpke_x25519_hkdf_sha256, 32, 32 }
};

static const unsigned char info[] = "Rahasya/crypto/v2";

struct RahasyaV2Key {
    const Suite *suite;
    EVP_HPKE_KEY *key;
    char kid[44];
};

static int identifier(const char *text)
{
    if (text == NULL) {
        return 0;
    }
    for (size_t i = 0; i < RAHASYA_V2_IDENTIFIER_SIZE; i++) {
        unsigned char c = (unsigned char) text[i];
        if (c == '\0') {
            return i != 0;
        }
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
              || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')) {
            return 0;
        }
    }
    return 0;
}

static const Suite *find_suite(const char *id)
{
    if (identifier(id)) {
        for (size_t i = 0; i < sizeof suites / sizeof suites[0]; i++) {
            if (strcmp(id, suites[i].id) == 0) {
                return &suites[i];
            }
        }
    }
    return NULL;
}

static int valid_context(const RahasyaV2Context *context)
{
    return context != NULL && identifier(context->transaction)
        && identifier(context->audience) && identifier(context->purpose);
}

static void key_id(const Suite *suite, const unsigned char *public_key, char kid[44])
{
    unsigned char digest[crypto_hash_sha256_BYTES];
    crypto_hash_sha256_state hash;
    crypto_hash_sha256_init(&hash);
    crypto_hash_sha256_update(&hash, (const unsigned char *) suite->id, strlen(suite->id));
    crypto_hash_sha256_update(&hash, (const unsigned char *) "\n", 1);
    crypto_hash_sha256_update(&hash, public_key, suite->public_key_len);
    crypto_hash_sha256_final(&hash, digest);
    sodium_bin2base64(kid, 44, digest, sizeof digest, sodium_base64_VARIANT_URLSAFE_NO_PADDING);
}

RahasyaV2Key *rahasya_v2_key_generate(const char *id)
{
    const Suite *suite = find_suite(id);
    if (suite == NULL || sodium_init() < 0) {
        return NULL;
    }
    RahasyaV2Key *key = calloc(1, sizeof *key);
    if (key == NULL) {
        return NULL;
    }
    key->suite = suite;
    key->key = EVP_HPKE_KEY_new();
    unsigned char public_key[RAHASYA_V2_MAX_PUBLIC_KEY];
    size_t len;
    if (key->key == NULL || !EVP_HPKE_KEY_generate(key->key, suite->kem())
        || !EVP_HPKE_KEY_public_key(key->key, public_key, &len, sizeof public_key)
        || len != suite->public_key_len) {
        rahasya_v2_key_free(key);
        return NULL;
    }
    key_id(suite, public_key, key->kid);
    return key;
}

void rahasya_v2_key_free(RahasyaV2Key *key)
{
    if (key != NULL) {
        if (key->key != NULL) {
            EVP_HPKE_KEY_free(key->key);
        }
        free(key);
    }
}

int rahasya_v2_key_public(const RahasyaV2Key *key, unsigned char *public_key,
                          size_t capacity, size_t *public_key_len, char kid[44])
{
    if (public_key_len == NULL) {
        return 1;
    }
    *public_key_len = 0;
    if (key == NULL || public_key == NULL || kid == NULL || capacity < key->suite->public_key_len) {
        return 1;
    }
    size_t len;
    if (!EVP_HPKE_KEY_public_key(key->key, public_key, &len, capacity) || len != key->suite->public_key_len) {
        return 1;
    }
    *public_key_len = len;
    memcpy(kid, key->kid, sizeof key->kid);
    return 0;
}

static size_t associated_data(const RahasyaV2Envelope *envelope,
                              unsigned char data[7 * RAHASYA_V2_IDENTIFIER_SIZE])
{
    return (size_t) snprintf((char *) data, 7 * RAHASYA_V2_IDENTIFIER_SIZE,
        "2\n%s\n%s\n%s\n%s\n%s\n%s", envelope->suite, envelope->kid,
        envelope->transaction, envelope->audience, envelope->purpose, envelope->message_id);
}

static int message_id(char output[RAHASYA_V2_IDENTIFIER_SIZE])
{
    unsigned char uuid[16];
    char hex[33];
    if (RAND_bytes(uuid, sizeof uuid) != 1) {
        return 0;
    }
    uuid[6] = (uuid[6] & 0x0f) | 0x40;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
    sodium_bin2hex(hex, sizeof hex, uuid, sizeof uuid);
    snprintf(output, RAHASYA_V2_IDENTIFIER_SIZE, "%.8s-%.4s-%.4s-%.4s-%.12s",
        hex, hex + 8, hex + 12, hex + 16, hex + 20);
    return 1;
}

int rahasya_v2_seal(const char *id, const unsigned char *public_key, size_t public_key_len,
                    const RahasyaV2Context *context, const unsigned char *plaintext,
                    size_t plaintext_len, RahasyaV2Envelope *envelope,
                    unsigned char *ciphertext, size_t capacity, size_t *ciphertext_len)
{
    if (ciphertext_len == NULL) {
        return 1;
    }
    *ciphertext_len = 0;
    const Suite *suite = find_suite(id);
    if (suite == NULL || !valid_context(context) || public_key == NULL
        || public_key_len != suite->public_key_len || envelope == NULL || ciphertext == NULL
        || (plaintext == NULL && plaintext_len != 0) || plaintext_len > RAHASYA_V2_MAX_PLAINTEXT
        || capacity < plaintext_len + RAHASYA_V2_TAG_SIZE || sodium_init() < 0) {
        return 1;
    }

    RahasyaV2Envelope result = {0};
    result.version = 2;
    strcpy(result.suite, suite->id);
    strcpy(result.transaction, context->transaction);
    strcpy(result.audience, context->audience);
    strcpy(result.purpose, context->purpose);
    key_id(suite, public_key, result.kid);
    if (!message_id(result.message_id)) {
        return 1;
    }

    unsigned char data[7 * RAHASYA_V2_IDENTIFIER_SIZE];
    size_t data_len = associated_data(&result, data);
    size_t sealed_len;
    EVP_HPKE_CTX hpke;
    EVP_HPKE_CTX_zero(&hpke);
    int ok = EVP_HPKE_CTX_setup_sender(&hpke, result.enc, &result.enc_len, sizeof result.enc,
            suite->kem(), EVP_hpke_hkdf_sha256(), EVP_hpke_aes_256_gcm(),
            public_key, public_key_len, info, sizeof info - 1)
        && result.enc_len == suite->enc_len
        && EVP_HPKE_CTX_seal(&hpke, ciphertext, &sealed_len, capacity,
            plaintext_len == 0 ? (const unsigned char *) "" : plaintext, plaintext_len, data, data_len)
        && sealed_len == plaintext_len + RAHASYA_V2_TAG_SIZE;
    EVP_HPKE_CTX_cleanup(&hpke);
    if (!ok) {
        return 1;
    }
    *envelope = result;
    *ciphertext_len = sealed_len;
    return 0;
}

int rahasya_v2_open(const RahasyaV2Key *key, const RahasyaV2Context *expected,
                    const RahasyaV2Envelope *envelope, const unsigned char *ciphertext,
                    size_t ciphertext_len, unsigned char *plaintext, size_t capacity,
                    size_t *plaintext_len)
{
    if (plaintext_len == NULL) {
        return 1;
    }
    *plaintext_len = 0;
    if (key == NULL || envelope == NULL || !valid_context(expected) || envelope->version != 2
        || find_suite(envelope->suite) != key->suite || !identifier(envelope->kid)
        || strcmp(envelope->kid, key->kid) != 0 || !identifier(envelope->message_id)
        || !identifier(envelope->transaction) || !identifier(envelope->audience) || !identifier(envelope->purpose)
        || strcmp(expected->transaction, envelope->transaction) != 0
        || strcmp(expected->audience, envelope->audience) != 0 || strcmp(expected->purpose, envelope->purpose) != 0
        || envelope->enc_len != key->suite->enc_len || ciphertext == NULL
        || ciphertext_len < RAHASYA_V2_TAG_SIZE || ciphertext_len > RAHASYA_V2_MAX_PLAINTEXT + RAHASYA_V2_TAG_SIZE
        || capacity < ciphertext_len - RAHASYA_V2_TAG_SIZE
        || (plaintext == NULL && ciphertext_len != RAHASYA_V2_TAG_SIZE)) {
        return 1;
    }
    unsigned char *scratch = malloc(ciphertext_len);
    if (scratch == NULL) {
        return 1;
    }
    unsigned char data[7 * RAHASYA_V2_IDENTIFIER_SIZE];
    size_t data_len = associated_data(envelope, data);
    size_t opened_len;
    EVP_HPKE_CTX hpke;
    EVP_HPKE_CTX_zero(&hpke);
    int ok = EVP_HPKE_CTX_setup_recipient(&hpke, key->key, EVP_hpke_hkdf_sha256(), EVP_hpke_aes_256_gcm(),
            envelope->enc, envelope->enc_len, info, sizeof info - 1)
        && EVP_HPKE_CTX_open(&hpke, scratch, &opened_len, ciphertext_len, ciphertext, ciphertext_len, data, data_len)
        && opened_len == ciphertext_len - RAHASYA_V2_TAG_SIZE;
    EVP_HPKE_CTX_cleanup(&hpke);
    if (ok) {
        if (opened_len != 0) {
            memcpy(plaintext, scratch, opened_len);
        }
        *plaintext_len = opened_len;
    }
    sodium_memzero(scratch, ciphertext_len);
    free(scratch);
    return ok ? 0 : 1;
}
