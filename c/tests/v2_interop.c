#include "RahasyaV2.h"

#include <sodium.h>
#include <stdio.h>
#include <string.h>

static const RahasyaV2Context context = { "txn-interop", "interop-recipient", "response" };
static const unsigned char fixture[] = { 0, 1, 2, 3, 0xff };

static int read_field(char *out, size_t capacity)
{
    if (fgets(out, (int) capacity, stdin) == NULL) {
        return 1;
    }
    char *newline = strchr(out, '\n');
    if (newline == NULL) {
        return 1;
    }
    *newline = '\0';
    return 0;
}

static int read_hex(unsigned char *bytes, size_t capacity, size_t *length)
{
    char hex[2 * RAHASYA_V2_MAX_PUBLIC_KEY + 2];
    return read_field(hex, sizeof hex) != 0
        || sodium_hex2bin(bytes, capacity, hex, strlen(hex), NULL, length, NULL) != 0;
}

static void write_hex(const unsigned char *bytes, size_t length)
{
    char hex[2 * RAHASYA_V2_MAX_PUBLIC_KEY + 1];
    puts(sodium_bin2hex(hex, sizeof hex, bytes, length));
}

static int seal_for_java(const char *suite)
{
    unsigned char public_key[RAHASYA_V2_MAX_PUBLIC_KEY];
    unsigned char ciphertext[sizeof fixture + RAHASYA_V2_TAG_SIZE];
    size_t public_len, ciphertext_len;
    RahasyaV2Envelope envelope;
    if (read_hex(public_key, sizeof public_key, &public_len)
        || rahasya_v2_seal(suite, public_key, public_len, &context, fixture, sizeof fixture,
            &envelope, ciphertext, sizeof ciphertext, &ciphertext_len)) {
        return 1;
    }
    puts(envelope.kid);
    puts(envelope.message_id);
    write_hex(envelope.enc, envelope.enc_len);
    write_hex(ciphertext, ciphertext_len);
    return 0;
}

static int open_from_java(const char *suite)
{
    RahasyaV2Key *key = rahasya_v2_key_generate(suite);
    unsigned char public_key[RAHASYA_V2_MAX_PUBLIC_KEY], plaintext[sizeof fixture];
    unsigned char ciphertext[sizeof fixture + RAHASYA_V2_TAG_SIZE];
    size_t public_len, ciphertext_len, plaintext_len;
    char kid[RAHASYA_V2_MAX_KID_SIZE];
    int failed = 1;
    if (rahasya_v2_key_public(key, public_key, sizeof public_key, &public_len, kid, sizeof kid) == 0) {
        write_hex(public_key, public_len);
        puts(kid);
        fflush(stdout);

        RahasyaV2Envelope envelope = { .version = 2 };
        strcpy(envelope.suite, suite);
        strcpy(envelope.transaction, context.transaction);
        strcpy(envelope.audience, context.audience);
        strcpy(envelope.purpose, context.purpose);
        failed = read_field(envelope.kid, sizeof envelope.kid)
            || read_field(envelope.message_id, sizeof envelope.message_id)
            || read_hex(envelope.enc, sizeof envelope.enc, &envelope.enc_len)
            || read_hex(ciphertext, sizeof ciphertext, &ciphertext_len)
            || rahasya_v2_open(key, &context, &envelope, ciphertext, ciphertext_len,
                plaintext, sizeof plaintext, &plaintext_len)
            || plaintext_len != sizeof fixture
            || sodium_memcmp(plaintext, fixture, sizeof fixture) != 0;
    }
    sodium_memzero(plaintext, sizeof plaintext);
    rahasya_v2_key_free(key);
    return failed;
}

static int test_suite(const char *suite)
{
    RahasyaV2Key *key = rahasya_v2_key_generate(suite);
    unsigned char public_key[RAHASYA_V2_MAX_PUBLIC_KEY];
    unsigned char ciphertext[sizeof fixture + RAHASYA_V2_TAG_SIZE];
    unsigned char plaintext[sizeof fixture];
    char kid[RAHASYA_V2_MAX_KID_SIZE];
    size_t public_len, ciphertext_len, plaintext_len;
    RahasyaV2Envelope envelope;
    int failed = rahasya_v2_key_public(key, public_key, sizeof public_key, &public_len, kid, sizeof kid)
        || rahasya_v2_seal(suite, public_key, public_len, &context, fixture, sizeof fixture,
            &envelope, ciphertext, sizeof ciphertext, &ciphertext_len)
        || strcmp(kid, envelope.kid) != 0
        || rahasya_v2_open(key, &context, &envelope, ciphertext, ciphertext_len,
            plaintext, sizeof plaintext, &plaintext_len)
        || plaintext_len != sizeof fixture
        || sodium_memcmp(plaintext, fixture, sizeof fixture) != 0;
    if (!failed) {
        ciphertext[0] ^= 1;
        memset(plaintext, 0, sizeof plaintext);
        failed = rahasya_v2_open(key, &context, &envelope, ciphertext, ciphertext_len,
                plaintext, sizeof plaintext, &plaintext_len) == 0
            || plaintext_len != 0 || !sodium_is_zero(plaintext, sizeof plaintext);
    }
    if (!failed) {
        failed = rahasya_v2_seal(suite, public_key, public_len, &context, NULL, 0,
                &envelope, ciphertext, sizeof ciphertext, &ciphertext_len)
            || rahasya_v2_open(key, &context, &envelope, ciphertext, ciphertext_len, NULL, 0, &plaintext_len)
            || plaintext_len != 0;
    }
    sodium_memzero(plaintext, sizeof plaintext);
    rahasya_v2_key_free(key);
    return failed;
}

static int test_classical_seal_rejected(void)
{
    const char *suite = RAHASYA_V2_SUITE_X25519;
    RahasyaV2Key *key = rahasya_v2_key_generate(suite);
    unsigned char public_key[32], ciphertext[sizeof fixture + RAHASYA_V2_TAG_SIZE];
    char kid[RAHASYA_V2_MAX_KID_SIZE];
    size_t public_len, ciphertext_len = sizeof ciphertext;
    RahasyaV2Envelope envelope;
    int failed = rahasya_v2_key_public(key, public_key, sizeof public_key, &public_len, kid, sizeof kid)
        || rahasya_v2_seal(suite, public_key, public_len, &context, fixture, sizeof fixture,
            &envelope, ciphertext, sizeof ciphertext, &ciphertext_len) != 1
        || ciphertext_len != 0;
    rahasya_v2_key_free(key);
    return failed;
}

static int test_long_kid_capacity(void)
{
    RahasyaV2Key *key = rahasya_v2_key_generate(RAHASYA_V2_SUITE_MLKEM1024);
    unsigned char public_key[RAHASYA_V2_MAX_PUBLIC_KEY];
    char kid[RAHASYA_V2_MAX_KID_SIZE] = "untouched";
    size_t len = sizeof public_key;
    int failed = key == NULL || rahasya_v2_key_public(key, public_key, sizeof public_key, &len,
        kid, sizeof kid - 1) != 1 || len != 0 || strcmp(kid, "untouched") != 0;
    if (!failed) {
        failed = rahasya_v2_key_public(key, public_key, sizeof public_key, &len, kid, sizeof kid)
            || strlen(kid) != 86;
    }
    rahasya_v2_key_free(key);
    return failed;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "self-test") == 0) {
        return test_suite(RAHASYA_V2_SUITE_MLKEM1024)
            || test_suite(RAHASYA_V2_SUITE_XWING) || test_classical_seal_rejected() || test_long_kid_capacity();
    }
    if (argc == 3 && strcmp(argv[1], "seal") == 0) {
        return seal_for_java(argv[2]);
    }
    if (argc == 3 && strcmp(argv[1], "open") == 0) {
        return open_from_java(argv[2]);
    }
    return 1;
}
