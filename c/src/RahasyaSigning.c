#include "RahasyaSigning.h"

#include <openssl/aead.h>
#include <openssl/aes.h>
#include <openssl/bytestring.h>
#include <openssl/evp.h>
#include <openssl/mldsa.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define B64 sodium_base64_VARIANT_URLSAFE_NO_PADDING
#define ITERATIONS 600000
#define WRAP_ALG "PBES2-HS512+A256KW"
#define ALG "ML-DSA-87"

static const unsigned char pkcs8_prefix[] = {
    0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86,
    0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13, 0x04, 0x22, 0x80, 0x20
};

struct RahasyaSigningKey {
    RahasyaSigningPurpose purpose;
    struct MLDSA87_private_key private_key;
    unsigned char public_key[RAHASYA_SIGN_PUBLIC_BYTES];
    char kid[RAHASYA_SIGN_KID_SIZE];
};

static int decode(const char *text, size_t text_len, unsigned char *out, size_t size)
{
    size_t length;
    return sodium_base642bin(out, size, text, text_len, NULL, &length, NULL, B64) == 0 && length == size;
}

static int split(char *text, char **parts, size_t count)
{
    parts[0] = text;
    for (size_t i = 1; i < count; ++i) {
        char *dot = strchr(parts[i - 1], '.');
        if (!dot) return 0;
        *dot = '\0';
        parts[i] = dot + 1;
    }
    return strchr(parts[count - 1], '.') == NULL;
}

static void key_id(const unsigned char *public_key, char kid[RAHASYA_SIGN_KID_SIZE])
{
    static const unsigned char prefix[] = ALG "\n";
    unsigned char digest[crypto_hash_sha512_BYTES];
    crypto_hash_sha512_state hash;
    crypto_hash_sha512_init(&hash);
    crypto_hash_sha512_update(&hash, prefix, sizeof prefix - 1);
    crypto_hash_sha512_update(&hash, public_key, RAHASYA_SIGN_PUBLIC_BYTES);
    crypto_hash_sha512_final(&hash, digest);
    sodium_bin2base64(kid, RAHASYA_SIGN_KID_SIZE, digest, sizeof digest, B64);
}

static int read_file(const char *path, unsigned char *data, size_t cap, size_t *length)
{
    FILE *file = path ? fopen(path, "rb") : NULL;
    if (!file) return 0;
    *length = fread(data, 1, cap, file);
    int ok = feof(file) && !ferror(file);
    fclose(file);
    return ok;
}

static int unlock(char *wrapped, const unsigned char *password, size_t password_len, const char *purpose,
                  unsigned char out[54])
{
    char *parts[5];
    unsigned char header[257], salt[16], wrapped_cek[40], nonce[12], sealed[70];
    size_t header_len;
    if (!split(wrapped, parts, 5)
        || sodium_base642bin(header, sizeof header - 1, parts[0], strlen(parts[0]), NULL, &header_len, NULL, B64)
        || !decode(parts[1], strlen(parts[1]), wrapped_cek, sizeof wrapped_cek)
        || !decode(parts[2], strlen(parts[2]), nonce, sizeof nonce)
        || !decode(parts[3], strlen(parts[3]), sealed, 54)
        || !decode(parts[4], strlen(parts[4]), sealed + 54, 16)) return 0;
    header[header_len] = 0;
    const char *salt_field = strstr((char *) header, "\"p2s\":\"");
    if (salt_field == NULL || strlen(salt_field) < 29 || !decode(salt_field + 7, 22, salt, sizeof salt)) return 0;
    char encoded_salt[23], canonical[257], encoded_header[344];
    sodium_bin2base64(encoded_salt, sizeof encoded_salt, salt, sizeof salt, B64);
    int size = snprintf(canonical, sizeof canonical,
        "{\"alg\":\"" WRAP_ALG "\",\"enc\":\"A256GCM\",\"typ\":\"rahasya-ml-dsa-87-%s-key\","
        "\"p2s\":\"%s\",\"p2c\":%d}", purpose, encoded_salt, ITERATIONS);
    if (size < 0 || (size_t) size >= sizeof canonical
        || strcmp(parts[0], sodium_bin2base64(encoded_header, sizeof encoded_header,
            (const unsigned char *) canonical, (size_t) size, B64)) != 0) return 0;

    unsigned char kdf_salt[sizeof WRAP_ALG + sizeof salt];
    memcpy(kdf_salt, WRAP_ALG, sizeof WRAP_ALG);
    memcpy(kdf_salt + sizeof WRAP_ALG, salt, sizeof salt);
    unsigned char kek[32], cek[32];
    AES_KEY aes;
    size_t out_len;
    int ok = PKCS5_PBKDF2_HMAC((const char *) password, password_len, kdf_salt, sizeof kdf_salt,
                              ITERATIONS, EVP_sha512(), sizeof kek, kek)
        && AES_set_decrypt_key(kek, 256, &aes) == 0
        && AES_unwrap_key(&aes, NULL, cek, wrapped_cek, sizeof wrapped_cek) == sizeof cek;
    EVP_AEAD_CTX *aead = ok ? EVP_AEAD_CTX_new(EVP_aead_aes_256_gcm(), cek, sizeof cek, 16) : NULL;
    ok = aead != NULL && EVP_AEAD_CTX_open(aead, out, &out_len, 54, nonce, sizeof nonce,
        sealed, sizeof sealed, (const unsigned char *) parts[0], strlen(parts[0]))
        && out_len == 54 && memcmp(out, pkcs8_prefix, sizeof pkcs8_prefix) == 0;
    EVP_AEAD_CTX_free(aead);
    sodium_memzero(&aes, sizeof aes);
    sodium_memzero(kek, sizeof kek);
    sodium_memzero(cek, sizeof cek);
    return ok;
}

RahasyaSigningKey *rahasya_signing_open_file(const char *wrapped_path, const char *secret_path,
                                            RahasyaSigningPurpose purpose, const char *expected_kid)
{
    if ((purpose != RAHASYA_SIGN_JWS && purpose != RAHASYA_SIGN_DETACHED)
        || expected_kid == NULL || sodium_init() < 0) return NULL;
    unsigned char wrapped[513], password[1025], private_info[54];
    size_t wrapped_len, password_len;
    RahasyaSigningKey *key = NULL;
    if (read_file(wrapped_path, wrapped, sizeof wrapped, &wrapped_len)
        && memchr(wrapped, 0, wrapped_len) == NULL
        && read_file(secret_path, password, sizeof password, &password_len) && password_len >= 32) {
        wrapped[wrapped_len] = 0;
        if (unlock((char *) wrapped, password, password_len,
                purpose == RAHASYA_SIGN_JWS ? "jws" : "detached", private_info)) {
            key = calloc(1, sizeof *key);
        }
    }
    sodium_memzero(password, sizeof password);
    if (key != NULL) {
        struct MLDSA87_public_key public_key;
        CBB output;
        CBB_init_fixed(&output, key->public_key, sizeof key->public_key);
        int ok = MLDSA87_private_key_from_seed(&key->private_key, private_info + sizeof pkcs8_prefix, 32);
        if (ok) {
            MLDSA87_public_from_private(&public_key, &key->private_key);
            ok = MLDSA87_marshal_public_key(&output, &public_key) && CBB_len(&output) == sizeof key->public_key;
        }
        CBB_cleanup(&output);
        key_id(key->public_key, key->kid);
        if (!ok || strcmp(key->kid, expected_kid) != 0) {
            rahasya_signing_close(key);
            key = NULL;
        } else {
            key->purpose = purpose;
        }
    }
    sodium_memzero(private_info, sizeof private_info);
    return key;
}

void rahasya_signing_close(RahasyaSigningKey *key)
{
    if (key) {
        sodium_memzero(key, sizeof *key);
        free(key);
    }
}

const unsigned char *rahasya_signing_public(const RahasyaSigningKey *key)
{
    return key ? key->public_key : NULL;
}

static int verify(const unsigned char *raw, const unsigned char *message, size_t length, const unsigned char *signature)
{
    CBS encoded;
    struct MLDSA87_public_key key;
    CBS_init(&encoded, raw, RAHASYA_SIGN_PUBLIC_BYTES);
    return MLDSA87_parse_public_key(&key, &encoded) && CBS_len(&encoded) == 0
        && MLDSA87_verify(&key, signature, RAHASYA_SIGN_SIGNATURE_BYTES, message, length, NULL, 0);
}

int rahasya_sign_detached(const RahasyaSigningKey *key, const unsigned char *payload, size_t length,
                          unsigned char signature[RAHASYA_SIGN_SIGNATURE_BYTES])
{
    return key && key->purpose == RAHASYA_SIGN_DETACHED && signature && (payload || length == 0)
        && length <= RAHASYA_SIGN_MAX_PAYLOAD
        && MLDSA87_sign(signature, &key->private_key, payload, length, NULL, 0);
}

int rahasya_verify_detached(const unsigned char public_key[RAHASYA_SIGN_PUBLIC_BYTES],
                            const unsigned char *payload, size_t length,
                            const unsigned char signature[RAHASYA_SIGN_SIGNATURE_BYTES])
{
    return public_key && signature && (payload || length == 0) && length <= RAHASYA_SIGN_MAX_PAYLOAD
        && verify(public_key, payload, length, signature);
}

static size_t jws_header(const char *kid, char out[192])
{
    char header[144];
    int length = snprintf(header, sizeof header, "{\"alg\":\"" ALG "\",\"kid\":\"%s\"}", kid);
    return strlen(sodium_bin2base64(out, 192, (const unsigned char *) header, (size_t) length, B64));
}

int rahasya_sign_jws(const RahasyaSigningKey *key, const unsigned char *payload, size_t length,
                     char *out, size_t capacity)
{
    if (!key || key->purpose != RAHASYA_SIGN_JWS || !out || (!payload && length != 0)
        || length > RAHASYA_SIGN_MAX_PAYLOAD) return 0;
    char header[192];
    size_t header_len = jws_header(key->kid, header);
    size_t payload_len = sodium_base64_encoded_len(length, B64) - 1;
    size_t input_len = header_len + 1 + payload_len;
    if (capacity < input_len + 1 + sodium_base64_encoded_len(RAHASYA_SIGN_SIGNATURE_BYTES, B64)) return 0;
    memcpy(out, header, header_len);
    out[header_len] = '.';
    sodium_bin2base64(out + header_len + 1, capacity - header_len - 1, payload, length, B64);
    unsigned char signature[RAHASYA_SIGN_SIGNATURE_BYTES];
    if (!MLDSA87_sign(signature, &key->private_key, (const unsigned char *) out, input_len, NULL, 0)) {
        out[0] = 0;
        return 0;
    }
    out[input_len] = '.';
    sodium_bin2base64(out + input_len + 1, capacity - input_len - 1, signature, sizeof signature, B64);
    return 1;
}

int rahasya_verify_jws(const unsigned char public_key[RAHASYA_SIGN_PUBLIC_BYTES], const char *token)
{
    if (!public_key || !token || strnlen(token, RAHASYA_SIGN_MAX_JWS_SIZE) >= RAHASYA_SIGN_MAX_JWS_SIZE) return 0;
    char kid[RAHASYA_SIGN_KID_SIZE], header[192];
    key_id(public_key, kid);
    size_t header_len = jws_header(kid, header);
    if (strncmp(token, header, header_len) != 0 || token[header_len] != '.') return 0;
    const char *payload = token + header_len + 1;
    const char *dot = strchr(payload, '.');
    unsigned char signature[RAHASYA_SIGN_SIGNATURE_BYTES];
    if (!dot || !decode(dot + 1, strlen(dot + 1), signature, sizeof signature)) return 0;
    size_t payload_len = (size_t) (dot - payload);
    if (payload_len > sodium_base64_encoded_len(RAHASYA_SIGN_MAX_PAYLOAD, B64) - 1) return 0;
    unsigned char *decoded = malloc(payload_len + 1);
    if (!decoded) return 0;
    size_t decoded_len;
    int valid = sodium_base642bin(decoded, payload_len + 1, payload, payload_len, NULL, &decoded_len, NULL, B64) == 0
        && decoded_len <= RAHASYA_SIGN_MAX_PAYLOAD;
    free(decoded);
    return valid && verify(public_key, (const unsigned char *) token, (size_t) (dot - token), signature);
}
