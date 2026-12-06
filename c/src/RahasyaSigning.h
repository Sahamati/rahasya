#ifndef RAHASYA_SIGNING_H
#define RAHASYA_SIGNING_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    RAHASYA_SIGN_PUBLIC_BYTES = 2592,
    RAHASYA_SIGN_SIGNATURE_BYTES = 4627,
    RAHASYA_SIGN_KID_SIZE = 87,
    RAHASYA_SIGN_MAX_PAYLOAD = 1024 * 1024,
    RAHASYA_SIGN_MAX_JWS_SIZE = 1410001
};
typedef enum { RAHASYA_SIGN_JWS, RAHASYA_SIGN_DETACHED } RahasyaSigningPurpose;
typedef struct RahasyaSigningKey RahasyaSigningKey;

/* Returns NULL if the file, secret, purpose or configured key ID does not match. */
RahasyaSigningKey *rahasya_signing_open_file(const char *wrapped_path, const char *secret_path,
                                            RahasyaSigningPurpose purpose, const char *expected_kid);
void rahasya_signing_close(RahasyaSigningKey *key);

/* With a valid handle, returns the raw 2,592-byte public key. Valid until close. */
const unsigned char *rahasya_signing_public(const RahasyaSigningKey *key);

/* Sign and verify return 1 on success, 0 on failure. Verification uses a trusted public key. */
int rahasya_sign_detached(const RahasyaSigningKey *key, const unsigned char *payload, size_t length,
                          unsigned char signature[RAHASYA_SIGN_SIGNATURE_BYTES]);
int rahasya_verify_detached(const unsigned char public_key[RAHASYA_SIGN_PUBLIC_BYTES],
                            const unsigned char *payload, size_t length,
                            const unsigned char signature[RAHASYA_SIGN_SIGNATURE_BYTES]);
/* Output must not overlap the payload. Capacity includes the trailing NUL. */
int rahasya_sign_jws(const RahasyaSigningKey *key, const unsigned char *payload, size_t length,
                     char *out, size_t capacity);
int rahasya_verify_jws(const unsigned char public_key[RAHASYA_SIGN_PUBLIC_BYTES], const char *token);

#ifdef __cplusplus
}
#endif
#endif
