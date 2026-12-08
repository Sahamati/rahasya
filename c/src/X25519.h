#ifndef X25519_H_
#define X25519_H_

#include <sodium.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    X25519_KEY_BYTES = 32,
    X25519_NONCE_BYTES = 32
};

struct SerializedKey {
    unsigned char publickey[crypto_box_PUBLICKEYBYTES];
    unsigned char privatekey[crypto_box_SECRETKEYBYTES];
};

/* Return 0 on success or 1 on error. Output buffers are 32 bytes. */
int x25519_generate_key_pair(struct SerializedKey *key);
int x25519_shared_secret(unsigned char *secret, const unsigned char *private_key,
                         const unsigned char *peer_public_key);

/* Java and Node v1 compatibility. Both inputs named nonce are 32 bytes. */
int x25519_derive_v1_session_key(unsigned char *session_key, const unsigned char *private_key,
                                 const unsigned char *peer_public_key, const unsigned char *our_nonce,
                                 const unsigned char *peer_nonce);

/* Legacy C entry points. get_shared_secret derives a salted BLAKE2b key. */
int say_hello(void);
void get_key_pair(struct SerializedKey *key);
int get_shared_secret(unsigned char *secret_key, unsigned char *our_private_key,
                      unsigned char *peer_public_key, unsigned char *our_nonce,
                      unsigned char *peer_nonce);

/* xor is a reserved operator name in C++. Its legacy C symbol is unchanged. */
#ifndef __cplusplus
int xor(unsigned char *result, const unsigned char *item1,
        const unsigned char *item2, size_t size_of_item);
#endif

#ifdef __cplusplus
}
#endif

#endif
