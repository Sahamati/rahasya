#include "X25519.h"

#include <stdio.h>

int say_hello(void)
{
    printf("Hello, from X25519\n");
    if (sodium_init() < 0) {
        printf("Failed to initialize libsodium!\n");
        return 1;
    }
    return 0;
}

int x25519_generate_key_pair(struct SerializedKey *key)
{
    if (key == NULL) {
        return 1;
    }
    if (sodium_init() < 0 || crypto_box_keypair(key->publickey, key->privatekey) != 0) {
        sodium_memzero(key, sizeof *key);
        return 1;
    }
    return 0;
}

void get_key_pair(struct SerializedKey *key)
{
    (void) x25519_generate_key_pair(key);
}

int x25519_shared_secret(unsigned char *secret, const unsigned char *private_key,
                         const unsigned char *peer_public_key)
{
    if (secret == NULL) {
        return 1;
    }
    if (private_key == NULL || peer_public_key == NULL || sodium_init() < 0
        || crypto_scalarmult_curve25519(secret, private_key, peer_public_key) != 0) {
        sodium_memzero(secret, X25519_KEY_BYTES);
        return 1;
    }
    return 0;
}

int x25519_derive_v1_session_key(unsigned char *session_key, const unsigned char *private_key,
                                 const unsigned char *peer_public_key, const unsigned char *our_nonce,
                                 const unsigned char *peer_nonce)
{
    if (session_key == NULL) {
        return 1;
    }
    unsigned char shared[X25519_KEY_BYTES];
    unsigned char salt[20];
    unsigned char prk[crypto_kdf_hkdf_sha256_KEYBYTES];
    int status = 1;
    if (our_nonce != NULL && peer_nonce != NULL
        && x25519_shared_secret(shared, private_key, peer_public_key) == 0) {
        xor(salt, our_nonce, peer_nonce, sizeof salt);
        if (crypto_kdf_hkdf_sha256_extract(prk, salt, sizeof salt, shared, sizeof shared) == 0
            && crypto_kdf_hkdf_sha256_expand(session_key, X25519_KEY_BYTES, "", 0, prk) == 0) {
            status = 0;
        }
    }
    sodium_memzero(shared, sizeof shared);
    sodium_memzero(prk, sizeof prk);
    if (status != 0) {
        sodium_memzero(session_key, X25519_KEY_BYTES);
    }
    return status;
}

int get_shared_secret(unsigned char *secret_key, unsigned char *our_private_key,
                      unsigned char *peer_public_key, unsigned char *our_nonce,
                      unsigned char *peer_nonce)
{
    if (secret_key == NULL) {
        return 1;
    }
    unsigned char shared[X25519_KEY_BYTES];
    unsigned char salt[crypto_generichash_blake2b_SALTBYTES];
    int status = 1;
    if (our_nonce != NULL && peer_nonce != NULL
        && x25519_shared_secret(shared, our_private_key, peer_public_key) == 0) {
        xor(salt, our_nonce, peer_nonce, sizeof salt);
        status = crypto_generichash_blake2b_salt_personal(secret_key, X25519_KEY_BYTES,
            shared, sizeof shared, NULL, 0, salt, NULL) != 0;
    }
    sodium_memzero(shared, sizeof shared);
    if (status != 0) {
        sodium_memzero(secret_key, X25519_KEY_BYTES);
    }
    return status;
}

int xor(unsigned char *result, const unsigned char *item1,
        const unsigned char *item2, size_t size_of_item)
{
    for (size_t i = 0; i < size_of_item; ++i) {
        result[i] = item1[i] ^ item2[i];
    }
    return 0;
}
