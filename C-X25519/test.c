#include "X25519.h"

#include <stdio.h>
#include <string.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "Check failed on line %d: %s\n", __LINE__, #condition); \
        return 1; \
    } \
} while (0)

static int read_hex(unsigned char out[32], const char *hex)
{
    return sodium_hex2bin(out, 32, hex, strlen(hex), NULL, NULL, NULL);
}

static int test_vectors(void)
{
    unsigned char private_key[32], public_key[32], ours[32], peer[32];
    unsigned char actual[32], expected[32];
    CHECK(read_hex(private_key, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a") == 0);
    CHECK(read_hex(public_key, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f") == 0);
    CHECK(read_hex(ours, "d8e673eb16009d2e9af3759c39914b407ff4615725d6f584fb37aca5f180585a") == 0);
    CHECK(read_hex(peer, "598f61167af858b15df6656f22d3087418c5ca0543a4fa688bf059dd9de505f6") == 0);

    CHECK(x25519_shared_secret(actual, private_key, public_key) == 0);
    CHECK(read_hex(expected, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742") == 0);
    CHECK(sodium_memcmp(actual, expected, sizeof actual) == 0);

    CHECK(x25519_derive_v1_session_key(actual, private_key, public_key, ours, peer) == 0);
    CHECK(read_hex(expected, "3b434ed3f93ce5ef1115a89955a50c0fa3ef09f449a842fed3bf81c2939f4261") == 0);
    CHECK(sodium_memcmp(actual, expected, sizeof actual) == 0);

    CHECK(get_shared_secret(actual, private_key, public_key, ours, peer) == 0);
    CHECK(read_hex(expected, "5bbd87b90073e4339daded04cb21d8c107b9f78a7b5c154c2a247ce7274d67b5") == 0);
    CHECK(sodium_memcmp(actual, expected, sizeof actual) == 0);
    return 0;
}

static int test_agreement_and_errors(void)
{
    struct SerializedKey alice, bob;
    unsigned char alice_nonce[32], bob_nonce[32], alice_key[32], bob_key[32];
    unsigned char invalid_public_key[32] = {0};
    CHECK(x25519_generate_key_pair(&alice) == 0);
    CHECK(x25519_generate_key_pair(&bob) == 0);
    randombytes_buf(alice_nonce, sizeof alice_nonce);
    randombytes_buf(bob_nonce, sizeof bob_nonce);
    CHECK(x25519_derive_v1_session_key(alice_key, alice.privatekey, bob.publickey, alice_nonce, bob_nonce) == 0);
    CHECK(x25519_derive_v1_session_key(bob_key, bob.privatekey, alice.publickey, bob_nonce, alice_nonce) == 0);
    CHECK(sodium_memcmp(alice_key, bob_key, sizeof alice_key) == 0);

    memset(alice_key, 0xff, sizeof alice_key);
    CHECK(x25519_shared_secret(alice_key, alice.privatekey, invalid_public_key) == 1);
    CHECK(sodium_is_zero(alice_key, sizeof alice_key) == 1);
    memset(alice_key, 0xff, sizeof alice_key);
    CHECK(x25519_derive_v1_session_key(alice_key, alice.privatekey, invalid_public_key, alice_nonce, bob_nonce) == 1);
    CHECK(sodium_is_zero(alice_key, sizeof alice_key) == 1);
    memset(alice_key, 0xff, sizeof alice_key);
    CHECK(get_shared_secret(alice_key, alice.privatekey, invalid_public_key, alice_nonce, bob_nonce) == 1);
    CHECK(sodium_is_zero(alice_key, sizeof alice_key) == 1);
    memset(alice_key, 0xff, sizeof alice_key);
    CHECK(x25519_derive_v1_session_key(alice_key, alice.privatekey, bob.publickey, NULL, bob_nonce) == 1);
    CHECK(sodium_is_zero(alice_key, sizeof alice_key) == 1);
    sodium_memzero(&alice, sizeof alice);
    sodium_memzero(&bob, sizeof bob);
    sodium_memzero(bob_key, sizeof bob_key);
    return 0;
}

int main(void)
{
    CHECK(test_vectors() == 0);
    CHECK(test_agreement_and_errors() == 0);
    return 0;
}
