use std::ffi::{c_char, c_int, c_uint, c_void};

pub const ID_SIZE: usize = 129;
pub const MAX_ENCAPSULATION: usize = 1568;

#[repr(C)]
pub struct Context {
    pub transaction: *const c_char,
    pub audience: *const c_char,
    pub purpose: *const c_char,
}

#[repr(C)]
pub struct Envelope {
    pub version: c_uint,
    pub suite: [c_char; ID_SIZE],
    pub kid: [c_char; ID_SIZE],
    pub transaction: [c_char; ID_SIZE],
    pub audience: [c_char; ID_SIZE],
    pub purpose: [c_char; ID_SIZE],
    pub message_id: [c_char; ID_SIZE],
    pub enc: [u8; MAX_ENCAPSULATION],
    pub enc_len: usize,
}

#[repr(C)]
pub struct KeyPair {
    pub publickey: [u8; 32],
    pub privatekey: [u8; 32],
}

// The C headers in C-X25519/src define these layouts, lifetimes and return codes.
unsafe extern "C" {
    pub fn x25519_generate_key_pair(key: *mut KeyPair) -> c_int;
    pub fn x25519_shared_secret(secret: *mut u8, private_key: *const u8, peer: *const u8) -> c_int;
    pub fn x25519_derive_v1_session_key(
        secret: *mut u8,
        private_key: *const u8,
        peer: *const u8,
        own_nonce: *const u8,
        peer_nonce: *const u8,
    ) -> c_int;
    pub fn rahasya_v2_key_generate(suite: *const c_char) -> *mut c_void;
    pub fn rahasya_v2_key_free(key: *mut c_void);
    pub fn rahasya_v2_key_public(
        key: *const c_void,
        public_key: *mut u8,
        capacity: usize,
        public_key_len: *mut usize,
        kid: *mut c_char,
        kid_capacity: usize,
    ) -> c_int;
    pub fn rahasya_v2_seal(
        suite: *const c_char,
        public_key: *const u8,
        public_key_len: usize,
        context: *const Context,
        plaintext: *const u8,
        plaintext_len: usize,
        envelope: *mut Envelope,
        ciphertext: *mut u8,
        capacity: usize,
        ciphertext_len: *mut usize,
    ) -> c_int;
    pub fn rahasya_v2_open(
        key: *const c_void,
        expected: *const Context,
        envelope: *const Envelope,
        ciphertext: *const u8,
        ciphertext_len: usize,
        plaintext: *mut u8,
        capacity: usize,
        plaintext_len: *mut usize,
    ) -> c_int;
    pub fn rahasya_signing_open_file(
        wrapped_path: *const c_char,
        secret_path: *const c_char,
        purpose: c_int,
        expected_kid: *const c_char,
    ) -> *mut c_void;
    pub fn rahasya_signing_close(key: *mut c_void);
    pub fn rahasya_signing_public(key: *const c_void) -> *const u8;
    pub fn rahasya_sign_detached(
        key: *const c_void,
        payload: *const u8,
        length: usize,
        signature: *mut u8,
    ) -> c_int;
    pub fn rahasya_verify_detached(
        public_key: *const u8,
        payload: *const u8,
        length: usize,
        signature: *const u8,
    ) -> c_int;
    pub fn rahasya_sign_jws(
        key: *const c_void,
        payload: *const u8,
        length: usize,
        out: *mut c_char,
        capacity: usize,
    ) -> c_int;
    pub fn rahasya_verify_jws(public_key: *const u8, token: *const c_char) -> c_int;
}
