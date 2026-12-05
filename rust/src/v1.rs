//! Compatibility with Rahasya's v1 X25519 key agreement and HKDF-SHA256.

use crate::{Error, ffi};
use zeroize::{Zeroize, Zeroizing};

pub type Secret = Zeroizing<[u8; 32]>;

pub struct KeyPair {
    pub public_key: [u8; 32],
    pub private_key: Secret,
}

pub fn generate_key_pair() -> Result<KeyPair, Error> {
    let mut pair = ffi::KeyPair {
        publickey: [0; 32],
        privatekey: [0; 32],
    };
    // SAFETY: pair has the native layout and all output buffers are initialized.
    let result = unsafe { ffi::x25519_generate_key_pair(&mut pair) };
    let private_key = Zeroizing::new(pair.privatekey);
    pair.privatekey.zeroize();
    if result != 0 {
        return Err(Error::NativeFailure);
    }
    Ok(KeyPair {
        public_key: pair.publickey,
        private_key,
    })
}

pub fn shared_secret(private_key: &[u8; 32], peer: &[u8; 32]) -> Result<Secret, Error> {
    let mut out = Zeroizing::new([0; 32]);
    // SAFETY: all buffers are exactly 32 bytes and do not overlap.
    if unsafe { ffi::x25519_shared_secret(out.as_mut_ptr(), private_key.as_ptr(), peer.as_ptr()) }
        != 0
    {
        return Err(Error::NativeFailure);
    }
    Ok(out)
}

pub fn derive_session_key(
    private_key: &[u8; 32],
    peer: &[u8; 32],
    own_nonce: &[u8; 32],
    peer_nonce: &[u8; 32],
) -> Result<Secret, Error> {
    let mut out = Zeroizing::new([0; 32]);
    // SAFETY: all input and output buffers are exactly 32 bytes.
    if unsafe {
        ffi::x25519_derive_v1_session_key(
            out.as_mut_ptr(),
            private_key.as_ptr(),
            peer.as_ptr(),
            own_nonce.as_ptr(),
            peer_nonce.as_ptr(),
        )
    } != 0
    {
        return Err(Error::NativeFailure);
    }
    Ok(out)
}
