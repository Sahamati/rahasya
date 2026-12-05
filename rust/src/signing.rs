//! Wrapped-file ML-DSA-87 signing and public-key verification.

use crate::{Error, MAX_PAYLOAD, decode, ffi, identifier, read_native_text};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use std::{
    ffi::{CString, c_void},
    os::unix::ffi::OsStrExt,
    path::Path,
    ptr::NonNull,
};

const ALGORITHM: &str = "ML-DSA-87";
const SIGNATURE_BYTES: usize = 4627;
const PUBLIC_BYTES: usize = 2592;
const MAX_JWS_SIZE: usize = 1_410_001;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum Purpose {
    Jws = 0,
    Detached = 1,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Jwk {
    pub kty: String,
    pub alg: String,
    #[serde(rename = "pub")]
    pub public_key: String,
    pub kid: String,
    #[serde(rename = "use")]
    pub key_use: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DetachedSignature {
    pub alg: String,
    pub kid: String,
    pub signature: String,
}

pub struct Signer {
    handle: NonNull<c_void>,
    purpose: Purpose,
    jwk: Jwk,
}

impl Signer {
    pub fn open_files(
        wrapped_path: &Path,
        secret_path: &Path,
        purpose: Purpose,
        expected_kid: &str,
    ) -> Result<Self, Error> {
        let wrapped =
            CString::new(wrapped_path.as_os_str().as_bytes()).map_err(|_| Error::InvalidInput)?;
        let secret =
            CString::new(secret_path.as_os_str().as_bytes()).map_err(|_| Error::InvalidInput)?;
        let kid = identifier(expected_kid)?;
        // SAFETY: both paths and the key ID are NUL-terminated and live through the call.
        let handle = NonNull::new(unsafe {
            ffi::rahasya_signing_open_file(
                wrapped.as_ptr(),
                secret.as_ptr(),
                purpose as i32,
                kid.as_ptr(),
            )
        })
        .ok_or(Error::NativeFailure)?;
        // SAFETY: a successful open owns a live key and its documented 2,592-byte public field.
        let bytes = unsafe {
            std::slice::from_raw_parts(ffi::rahasya_signing_public(handle.as_ptr()), PUBLIC_BYTES)
        };
        Ok(Self {
            handle,
            purpose,
            jwk: Jwk {
                kty: "AKP".into(),
                alg: ALGORITHM.into(),
                public_key: URL_SAFE_NO_PAD.encode(bytes),
                kid: expected_kid.into(),
                key_use: "sig".into(),
            },
        })
    }

    pub fn jwk(&self) -> &Jwk {
        &self.jwk
    }

    pub fn sign_jws(&self, payload: &[u8]) -> Result<String, Error> {
        if self.purpose != Purpose::Jws || payload.len() > MAX_PAYLOAD {
            return Err(Error::InvalidInput);
        }
        let mut output = vec![0u8; MAX_JWS_SIZE];
        // SAFETY: the handle and buffers are live and capacity includes the trailing NUL.
        if unsafe {
            ffi::rahasya_sign_jws(
                self.handle.as_ptr(),
                payload.as_ptr(),
                payload.len(),
                output.as_mut_ptr().cast(),
                output.len(),
            )
        } != 1
        {
            return Err(Error::NativeFailure);
        }
        read_native_text(&output).map(str::to_owned)
    }

    pub fn sign_detached(&self, payload: &[u8]) -> Result<DetachedSignature, Error> {
        if self.purpose != Purpose::Detached || payload.len() > MAX_PAYLOAD {
            return Err(Error::InvalidInput);
        }
        let mut signature = [0; SIGNATURE_BYTES];
        // SAFETY: key and payload are live and the output is exactly SIGNATURE_BYTES bytes.
        if unsafe {
            ffi::rahasya_sign_detached(
                self.handle.as_ptr(),
                payload.as_ptr(),
                payload.len(),
                signature.as_mut_ptr(),
            )
        } != 1
        {
            return Err(Error::NativeFailure);
        }
        Ok(DetachedSignature {
            alg: ALGORITHM.into(),
            kid: self.jwk.kid.clone(),
            signature: URL_SAFE_NO_PAD.encode(signature),
        })
    }
}

impl Drop for Signer {
    fn drop(&mut self) {
        // SAFETY: this object uniquely owns the key and drops it once.
        unsafe { ffi::rahasya_signing_close(self.handle.as_ptr()) };
    }
}

fn raw_key(jwk: &Jwk) -> Result<Vec<u8>, Error> {
    if jwk.kty != "AKP" || jwk.alg != ALGORITHM || jwk.key_use != "sig" {
        return Err(Error::InvalidInput);
    }
    let raw = decode(&jwk.public_key, PUBLIC_BYTES, PUBLIC_BYTES)?;
    if crate::key_id(ALGORITHM, &raw, true) != jwk.kid {
        return Err(Error::InvalidInput);
    }
    Ok(raw)
}

/// Verify a Rahasya compact JWS against a trusted, purpose-specific JWK.
pub fn verify_jws(jwk: &Jwk, token: &str) -> bool {
    if token.len() >= MAX_JWS_SIZE {
        return false;
    }
    let (Ok(raw), Ok(token)) = (raw_key(jwk), CString::new(token)) else {
        return false;
    };
    // SAFETY: the public bytes are the exact required length and the JWS is NUL-terminated.
    unsafe { ffi::rahasya_verify_jws(raw.as_ptr(), token.as_ptr()) == 1 }
}

/// Verify a detached signature against a trusted, purpose-specific JWK.
pub fn verify_detached(jwk: &Jwk, payload: &[u8], signature: &DetachedSignature) -> bool {
    if signature.alg != ALGORITHM || signature.kid != jwk.kid || payload.len() > MAX_PAYLOAD {
        return false;
    }
    let (Ok(raw), Ok(signature)) = (
        raw_key(jwk),
        decode(&signature.signature, SIGNATURE_BYTES, SIGNATURE_BYTES),
    ) else {
        return false;
    };
    // SAFETY: both key and signature have the required lengths and all pointers remain valid.
    unsafe {
        ffi::rahasya_verify_detached(
            raw.as_ptr(),
            payload.as_ptr(),
            payload.len(),
            signature.as_ptr(),
        ) == 1
    }
}
