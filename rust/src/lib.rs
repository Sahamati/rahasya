//! Rahasya's portable envelope and signing APIs backed by its native provider.

mod ffi;
pub mod signing;
pub mod v1;
pub mod v2;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use std::ffi::{CStr, CString, c_char};

pub const MAX_PAYLOAD: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidInput,
    NativeFailure,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidInput => "invalid Rahasya input",
            Self::NativeFailure => "Rahasya cryptographic operation failed",
        })
    }
}

impl std::error::Error for Error {}

fn identifier(text: &str) -> Result<CString, Error> {
    if text.is_empty()
        || text.len() >= ffi::ID_SIZE
        || !text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(Error::InvalidInput);
    }
    CString::new(text).map_err(|_| Error::InvalidInput)
}

fn copy_identifier(output: &mut [c_char; ffi::ID_SIZE], input: &str) -> Result<(), Error> {
    let value = identifier(input)?;
    for (out, byte) in output.iter_mut().zip(value.as_bytes_with_nul()) {
        *out = *byte as c_char;
    }
    Ok(())
}

fn read_native_text(buffer: &[u8]) -> Result<&str, Error> {
    CStr::from_bytes_until_nul(buffer)
        .map_err(|_| Error::NativeFailure)?
        .to_str()
        .map_err(|_| Error::NativeFailure)
}

fn read_native_identifier(buffer: &[c_char; ffi::ID_SIZE]) -> Result<String, Error> {
    let bytes = buffer.map(|byte| byte as u8);
    read_native_text(&bytes).map(str::to_owned)
}

fn decode(value: &str, min: usize, max: usize) -> Result<Vec<u8>, Error> {
    if value.len() > (max * 4).div_ceil(3) {
        return Err(Error::InvalidInput);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| Error::InvalidInput)?;
    if !(min..=max).contains(&bytes.len()) {
        return Err(Error::InvalidInput);
    }
    Ok(bytes)
}

fn key_id(label: &str, public_key: &[u8], sha512: bool) -> String {
    use sha2::{Digest, Sha256, Sha512};
    fn hash<D: Digest>(label: &str, public_key: &[u8]) -> String {
        let mut hash = D::new();
        hash.update(label);
        hash.update(b"\n");
        hash.update(public_key);
        URL_SAFE_NO_PAD.encode(hash.finalize())
    }
    if sha512 {
        hash::<Sha512>(label, public_key)
    } else {
        hash::<Sha256>(label, public_key)
    }
}
