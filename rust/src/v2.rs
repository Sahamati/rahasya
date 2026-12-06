//! Single-shot HPKE using the Rahasya v2 envelope format.

use crate::{
    Error, MAX_PAYLOAD, copy_identifier, decode, ffi, identifier, read_native_identifier,
    read_native_text,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use std::{
    ffi::{CStr, CString, c_void},
    ptr::NonNull,
};
use zeroize::Zeroizing;

const TAG_BYTES: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Suite {
    #[serde(rename = "rahasya-hpke-mlkem1024-hkdf-sha512-aes256gcm-pilot-2")]
    MlKem1024,
    #[serde(rename = "rahasya-hpke-xwing-hkdf-sha256-aes256gcm-pilot-1")]
    XWing,
    #[serde(rename = "rahasya-hpke-x25519-hkdf-sha256-aes256gcm-1")]
    X25519,
}

impl Suite {
    fn native(self) -> &'static CStr {
        match self {
            Self::MlKem1024 => c"rahasya-hpke-mlkem1024-hkdf-sha512-aes256gcm-pilot-2",
            Self::XWing => c"rahasya-hpke-xwing-hkdf-sha256-aes256gcm-pilot-1",
            Self::X25519 => c"rahasya-hpke-x25519-hkdf-sha256-aes256gcm-1",
        }
    }

    pub fn id(self) -> &'static str {
        self.native().to_str().expect("ASCII suite ID")
    }

    pub fn key_format(self) -> &'static str {
        match self {
            Self::MlKem1024 => "mlkem1024-raw",
            Self::XWing => "xwing-raw",
            Self::X25519 => "x25519-raw",
        }
    }

    fn public_size(self) -> usize {
        match self {
            Self::MlKem1024 => 1568,
            Self::XWing => 1216,
            Self::X25519 => 32,
        }
    }

    pub fn encapsulation_size(self) -> usize {
        match self {
            Self::XWing => 1120,
            other => other.public_size(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Context {
    pub transaction: String,
    pub audience: String,
    pub purpose: String,
}

impl Context {
    fn native_strings(&self) -> Result<[CString; 3], Error> {
        Ok([
            identifier(&self.transaction)?,
            identifier(&self.audience)?,
            identifier(&self.purpose)?,
        ])
    }
}

fn native_context(strings: &[CString; 3]) -> ffi::Context {
    ffi::Context {
        transaction: strings[0].as_ptr(),
        audience: strings[1].as_ptr(),
        purpose: strings[2].as_ptr(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Descriptor {
    pub suite: Suite,
    pub key_format: String,
    pub public_key: String,
    pub kid: String,
    pub audience: String,
}

impl Descriptor {
    /// Construct a descriptor from already authenticated raw public key bytes.
    pub fn from_public_key(suite: Suite, audience: &str, key: &[u8]) -> Result<Self, Error> {
        identifier(audience)?;
        if key.len() != suite.public_size() {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            suite,
            key_format: suite.key_format().into(),
            public_key: URL_SAFE_NO_PAD.encode(key),
            kid: crate::key_id(suite.id(), key, suite == Suite::MlKem1024),
            audience: audience.into(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Header {
    pub version: u32,
    pub suite: Suite,
    pub kid: String,
    pub context: Context,
    pub message_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub header: Header,
    pub enc: String,
    pub ciphertext: String,
}

pub struct Recipient {
    handle: NonNull<c_void>,
    descriptor: Descriptor,
}

impl Recipient {
    pub fn generate(audience: &str, suite: Suite) -> Result<Self, Error> {
        identifier(audience)?;
        // SAFETY: the suite is a static NUL-terminated string.
        let handle = NonNull::new(unsafe { ffi::rahasya_v2_key_generate(suite.native().as_ptr()) })
            .ok_or(Error::NativeFailure)?;
        let mut recipient = Self {
            handle,
            descriptor: Descriptor {
                suite,
                key_format: suite.key_format().into(),
                audience: audience.into(),
                public_key: String::new(),
                kid: String::new(),
            },
        };
        let mut public_key = [0; 1568];
        let mut key_len = 0;
        let mut kid = [0u8; 87];
        // SAFETY: handle is live. Output pointers have the exact capacities passed.
        if unsafe {
            ffi::rahasya_v2_key_public(
                handle.as_ptr(),
                public_key.as_mut_ptr(),
                public_key.len(),
                &mut key_len,
                kid.as_mut_ptr().cast(),
                kid.len(),
            )
        } != 0
            || key_len != suite.public_size()
        {
            return Err(Error::NativeFailure);
        }
        recipient.descriptor.public_key = URL_SAFE_NO_PAD.encode(&public_key[..key_len]);
        recipient.descriptor.kid = read_native_text(&kid)?.to_owned();
        Ok(recipient)
    }

    pub fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }

    pub fn open(
        &self,
        expected: &Context,
        envelope: &Envelope,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let suite = self.descriptor.suite;
        let header = &envelope.header;
        if header.suite != suite
            || header.version != 2
            || header.kid != self.descriptor.kid
            || expected.audience != self.descriptor.audience
            || &header.context != expected
        {
            return Err(Error::InvalidInput);
        }
        let enc = decode(
            &envelope.enc,
            suite.encapsulation_size(),
            suite.encapsulation_size(),
        )?;
        let ciphertext = decode(&envelope.ciphertext, TAG_BYTES, MAX_PAYLOAD + TAG_BYTES)?;
        let strings = expected.native_strings()?;
        let context = native_context(&strings);
        let mut native = empty_envelope();
        native.version = header.version;
        native.enc_len = enc.len();
        native.enc[..enc.len()].copy_from_slice(&enc);
        copy_identifier(&mut native.suite, suite.id())?;
        copy_identifier(&mut native.kid, &header.kid)?;
        copy_identifier(&mut native.transaction, &header.context.transaction)?;
        copy_identifier(&mut native.audience, &header.context.audience)?;
        copy_identifier(&mut native.purpose, &header.context.purpose)?;
        copy_identifier(&mut native.message_id, &header.message_id)?;

        let mut plaintext = Zeroizing::new(vec![0; ciphertext.len() - TAG_BYTES]);
        let mut length = 0;
        // SAFETY: the native key and all input buffers remain alive for the call.
        // The output is bounded by the actual vector length.
        if unsafe {
            ffi::rahasya_v2_open(
                self.handle.as_ptr(),
                &context,
                &native,
                ciphertext.as_ptr(),
                ciphertext.len(),
                plaintext.as_mut_ptr(),
                plaintext.len(),
                &mut length,
            )
        } != 0
            || length != plaintext.len()
        {
            return Err(Error::NativeFailure);
        }
        Ok(plaintext)
    }
}

impl Drop for Recipient {
    fn drop(&mut self) {
        // SAFETY: this object uniquely owns the native key and drops it once.
        unsafe { ffi::rahasya_v2_key_free(self.handle.as_ptr()) };
    }
}

/// Seal to an authenticated recipient descriptor.
pub fn seal(
    descriptor: &Descriptor,
    context: &Context,
    plaintext: &[u8],
) -> Result<Envelope, Error> {
    let suite = descriptor.suite;
    if suite == Suite::X25519
        || descriptor.key_format != suite.key_format()
        || context.audience != descriptor.audience
        || plaintext.len() > MAX_PAYLOAD
    {
        return Err(Error::InvalidInput);
    }
    identifier(&descriptor.kid)?;
    let public_key = decode(
        &descriptor.public_key,
        suite.public_size(),
        suite.public_size(),
    )?;
    if crate::key_id(suite.id(), &public_key, suite == Suite::MlKem1024) != descriptor.kid {
        return Err(Error::InvalidInput);
    }
    let strings = context.native_strings()?;
    let input = native_context(&strings);
    let mut native = empty_envelope();
    let mut ciphertext = vec![0; plaintext.len() + TAG_BYTES];
    let mut length = 0;
    // SAFETY: the C output buffers have the capacities passed, inputs remain live,
    // and Rust does not expose any output until the call succeeds.
    if unsafe {
        ffi::rahasya_v2_seal(
            suite.native().as_ptr(),
            public_key.as_ptr(),
            public_key.len(),
            &input,
            plaintext.as_ptr(),
            plaintext.len(),
            &mut native,
            ciphertext.as_mut_ptr(),
            ciphertext.len(),
            &mut length,
        )
    } != 0
        || length != ciphertext.len()
        || native.enc_len != suite.encapsulation_size()
    {
        return Err(Error::NativeFailure);
    }
    let kid = read_native_identifier(&native.kid)?;
    if kid != descriptor.kid {
        return Err(Error::InvalidInput);
    }
    Ok(Envelope {
        header: Header {
            version: native.version,
            suite,
            kid,
            context: context.clone(),
            message_id: read_native_identifier(&native.message_id)?,
        },
        enc: URL_SAFE_NO_PAD.encode(&native.enc[..native.enc_len]),
        ciphertext: URL_SAFE_NO_PAD.encode(ciphertext),
    })
}

fn empty_envelope() -> ffi::Envelope {
    // SAFETY: the repr(C) envelope contains only integers and fixed-size integer arrays.
    unsafe { std::mem::zeroed() }
}
