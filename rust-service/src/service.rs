use axum::http::{Method, StatusCode};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rahasya::{
    MAX_PAYLOAD,
    signing::{self, DetachedSignature, Purpose, Signer},
    v2::{self, Context, Descriptor, Envelope, Header, Recipient, Suite},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{collections::HashMap, env, io, path::Path};
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

const KEY_LIMIT: usize = 256;
const KEY_LIFETIME: Duration = Duration::hours(1);
const SUITES: [Suite; 3] = [Suite::MlKem1024, Suite::XWing, Suite::X25519];

pub enum Operation {
    Capabilities,
    CreateKey,
    Key(String),
    Encrypt,
    Decrypt,
    Jwks,
    SignJws,
    VerifyJws,
    SignDetached,
    VerifyDetached,
}

impl Operation {
    pub fn route(path: &str) -> Option<(Self, Method, bool)> {
        let (operation, method, signing) = match path {
            "capabilities" => (Self::Capabilities, Method::GET, false),
            "keys" => (Self::CreateKey, Method::POST, false),
            "encrypt" => (Self::Encrypt, Method::POST, false),
            "decrypt" => (Self::Decrypt, Method::POST, false),
            "signing/jwks" => (Self::Jwks, Method::GET, true),
            "jws/sign" => (Self::SignJws, Method::POST, true),
            "jws/verify" => (Self::VerifyJws, Method::POST, true),
            "detached/sign" => (Self::SignDetached, Method::POST, true),
            "detached/verify" => (Self::VerifyDetached, Method::POST, true),
            other => {
                let kid = other.strip_prefix("keys/")?;
                if kid.is_empty() || kid.contains('/') {
                    return None;
                }
                (Self::Key(kid.into()), Method::GET, false)
            }
        };
        Some((operation, method, signing))
    }
}

fn invalid_config(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn enabled(group: &str) -> io::Result<bool> {
    match env::var(format!("RAHASYA_{group}_V2_ENABLED")) {
        Ok(value) if value.eq_ignore_ascii_case("true") => Ok(true),
        Ok(value) if value.eq_ignore_ascii_case("false") => Ok(false),
        Err(env::VarError::NotPresent) => Ok(false),
        _ => Err(invalid_config(&format!(
            "Invalid Rahasya {group} feature switch"
        ))),
    }
}

pub fn credential(group: &str) -> io::Result<Option<Zeroizing<String>>> {
    if !enabled(group)? {
        return Ok(None);
    }
    let name = format!("RAHASYA_{group}_V2_TOKEN");
    let token = Zeroizing::new(
        match (env::var(&name), env::var_os(format!("{name}_FILE"))) {
            (Ok(value), None) => value,
            (Err(env::VarError::NotPresent), Some(path)) => {
                // Bound the read even when an incorrect path is configured.
                use std::io::Read;
                let mut value = Zeroizing::new(String::new());
                std::fs::File::open(path)
                    .and_then(|file| file.take(4097).read_to_string(&mut value))
                    .map_err(|_| invalid_config(&format!("Cannot read {name}_FILE")))?;
                std::mem::take(&mut *value)
            }
            _ => {
                return Err(invalid_config(&format!(
                    "Configure exactly one of {name} or {name}_FILE"
                )));
            }
        },
    );
    let value = token.trim_end_matches(['\r', '\n']);
    if !(32..=4096).contains(&value.len())
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(invalid_config(&format!("Invalid {name}")));
    }
    Ok(Some(Zeroizing::new(format!("Bearer {value}"))))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rules {
    #[serde(default)]
    encrypt: Vec<Suite>,
    #[serde(default)]
    decrypt: Vec<Suite>,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Policy {
    defaults: Rules,
    partners: HashMap<String, Rules>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            defaults: Rules {
                encrypt: vec![Suite::MlKem1024],
                decrypt: vec![Suite::MlKem1024],
            },
            partners: HashMap::new(),
        }
    }
}

impl Policy {
    fn load() -> io::Result<Self> {
        let policy = match env::var("RAHASYA_CRYPTO_V2_POLICY_JSON") {
            Ok(input) => serde_json::from_str::<Self>(&input)
                .map_err(|_| invalid_config("Invalid RAHASYA_CRYPTO_V2_POLICY_JSON"))?,
            Err(env::VarError::NotPresent) => Self::default(),
            Err(_) => return Err(invalid_config("Invalid RAHASYA_CRYPTO_V2_POLICY_JSON")),
        };
        if policy.partners.keys().any(|audience| !identifier(audience)) {
            return Err(invalid_config("Invalid policy audience"));
        }
        for rules in policy.all() {
            if rules.encrypt.contains(&Suite::X25519)
                || [&rules.encrypt, &rules.decrypt].into_iter().any(|suites| {
                    suites
                        .iter()
                        .enumerate()
                        .any(|(index, suite)| suites[..index].contains(suite))
                })
            {
                return Err(invalid_config("Invalid or duplicate policy suite"));
            }
        }
        Ok(policy)
    }

    fn all(&self) -> impl Iterator<Item = &Rules> {
        std::iter::once(&self.defaults).chain(self.partners.values())
    }

    fn rules(&self, audience: &str) -> &Rules {
        self.partners.get(audience).unwrap_or(&self.defaults)
    }
}

struct SigningFile {
    key: String,
    secret: String,
    kid: String,
    purpose: Purpose,
}

impl SigningFile {
    fn configured(label: &str, purpose: Purpose) -> io::Result<Self> {
        let property = |suffix| {
            env::var(format!("RAHASYA_SIGNING_V2_{label}_{suffix}"))
                .map_err(|_| invalid_config(&format!("Missing signing {label} {suffix}")))
        };
        Ok(Self {
            key: property("KEY_FILE")?,
            secret: property("SECRET_FILE")?,
            kid: property("KID")?,
            purpose,
        })
    }

    fn open(self) -> io::Result<Signer> {
        Signer::open_files(
            Path::new(&self.key),
            Path::new(&self.secret),
            self.purpose,
            &self.kid,
        )
        .map_err(|_| invalid_config("Unable to open configured signing key"))
    }
}

pub struct Config {
    policy: Policy,
    signing: Option<(SigningFile, SigningFile)>,
}

impl Config {
    pub fn from_env() -> io::Result<Self> {
        let policy = if enabled("CRYPTO")? {
            Policy::load()?
        } else {
            Policy::default()
        };
        let signing = if enabled("SIGNING")? {
            let jws = SigningFile::configured("JWS", Purpose::Jws)?;
            let detached = SigningFile::configured("DETACHED", Purpose::Detached)?;
            if jws.kid == detached.kid {
                return Err(invalid_config(
                    "JWS and detached signing require different keys",
                ));
            }
            Some((jws, detached))
        } else {
            None
        };
        Ok(Self { policy, signing })
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct KeyDescriptor {
    #[serde(flatten)]
    descriptor: Descriptor,
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
}

struct Key {
    public: KeyDescriptor,
    private: Option<Recipient>,
}

pub struct Service {
    policy: Policy,
    keys: HashMap<String, Key>,
    signing: Option<(Signer, Signer)>,
}

const BAD_REQUEST: StatusCode = StatusCode::BAD_REQUEST;
const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;

impl Service {
    pub fn new(config: Config) -> io::Result<Self> {
        let signing = config
            .signing
            .map(|(jws, detached)| Ok::<_, io::Error>((jws.open()?, detached.open()?)))
            .transpose()?;
        Ok(Self {
            policy: config.policy,
            keys: HashMap::new(),
            signing,
        })
    }

    pub fn dispatch(&mut self, operation: Operation, body: &[u8]) -> crate::JobResult {
        self.keys
            .retain(|_, key| key.public.expires_at > OffsetDateTime::now_utc());
        let value = match operation {
            Operation::Capabilities => self.capabilities(),
            Operation::CreateKey => {
                return Ok((StatusCode::CREATED, self.create_key(parse(body)?)?));
            }
            Operation::Key(kid) => json!(self.keys.get(&kid).ok_or(StatusCode::NOT_FOUND)?.public),
            Operation::Encrypt => self.encrypt(parse(body)?)?,
            Operation::Decrypt => self.decrypt(parse(body)?)?,
            signing => self.signing(signing, body)?,
        };
        Ok((StatusCode::OK, value))
    }

    fn capabilities(&self) -> Value {
        let suites: Vec<_> = SUITES
            .into_iter()
            .filter(|suite| {
                self.policy
                    .all()
                    .any(|rules| rules.encrypt.contains(suite) || rules.decrypt.contains(suite))
            })
            .collect();
        json!({
            "suites": suites,
            "keyFormat": suites.first().map(|suite| suite.key_format()),
            "maxPayloadBytes": MAX_PAYLOAD,
            "suiteDetails": suites.iter().map(|suite| json!({
                "suite": suite, "keyFormat": suite.key_format(),
                "encapsulationBytes": suite.encapsulation_size(), "decryptOnly": *suite == Suite::X25519
            })).collect::<Vec<_>>()
        })
    }

    fn create_key(&mut self, request: KeyRequest) -> Result<Value, StatusCode> {
        let KeyRequest {
            suite,
            audience,
            public_key,
            expires_at,
        } = request;
        let rules = self.policy.rules(&audience);
        let slots = if public_key.is_some() {
            &rules.encrypt
        } else {
            &rules.decrypt
        };
        if !identifier(&audience) || !slots.contains(&suite) {
            return Err(BAD_REQUEST);
        }
        if self.keys.len() >= KEY_LIMIT {
            return Err(UNAVAILABLE);
        }

        let now = OffsetDateTime::now_utc();
        let (descriptor, expires_at, private) = if let Some(encoded) = public_key {
            let expires_at = expires_at
                .filter(|date| *date > now && *date <= now + KEY_LIFETIME)
                .ok_or(BAD_REQUEST)?;
            let bytes = decode(&encoded, 1568)?;
            let descriptor =
                Descriptor::from_public_key(suite, &audience, &bytes).map_err(|_| BAD_REQUEST)?;
            let validation = Context {
                transaction: "key-validation".into(),
                audience,
                purpose: "key-validation".into(),
            };
            v2::seal(&descriptor, &validation, &[]).map_err(|_| BAD_REQUEST)?;
            (descriptor, expires_at, None)
        } else {
            if expires_at.is_some() {
                return Err(BAD_REQUEST);
            }
            let recipient = Recipient::generate(&audience, suite).map_err(|_| UNAVAILABLE)?;
            (
                recipient.descriptor().clone(),
                now + KEY_LIFETIME,
                Some(recipient),
            )
        };
        let public = KeyDescriptor {
            descriptor,
            expires_at,
        };
        let kid = public.descriptor.kid.clone();
        if self.keys.contains_key(&kid) {
            return Err(BAD_REQUEST);
        }
        let response = json!(public);
        self.keys.insert(kid, Key { public, private });
        Ok(response)
    }

    fn encrypt(&self, request: EncryptRequest) -> Result<Value, StatusCode> {
        let context: Context = request.context.into();
        if !valid_context(&context) || request.kid.as_deref().is_some_and(|kid| !identifier(kid)) {
            return Err(BAD_REQUEST);
        }
        let suites = &self.policy.rules(&context.audience).encrypt;
        let key = self
            .keys
            .values()
            .filter_map(|key| {
                let descriptor = &key.public.descriptor;
                if descriptor.audience != context.audience
                    || request.suite.is_some_and(|suite| suite != descriptor.suite)
                    || request
                        .kid
                        .as_ref()
                        .is_some_and(|kid| kid != &descriptor.kid)
                {
                    return None;
                }
                let preference = suites.iter().position(|suite| *suite == descriptor.suite)?;
                Some((
                    preference,
                    std::cmp::Reverse(key.public.expires_at),
                    descriptor,
                ))
            })
            .min_by_key(|(preference, expires_at, descriptor)| {
                (*preference, *expires_at, &descriptor.kid)
            })
            .ok_or(StatusCode::CONFLICT)?
            .2;
        let plaintext = decode(&request.plaintext, MAX_PAYLOAD)?;
        let envelope = v2::seal(key, &context, &plaintext).map_err(|_| UNAVAILABLE)?;
        Ok(json!(envelope))
    }

    fn decrypt(&self, request: DecryptRequest) -> Result<Value, StatusCode> {
        let expected: Context = request.expected_context.into();
        let envelope: Envelope = request.envelope.into();
        let key = self
            .keys
            .get(&envelope.header.kid)
            .and_then(|key| key.private.as_ref())
            .ok_or(BAD_REQUEST)?;
        if !self
            .policy
            .rules(&expected.audience)
            .decrypt
            .contains(&envelope.header.suite)
        {
            return Err(BAD_REQUEST);
        }
        let plaintext = key.open(&expected, &envelope).map_err(|_| BAD_REQUEST)?;
        Ok(json!({"plaintext": URL_SAFE_NO_PAD.encode(&*plaintext)}))
    }

    fn signing(&self, operation: Operation, body: &[u8]) -> Result<Value, StatusCode> {
        let (jws, detached) = self.signing.as_ref().ok_or(StatusCode::NOT_FOUND)?;
        Ok(match operation {
            Operation::Jwks => json!({"keys": [jws.jwk(), detached.jwk()]}),
            Operation::SignJws => {
                json!({"jws": jws.sign_jws(&payload(body)?).map_err(|_| UNAVAILABLE)?})
            }
            Operation::VerifyJws => {
                let input = parse::<JwsRequest>(body)?;
                json!({"valid": signing::verify_jws(jws.jwk(), &input.jws)})
            }
            Operation::SignDetached => json!(
                detached
                    .sign_detached(&payload(body)?)
                    .map_err(|_| UNAVAILABLE)?
            ),
            Operation::VerifyDetached => {
                let input = parse::<DetachedRequest>(body)?;
                let payload = decode(&input.payload, MAX_PAYLOAD)?;
                json!({"valid": input.signature.is_some_and(|signature| signing::verify_detached(
                    detached.jwk(), &payload, &signature.into()
                ))})
            }
            _ => return Err(StatusCode::NOT_FOUND),
        })
    }
}

fn parse<T: DeserializeOwned>(body: &[u8]) -> Result<T, StatusCode> {
    serde_json::from_slice(body).map_err(|_| BAD_REQUEST)
}

fn decode(value: &str, max: usize) -> Result<Zeroizing<Vec<u8>>, StatusCode> {
    if value.len() > (max * 4).div_ceil(3) {
        return Err(BAD_REQUEST);
    }
    let bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(value).map_err(|_| BAD_REQUEST)?);
    if bytes.len() > max {
        return Err(BAD_REQUEST);
    }
    Ok(bytes)
}

fn payload(body: &[u8]) -> Result<Zeroizing<Vec<u8>>, StatusCode> {
    decode(&parse::<PayloadRequest>(body)?.payload, MAX_PAYLOAD)
}

fn identifier(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn valid_context(context: &Context) -> bool {
    [&context.transaction, &context.audience, &context.purpose]
        .into_iter()
        .all(|value| identifier(value))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct KeyRequest {
    suite: Suite,
    audience: String,
    public_key: Option<String>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    expires_at: Option<OffsetDateTime>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EncryptRequest {
    suite: Option<Suite>,
    kid: Option<String>,
    context: InputContext,
    plaintext: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DecryptRequest {
    envelope: InputEnvelope,
    expected_context: InputContext,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InputContext {
    transaction: String,
    audience: String,
    purpose: String,
}

impl From<InputContext> for Context {
    fn from(input: InputContext) -> Self {
        Self {
            transaction: input.transaction,
            audience: input.audience,
            purpose: input.purpose,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct InputHeader {
    version: u32,
    suite: Suite,
    kid: String,
    context: InputContext,
    message_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InputEnvelope {
    header: InputHeader,
    enc: String,
    ciphertext: String,
}

impl From<InputEnvelope> for Envelope {
    fn from(input: InputEnvelope) -> Self {
        let header = input.header;
        Self {
            header: Header {
                version: header.version,
                suite: header.suite,
                kid: header.kid,
                context: header.context.into(),
                message_id: header.message_id,
            },
            enc: input.enc,
            ciphertext: input.ciphertext,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PayloadRequest {
    payload: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JwsRequest {
    jws: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InputSignature {
    alg: String,
    kid: String,
    signature: String,
}

impl From<InputSignature> for DetachedSignature {
    fn from(input: InputSignature) -> Self {
        Self {
            alg: input.alg,
            kid: input.kid,
            signature: input.signature,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DetachedRequest {
    payload: String,
    signature: Option<InputSignature>,
}
