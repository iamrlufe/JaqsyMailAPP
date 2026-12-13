//! NTLMv2 sign-in ([MS-NLMP]) for Exchange on-premises over HTTPS.
//!
//! Exchange's EWS usually accepts only NTLM or Negotiate. Kerberos needs a
//! domain controller the device rarely reaches, so a client outside the
//! company network signs in with NTLM, sent either under the `NTLM` scheme
//! or, raw, under `Negotiate`, which Windows accepts too.
//!
//! Only authentication is implemented: EWS runs over TLS, so no message
//! signing or sealing is negotiated, and the session key serves only the
//! message integrity code (MIC). When the server's certificate is known, the
//! response carries its channel binding, which Exchange's Extended Protection
//! requires.
//!
//! [MS-NLMP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/

use hmac::{Hmac, Mac};
use md4::{Digest, Md4};
use md5::Md5;

type HmacMd5 = Hmac<Md5>;

const SIGNATURE: &[u8; 8] = b"NTLMSSP\0";

const NEGOTIATE_UNICODE: u32 = 0x0000_0001;
const REQUEST_TARGET: u32 = 0x0000_0004;
const NEGOTIATE_NTLM: u32 = 0x0000_0200;
const NEGOTIATE_ALWAYS_SIGN: u32 = 0x0000_8000;
const NEGOTIATE_EXTENDED_SESSIONSECURITY: u32 = 0x0008_0000;
const NEGOTIATE_TARGET_INFO: u32 = 0x0080_0000;
const NEGOTIATE_128: u32 = 0x2000_0000;
const NEGOTIATE_56: u32 = 0x8000_0000;

/// What this client asks for. No signing, sealing or key exchange: TLS
/// protects the connection.
const CLIENT_FLAGS: u32 = NEGOTIATE_UNICODE
    | REQUEST_TARGET
    | NEGOTIATE_NTLM
    | NEGOTIATE_ALWAYS_SIGN
    | NEGOTIATE_EXTENDED_SESSIONSECURITY
    | NEGOTIATE_128
    | NEGOTIATE_56;

const AV_EOL: u16 = 0;
const AV_FLAGS: u16 = 6;
const AV_TIMESTAMP: u16 = 7;
const AV_TARGET_NAME: u16 = 9;
const AV_CHANNEL_BINDINGS: u16 = 10;
/// MsvAvFlags bit: the AUTHENTICATE message carries a MIC.
const AV_FLAG_MIC: u32 = 0x0000_0002;

/// The fixed part of an AUTHENTICATE message with its Version and MIC.
const AUTHENTICATE_HEADER: usize = 88;
const MIC_OFFSET: usize = 72;

/// Why a server's NTLM message could not be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NtlmError {
    #[error("the server's NTLM challenge is malformed: {0}")]
    Malformed(&'static str),
    #[error("the server does not offer NTLMv2 with Unicode")]
    Unsupported,
}

/// Who signs in. `user` and `domain` come from [`Identity::parse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub user: String,
    pub domain: String,
    pub password: String,
}

impl Identity {
    /// Read a sign-in name as Windows does: `DOMAIN\user` names the domain,
    /// while `user@domain` (a UPN) and a bare name leave it empty, and the
    /// server resolves the user itself.
    pub fn parse(login: &str, password: &str) -> Self {
        let login = login.trim();
        let (domain, user) = match login.split_once('\\') {
            Some((domain, user)) => (domain.to_owned(), user.to_owned()),
            None => (String::new(), login.to_owned()),
        };
        Self {
            user,
            domain,
            password: password.to_owned(),
        }
    }
}

/// The NEGOTIATE message that opens a sign-in.
pub fn negotiate_message() -> Vec<u8> {
    let mut message = Vec::with_capacity(32);
    message.extend_from_slice(SIGNATURE);
    message.extend_from_slice(&1u32.to_le_bytes());
    message.extend_from_slice(&CLIENT_FLAGS.to_le_bytes());
    // Empty domain and workstation fields, pointing past the header.
    for _ in 0..2 {
        message.extend_from_slice(&0u16.to_le_bytes());
        message.extend_from_slice(&0u16.to_le_bytes());
        message.extend_from_slice(&32u32.to_le_bytes());
    }
    message
}

/// The server's CHALLENGE message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    pub flags: u32,
    pub server_challenge: [u8; 8],
    /// The AV pairs the server sent, without their end marker.
    pub target_info: Vec<(u16, Vec<u8>)>,
}

impl Challenge {
    pub fn parse(message: &[u8]) -> Result<Self, NtlmError> {
        if message.len() < 48 || &message[..8] != SIGNATURE {
            return Err(NtlmError::Malformed("not an NTLM message"));
        }
        if u32_at(message, 8) != 2 {
            return Err(NtlmError::Malformed("not a CHALLENGE message"));
        }
        let flags = u32_at(message, 20);
        if flags & NEGOTIATE_UNICODE == 0 {
            return Err(NtlmError::Unsupported);
        }
        let mut server_challenge = [0; 8];
        server_challenge.copy_from_slice(&message[24..32]);
        let target_info = if flags & NEGOTIATE_TARGET_INFO != 0 {
            parse_av_pairs(field(message, 40)?)?
        } else {
            Vec::new()
        };
        // NTLMv2 needs the target information it signs.
        if target_info.is_empty() {
            return Err(NtlmError::Unsupported);
        }
        Ok(Self {
            flags,
            server_challenge,
            target_info,
        })
    }

    fn av(&self, id: u16) -> Option<&[u8]> {
        self.target_info
            .iter()
            .find(|(pair, _)| *pair == id)
            .map(|(_, value)| value.as_slice())
    }
}

/// What binds the sign-in to this connection and server.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Binding {
    /// `HTTP/<host>`, the service the client means to reach.
    pub target_name: Option<String>,
    /// MD5 of the channel bindings (see [`channel_bindings_hash`]).
    pub channel_bindings: Option<[u8; 16]>,
}

/// The random and time inputs of a response, fixed in tests.
#[derive(Debug, Clone, Copy)]
pub struct Nonce {
    pub client_challenge: [u8; 8],
    /// Windows FILETIME: 100 ns intervals since 1601-01-01.
    pub filetime: u64,
}

impl Nonce {
    pub fn now() -> Self {
        // 1601-01-01 to 1970-01-01, in 100 ns intervals.
        const UNIX_EPOCH: u64 = 116_444_736_000_000_000;
        let since_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        Self {
            client_challenge: rand::random(),
            filetime: UNIX_EPOCH + (since_unix.as_nanos() / 100) as u64,
        }
    }
}

/// The AUTHENTICATE message answering `challenge`. `negotiate` is the exact
/// NEGOTIATE message sent on this connection, which the MIC covers along
/// with the challenge.
pub fn authenticate_message(
    identity: &Identity,
    negotiate: &[u8],
    challenge_message: &[u8],
    challenge: &Challenge,
    binding: &Binding,
    nonce: Nonce,
) -> Vec<u8> {
    let key = ntowfv2(&identity.password, &identity.user, &identity.domain);
    // A server timestamp means the server checks the MIC and wants no LMv2
    // response; its time is used so the response is never out of range.
    let server_time = challenge
        .av(AV_TIMESTAMP)
        .filter(|value| value.len() == 8)
        .map(|value| u64::from_le_bytes(value.try_into().expect("eight bytes")));
    let with_mic = server_time.is_some();
    let filetime = server_time.unwrap_or(nonce.filetime);

    let target_info = client_target_info(challenge, binding, with_mic);
    let temp = temp_blob(filetime, nonce.client_challenge, &target_info);
    let nt_proof = hmac_md5(&key, &[&challenge.server_challenge, &temp]);
    let mut nt_response = nt_proof.to_vec();
    nt_response.extend_from_slice(&temp);
    let lm_response = if with_mic {
        vec![0; 24]
    } else {
        let mut lm = hmac_md5(
            &key,
            &[&challenge.server_challenge, &nonce.client_challenge],
        )
        .to_vec();
        lm.extend_from_slice(&nonce.client_challenge);
        lm
    };
    let session_key = hmac_md5(&key, &[&nt_proof]);

    let flags = CLIENT_FLAGS & challenge.flags | NEGOTIATE_UNICODE;
    let domain = utf16(&identity.domain);
    let user = utf16(&identity.user);
    let workstation: Vec<u8> = Vec::new();
    let payloads: [&[u8]; 6] = [
        &lm_response,
        &nt_response,
        &domain,
        &user,
        &workstation,
        &[],
    ];

    let mut message =
        Vec::with_capacity(AUTHENTICATE_HEADER + payloads.iter().map(|p| p.len()).sum::<usize>());
    message.extend_from_slice(SIGNATURE);
    message.extend_from_slice(&3u32.to_le_bytes());
    let mut offset = AUTHENTICATE_HEADER;
    for payload in payloads {
        let len = payload.len() as u16;
        message.extend_from_slice(&len.to_le_bytes());
        message.extend_from_slice(&len.to_le_bytes());
        message.extend_from_slice(&(offset as u32).to_le_bytes());
        offset += payload.len();
    }
    message.extend_from_slice(&flags.to_le_bytes());
    // Version: unset, as NEGOTIATE_VERSION is not negotiated.
    message.extend_from_slice(&[0; 8]);
    message.extend_from_slice(&[0; 16]);
    debug_assert_eq!(message.len(), AUTHENTICATE_HEADER);
    for payload in payloads {
        message.extend_from_slice(payload);
    }
    if with_mic {
        let mic = hmac_md5(&session_key, &[negotiate, challenge_message, &message]);
        message[MIC_OFFSET..MIC_OFFSET + 16].copy_from_slice(&mic);
    }
    message
}

/// MD5 of the GSS channel bindings for a TLS connection: the
/// `tls-server-end-point` binding of RFC 5929 for the server's certificate.
pub fn channel_bindings_hash(server_certificate: &[u8]) -> [u8; 16] {
    let mut application = b"tls-server-end-point:".to_vec();
    application.extend_from_slice(&certificate_hash(server_certificate));
    let mut bindings = Vec::with_capacity(20 + application.len());
    // Initiator and acceptor addresses are unused: type and length zero.
    bindings.extend_from_slice(&[0; 16]);
    bindings.extend_from_slice(&(application.len() as u32).to_le_bytes());
    bindings.extend_from_slice(&application);
    Md5::digest(&bindings).into()
}

/// RFC 5929: hash the certificate with its signature's hash function, and
/// with SHA-256 when that is MD5 or SHA-1 or unknown.
fn certificate_hash(certificate: &[u8]) -> Vec<u8> {
    use sha2::{Sha256, Sha384, Sha512};
    // DER of the OIDs' content octets.
    const SHA384: &[&[u8]] = &[
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c], // sha384WithRSAEncryption
        &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03],       // ecdsa-with-SHA384
    ];
    const SHA512: &[&[u8]] = &[
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d], // sha512WithRSAEncryption
        &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04],       // ecdsa-with-SHA512
    ];
    match signature_algorithm(certificate) {
        Some(oid) if SHA384.contains(&oid) => Sha384::digest(certificate).to_vec(),
        Some(oid) if SHA512.contains(&oid) => Sha512::digest(certificate).to_vec(),
        _ => Sha256::digest(certificate).to_vec(),
    }
}

/// The signatureAlgorithm OID of an X.509 certificate:
/// `SEQUENCE { tbsCertificate, SEQUENCE { OID, ... }, BIT STRING }`.
fn signature_algorithm(certificate: &[u8]) -> Option<&[u8]> {
    let (tag, certificate, _) = der(certificate)?;
    if tag != 0x30 {
        return None;
    }
    let (_, _, rest) = der(certificate)?;
    let (tag, algorithm, _) = der(rest)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, oid, _) = der(algorithm)?;
    (tag == 0x06).then_some(oid)
}

/// One DER element: its tag, its content, and what follows it.
fn der(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let len = rest[..count]
            .iter()
            .fold(0usize, |len, &byte| len << 8 | byte as usize);
        (len, &rest[count..])
    };
    (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
}

/// The server's AV pairs with this client's additions, ending in EOL.
fn client_target_info(challenge: &Challenge, binding: &Binding, with_mic: bool) -> Vec<u8> {
    let mut pairs: Vec<(u16, Vec<u8>)> = challenge
        .target_info
        .iter()
        .filter(|(id, _)| !matches!(*id, AV_FLAGS | AV_TARGET_NAME | AV_CHANNEL_BINDINGS))
        .cloned()
        .collect();
    let mut av_flags = challenge
        .av(AV_FLAGS)
        .filter(|value| value.len() == 4)
        .map(|value| u32::from_le_bytes(value.try_into().expect("four bytes")))
        .unwrap_or(0);
    if with_mic {
        av_flags |= AV_FLAG_MIC;
    }
    if av_flags != 0 {
        pairs.push((AV_FLAGS, av_flags.to_le_bytes().to_vec()));
    }
    if let Some(hash) = binding.channel_bindings {
        pairs.push((AV_CHANNEL_BINDINGS, hash.to_vec()));
    }
    if let Some(name) = &binding.target_name {
        pairs.push((AV_TARGET_NAME, utf16(name)));
    }
    let mut bytes = Vec::new();
    for (id, value) in &pairs {
        bytes.extend_from_slice(&id.to_le_bytes());
        bytes.extend_from_slice(&(value.len() as u16).to_le_bytes());
        bytes.extend_from_slice(value);
    }
    bytes.extend_from_slice(&AV_EOL.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes
}

/// The NTLMv2 client blob ("temp" in [MS-NLMP] 3.3.2).
fn temp_blob(filetime: u64, client_challenge: [u8; 8], target_info: &[u8]) -> Vec<u8> {
    let mut temp = Vec::with_capacity(32 + target_info.len());
    temp.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 0]);
    temp.extend_from_slice(&filetime.to_le_bytes());
    temp.extend_from_slice(&client_challenge);
    temp.extend_from_slice(&[0; 4]);
    temp.extend_from_slice(target_info);
    temp.extend_from_slice(&[0; 4]);
    temp
}

/// NTOWFv2: HMAC-MD5 keyed with the NT hash over the upper-cased user name
/// and the domain.
pub(crate) fn ntowfv2(password: &str, user: &str, domain: &str) -> [u8; 16] {
    let nt_hash: [u8; 16] = Md4::digest(utf16(password)).into();
    let mut identity = utf16(&user.to_uppercase());
    identity.extend_from_slice(&utf16(domain));
    hmac_md5(&nt_hash, &[&identity])
}

fn hmac_md5(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let mut mac = HmacMd5::new_from_slice(key).expect("HMAC takes any key length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("four bytes"))
}

/// The payload a (length, max length, offset) field points to.
fn field(message: &[u8], at: usize) -> Result<&[u8], NtlmError> {
    let len = u16_at(message, at) as usize;
    let offset = u32_at(message, at + 4) as usize;
    message
        .get(
            offset
                ..offset
                    .checked_add(len)
                    .ok_or(NtlmError::Malformed("field offset"))?,
        )
        .ok_or(NtlmError::Malformed("field outside the message"))
}

fn parse_av_pairs(mut bytes: &[u8]) -> Result<Vec<(u16, Vec<u8>)>, NtlmError> {
    let mut pairs = Vec::new();
    loop {
        if bytes.len() < 4 {
            return Err(NtlmError::Malformed("target information has no end"));
        }
        let id = u16_at(bytes, 0);
        let len = u16_at(bytes, 2) as usize;
        if id == AV_EOL {
            return Ok(pairs);
        }
        let value = bytes
            .get(4..4 + len)
            .ok_or(NtlmError::Malformed("target information is cut short"))?;
        pairs.push((id, value.to_vec()));
        bytes = &bytes[4 + len..];
    }
}

/// What a server checks of an AUTHENTICATE message: the user and domain it
/// names, and whether its NTLMv2 proof matches `password`. For fake servers
/// in tests.
#[cfg(test)]
pub(crate) fn server_check(
    message: &[u8],
    server_challenge: [u8; 8],
    password: &str,
) -> Option<(String, String, bool)> {
    if message.len() < AUTHENTICATE_HEADER || &message[..8] != SIGNATURE || u32_at(message, 8) != 3
    {
        return None;
    }
    let text = |bytes: &[u8]| {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        String::from_utf16_lossy(&units)
    };
    let nt = field(message, 20).ok()?;
    let domain = text(field(message, 28).ok()?);
    let user = text(field(message, 36).ok()?);
    if nt.len() < 16 {
        return None;
    }
    let key = ntowfv2(password, &user, &domain);
    let proof = hmac_md5(&key, &[&server_challenge, &nt[16..]]);
    Some((user, domain, proof == nt[..16]))
}

#[cfg(test)]
#[path = "ntlm_tests.rs"]
mod tests;
