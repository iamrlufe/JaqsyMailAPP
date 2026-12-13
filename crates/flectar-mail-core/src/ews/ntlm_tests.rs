use super::*;

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

const SERVER_CHALLENGE: [u8; 8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
const CLIENT_CHALLENGE: [u8; 8] = [0xaa; 8];

/// The target information of the [MS-NLMP] 4.2.4 examples.
fn spec_target_info() -> Vec<(u16, Vec<u8>)> {
    vec![(2, utf16("Domain")), (1, utf16("Server"))]
}

/// A CHALLENGE message as a server sends it.
fn challenge_message(target_info: &[(u16, Vec<u8>)], flags: u32) -> Vec<u8> {
    let mut info = Vec::new();
    for (id, value) in target_info {
        info.extend_from_slice(&id.to_le_bytes());
        info.extend_from_slice(&(value.len() as u16).to_le_bytes());
        info.extend_from_slice(value);
    }
    info.extend_from_slice(&[0; 4]);
    let target_name = utf16("Domain");
    let mut message = Vec::new();
    message.extend_from_slice(SIGNATURE);
    message.extend_from_slice(&2u32.to_le_bytes());
    let name_offset = 48u32;
    message.extend_from_slice(&(target_name.len() as u16).to_le_bytes());
    message.extend_from_slice(&(target_name.len() as u16).to_le_bytes());
    message.extend_from_slice(&name_offset.to_le_bytes());
    message.extend_from_slice(&flags.to_le_bytes());
    message.extend_from_slice(&SERVER_CHALLENGE);
    message.extend_from_slice(&[0; 8]);
    let info_offset = name_offset + target_name.len() as u32;
    message.extend_from_slice(&(info.len() as u16).to_le_bytes());
    message.extend_from_slice(&(info.len() as u16).to_le_bytes());
    message.extend_from_slice(&info_offset.to_le_bytes());
    message.extend_from_slice(&target_name);
    message.extend_from_slice(&info);
    message
}

const SERVER_FLAGS: u32 = CLIENT_FLAGS | NEGOTIATE_TARGET_INFO;

#[test]
fn ntowfv2_matches_the_specification() {
    assert_eq!(
        ntowfv2("Password", "User", "Domain").to_vec(),
        hex("0c868a403bfd7a93a3001ef22ef02e3f")
    );
}

#[test]
fn ntlmv2_response_matches_the_specification() {
    let key = ntowfv2("Password", "User", "Domain");
    let challenge = Challenge {
        flags: SERVER_FLAGS,
        server_challenge: SERVER_CHALLENGE,
        target_info: spec_target_info(),
    };
    let info = client_target_info(&challenge, &Binding::default(), false);
    let temp = temp_blob(0, CLIENT_CHALLENGE, &info);
    let nt_proof = hmac_md5(&key, &[&SERVER_CHALLENGE, &temp]);
    assert_eq!(nt_proof.to_vec(), hex("68cd0ab851e51c96aabc927bebef6a1c"));
    assert_eq!(
        hmac_md5(&key, &[&nt_proof]).to_vec(),
        hex("8de40ccadbc14a82f15cb0ad0de95ca3")
    );
    let lm = hmac_md5(&key, &[&SERVER_CHALLENGE, &CLIENT_CHALLENGE]);
    assert_eq!(lm.to_vec(), hex("86c35097ac9cec102554764a57cccc19"));
}

#[test]
fn challenge_parses_flags_challenge_and_target_info() {
    let parsed = Challenge::parse(&challenge_message(&spec_target_info(), SERVER_FLAGS)).unwrap();
    assert_eq!(parsed.server_challenge, SERVER_CHALLENGE);
    assert_eq!(parsed.flags, SERVER_FLAGS);
    assert_eq!(parsed.target_info, spec_target_info());
}

#[test]
fn malformed_challenges_are_rejected() {
    let good = challenge_message(&spec_target_info(), SERVER_FLAGS);
    assert!(Challenge::parse(&good[..40]).is_err());
    let mut wrong_type = good.clone();
    wrong_type[8] = 3;
    assert!(Challenge::parse(&wrong_type).is_err());
    let mut outside = good.clone();
    outside[44] = 0xff;
    assert!(Challenge::parse(&outside).is_err());
    let no_info = challenge_message(&[], SERVER_FLAGS);
    assert_eq!(Challenge::parse(&no_info), Err(NtlmError::Unsupported));
}

#[test]
fn negotiate_message_is_well_formed() {
    let message = negotiate_message();
    assert_eq!(&message[..8], SIGNATURE);
    assert_eq!(u32_at(&message, 8), 1);
    assert_eq!(u32_at(&message, 12), CLIENT_FLAGS);
    assert_eq!(message.len(), 32);
}

/// Pull a field's payload out of an AUTHENTICATE message.
fn authenticate_field(message: &[u8], at: usize) -> Vec<u8> {
    field(message, at).unwrap().to_vec()
}

#[test]
fn authenticate_message_carries_the_ntlmv2_response() {
    let identity = Identity::parse("Domain\\User", "Password");
    let negotiate = negotiate_message();
    let raw = challenge_message(&spec_target_info(), SERVER_FLAGS);
    let challenge = Challenge::parse(&raw).unwrap();
    let nonce = Nonce {
        client_challenge: CLIENT_CHALLENGE,
        filetime: 0,
    };
    let message = authenticate_message(
        &identity,
        &negotiate,
        &raw,
        &challenge,
        &Binding::default(),
        nonce,
    );
    assert_eq!(&message[..8], SIGNATURE);
    assert_eq!(u32_at(&message, 8), 3);
    let nt = authenticate_field(&message, 20);
    assert_eq!(nt[..16].to_vec(), hex("68cd0ab851e51c96aabc927bebef6a1c"));
    let lm = authenticate_field(&message, 12);
    assert_eq!(lm, hex("86c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa"));
    assert_eq!(authenticate_field(&message, 28), utf16("Domain"));
    assert_eq!(authenticate_field(&message, 36), utf16("User"));
    // No server timestamp: no MIC.
    assert_eq!(&message[MIC_OFFSET..MIC_OFFSET + 16], &[0; 16]);
}

#[test]
fn a_server_timestamp_adds_a_mic_binding_and_target_name() {
    let identity = Identity::parse("user@corp.example", "secret");
    let negotiate = negotiate_message();
    let mut info = spec_target_info();
    info.push((
        AV_TIMESTAMP,
        133_000_000_000_000_000u64.to_le_bytes().to_vec(),
    ));
    let raw = challenge_message(&info, SERVER_FLAGS);
    let challenge = Challenge::parse(&raw).unwrap();
    let binding = Binding {
        target_name: Some("HTTP/mail.example".into()),
        channel_bindings: Some([7; 16]),
    };
    let nonce = Nonce {
        client_challenge: CLIENT_CHALLENGE,
        filetime: 1,
    };
    let message = authenticate_message(&identity, &negotiate, &raw, &challenge, &binding, nonce);

    // A UPN goes whole into the user field with an empty domain.
    assert_eq!(authenticate_field(&message, 36), utf16("user@corp.example"));
    assert!(authenticate_field(&message, 28).is_empty());
    // The LM response is zeros when the server sent a timestamp.
    assert_eq!(authenticate_field(&message, 12), vec![0; 24]);

    let nt = authenticate_field(&message, 20);
    let temp = &nt[16..];
    // The server's time, not the client's.
    assert_eq!(&temp[8..16], &133_000_000_000_000_000u64.to_le_bytes());
    let pairs = parse_av_pairs(&temp[28..]).unwrap();
    let get = |id| {
        pairs
            .iter()
            .find(|(pair, _)| *pair == id)
            .map(|(_, v)| v.clone())
    };
    assert_eq!(get(AV_FLAGS), Some(AV_FLAG_MIC.to_le_bytes().to_vec()));
    assert_eq!(get(AV_CHANNEL_BINDINGS), Some(vec![7; 16]));
    assert_eq!(get(AV_TARGET_NAME), Some(utf16("HTTP/mail.example")));

    // The MIC covers all three messages, keyed with the session key.
    let key = ntowfv2("secret", "user@corp.example", "");
    let session_key = hmac_md5(&key, &[&nt[..16]]);
    let mut zeroed = message.clone();
    zeroed[MIC_OFFSET..MIC_OFFSET + 16].fill(0);
    let expected = hmac_md5(&session_key, &[&negotiate, &raw, &zeroed]);
    assert_eq!(&message[MIC_OFFSET..MIC_OFFSET + 16], &expected);
}

#[test]
fn identities_parse_like_windows() {
    let down_level = Identity::parse(" CORP\\jdoe ", "pw");
    assert_eq!(
        (down_level.domain.as_str(), down_level.user.as_str()),
        ("CORP", "jdoe")
    );
    let upn = Identity::parse("jdoe@corp.example", "pw");
    assert_eq!(
        (upn.domain.as_str(), upn.user.as_str()),
        ("", "jdoe@corp.example")
    );
}

#[test]
fn certificate_hash_follows_the_signature_algorithm() {
    use sha2::{Digest, Sha256, Sha384};
    // SEQUENCE { SEQUENCE {}, SEQUENCE { OID }, BIT STRING }
    let certificate = |oid: &[u8]| {
        let mut algorithm = vec![0x06, oid.len() as u8];
        algorithm.extend_from_slice(oid);
        let mut body = vec![0x30, 0x00, 0x30, algorithm.len() as u8];
        body.extend_from_slice(&algorithm);
        body.extend_from_slice(&[0x03, 0x01, 0x00]);
        let mut der = vec![0x30, body.len() as u8];
        der.extend_from_slice(&body);
        der
    };
    let sha256_rsa = certificate(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]);
    assert_eq!(
        certificate_hash(&sha256_rsa),
        Sha256::digest(&sha256_rsa).to_vec()
    );
    let sha384_ecdsa = certificate(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03]);
    assert_eq!(
        certificate_hash(&sha384_ecdsa),
        Sha384::digest(&sha384_ecdsa).to_vec()
    );
    // SHA-1 signatures and garbage fall back to SHA-256.
    let sha1_rsa = certificate(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05]);
    assert_eq!(
        certificate_hash(&sha1_rsa),
        Sha256::digest(&sha1_rsa).to_vec()
    );
    assert_eq!(certificate_hash(b"junk"), Sha256::digest(b"junk").to_vec());
}

#[test]
fn channel_bindings_hash_the_gss_structure() {
    use sha2::{Digest, Sha256};
    let certificate = b"not really DER";
    let mut application = b"tls-server-end-point:".to_vec();
    application.extend_from_slice(&Sha256::digest(certificate));
    let mut bindings = vec![0; 16];
    bindings.extend_from_slice(&(application.len() as u32).to_le_bytes());
    bindings.extend_from_slice(&application);
    let expected: [u8; 16] = Md5::digest(&bindings).into();
    assert_eq!(channel_bindings_hash(certificate), expected);
}
