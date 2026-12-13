//! A fake IIS that signs in connections with NTLM the way Exchange does.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use super::*;

const PASSWORD: &str = "Pa55word!";
const SERVER_CHALLENGE: [u8; 8] = *b"chllnge!";
const ENVELOPE: &str = "<soap:Envelope>GetFolder</soap:Envelope>";
const REPLY: &str = "<soap:Envelope>Folder</soap:Envelope>";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// `WWW-Authenticate: NTLM` and `Negotiate`, as Exchange sends.
    Ntlm,
    /// `Negotiate` only.
    NegotiateOnly,
    Basic,
    /// Nothing this client supports.
    DigestOnly,
}

#[derive(Default)]
struct Counts {
    connections: AtomicUsize,
    handshakes: AtomicUsize,
    requests: AtomicUsize,
}

struct Request {
    authorization: Option<String>,
    has_length: bool,
    body: String,
}

async fn read_request(reader: &mut BufReader<TcpStream>) -> Option<Request> {
    let mut line = String::new();
    if reader.read_line(&mut line).await.ok()? == 0 {
        return None;
    }
    let mut authorization = None;
    let mut length = 0;
    let mut has_length = false;
    loop {
        let mut header = String::new();
        reader.read_line(&mut header).await.ok()?;
        let header = header.trim_end();
        if header.is_empty() {
            break;
        }
        let (name, value) = header.split_once(':')?;
        match name.to_ascii_lowercase().as_str() {
            "authorization" => authorization = Some(value.trim().to_owned()),
            "content-length" => {
                length = value.trim().parse().ok()?;
                has_length = true;
            }
            _ => {}
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).await.ok()?;
    Some(Request {
        authorization,
        has_length,
        body: String::from_utf8(body).ok()?,
    })
}

async fn respond(stream: &mut BufReader<TcpStream>, status: &str, headers: &[String], body: &str) {
    let mut text = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n", body.len());
    if !body.is_empty() {
        text.push_str("Content-Type: text/xml; charset=utf-8\r\n");
    }
    for header in headers {
        text.push_str(header);
        text.push_str("\r\n");
    }
    text.push_str("\r\n");
    text.push_str(body);
    stream.get_mut().write_all(text.as_bytes()).await.unwrap();
}

/// A CHALLENGE message with a timestamp, as Windows Server sends.
fn challenge_message() -> Vec<u8> {
    let mut info = Vec::new();
    for (id, value) in [
        (
            2u16,
            "CORP"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<u8>>(),
        ),
        (
            1,
            "EXCH01".encode_utf16().flat_map(u16::to_le_bytes).collect(),
        ),
        (7, 133_000_000_000_000_000u64.to_le_bytes().to_vec()),
    ] {
        info.extend_from_slice(&id.to_le_bytes());
        info.extend_from_slice(&(value.len() as u16).to_le_bytes());
        info.extend_from_slice(&value);
    }
    info.extend_from_slice(&[0; 4]);
    let flags: u32 = 0xa289_8205;
    let mut message = b"NTLMSSP\0".to_vec();
    message.extend_from_slice(&2u32.to_le_bytes());
    message.extend_from_slice(&[0, 0, 0, 0, 48, 0, 0, 0]);
    message.extend_from_slice(&flags.to_le_bytes());
    message.extend_from_slice(&SERVER_CHALLENGE);
    message.extend_from_slice(&[0; 8]);
    message.extend_from_slice(&(info.len() as u16).to_le_bytes());
    message.extend_from_slice(&(info.len() as u16).to_le_bytes());
    message.extend_from_slice(&48u32.to_le_bytes());
    message.extend_from_slice(&info);
    message
}

async fn serve_connection(stream: TcpStream, mode: Mode, counts: Arc<Counts>) {
    let mut stream = BufReader::new(stream);
    let mut signed_in = false;
    let mut challenged = false;
    while let Some(request) = read_request(&mut stream).await {
        counts.requests.fetch_add(1, Ordering::SeqCst);
        // IIS answers a POST without a length with 411 Length Required.
        if !request.has_length {
            respond(&mut stream, "411 Length Required", &[], "").await;
            continue;
        }
        let offers: Vec<String> = match mode {
            Mode::Ntlm => vec![
                "WWW-Authenticate: Negotiate".into(),
                "WWW-Authenticate: NTLM".into(),
            ],
            Mode::NegotiateOnly => vec!["WWW-Authenticate: Negotiate".into()],
            Mode::Basic => vec!["WWW-Authenticate: Basic realm=\"mail.example\"".into()],
            Mode::DigestOnly => vec!["WWW-Authenticate: Digest realm=\"x\"".into()],
        };
        if signed_in {
            assert_eq!(request.body, ENVELOPE);
            respond(&mut stream, "200 OK", &[], REPLY).await;
            continue;
        }
        let Some(authorization) = request.authorization else {
            respond(&mut stream, "401 Unauthorized", &offers, "").await;
            continue;
        };
        let (scheme, token) = authorization.split_once(' ').unwrap();
        if mode == Mode::Basic {
            assert_eq!(scheme, "Basic");
            let pair = String::from_utf8(BASE64.decode(token).unwrap()).unwrap();
            if pair == format!("CORP\\jdoe:{PASSWORD}") {
                assert_eq!(request.body, ENVELOPE);
                respond(&mut stream, "200 OK", &[], REPLY).await;
            } else {
                respond(&mut stream, "401 Unauthorized", &offers, "").await;
            }
            continue;
        }
        let expected = if mode == Mode::NegotiateOnly {
            "Negotiate"
        } else {
            "NTLM"
        };
        assert_eq!(scheme, expected);
        let message = BASE64.decode(token).unwrap();
        match message[8] {
            1 => {
                assert!(request.body.is_empty(), "the NEGOTIATE leg carries no body");
                counts.handshakes.fetch_add(1, Ordering::SeqCst);
                challenged = true;
                let header = format!(
                    "WWW-Authenticate: {expected} {}",
                    BASE64.encode(challenge_message())
                );
                respond(&mut stream, "401 Unauthorized", &[header], "").await;
            }
            3 => {
                // The AUTHENTICATE message must come on the challenged
                // connection.
                let accepted = challenged
                    && ntlm::server_check(&message, SERVER_CHALLENGE, PASSWORD)
                        .is_some_and(|(user, domain, ok)| ok && user == "jdoe" && domain == "CORP");
                if accepted {
                    signed_in = true;
                    assert_eq!(request.body, ENVELOPE);
                    respond(&mut stream, "200 OK", &[], REPLY).await;
                } else {
                    respond(&mut stream, "401 Unauthorized", &offers, "").await;
                }
            }
            _ => panic!("unexpected NTLM message"),
        }
    }
}

async fn server(mode: Mode) -> (url::Url, Arc<Counts>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let counts = Arc::new(Counts::default());
    let shared = counts.clone();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            shared.connections.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(serve_connection(stream, mode, shared.clone()));
        }
    });
    let url = url::Url::parse(&format!("http://{address}/EWS/Exchange.asmx")).unwrap();
    (url, counts)
}

fn transport(url: url::Url, password: &str, method: AuthMethod) -> Transport {
    Transport::new(
        Endpoint {
            url,
            login: "CORP\\jdoe".into(),
            password: password.into(),
            method,
            trusted_pem: String::new(),
        },
        Owner::App,
    )
    .unwrap()
}

#[tokio::test]
async fn ntlm_signs_in_once_and_reuses_the_connection() {
    let (url, counts) = server(Mode::Ntlm).await;
    let transport = transport(url, PASSWORD, AuthMethod::Auto);
    assert_eq!(transport.post(ENVELOPE).await.unwrap(), REPLY);
    assert_eq!(transport.post(ENVELOPE).await.unwrap(), REPLY);
    assert_eq!(transport.post(ENVELOPE).await.unwrap(), REPLY);
    assert_eq!(counts.handshakes.load(Ordering::SeqCst), 1);
    assert_eq!(counts.connections.load(Ordering::SeqCst), 1);
    // Probe, NEGOTIATE, AUTHENTICATE, then two direct requests.
    assert_eq!(counts.requests.load(Ordering::SeqCst), 5);
}

#[tokio::test]
async fn ntlm_goes_under_negotiate_when_only_that_is_offered() {
    let (url, _) = server(Mode::NegotiateOnly).await;
    let transport = transport(url, PASSWORD, AuthMethod::Ntlm);
    assert_eq!(transport.post(ENVELOPE).await.unwrap(), REPLY);
}

#[tokio::test]
async fn a_wrong_password_is_an_auth_error() {
    let (url, _) = server(Mode::Ntlm).await;
    let transport = transport(url, "wrong", AuthMethod::Auto);
    let error = transport.post(ENVELOPE).await.unwrap_err();
    assert!(matches!(error, CoreError::Auth(_)), "{error:?}");
}

#[tokio::test]
async fn basic_is_used_when_offered() {
    let (url, counts) = server(Mode::Basic).await;
    let transport = transport(url, PASSWORD, AuthMethod::Auto);
    assert_eq!(transport.post(ENVELOPE).await.unwrap(), REPLY);
    // Known to work now: the next request carries it at once.
    assert_eq!(transport.post(ENVELOPE).await.unwrap(), REPLY);
    assert_eq!(counts.requests.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn ntlm_only_refuses_a_basic_server() {
    let (url, _) = server(Mode::Basic).await;
    let transport = transport(url, PASSWORD, AuthMethod::Ntlm);
    let error = transport.post(ENVELOPE).await.unwrap_err();
    assert!(
        matches!(&error, CoreError::Auth(message) if message.contains("Basic")),
        "{error:?}"
    );
}

#[tokio::test]
async fn unsupported_schemes_are_named() {
    let (url, _) = server(Mode::DigestOnly).await;
    let transport = transport(url, PASSWORD, AuthMethod::Auto);
    let error = transport.post(ENVELOPE).await.unwrap_err();
    assert!(
        matches!(&error, CoreError::Auth(message) if message.contains("none")),
        "{error:?}"
    );
}

#[test]
fn offered_schemes_are_read_from_every_header() {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.append(WWW_AUTHENTICATE, HeaderValue::from_static("Negotiate"));
    headers.append(WWW_AUTHENTICATE, HeaderValue::from_static("NTLM"));
    headers.append(
        WWW_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"a, b\""),
    );
    let offered = Offered::from_headers(&headers);
    assert_eq!(
        offered,
        Offered {
            ntlm: true,
            negotiate: true,
            basic: true
        }
    );
    assert_eq!(
        offered.choose(AuthMethod::Auto),
        Some(Scheme::Ntlm { negotiate: false })
    );
    assert_eq!(offered.choose(AuthMethod::Basic), Some(Scheme::Basic));
}
