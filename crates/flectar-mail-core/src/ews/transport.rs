//! HTTP for EWS: one SOAP request, one SOAP response, signed in with the
//! method the server offers.
//!
//! NTLM signs in a TCP connection rather than a request: the NEGOTIATE,
//! CHALLENGE and AUTHENTICATE messages must travel over one connection, and
//! IIS then serves further requests on it without asking again. The client
//! therefore speaks HTTP/1.1 with a pool of one connection, sends a request
//! as it is once a connection is signed in, and repeats the sign-in only when
//! the server answers 401.

use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use reqwest::StatusCode;
use reqwest::header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HeaderValue, WWW_AUTHENTICATE};

use super::ntlm;
use crate::error::{CoreError, Result};
use crate::net::proxy::Owner;

/// EWS responses with a mailbox's items can be large; attachments come
/// separately, so this bounds one SOAP response.
const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

/// How to sign in, as the account's settings choose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthMethod {
    /// Whatever the server offers, NTLM first.
    #[default]
    Auto,
    Ntlm,
    /// Basic, only ever over HTTPS.
    Basic,
}

/// What the server answered and the transport settled on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scheme {
    /// NTLM under the `NTLM` or the `Negotiate` header name.
    Ntlm {
        negotiate: bool,
    },
    Basic,
}

/// The sign-in schemes a 401 response offers.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Offered {
    ntlm: bool,
    negotiate: bool,
    basic: bool,
}

impl Offered {
    fn from_headers(headers: &reqwest::header::HeaderMap) -> Self {
        let mut offered = Self::default();
        for value in headers.get_all(WWW_AUTHENTICATE) {
            let Ok(value) = value.to_str() else { continue };
            // IIS sends one challenge per header; others list them with
            // commas, which never occur inside these schemes' tokens.
            for challenge in value.split(',') {
                let scheme = challenge.trim().split(' ').next().unwrap_or("");
                match scheme.to_ascii_lowercase().as_str() {
                    "ntlm" => offered.ntlm = true,
                    "negotiate" => offered.negotiate = true,
                    "basic" => offered.basic = true,
                    _ => {}
                }
            }
        }
        offered
    }

    fn choose(self, method: AuthMethod) -> Option<Scheme> {
        let ntlm = if self.ntlm {
            Some(Scheme::Ntlm { negotiate: false })
        } else if self.negotiate {
            Some(Scheme::Ntlm { negotiate: true })
        } else {
            None
        };
        match method {
            AuthMethod::Auto => ntlm.or(self.basic.then_some(Scheme::Basic)),
            AuthMethod::Ntlm => ntlm,
            AuthMethod::Basic => self.basic.then_some(Scheme::Basic),
        }
    }
}

/// Where and how to reach one mailbox's EWS endpoint.
#[derive(Debug, Clone)]
pub struct Endpoint {
    /// `https://<server>/EWS/Exchange.asmx`.
    pub url: url::Url,
    /// The sign-in name: `DOMAIN\user`, `user@domain` or `user`.
    pub login: String,
    pub password: String,
    pub method: AuthMethod,
    /// PEM certificates the user chose to trust for this server.
    pub trusted_pem: String,
}

pub struct Transport {
    endpoint: Endpoint,
    client: reqwest::Client,
    /// The scheme that last worked, so later requests skip the probe.
    scheme: Mutex<Option<Scheme>>,
}

impl std::fmt::Debug for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Transport")
            .field("url", &self.endpoint.url.as_str())
            .field("login", &self.endpoint.login)
            .finish_non_exhaustive()
    }
}

impl Transport {
    pub fn new(endpoint: Endpoint, owner: Owner) -> Result<Self> {
        let https = endpoint.url.scheme() == "https";
        if !https && !cfg!(test) {
            return Err(CoreError::Tls(
                "Exchange Web Services must be reached over HTTPS.".into(),
            ));
        }
        let client = crate::net::tls::http1_client_builder(&endpoint.trusted_pem)?
            .proxy(crate::net::proxy::reqwest_proxy(owner))
            .pool_max_idle_per_host(1)
            // NTLM signs in one connection, and a POST that is redirected
            // turns into a GET: a redirect is an error here.
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(std::time::Duration::from_secs(30))
            .timeout(std::time::Duration::from_secs(300))
            .build()
            .map_err(|error| CoreError::Network(error.to_string()))?;
        Ok(Self {
            endpoint,
            client,
            scheme: Mutex::new(None),
        })
    }

    /// Send one SOAP envelope and return the response's XML. A SOAP fault
    /// comes back as XML too, with HTTP 500, for the caller to read.
    pub async fn post(&self, envelope: &str) -> Result<String> {
        let known = *self.scheme.lock().expect("scheme lock");
        let first = match known {
            Some(Scheme::Basic) => self.send(envelope, Some(self.basic_header()?)).await?,
            // A signed-in connection usually serves the request directly.
            Some(Scheme::Ntlm { .. }) | None => self.send(envelope, None).await?,
        };
        if first.status() != StatusCode::UNAUTHORIZED {
            return self.finish(first).await;
        }
        let offered = Offered::from_headers(first.headers());
        drain(first).await;
        let scheme = offered.choose(self.endpoint.method).ok_or_else(|| {
            CoreError::Auth(format!(
                "The server offers no sign-in method this app supports ({}).",
                offered_names(offered)
            ))
        })?;
        let response = match scheme {
            Scheme::Basic => self.send(envelope, Some(self.basic_header()?)).await?,
            Scheme::Ntlm { negotiate } => self.ntlm(envelope, negotiate).await?,
        };
        if response.status() == StatusCode::UNAUTHORIZED {
            drain(response).await;
            *self.scheme.lock().expect("scheme lock") = None;
            return Err(CoreError::Auth(
                "Exchange rejected the user name or password.".into(),
            ));
        }
        *self.scheme.lock().expect("scheme lock") = Some(scheme);
        self.finish(response).await
    }

    async fn ntlm(&self, envelope: &str, negotiate: bool) -> Result<reqwest::Response> {
        let name = if negotiate { "Negotiate" } else { "NTLM" };
        let type1 = ntlm::negotiate_message();
        let header = header_value(format!("{name} {}", BASE64.encode(&type1)))?;
        // The challenge leg carries no body, so a large request is sent
        // once; IIS answers it before reading one.
        let challenge = self.send("", Some(header)).await?;
        if challenge.status() != StatusCode::UNAUTHORIZED {
            let status = challenge.status();
            drain(challenge).await;
            return Err(CoreError::Auth(format!(
                "Exchange answered the NTLM sign-in with HTTP {status}."
            )));
        }
        let server_certificate = challenge
            .extensions()
            .get::<reqwest::tls::TlsInfo>()
            .and_then(|info| info.peer_certificate())
            .map(<[u8]>::to_vec);
        let type2 = challenge_token(challenge.headers(), name)
            .ok_or_else(|| CoreError::Auth("Exchange did not send an NTLM challenge.".into()))?;
        drain(challenge).await;
        let parsed =
            ntlm::Challenge::parse(&type2).map_err(|error| CoreError::Auth(error.to_string()))?;
        let binding = ntlm::Binding {
            target_name: self
                .endpoint
                .url
                .host_str()
                .map(|host| format!("HTTP/{host}")),
            channel_bindings: server_certificate
                .as_deref()
                .map(ntlm::channel_bindings_hash),
        };
        let identity = ntlm::Identity::parse(&self.endpoint.login, &self.endpoint.password);
        let type3 = ntlm::authenticate_message(
            &identity,
            &type1,
            &type2,
            &parsed,
            &binding,
            ntlm::Nonce::now(),
        );
        let header = header_value(format!("{name} {}", BASE64.encode(&type3)))?;
        self.send(envelope, Some(header)).await
    }

    fn basic_header(&self) -> Result<HeaderValue> {
        if self.endpoint.url.scheme() != "https" && !cfg!(test) {
            return Err(CoreError::Tls("Basic sign-in needs HTTPS.".into()));
        }
        let pair = format!("{}:{}", self.endpoint.login, self.endpoint.password);
        let mut value = header_value(format!("Basic {}", BASE64.encode(pair)))?;
        value.set_sensitive(true);
        Ok(value)
    }

    async fn send(
        &self,
        body: &str,
        authorization: Option<HeaderValue>,
    ) -> Result<reqwest::Response> {
        let mut request = self
            .client
            .post(self.endpoint.url.clone())
            .header(CONTENT_TYPE, "text/xml; charset=utf-8")
            // reqwest sends no length for an empty body, and IIS refuses
            // such a POST (the NTLM NEGOTIATE leg) with 411 Length Required.
            .header(CONTENT_LENGTH, body.len())
            .body(body.to_owned());
        if let Some(mut value) = authorization {
            value.set_sensitive(true);
            request = request.header(AUTHORIZATION, value);
        }
        request
            .send()
            .await
            .map_err(|error| CoreError::Network(error.without_url().to_string()))
    }

    async fn finish(&self, response: reqwest::Response) -> Result<String> {
        let status = response.status();
        let xml = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.contains("xml"));
        let body = crate::http_body::text(
            response,
            MAX_RESPONSE_BYTES,
            "Exchange Web Services response",
        )
        .await?;
        if status.is_success() || (status == StatusCode::INTERNAL_SERVER_ERROR && xml) {
            Ok(body)
        } else {
            Err(CoreError::Network(format!(
                "Exchange Web Services answered HTTP {status}"
            )))
        }
    }
}

/// Read a response to its end, so its connection returns to the pool and
/// keeps its sign-in.
async fn drain(response: reqwest::Response) {
    let _ = crate::http_body::bytes(response, 1024 * 1024, "Exchange sign-in response").await;
}

fn header_value(value: String) -> Result<HeaderValue> {
    HeaderValue::from_str(&value).map_err(|error| CoreError::Auth(error.to_string()))
}

/// The NTLM token in a `WWW-Authenticate: <name> <base64>` header.
fn challenge_token(headers: &reqwest::header::HeaderMap, name: &str) -> Option<Vec<u8>> {
    headers.get_all(WWW_AUTHENTICATE).iter().find_map(|value| {
        let value = value.to_str().ok()?;
        let (scheme, token) = value.trim().split_once(' ')?;
        if !scheme.eq_ignore_ascii_case(name) {
            return None;
        }
        BASE64.decode(token.trim()).ok()
    })
}

fn offered_names(offered: Offered) -> String {
    let names: Vec<&str> = [
        (offered.ntlm, "NTLM"),
        (offered.negotiate, "Negotiate"),
        (offered.basic, "Basic"),
    ]
    .into_iter()
    .filter_map(|(on, name)| on.then_some(name))
    .collect();
    if names.is_empty() {
        "none".into()
    } else {
        names.join(", ")
    }
}

#[cfg(test)]
#[path = "transport_tests.rs"]
mod tests;
