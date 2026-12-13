//! Finds a mailbox's EWS address with POX Autodiscover, the way Outlook
//! and Microsoft's EWS clients do for Exchange on-premises ("Autodiscover
//! for Exchange" and MS-OXDSCLI):
//!
//! 1. `https://<domain>/autodiscover/autodiscover.xml`
//! 2. `https://autodiscover.<domain>/autodiscover/autodiscover.xml`
//! 3. An unauthenticated GET of `http://autodiscover.<domain>/...` whose
//!    redirect names an HTTPS Autodiscover address.
//! 4. The `_autodiscover._tcp.<domain>` SRV record.
//!
//! Each is POSTed the address with the user's sign-in. The answer gives the
//! settings, or redirects to another address (`redirectAddr`) or another
//! Autodiscover URL (`redirectUrl`).
//!
//! The plain HTTP redirect and the DNS record could be forged, so they are
//! used only when they point inside the address's domain. Otherwise the
//! password isn't sent there: the error names the server so the person can
//! enter it by hand if it is theirs. A rejected password stops the search
//! at once, since every further try would count toward the account's
//! lockout.

use std::{future::Future, pin::Pin, time::Duration};

use super::xml::{self, Element};
use crate::error::{CoreError, Result};
use crate::net::dns;

const MAX_BYTES: usize = 256 * 1024;
const MAX_ELEMENTS: usize = 4_096;
/// Address and URL redirects together, as Microsoft's clients allow.
const MAX_REDIRECTS: usize = 10;
pub(crate) const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(20);

/// The EWS settings Autodiscover gave for a mailbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// The EWS address for clients outside the organization's network
    /// (`EXPR`), else the internal one (`EXCH`).
    pub ews_url: url::Url,
    /// The other address, when the server gives both and they differ.
    pub alternate_ews_url: Option<url::Url>,
    /// The mailbox's primary SMTP address.
    pub email: String,
    pub display_name: Option<String>,
    /// The Autodiscover URL that answered.
    pub autodiscover_url: String,
}

type Pending<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The network calls discovery makes, apart for tests.
pub(crate) struct Net<'a> {
    /// POST an Autodiscover request with the user's sign-in.
    pub post: Box<dyn Fn(url::Url, String) -> Pending<'a, Result<String>> + Send + Sync + 'a>,
    /// Where an unauthenticated GET of an HTTP URL redirects to.
    pub redirect: Box<dyn Fn(String) -> Pending<'a, Option<String>> + Send + Sync + 'a>,
    /// The `_autodiscover._tcp` SRV record of a domain.
    pub srv: Box<dyn Fn(String) -> Pending<'a, Option<dns::Service>> + Send + Sync + 'a>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Candidate {
    Post(String),
    HttpRedirect(String),
    Srv(String),
}

pub(crate) fn candidates(domain: &str) -> Vec<Candidate> {
    vec![
        Candidate::Post(format!("https://{domain}/autodiscover/autodiscover.xml")),
        Candidate::Post(format!(
            "https://autodiscover.{domain}/autodiscover/autodiscover.xml"
        )),
        Candidate::HttpRedirect(format!(
            "http://autodiscover.{domain}/autodiscover/autodiscover.xml"
        )),
        Candidate::Srv(domain.to_owned()),
    ]
}

/// The POX request for `address`.
pub(crate) fn request(address: &str) -> String {
    format!(
        concat!(
            r#"<?xml version="1.0" encoding="utf-8"?>"#,
            r#"<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006">"#,
            "<Request><EMailAddress>{}</EMailAddress>",
            "<AcceptableResponseSchema>",
            "http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a",
            "</AcceptableResponseSchema></Request></Autodiscover>"
        ),
        xml::escape(address)
    )
}

/// What one Autodiscover response says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    Settings {
        external: Option<String>,
        internal: Option<String>,
        email: Option<String>,
        display_name: Option<String>,
    },
    RedirectAddress(String),
    RedirectUrl(String),
    Error(String),
}

pub(crate) fn parse(text: &str) -> Option<Answer> {
    let root = xml::parse(text, MAX_BYTES, MAX_ELEMENTS)?;
    if !root.name.eq_ignore_ascii_case("Autodiscover") {
        return None;
    }
    let response = root.child("Response")?;
    if let Some(error) = response.child("Error") {
        let message = error.child_text("Message").unwrap_or("Autodiscover error");
        let code = error.child_text("ErrorCode").unwrap_or_default();
        return Some(Answer::Error(if code.is_empty() {
            message.to_owned()
        } else {
            format!("{message} ({code})")
        }));
    }
    let account = response.child("Account")?;
    if let Some(error) = account.child("Error") {
        let message = error.child_text("Message").unwrap_or("Autodiscover error");
        return Some(Answer::Error(message.to_owned()));
    }
    let action = account.child_text("Action").unwrap_or("settings");
    if action.eq_ignore_ascii_case("redirectAddr") {
        return Some(Answer::RedirectAddress(
            account.child_text("RedirectAddr")?.to_owned(),
        ));
    }
    if action.eq_ignore_ascii_case("redirectUrl") {
        return Some(Answer::RedirectUrl(
            account.child_text("RedirectUrl")?.to_owned(),
        ));
    }
    let ews_url = |kind: &str| {
        account
            .children("Protocol")
            .find(|protocol| protocol_type(protocol).is_some_and(|t| t.eq_ignore_ascii_case(kind)))
            .and_then(|protocol| protocol.child_text("EwsUrl"))
            .map(str::to_owned)
    };
    let user = response.child("User");
    Some(Answer::Settings {
        external: ews_url("EXPR"),
        internal: ews_url("EXCH"),
        email: user
            .and_then(|user| user.child_text("AutoDiscoverSMTPAddress"))
            .map(str::to_owned),
        display_name: user
            .and_then(|user| user.child_text("DisplayName"))
            .map(|name| name.chars().take(200).collect()),
    })
}

/// A `<Protocol>`'s type: a `<Type>` child in the 2006a schema, an
/// attribute in newer answers.
fn protocol_type(protocol: &Element) -> Option<&str> {
    protocol
        .child_text("Type")
        .or_else(|| protocol.attribute("Type"))
}

/// True for `host` itself or a host under `domain`.
fn within(host: &str, domain: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host == domain || host.ends_with(&format!(".{domain}"))
}

fn secure(url: &url::Url) -> bool {
    url.scheme() == "https" || (cfg!(test) && url.scheme() == "http")
}

fn split_address(address: &str) -> Option<String> {
    let (local, domain) = address.trim().rsplit_once('@')?;
    if local.is_empty() || local.contains(char::is_whitespace) {
        return None;
    }
    match url::Host::parse(domain.trim().trim_end_matches('.')).ok()? {
        url::Host::Domain(domain) if domain.contains('.') => Some(domain),
        _ => None,
    }
}

/// What one Autodiscover URL led to.
enum Step {
    Found(Box<Found>),
    Address(String),
}

pub(crate) async fn discover_with(address: &str, net: &Net<'_>) -> Result<Found> {
    let mut address = address.trim().to_owned();
    let mut redirects = 0;
    'addresses: loop {
        let domain = split_address(&address)
            .ok_or_else(|| CoreError::Other(format!("{address} is not an email address.")))?;
        let mut last_error: Option<CoreError> = None;
        let mut outside: Option<String> = None;
        for candidate in candidates(&domain) {
            let url = match candidate {
                Candidate::Post(url) => url,
                Candidate::HttpRedirect(url) => {
                    let Some(location) = (net.redirect)(url).await else {
                        continue;
                    };
                    location
                }
                Candidate::Srv(domain) => {
                    let Some(service) = (net.srv)(domain).await else {
                        continue;
                    };
                    if service.target.is_empty() {
                        continue;
                    }
                    if service.port == 443 {
                        format!("https://{}/autodiscover/autodiscover.xml", service.target)
                    } else {
                        format!(
                            "https://{}:{}/autodiscover/autodiscover.xml",
                            service.target, service.port
                        )
                    }
                }
            };
            let Ok(url) = url::Url::parse(&url) else {
                continue;
            };
            if !secure(&url) {
                continue;
            }
            if !url.host_str().is_some_and(|host| within(host, &domain)) {
                // A redirect or DNS answer outside the domain could be
                // forged: the password goes there only if the person
                // enters that server themselves.
                outside.get_or_insert_with(|| url.host_str().unwrap_or_default().to_owned());
                continue;
            }
            match follow(url, &address, net, &mut redirects).await {
                Ok(Step::Found(found)) => return Ok(*found),
                Ok(Step::Address(next)) => {
                    address = next;
                    continue 'addresses;
                }
                Err(error @ CoreError::Auth(_)) => return Err(error),
                Err(error) => last_error = Some(error),
            }
        }
        return Err(match (outside, last_error) {
            (Some(host), _) => CoreError::Other(format!(
                "Autodiscover for {domain} points to {host}, outside the domain. \
                 If it is your organization's server, enter https://{host}/EWS/Exchange.asmx as the server address."
            )),
            (None, Some(error)) => CoreError::Other(format!(
                "Autodiscover found no Exchange server for {domain}: {error}. Enter the server address by hand."
            )),
            (None, None) => CoreError::Other(format!(
                "Autodiscover found no Exchange server for {domain}. Enter the server address by hand."
            )),
        });
    }
}

/// POST to `url`, following URL redirects, until settings or another
/// address.
async fn follow(
    mut url: url::Url,
    address: &str,
    net: &Net<'_>,
    redirects: &mut usize,
) -> Result<Step> {
    loop {
        let text = (net.post)(url.clone(), request(address)).await?;
        let answer = parse(&text)
            .ok_or_else(|| CoreError::Other(format!("{url} is not an Autodiscover service")))?;
        let mut redirect = || {
            *redirects += 1;
            if *redirects > MAX_REDIRECTS {
                Err(CoreError::Other(
                    "Autodiscover redirected too many times.".into(),
                ))
            } else {
                Ok(())
            }
        };
        match answer {
            Answer::Settings {
                external,
                internal,
                email,
                display_name,
            } => {
                let parse_url = |value: Option<String>| {
                    value
                        .and_then(|value| url::Url::parse(&value).ok())
                        .filter(secure)
                };
                let external = parse_url(external);
                let internal = parse_url(internal);
                let (ews_url, alternate) = match (external, internal) {
                    (Some(external), Some(internal)) if external != internal => {
                        (external, Some(internal))
                    }
                    (Some(url), _) | (None, Some(url)) => (url, None),
                    (None, None) => {
                        return Err(CoreError::Other(
                            "Autodiscover answered without an EWS address.".into(),
                        ));
                    }
                };
                return Ok(Step::Found(Box::new(Found {
                    ews_url,
                    alternate_ews_url: alternate,
                    email: email.unwrap_or_else(|| address.to_owned()),
                    display_name,
                    autodiscover_url: url.to_string(),
                })));
            }
            Answer::RedirectAddress(next) => {
                redirect()?;
                if next.eq_ignore_ascii_case(address) {
                    return Err(CoreError::Other(
                        "Autodiscover redirected the address to itself.".into(),
                    ));
                }
                return Ok(Step::Address(next));
            }
            Answer::RedirectUrl(next) => {
                redirect()?;
                url = url::Url::parse(&next).ok().filter(secure).ok_or_else(|| {
                    CoreError::Other("Autodiscover redirected to an insecure address.".into())
                })?;
            }
            Answer::Error(message) => {
                return Err(CoreError::Other(format!("Autodiscover: {message}")));
            }
        }
    }
}
