//! Microsoft Exchange on-premises through Exchange Web Services (EWS).
//!
//! EWS is SOAP over HTTPS at `https://<server>/EWS/Exchange.asmx`. Exchange
//! on-premises signs clients in with NTLM, Negotiate or Basic; see
//! [`transport`]. [`autodiscover`] finds the address from the mailbox's
//! email address.

pub mod autodiscover;
pub mod client;
pub mod ntlm;
pub mod soap;
pub mod transport;
mod xml;

#[cfg(test)]
#[path = "check_tests.rs"]
mod check_tests;

use crate::error::{CoreError, Result};
use crate::net::proxy::{self, Owner};
pub use soap::ServerVersion;
pub use transport::{AuthMethod, Endpoint, Transport};

/// What the person entered to connect an Exchange mailbox.
#[derive(Clone, Debug)]
pub struct AccountCheck {
    pub email: String,
    /// `DOMAIN\user`, `user@domain`, or empty for the email address.
    pub login: String,
    pub password: String,
    /// The EWS address or the server's host name; empty to use Autodiscover.
    pub server: String,
    /// PEM certificates the person chose to trust for this server.
    pub trusted_pem: String,
}

/// A mailbox Exchange signed in to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedAccount {
    pub ews_url: url::Url,
    /// True when Autodiscover found the address.
    pub autodiscovered: bool,
    pub email: String,
    pub display_name: Option<String>,
    pub version: Option<ServerVersion>,
    pub inbox_total: Option<u64>,
    pub inbox_unread: Option<u64>,
}

/// The EWS address for what the person typed: a host name, a server URL,
/// or the full EWS URL.
pub fn server_url(server: &str) -> Result<url::Url> {
    let server = server.trim();
    let text = if server.contains("://") {
        server.to_owned()
    } else {
        format!("https://{server}")
    };
    let mut url = url::Url::parse(&text)
        .ok()
        .filter(|url| url.host_str().is_some_and(|host| !host.is_empty()))
        .ok_or_else(|| CoreError::Other(format!("{server} is not a server address.")))?;
    if url.scheme() != "https" && !cfg!(test) {
        return Err(CoreError::Tls(
            "Exchange Web Services must be reached over HTTPS.".into(),
        ));
    }
    if url.path() == "/" || url.path().is_empty() {
        url.set_path("/EWS/Exchange.asmx");
    }
    Ok(url)
}

/// Find the mailbox's EWS address unless the person gave one, sign in,
/// and read the inbox: everything an account needs before it is saved.
pub async fn check_account(check: AccountCheck, owner: Owner) -> Result<CheckedAccount> {
    let login = if check.login.trim().is_empty() {
        check.email.trim().to_owned()
    } else {
        check.login.trim().to_owned()
    };
    let endpoint = |url: url::Url| Endpoint {
        url,
        login: login.clone(),
        password: check.password.clone(),
        method: AuthMethod::Auto,
        trusted_pem: check.trusted_pem.clone(),
    };
    let (urls, autodiscovered, email, display_name) = if check.server.trim().is_empty() {
        let net = network(&endpoint, owner);
        let found = autodiscover::discover_with(&check.email, &net).await?;
        let mut urls = vec![found.ews_url];
        urls.extend(found.alternate_ews_url);
        (urls, true, found.email, found.display_name)
    } else {
        (
            vec![server_url(&check.server)?],
            false,
            check.email.trim().to_owned(),
            None,
        )
    };
    let mut last_error = None;
    for url in urls {
        let transport = Transport::new(endpoint(url.clone()), owner)?;
        match inbox(&transport).await {
            Ok((version, total, unread)) => {
                return Ok(CheckedAccount {
                    ews_url: url,
                    autodiscovered,
                    email,
                    display_name,
                    version,
                    inbox_total: total,
                    inbox_unread: unread,
                });
            }
            // A wrong password is wrong at every address; trying the next
            // would only count toward the lockout.
            Err(error @ CoreError::Auth(_)) => return Err(error),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| CoreError::Other("No EWS address to try.".into())))
}

/// Sign in and read the inbox's counts, and the server's version.
async fn inbox(transport: &Transport) -> Result<(Option<ServerVersion>, Option<u64>, Option<u64>)> {
    let body = soap::envelope(concat!(
        "<m:GetFolder><m:FolderShape><t:BaseShape>Default</t:BaseShape></m:FolderShape>",
        r#"<m:FolderIds><t:DistinguishedFolderId Id="inbox"/></m:FolderIds></m:GetFolder>"#
    ));
    let text = transport.post(&body).await?;
    let response = soap::parse(&text)?;
    let message = soap::first_message(&response.body, "GetFolder")?;
    let folder = message
        .child("Folders")
        .and_then(|folders| folders.children.first());
    let count = |name: &str| {
        folder
            .and_then(|folder| folder.child_text(name))
            .and_then(|value| value.parse::<u64>().ok())
    };
    Ok((response.version, count("TotalCount"), count("UnreadCount")))
}

/// Autodiscover's network calls, signed in as `endpoint` gives.
fn network<'a>(
    endpoint: &'a (dyn Fn(url::Url) -> Endpoint + Send + Sync),
    owner: Owner,
) -> autodiscover::Net<'a> {
    autodiscover::Net {
        post: Box::new(move |url, body| {
            Box::pin(async move {
                let transport = Transport::new(endpoint(url), owner)?;
                tokio::time::timeout(autodiscover::ATTEMPT_TIMEOUT, transport.post(&body))
                    .await
                    .map_err(|_| CoreError::Network("Autodiscover timed out.".into()))?
            })
        }),
        redirect: Box::new(move |url| Box::pin(async move { http_redirect(&url, owner).await })),
        srv: Box::new(|domain| {
            Box::pin(async move {
                if !crate::accounts::autoconfig::dns_allowed(&domain) {
                    return None;
                }
                crate::net::dns::service("_autodiscover._tcp", &domain).await
            })
        }),
    }
}

/// Where an unauthenticated GET of `url` redirects to, if anywhere.
async fn http_redirect(url: &str, owner: Owner) -> Option<String> {
    let client = proxy::http_builder(owner)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("Jaqsy-Mail/", env!("CARGO_PKG_VERSION")))
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .ok()?;
    let response = client.get(url).send().await.ok()?;
    if !response.status().is_redirection() {
        return None;
    }
    response
        .headers()
        .get(reqwest::header::LOCATION)?
        .to_str()
        .ok()
        .map(str::to_owned)
}
