//! SOAP envelopes for EWS and what Exchange answers in them: the server's
//! version, each response message's code, and SOAP faults.

use super::xml::{self, Element};
use crate::error::{CoreError, Result};

/// EWS answers for the requests this app makes fit well under this; a
/// larger one isn't read as a tree.
const MAX_BYTES: usize = 8 * 1024 * 1024;
const MAX_ELEMENTS: usize = 200_000;

/// The oldest schema whose operations this app uses: Exchange 2010 SP2 and
/// every later on-premises version understand it.
pub(crate) const REQUEST_VERSION: &str = "Exchange2010_SP2";

/// `body` (the operation's element) in a SOAP envelope with the EWS
/// namespaces as `m` (messages) and `t` (types).
pub(crate) fn envelope(body: &str) -> String {
    format!(
        concat!(
            r#"<?xml version="1.0" encoding="utf-8"?>"#,
            r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/""#,
            r#" xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types""#,
            r#" xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages">"#,
            r#"<soap:Header><t:RequestServerVersion Version="{version}"/></soap:Header>"#,
            r#"<soap:Body>{body}</soap:Body></soap:Envelope>"#
        ),
        version = REQUEST_VERSION,
        body = body
    )
}

/// The server's build, from the `ServerVersionInfo` header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerVersion {
    pub major: u32,
    pub minor: u32,
    pub build: u32,
    pub revision: u32,
}

impl ServerVersion {
    /// The product name Microsoft gives this build, such as
    /// "Exchange Server 2019".
    pub fn product(&self) -> &'static str {
        match (self.major, self.minor) {
            // Exchange Server Subscription Edition kept 15.2 and started
            // at build 2562.
            (15, 2) if self.build >= 2562 => "Exchange Server SE",
            (15, 2) => "Exchange Server 2019",
            (15, 1) => "Exchange Server 2016",
            (15, 0) => "Exchange Server 2013",
            (14, _) => "Exchange Server 2010",
            (8, _) => "Exchange Server 2007",
            _ => "Exchange Server",
        }
    }

    pub fn number(&self) -> String {
        format!(
            "{}.{}.{}.{}",
            self.major, self.minor, self.build, self.revision
        )
    }
}

impl std::fmt::Display for ServerVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.product(), self.number())
    }
}

/// A parsed SOAP response.
#[derive(Debug)]
pub(crate) struct Response {
    pub version: Option<ServerVersion>,
    pub body: Element,
}

/// Read a response, turning a SOAP fault into an error.
pub(crate) fn parse(text: &str) -> Result<Response> {
    let root = xml::parse(text, MAX_BYTES, MAX_ELEMENTS)
        .filter(|root| root.name.eq_ignore_ascii_case("Envelope"))
        .ok_or_else(|| CoreError::Other("Exchange sent a response that isn't SOAP.".into()))?;
    let version = root
        .find(&["Header", "ServerVersionInfo"])
        .and_then(server_version);
    let body = root
        .child("Body")
        .cloned()
        .ok_or_else(|| CoreError::Other("Exchange sent a SOAP response without a body.".into()))?;
    if let Some(fault) = body.child("Fault") {
        return Err(fault_error(fault));
    }
    Ok(Response { version, body })
}

fn server_version(info: &Element) -> Option<ServerVersion> {
    let number = |name: &str| info.attribute(name)?.trim().parse::<u32>().ok();
    Some(ServerVersion {
        major: number("MajorVersion")?,
        minor: number("MinorVersion")?,
        build: number("MajorBuildNumber")?,
        revision: number("MinorBuildNumber").unwrap_or(0),
    })
}

fn fault_error(fault: &Element) -> CoreError {
    let text = fault.child_text("faultstring").unwrap_or("SOAP fault");
    let code = fault
        .descendant("ResponseCode")
        .map(|code| code.text.trim())
        .filter(|code| !code.is_empty());
    CoreError::Other(match code {
        Some(code) => format!("Exchange: {text} ({code})"),
        None => format!("Exchange: {text}"),
    })
}

/// The first response message of an operation (`<Operation>ResponseMessage`)
/// when it succeeded, else its code and text as an error.
pub(crate) fn first_message<'a>(body: &'a Element, operation: &str) -> Result<&'a Element> {
    let response_name = format!("{operation}Response");
    let message_name = format!("{operation}ResponseMessage");
    let message = body
        .child(&response_name)
        .and_then(|response| response.child("ResponseMessages"))
        .and_then(|messages| messages.child(&message_name))
        .ok_or_else(|| CoreError::Other(format!("Exchange sent no {operation} response.")))?;
    let class = message.attribute("ResponseClass").unwrap_or("Error");
    if class.eq_ignore_ascii_case("Error") {
        let code = message.child_text("ResponseCode").unwrap_or("Error");
        let text = message.child_text("MessageText").unwrap_or_default();
        return Err(CoreError::Other(if text.is_empty() {
            format!("Exchange: {code}")
        } else {
            format!("Exchange: {text} ({code})")
        }));
    }
    Ok(message)
}
