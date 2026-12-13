use std::sync::{Arc, Mutex};

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

use super::autodiscover::{self, Answer, Candidate, Net};
use super::*;
use crate::net::dns;

const SETTINGS: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006">
  <Response xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a">
    <User>
      <DisplayName>Jane Doe</DisplayName>
      <AutoDiscoverSMTPAddress>jane@corp.example</AutoDiscoverSMTPAddress>
    </User>
    <Account>
      <AccountType>email</AccountType>
      <Action>settings</Action>
      <Protocol><Type>EXCH</Type><EwsUrl>https://ex01.corp.local/EWS/Exchange.asmx</EwsUrl></Protocol>
      <Protocol><Type>EXPR</Type><EwsUrl>https://mail.corp.example/EWS/Exchange.asmx</EwsUrl></Protocol>
      <Protocol Type="mapiHttp" Version="1"><Internal><MailStore><InternalUrl>x</InternalUrl></MailStore></Internal></Protocol>
    </Account>
  </Response>
</Autodiscover>"#;

fn redirect_addr(to: &str) -> String {
    format!(
        "<Autodiscover><Response><Account><Action>redirectAddr</Action>\
         <RedirectAddr>{to}</RedirectAddr></Account></Response></Autodiscover>"
    )
}

#[test]
fn settings_prefer_the_external_address() {
    let Some(Answer::Settings {
        external,
        internal,
        email,
        display_name,
    }) = autodiscover::parse(SETTINGS)
    else {
        panic!("not settings");
    };
    assert_eq!(
        external.as_deref(),
        Some("https://mail.corp.example/EWS/Exchange.asmx")
    );
    assert_eq!(
        internal.as_deref(),
        Some("https://ex01.corp.local/EWS/Exchange.asmx")
    );
    assert_eq!(email.as_deref(), Some("jane@corp.example"));
    assert_eq!(display_name.as_deref(), Some("Jane Doe"));
}

#[test]
fn errors_and_redirects_are_read() {
    let error = r#"<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006"><Response><Error Time="1" Id="2"><ErrorCode>500</ErrorCode><Message>The email address can't be found.</Message></Error></Response></Autodiscover>"#;
    assert_eq!(
        autodiscover::parse(error),
        Some(Answer::Error(
            "The email address can't be found. (500)".into()
        ))
    );
    assert_eq!(
        autodiscover::parse(&redirect_addr("jane@other.example")),
        Some(Answer::RedirectAddress("jane@other.example".into()))
    );
    let url = "<Autodiscover><Response><Account><Action>redirectUrl</Action><RedirectUrl>https://ad.corp.example/autodiscover/autodiscover.xml</RedirectUrl></Account></Response></Autodiscover>";
    assert_eq!(
        autodiscover::parse(url),
        Some(Answer::RedirectUrl(
            "https://ad.corp.example/autodiscover/autodiscover.xml".into()
        ))
    );
    assert_eq!(autodiscover::parse("<html>Not found</html>"), None);
    assert_eq!(autodiscover::parse("not xml <"), None);
}

#[test]
fn requests_escape_the_address() {
    let request = autodiscover::request("a&b@corp.example");
    assert!(request.contains("<EMailAddress>a&amp;b@corp.example</EMailAddress>"));
    assert!(request.contains("responseschema/2006a"));
}

#[test]
fn candidates_follow_microsofts_order() {
    assert_eq!(
        autodiscover::candidates("corp.example"),
        vec![
            Candidate::Post("https://corp.example/autodiscover/autodiscover.xml".into()),
            Candidate::Post(
                "https://autodiscover.corp.example/autodiscover/autodiscover.xml".into()
            ),
            Candidate::HttpRedirect(
                "http://autodiscover.corp.example/autodiscover/autodiscover.xml".into()
            ),
            Candidate::Srv("corp.example".into()),
        ]
    );
}

/// A fake network: each POST URL answers what `answers` gives, and the log
/// records the URLs and addresses in order.
#[derive(Default, Clone)]
struct Fake {
    answers: Vec<(&'static str, std::result::Result<String, &'static str>)>,
    redirect: Option<&'static str>,
    srv: Option<(&'static str, u16)>,
    log: Arc<Mutex<Vec<String>>>,
}

impl Fake {
    fn net(&self) -> Net<'static> {
        let answers = self.answers.clone();
        let log = self.log.clone();
        let redirect = self.redirect;
        let srv = self.srv;
        Net {
            post: Box::new(move |url, body| {
                let address = body
                    .split("<EMailAddress>")
                    .nth(1)
                    .and_then(|rest| rest.split('<').next())
                    .unwrap_or_default()
                    .to_owned();
                log.lock().unwrap().push(format!("{url} {address}"));
                let answer = answers
                    .iter()
                    .find(|(prefix, _)| url.as_str().starts_with(prefix))
                    .map(|(_, answer)| answer.clone());
                Box::pin(async move {
                    match answer {
                        Some(Ok(text)) => Ok(text),
                        Some(Err("auth")) => Err(CoreError::Auth("rejected".into())),
                        _ => Err(CoreError::Network("unreachable".into())),
                    }
                })
            }),
            redirect: Box::new(move |_| Box::pin(async move { redirect.map(str::to_owned) })),
            srv: Box::new(move |_| {
                Box::pin(async move {
                    srv.map(|(target, port)| dns::Service {
                        priority: 0,
                        weight: 0,
                        port,
                        target: target.to_owned(),
                    })
                })
            }),
        }
    }

    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
}

#[tokio::test]
async fn the_autodiscover_host_answers_when_the_domain_does_not() {
    let fake = Fake {
        answers: vec![(
            "https://autodiscover.corp.example/",
            Ok(SETTINGS.to_owned()),
        )],
        ..Fake::default()
    };
    let found = autodiscover::discover_with("jane@corp.example", &fake.net())
        .await
        .unwrap();
    assert_eq!(
        found.ews_url.as_str(),
        "https://mail.corp.example/EWS/Exchange.asmx"
    );
    assert_eq!(
        found.alternate_ews_url.as_ref().map(url::Url::as_str),
        Some("https://ex01.corp.local/EWS/Exchange.asmx")
    );
    assert_eq!(found.display_name.as_deref(), Some("Jane Doe"));
    assert_eq!(fake.log().len(), 2);
}

#[tokio::test]
async fn a_rejected_password_stops_the_search() {
    let fake = Fake {
        answers: vec![("https://corp.example/", Err("auth"))],
        ..Fake::default()
    };
    let error = autodiscover::discover_with("jane@corp.example", &fake.net())
        .await
        .unwrap_err();
    assert!(matches!(error, CoreError::Auth(_)), "{error:?}");
    assert_eq!(fake.log().len(), 1);
}

#[tokio::test]
async fn an_address_redirect_starts_over_at_the_new_domain() {
    let fake = Fake {
        answers: vec![
            (
                "https://corp.example/",
                Ok(redirect_addr("jane@hosted.example")),
            ),
            ("https://hosted.example/", Ok(SETTINGS.to_owned())),
        ],
        ..Fake::default()
    };
    autodiscover::discover_with("jane@corp.example", &fake.net())
        .await
        .unwrap();
    assert_eq!(
        fake.log(),
        vec![
            "https://corp.example/autodiscover/autodiscover.xml jane@corp.example",
            "https://hosted.example/autodiscover/autodiscover.xml jane@hosted.example",
        ]
    );
}

#[tokio::test]
async fn redirect_loops_end() {
    let fake = Fake {
        answers: vec![
            ("https://a.example/", Ok(redirect_addr("jane@b.example"))),
            ("https://b.example/", Ok(redirect_addr("jane@a.example"))),
        ],
        ..Fake::default()
    };
    assert!(
        autodiscover::discover_with("jane@a.example", &fake.net())
            .await
            .is_err()
    );
    assert!(fake.log().len() <= 30);
}

#[tokio::test]
async fn an_srv_record_inside_the_domain_is_used() {
    let fake = Fake {
        answers: vec![("https://ad.corp.example:8443/", Ok(SETTINGS.to_owned()))],
        srv: Some(("ad.corp.example", 8443)),
        ..Fake::default()
    };
    let found = autodiscover::discover_with("jane@corp.example", &fake.net())
        .await
        .unwrap();
    assert_eq!(
        found.autodiscover_url,
        "https://ad.corp.example:8443/autodiscover/autodiscover.xml"
    );
}

#[tokio::test]
async fn a_server_outside_the_domain_gets_no_password() {
    let fake = Fake {
        answers: vec![("https://mail.hoster.example/", Ok(SETTINGS.to_owned()))],
        redirect: Some("https://mail.hoster.example/autodiscover/autodiscover.xml"),
        srv: Some(("mail.hoster.example", 443)),
        ..Fake::default()
    };
    let error = autodiscover::discover_with("jane@corp.example", &fake.net())
        .await
        .unwrap_err();
    assert!(error.to_string().contains("mail.hoster.example"), "{error}");
    assert!(
        fake.log().iter().all(|entry| !entry.contains("hoster")),
        "{:?}",
        fake.log()
    );
}

#[test]
fn server_addresses_are_completed() {
    assert_eq!(
        server_url("mail.corp.example").unwrap().as_str(),
        "https://mail.corp.example/EWS/Exchange.asmx"
    );
    assert_eq!(
        server_url(" https://mail.corp.example/ ").unwrap().as_str(),
        "https://mail.corp.example/EWS/Exchange.asmx"
    );
    assert_eq!(
        server_url("https://mail.corp.example/ews/exchange.asmx")
            .unwrap()
            .as_str(),
        "https://mail.corp.example/ews/exchange.asmx"
    );
    assert!(server_url("").is_err());
}

const GET_FOLDER: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
  <s:Header>
    <h:ServerVersionInfo MajorVersion="15" MinorVersion="2" MajorBuildNumber="1258" MinorBuildNumber="12" Version="V2017_07_11" xmlns:h="http://schemas.microsoft.com/exchange/services/2006/types"/>
  </s:Header>
  <s:Body>
    <m:GetFolderResponse xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages" xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types">
      <m:ResponseMessages>
        <m:GetFolderResponseMessage ResponseClass="Success">
          <m:ResponseCode>NoError</m:ResponseCode>
          <m:Folders>
            <t:Folder>
              <t:FolderId Id="AAA" ChangeKey="BBB"/>
              <t:DisplayName>Входящие</t:DisplayName>
              <t:TotalCount>1234</t:TotalCount>
              <t:ChildFolderCount>2</t:ChildFolderCount>
              <t:UnreadCount>7</t:UnreadCount>
            </t:Folder>
          </m:Folders>
        </m:GetFolderResponseMessage>
      </m:ResponseMessages>
    </m:GetFolderResponse>
  </s:Body>
</s:Envelope>"#;

#[test]
fn versions_name_the_product() {
    let response = soap::parse(GET_FOLDER).unwrap();
    let version = response.version.unwrap();
    assert_eq!(version.to_string(), "Exchange Server 2019 (15.2.1258.12)");
    let se = ServerVersion {
        major: 15,
        minor: 2,
        build: 2562,
        revision: 17,
    };
    assert_eq!(se.product(), "Exchange Server SE");
    let old = ServerVersion {
        major: 14,
        minor: 3,
        build: 123,
        revision: 4,
    };
    assert_eq!(old.product(), "Exchange Server 2010");
}

#[test]
fn faults_and_error_messages_become_errors() {
    let fault = r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><faultcode>a:ErrorSchemaValidation</faultcode><faultstring>The request failed schema validation.</faultstring><detail><e:ResponseCode xmlns:e="http://schemas.microsoft.com/exchange/services/2006/errors">ErrorSchemaValidation</e:ResponseCode></detail></s:Fault></s:Body></s:Envelope>"#;
    let error = soap::parse(fault).unwrap_err().to_string();
    assert!(
        error.contains("schema validation") && error.contains("ErrorSchemaValidation"),
        "{error}"
    );

    let failed = GET_FOLDER
        .replace(r#"ResponseClass="Success""#, r#"ResponseClass="Error""#)
        .replace(
            "<m:ResponseCode>NoError</m:ResponseCode>",
            "<m:MessageText>No mailbox.</m:MessageText><m:ResponseCode>ErrorNonExistentMailbox</m:ResponseCode>",
        );
    let response = soap::parse(&failed).unwrap();
    let error = soap::first_message(&response.body, "GetFolder")
        .unwrap_err()
        .to_string();
    assert!(error.contains("ErrorNonExistentMailbox"), "{error}");
    assert!(soap::parse("<html/>").is_err());
}

/// A server that wants Basic and answers every signed-in POST with
/// `reply`.
async fn basic_server(reply: &'static str) -> url::Url {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut stream = BufReader::new(stream);
                loop {
                    let mut line = String::new();
                    if stream.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let mut length = 0;
                    let mut signed_in = false;
                    loop {
                        let mut header = String::new();
                        stream.read_line(&mut header).await.unwrap();
                        let header = header.trim_end().to_owned();
                        if header.is_empty() {
                            break;
                        }
                        let lower = header.to_ascii_lowercase();
                        if let Some(value) = lower.strip_prefix("content-length:") {
                            length = value.trim().parse().unwrap();
                        }
                        signed_in |= lower.starts_with("authorization: basic");
                    }
                    let mut body = vec![0; length];
                    stream.read_exact(&mut body).await.unwrap();
                    let response = if signed_in {
                        assert!(String::from_utf8(body).unwrap().contains("GetFolder"));
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/xml; charset=utf-8\r\nContent-Length: {}\r\n\r\n{reply}",
                            reply.len()
                        )
                    } else {
                        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"x\"\r\nContent-Length: 0\r\n\r\n".to_owned()
                    };
                    stream
                        .get_mut()
                        .write_all(response.as_bytes())
                        .await
                        .unwrap();
                }
            });
        }
    });
    url::Url::parse(&format!("http://{address}/EWS/Exchange.asmx")).unwrap()
}

#[tokio::test]
async fn a_given_server_is_checked_by_reading_the_inbox() {
    let url = basic_server(GET_FOLDER).await;
    let checked = check_account(
        AccountCheck {
            email: "jane@corp.example".into(),
            login: "CORP\\jane".into(),
            password: "secret".into(),
            server: url.to_string(),
            trusted_pem: String::new(),
        },
        Owner::App,
    )
    .await
    .unwrap();
    assert_eq!(checked.ews_url, url);
    assert!(!checked.autodiscovered);
    assert_eq!(checked.inbox_total, Some(1234));
    assert_eq!(checked.inbox_unread, Some(7));
    assert_eq!(
        checked.version.map(|version| version.number()).as_deref(),
        Some("15.2.1258.12")
    );
}
