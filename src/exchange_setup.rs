//! Connecting a Microsoft Exchange (on-premises) mailbox from the account
//! forms: Autodiscover unless a server is given, then an EWS sign-in that
//! reads the inbox (`flectar_mail_core::ews`).
//!
//! Mail sync over EWS isn't in this version yet, so a successful check
//! reports the server and doesn't add the account.

use flectar_mail_core::ews::{self, AccountCheck, CheckedAccount};
use flectar_mail_core::net::proxy::Owner;
use slint::{ComponentHandle, Global};

use crate::ui_message::{AppWindowMessages, UiMessage};
use crate::{AppWindow, ExchangeSetup};

pub(crate) struct Form {
    pub email: String,
    pub login: String,
    pub password: String,
    pub server: String,
}

pub(crate) fn check(app: &AppWindow, runtime: &tokio::runtime::Handle, form: Form) {
    ExchangeSetup::get(app).set_passed(false);
    if form.email.trim().is_empty() || form.password.is_empty() {
        app.set_sync_status(UiMessage::plain(
            "Enter the email address and password of the Exchange mailbox.",
        ));
        return;
    }
    app.set_sync_status(if form.server.trim().is_empty() {
        UiMessage::plain("Finding the Exchange server with Autodiscover and signing in…")
    } else {
        UiMessage::plain("Signing in to Exchange…")
    });
    app.set_account_setup_in_progress(true);
    let check = AccountCheck {
        email: form.email.trim().to_owned(),
        login: form.login,
        password: form.password,
        server: form.server,
        trusted_pem: app.get_trusted_certificate_pem().to_string(),
    };
    let weak = app.as_weak();
    runtime.spawn(async move {
        let result = ews::check_account(check, Owner::App).await;
        let _ = weak.upgrade_in_event_loop(move |app| {
            app.set_account_setup_in_progress(false);
            match result {
                Ok(checked) => {
                    ExchangeSetup::get(&app).set_passed(true);
                    app.set_sync_status(signed_in(&checked));
                }
                Err(error) => app.set_sync_status(UiMessage::detail(
                    "Exchange sign-in failed: {}",
                    error,
                )),
            }
        });
    });
}

fn signed_in(checked: &CheckedAccount) -> UiMessage {
    let server = checked
        .version
        .as_ref()
        .map_or_else(|| "Exchange".to_owned(), ToString::to_string);
    UiMessage::arguments(
        "Signed in to {} at {}. Exchange mail sync comes in a later version, so the account isn't added yet.",
        server,
        checked.ews_url.as_str(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use flectar_mail_core::ews::ServerVersion;

    #[test]
    fn the_result_names_the_server_and_its_address() {
        let checked = CheckedAccount {
            ews_url: url::Url::parse("https://mail.corp.example/EWS/Exchange.asmx").unwrap(),
            autodiscovered: true,
            email: "jane@corp.example".into(),
            display_name: None,
            version: Some(ServerVersion {
                major: 15,
                minor: 2,
                build: 1258,
                revision: 12,
            }),
            inbox_total: None,
            inbox_unread: None,
        };
        assert_eq!(
            signed_in(&checked).english(),
            "Signed in to Exchange Server 2019 (15.2.1258.12) at https://mail.corp.example/EWS/Exchange.asmx. Exchange mail sync comes in a later version, so the account isn't added yet."
        );
    }
}
