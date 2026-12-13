//! Microsoft Exchange on-premises through Exchange Web Services (EWS).
//!
//! EWS is SOAP over HTTPS at `https://<server>/EWS/Exchange.asmx`. Exchange
//! on-premises signs clients in with NTLM, Negotiate or Basic; see
//! [`transport`].

pub mod ntlm;
pub mod transport;
