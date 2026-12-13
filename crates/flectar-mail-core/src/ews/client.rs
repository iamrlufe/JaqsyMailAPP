//! The EWS operations mail synchronization uses: the folder tree, the
//! changes in a folder, and a message's original.

use super::soap;
use super::transport::Transport;
use super::xml::{self, Element};
use crate::error::{CoreError, Result};
use base64::Engine as _;

/// Folders per request a server answers within its throttling budget.
pub const MAX_FOLDER_CHANGES: usize = 500;
/// Item changes asked for at once.
pub const MAX_ITEM_CHANGES: usize = 100;
/// Messages whose originals are fetched in one request.
pub const MIME_BATCH: usize = 10;

/// A folder of the mailbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Folder {
    pub id: String,
    pub parent_id: Option<String>,
    pub name: String,
    /// `IPF.Note` for mail folders; empty for the plain ones.
    pub class: String,
}

impl Folder {
    /// Whether the folder holds mail rather than calendar entries,
    /// contacts, tasks or notes.
    pub fn holds_mail(&self) -> bool {
        self.class.is_empty() || self.class.starts_with("IPF.Note")
    }
}

/// What changed in the folder tree since a sync state.
#[derive(Debug, Default)]
pub struct FolderChanges {
    pub state: String,
    pub folders: Vec<Folder>,
    pub deleted: Vec<String>,
    pub complete: bool,
}

/// One message as the server lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub id: String,
    pub is_read: bool,
    pub flagged: bool,
    pub has_attachments: bool,
    pub size: Option<i64>,
    /// When the server received it, in milliseconds.
    pub received_ms: Option<i64>,
}

/// What changed in one folder since a sync state.
#[derive(Debug, Default)]
pub struct ItemChanges {
    pub state: String,
    /// Messages that are new or changed.
    pub items: Vec<Item>,
    pub deleted: Vec<String>,
    pub read_changes: Vec<(String, bool)>,
    pub complete: bool,
}

/// The server's answer said the saved sync state is no longer usable.
pub fn is_invalid_state(error: &CoreError) -> bool {
    error.to_string().contains("ErrorInvalidSyncStateData")
}

fn request_error(message: &Element, operation: &str) -> CoreError {
    let code = message.child_text("ResponseCode").unwrap_or("Error");
    let text = message.child_text("MessageText").unwrap_or_default();
    CoreError::Other(format!("Exchange {operation}: {text} ({code})"))
}

fn is_error(message: &Element) -> bool {
    message
        .attribute("ResponseClass")
        .is_none_or(|class| class.eq_ignore_ascii_case("Error"))
}

fn state_element(state: Option<&str>) -> String {
    state
        .filter(|state| !state.is_empty())
        .map(|state| format!("<m:SyncState>{}</m:SyncState>", xml::escape(state)))
        .unwrap_or_default()
}

fn folder_of(element: &Element) -> Option<Folder> {
    let id = element.child("FolderId")?.attribute("Id")?.to_owned();
    Some(Folder {
        id,
        parent_id: element
            .child("ParentFolderId")
            .and_then(|parent| parent.attribute("Id"))
            .map(str::to_owned),
        name: element
            .child_text("DisplayName")
            .unwrap_or_default()
            .to_owned(),
        class: element
            .child_text("FolderClass")
            .unwrap_or_default()
            .to_owned(),
    })
}

/// The folder tree below the mailbox root, or what changed in it since
/// `state`.
pub async fn sync_folders(transport: &Transport, state: Option<&str>) -> Result<FolderChanges> {
    let body = soap::envelope(&format!(
        concat!(
            "<m:SyncFolderHierarchy><m:FolderShape><t:BaseShape>IdOnly</t:BaseShape>",
            "<t:AdditionalProperties><t:FieldURI FieldURI=\"folder:DisplayName\"/>",
            "<t:FieldURI FieldURI=\"folder:ParentFolderId\"/>",
            "<t:FieldURI FieldURI=\"folder:FolderClass\"/></t:AdditionalProperties></m:FolderShape>",
            "<m:SyncFolderId><t:DistinguishedFolderId Id=\"msgfolderroot\"/></m:SyncFolderId>",
            "{state}</m:SyncFolderHierarchy>"
        ),
        state = state_element(state)
    ));
    let text = transport.post(&body).await?;
    let response = soap::parse(&text)?;
    let message = soap::first_message(&response.body, "SyncFolderHierarchy")?;
    let mut changes = FolderChanges {
        state: message
            .child_text("SyncState")
            .unwrap_or_default()
            .to_owned(),
        complete: message
            .child_text("IncludesLastFolderInRange")
            .is_none_or(|value| value.eq_ignore_ascii_case("true")),
        ..FolderChanges::default()
    };
    if let Some(list) = message.child("Changes") {
        for change in &list.children {
            if change.name.eq_ignore_ascii_case("Delete") {
                if let Some(id) = change.child("FolderId").and_then(|id| id.attribute("Id")) {
                    changes.deleted.push(id.to_owned());
                }
            } else if let Some(folder) = change.children.first().and_then(folder_of) {
                changes.folders.push(folder);
            }
        }
    }
    Ok(changes)
}

/// The folder ids of the mailbox's standard folders, as
/// `(DistinguishedFolderId, folder id)`; folders the server doesn't have
/// are left out.
pub async fn distinguished_folders(transport: &Transport) -> Result<Vec<(&'static str, String)>> {
    const NAMES: [&str; 6] = [
        "inbox",
        "drafts",
        "sentitems",
        "deleteditems",
        "junkemail",
        "archive",
    ];
    let ids: String = NAMES
        .iter()
        .map(|name| format!("<t:DistinguishedFolderId Id=\"{name}\"/>"))
        .collect();
    let body = soap::envelope(&format!(
        concat!(
            "<m:GetFolder><m:FolderShape><t:BaseShape>IdOnly</t:BaseShape></m:FolderShape>",
            "<m:FolderIds>{ids}</m:FolderIds></m:GetFolder>"
        ),
        ids = ids
    ));
    let text = transport.post(&body).await?;
    let response = soap::parse(&text)?;
    let messages = response
        .body
        .find(&["GetFolderResponse", "ResponseMessages"])
        .ok_or_else(|| CoreError::Other("Exchange sent no GetFolder response.".into()))?;
    let mut found = Vec::new();
    for (name, message) in NAMES.iter().zip(messages.children.iter()) {
        if is_error(message) {
            continue;
        }
        if let Some(id) = message
            .find(&["Folders"])
            .and_then(|folders| folders.children.first())
            .and_then(|folder| folder.child("FolderId"))
            .and_then(|id| id.attribute("Id"))
        {
            found.push((*name, id.to_owned()));
        }
    }
    Ok(found)
}

fn item_of(element: &Element) -> Option<Item> {
    let id = element.child("ItemId")?.attribute("Id")?.to_owned();
    let flag = element
        .children("ExtendedProperty")
        .find(|property| {
            property
                .child("ExtendedFieldURI")
                .and_then(|uri| uri.attribute("PropertyTag"))
                .is_some_and(|tag| tag.eq_ignore_ascii_case("0x1090"))
        })
        .and_then(|property| property.child_text("Value"))
        .and_then(|value| value.parse::<i32>().ok());
    Some(Item {
        id,
        is_read: element
            .child_text("IsRead")
            .is_some_and(|value| value.eq_ignore_ascii_case("true")),
        flagged: flag == Some(2),
        has_attachments: element
            .child_text("HasAttachments")
            .is_some_and(|value| value.eq_ignore_ascii_case("true")),
        size: element
            .child_text("Size")
            .and_then(|size| size.parse().ok()),
        received_ms: element
            .child_text("DateTimeReceived")
            .and_then(|date| chrono::DateTime::parse_from_rfc3339(date).ok())
            .map(|date| date.timestamp_millis()),
    })
}

/// What changed in `folder_id` since `state`; `None` lists everything.
pub async fn sync_items(
    transport: &Transport,
    folder_id: &str,
    state: Option<&str>,
) -> Result<ItemChanges> {
    let body = soap::envelope(&format!(
        concat!(
            "<m:SyncFolderItems><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape>",
            "<t:AdditionalProperties><t:FieldURI FieldURI=\"message:IsRead\"/>",
            "<t:FieldURI FieldURI=\"item:HasAttachments\"/>",
            "<t:FieldURI FieldURI=\"item:Size\"/>",
            "<t:FieldURI FieldURI=\"item:DateTimeReceived\"/>",
            "<t:ExtendedFieldURI PropertyTag=\"0x1090\" PropertyType=\"Integer\"/>",
            "</t:AdditionalProperties></m:ItemShape>",
            "<m:SyncFolderId><t:FolderId Id=\"{folder}\"/></m:SyncFolderId>",
            "{state}<m:MaxChangesReturned>{max}</m:MaxChangesReturned></m:SyncFolderItems>"
        ),
        folder = xml::escape(folder_id),
        state = state_element(state),
        max = MAX_ITEM_CHANGES
    ));
    let text = transport.post(&body).await?;
    let response = soap::parse(&text)?;
    let message = soap::first_message(&response.body, "SyncFolderItems")?;
    let mut changes = ItemChanges {
        state: message
            .child_text("SyncState")
            .unwrap_or_default()
            .to_owned(),
        complete: message
            .child_text("IncludesLastItemInRange")
            .is_none_or(|value| value.eq_ignore_ascii_case("true")),
        ..ItemChanges::default()
    };
    if let Some(list) = message.child("Changes") {
        for change in &list.children {
            let name = change.name.to_ascii_lowercase();
            if name == "delete" {
                if let Some(id) = change.child("ItemId").and_then(|id| id.attribute("Id")) {
                    changes.deleted.push(id.to_owned());
                }
            } else if name == "readflagchange" {
                if let Some(id) = change.child("ItemId").and_then(|id| id.attribute("Id")) {
                    let read = change
                        .child_text("IsRead")
                        .is_some_and(|value| value.eq_ignore_ascii_case("true"));
                    changes.read_changes.push((id.to_owned(), read));
                }
            } else if let Some(item) = change.children.first().and_then(item_of) {
                changes.items.push(item);
            }
        }
    }
    Ok(changes)
}

/// The originals (RFC 5322 messages) of `ids`; `None` for a message the
/// server no longer has or couldn't give.
pub async fn mime_of(transport: &Transport, ids: &[String]) -> Result<Vec<Option<Vec<u8>>>> {
    let item_ids: String = ids
        .iter()
        .map(|id| format!("<t:ItemId Id=\"{}\"/>", xml::escape(id)))
        .collect();
    let body = soap::envelope(&format!(
        concat!(
            "<m:GetItem><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape>",
            "<t:IncludeMimeContent>true</t:IncludeMimeContent></m:ItemShape>",
            "<m:ItemIds>{ids}</m:ItemIds></m:GetItem>"
        ),
        ids = item_ids
    ));
    let text = transport.post(&body).await?;
    let response = soap::parse(&text)?;
    let messages = response
        .body
        .find(&["GetItemResponse", "ResponseMessages"])
        .ok_or_else(|| CoreError::Other("Exchange sent no GetItem response.".into()))?;
    let mut originals = Vec::with_capacity(ids.len());
    for message in &messages.children {
        if is_error(message) {
            if message.child_text("ResponseCode") == Some("ErrorItemNotFound") {
                originals.push(None);
                continue;
            }
            return Err(request_error(message, "GetItem"));
        }
        let mime = message
            .find(&["Items"])
            .and_then(|items| items.children.first())
            .and_then(|item| item.child_text("MimeContent"))
            .and_then(|content| {
                let compact: String = content.chars().filter(|c| !c.is_whitespace()).collect();
                base64::engine::general_purpose::STANDARD
                    .decode(compact)
                    .ok()
            });
        originals.push(mime);
    }
    originals.resize(ids.len(), None);
    Ok(originals)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Element {
        xml::parse(text, 1 << 20, 10_000).expect("well-formed")
    }

    #[test]
    fn a_folder_has_its_id_parent_name_and_class() {
        let element = parse(
            r#"<t:Folder xmlns:t="x"><t:FolderId Id="AAA=" ChangeKey="k"/>
               <t:ParentFolderId Id="PPP="/><t:FolderClass>IPF.Note</t:FolderClass>
               <t:DisplayName>Входящие</t:DisplayName></t:Folder>"#,
        );
        let folder = folder_of(&element).unwrap();
        assert_eq!(folder.id, "AAA=");
        assert_eq!(folder.parent_id.as_deref(), Some("PPP="));
        assert_eq!(folder.name, "Входящие");
        assert!(folder.holds_mail());
    }

    #[test]
    fn calendar_and_contact_folders_hold_no_mail() {
        let folder = |class: &str| Folder {
            id: "1".into(),
            parent_id: None,
            name: "x".into(),
            class: class.into(),
        };
        assert!(folder("").holds_mail());
        assert!(folder("IPF.Note.Custom").holds_mail());
        assert!(!folder("IPF.Appointment").holds_mail());
        assert!(!folder("IPF.Contact").holds_mail());
    }

    #[test]
    fn an_item_has_its_flags_size_and_time() {
        let element = parse(
            r#"<t:Message xmlns:t="x"><t:ItemId Id="MSG1" ChangeKey="c"/>
               <t:Size>2048</t:Size><t:DateTimeReceived>2026-12-13T10:00:00Z</t:DateTimeReceived>
               <t:HasAttachments>true</t:HasAttachments><t:IsRead>false</t:IsRead>
               <t:ExtendedProperty><t:ExtendedFieldURI PropertyTag="0x1090" PropertyType="Integer"/>
               <t:Value>2</t:Value></t:ExtendedProperty></t:Message>"#,
        );
        let item = item_of(&element).unwrap();
        assert_eq!(item.id, "MSG1");
        assert!(!item.is_read);
        assert!(item.flagged);
        assert!(item.has_attachments);
        assert_eq!(item.size, Some(2048));
        assert_eq!(item.received_ms, Some(1_797_156_000_000));
    }

    #[test]
    fn an_invalid_sync_state_is_recognized() {
        let error = CoreError::Other("Exchange: bad (ErrorInvalidSyncStateData)".into());
        assert!(is_invalid_state(&error));
        assert!(!is_invalid_state(&CoreError::Other("other".into())));
    }
}
