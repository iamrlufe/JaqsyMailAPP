//! Microsoft Exchange (on-premises) accounts. One worker per account reads
//! the folder tree and each mail folder's changes through Exchange Web
//! Services and keeps what it finds on this device.
//!
//! A folder's SyncFolderItems state and the folder tree's state are saved
//! only once what they cover is stored, so an interrupted sync continues
//! from the last page that was kept.

use super::engine::{
    PriorityFetchCmd, SyncCmd, SyncCtx, caught_up, check_interval, set_state, set_state_error,
};
use super::ingest::{self, Delivery, Importer};
use crate::accounts::credentials::{self, Slot};
use crate::db::repo;
use crate::error::{CoreError, Result};
use crate::events::CoreEvent;
use crate::ews::client::{self, Item};
use crate::ews::{AuthMethod, Endpoint, Transport};
use crate::models::{AccountConfig, AccountSettings, now_ms, roles};
use rusqlite::{OptionalExtension, params};
use std::collections::HashMap;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;

/// The most messages one pass downloads before it lets the others in.
const PASS_MESSAGES: usize = 250;
/// How soon the next pass continues work that reached the limit.
const CONTINUE_AFTER: Duration = Duration::from_secs(10);
const FIRST_RETRY: Duration = Duration::from_secs(30);
const LONGEST_RETRY: Duration = Duration::from_secs(15 * 60);
const ORIGINAL_SUFFIX: &str = ".eml";

pub(crate) struct Inputs {
    pub commands: mpsc::Receiver<SyncCmd>,
    pub reads: mpsc::Receiver<PriorityFetchCmd>,
    pub settings: watch::Receiver<AccountSettings>,
}

type Waiters = Vec<oneshot::Sender<std::result::Result<(), String>>>;

enum Synced {
    Complete,
    Partial,
}

fn finish(waiters: &mut Waiters, result: std::result::Result<(), String>) {
    for waiter in waiters.drain(..) {
        let _ = waiter.send(result.clone());
    }
}

pub(crate) async fn run(ctx: SyncCtx, mut config: AccountConfig, mut inputs: Inputs) {
    let account_id = config.id;
    let mut waiters: Waiters = Vec::new();
    let mut next_sync = Some(Instant::now());
    let mut retry = FIRST_RETRY;
    loop {
        if let Err(error) = super::complete_device_actions(&ctx, account_id).await {
            tracing::warn!(account_id, %error, "completing local Exchange actions failed");
        }
        if next_sync.is_some_and(|at| at <= Instant::now()) {
            let started = now_ms();
            let interval = check_interval(&ctx.db, &config.settings).await;
            let next_check = || interval.map(|interval| Instant::now() + interval);
            next_sync = match sync(&ctx, &config).await {
                Ok(Synced::Complete) => {
                    retry = FIRST_RETRY;
                    set_state(&ctx, account_id, "idle").await;
                    ctx.bus.emit(CoreEvent::NetworkState { online: true });
                    caught_up(&ctx, account_id, started).await;
                    finish(&mut waiters, Ok(()));
                    next_check()
                }
                Ok(Synced::Partial) => {
                    set_state(&ctx, account_id, "idle").await;
                    finish(&mut waiters, Ok(()));
                    Some(Instant::now() + CONTINUE_AFTER)
                }
                Err(CoreError::Auth(message)) => {
                    tracing::warn!(account_id, %message, "Exchange sign-in refused");
                    set_state(&ctx, account_id, "needs_reauth").await;
                    finish(&mut waiters, Err(message));
                    None
                }
                Err(error) => {
                    tracing::warn!(account_id, %error, "Exchange sync failed");
                    let message = error.to_string();
                    set_state_error(&ctx, account_id, "offline", &message).await;
                    ctx.bus.emit(CoreEvent::NetworkState { online: false });
                    finish(&mut waiters, Err(message));
                    let at = Instant::now() + retry;
                    retry = (retry * 2).min(LONGEST_RETRY);
                    Some(next_check().map_or(at, |check| check.min(at)))
                }
            };
        }
        let wake = async {
            match next_sync {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            command = inputs.commands.recv() => match command {
                None | Some(SyncCmd::Shutdown) => return,
                Some(SyncCmd::SyncNow { complete }) => {
                    waiters.extend(complete);
                    next_sync = Some(Instant::now());
                }
                // Messages are stored whole as they sync.
                Some(SyncCmd::RunActions | SyncCmd::FetchBody { .. }) => {}
            },
            read = inputs.reads.recv() => match read {
                None => return,
                Some(PriorityFetchCmd::Body(_)) => {}
                Some(PriorityFetchCmd::Attachment { complete, .. }) => {
                    let _ = complete.send(Err(
                        "attachments of Exchange mail are read from the stored message".into(),
                    ));
                }
                Some(PriorityFetchCmd::Search { complete, .. }) => {
                    let _ = complete.send(Err(
                        "searching on the Exchange server isn't supported yet".into(),
                    ));
                }
            },
            changed = inputs.settings.changed() => {
                if changed.is_err() {
                    return;
                }
                config.settings = inputs.settings.borrow_and_update().clone();
                next_sync = Some(Instant::now());
            },
            () = wake => {}
        }
    }
}

async fn transport(ctx: &SyncCtx, config: &AccountConfig) -> Result<Transport> {
    let password =
        credentials::load_async(ctx.credentials.clone(), config.id, Slot::Password).await?;
    let url = url::Url::parse(&config.jmap_url)
        .map_err(|_| CoreError::Other("the Exchange server's address is not valid".into()))?;
    let login = if config.username.trim().is_empty() {
        config.email.clone()
    } else {
        config.username.clone()
    };
    Transport::new(
        Endpoint {
            url,
            login,
            password,
            method: AuthMethod::Auto,
            trusted_pem: config.settings.connection.trusted_certificate_pem.clone(),
        },
        config.proxy_owner(),
    )
}

async fn sync(ctx: &SyncCtx, config: &AccountConfig) -> Result<Synced> {
    let account_id = config.id;
    let started = now_ms();
    let transport = transport(ctx, config).await?;
    sync_folders(ctx, &transport, account_id).await?;
    let cutoff = config.settings.mail_history.cutoff_ms_at(started);
    let folders = ctx
        .db
        .read(move |conn| {
            let mut statement = conn.prepare(
                "SELECT id, jmap_id, role FROM folders
                 WHERE account_id = ?1 AND jmap_id IS NOT NULL AND selectable = 1
                 ORDER BY (role = 'inbox') DESC, id",
            )?;
            Ok(statement
                .query_map(params![account_id], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<String>>(2)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?)
        })
        .await?;
    let first_sync = ctx
        .db
        .read(move |conn| {
            Ok(conn
                .query_row(
                    "SELECT caught_up_at IS NULL FROM accounts WHERE id = ?1",
                    params![account_id],
                    |row| row.get::<_, bool>(0),
                )
                .optional()?
                .unwrap_or(true))
        })
        .await?;
    let mut downloaded = 0;
    let mut complete = true;
    for (folder_id, remote_id, role) in folders {
        let outcome = sync_folder(
            ctx,
            &transport,
            account_id,
            folder_id,
            &remote_id,
            role.as_deref(),
            cutoff,
            started,
            first_sync,
            &mut downloaded,
        )
        .await?;
        complete &= outcome;
        if downloaded >= PASS_MESSAGES {
            complete = false;
            break;
        }
    }
    Ok(if complete {
        Synced::Complete
    } else {
        Synced::Partial
    })
}

fn role_of(distinguished: &str) -> Option<&'static str> {
    match distinguished {
        "inbox" => Some(roles::INBOX),
        "drafts" => Some(roles::DRAFTS),
        "sentitems" => Some(roles::SENT),
        "deleteditems" => Some(roles::TRASH),
        "junkemail" => Some(roles::SPAM),
        "archive" => Some(roles::ARCHIVE),
        _ => None,
    }
}

/// Bring the folder list up to date.
async fn sync_folders(ctx: &SyncCtx, transport: &Transport, account_id: i64) -> Result<()> {
    let mut state = ctx
        .db
        .read(move |conn| {
            Ok(conn
                .query_row(
                    "SELECT hierarchy_state FROM ews_account_state WHERE account_id = ?1",
                    params![account_id],
                    |row| row.get::<_, String>(0),
                )
                .optional()?)
        })
        .await?;
    let roles_by_id: HashMap<String, &'static str> = client::distinguished_folders(transport)
        .await?
        .into_iter()
        .filter_map(|(name, id)| role_of(name).map(|role| (id, role)))
        .collect();
    loop {
        let changes = match client::sync_folders(transport, state.as_deref()).await {
            Ok(changes) => changes,
            Err(error) if state.is_some() && client::is_invalid_state(&error) => {
                state = None;
                continue;
            }
            Err(error) => return Err(error),
        };
        let new_state = changes.state.clone();
        let saved_state = new_state.clone();
        let roles_by_id = roles_by_id.clone();
        let removed = ctx
            .db
            .write(move |conn| {
                let tx = conn.transaction()?;
                let mut removed_threads = Vec::new();
                for id in &changes.deleted {
                    if let Some(folder) = repo::folders::by_jmap_id(&tx, account_id, id)? {
                        removed_threads.extend(delete_folder(&tx, folder.id)?);
                    }
                }
                let mut pending: Vec<_> = changes
                    .folders
                    .into_iter()
                    .filter(client::Folder::holds_mail)
                    .collect();
                // A folder is named after its parents', which may arrive
                // later in the same answer.
                while !pending.is_empty() {
                    let before = pending.len();
                    let mut later = Vec::new();
                    for folder in pending {
                        let parent_path = match &folder.parent_id {
                            Some(parent) => {
                                repo::folders::by_jmap_id(&tx, account_id, parent)?
                                    .map(|parent| parent.path)
                            }
                            None => None,
                        };
                        let waits_for_parent = parent_path.is_none()
                            && folder.parent_id.as_ref().is_some_and(|parent| {
                                later_contains(&later, parent)
                            });
                        if waits_for_parent {
                            later.push(folder);
                            continue;
                        }
                        let path = match parent_path {
                            Some(parent) => format!("{parent} / {}", folder.name),
                            None => folder.name.clone(),
                        };
                        repo::folders::upsert_jmap(
                            &tx,
                            account_id,
                            &folder.id,
                            &path,
                            roles_by_id.get(&folder.id).copied(),
                        )?;
                    }
                    if later.len() == before {
                        // A cycle or a parent that never comes: top level.
                        for folder in later {
                            repo::folders::upsert_jmap(
                                &tx,
                                account_id,
                                &folder.id,
                                &folder.name,
                                roles_by_id.get(&folder.id).copied(),
                            )?;
                        }
                        break;
                    }
                    pending = later;
                }
                tx.execute(
                    "INSERT INTO ews_account_state (account_id, hierarchy_state) VALUES (?1, ?2)
                     ON CONFLICT(account_id) DO UPDATE SET hierarchy_state = excluded.hierarchy_state",
                    params![account_id, new_state],
                )?;
                tx.commit()?;
                Ok(removed_threads)
            })
            .await?;
        if !removed.is_empty() {
            ctx.bus.emit(CoreEvent::MailUpdated {
                thread_ids: removed,
            });
        }
        state = Some(saved_state);
        if changes.complete {
            return Ok(());
        }
    }
}

fn later_contains(later: &[client::Folder], id: &str) -> bool {
    later.iter().any(|folder| folder.id == id)
}

/// Remove a folder and its mail from this device. Returns the threads
/// that held the mail.
fn delete_folder(conn: &rusqlite::Connection, folder_id: i64) -> Result<Vec<i64>> {
    let mut statement = conn.prepare("SELECT id, thread_id FROM messages WHERE folder_id = ?1")?;
    let rows: Vec<(i64, Option<i64>)> = statement
        .query_map(params![folder_id], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    drop(statement);
    let mut threads = Vec::new();
    for (message_id, thread_id) in rows {
        repo::messages::delete(conn, message_id)?;
        if let Some(thread_id) = thread_id {
            repo::threads::recompute(conn, thread_id)?;
            threads.push(thread_id);
        }
    }
    conn.execute("DELETE FROM folders WHERE id = ?1", params![folder_id])?;
    Ok(threads)
}

/// Bring one folder's mail up to date. Returns whether the folder is now
/// caught up with the server.
#[allow(clippy::too_many_arguments)]
async fn sync_folder(
    ctx: &SyncCtx,
    transport: &Transport,
    account_id: i64,
    folder_id: i64,
    remote_id: &str,
    role: Option<&str>,
    cutoff: Option<i64>,
    started: i64,
    first_sync: bool,
    downloaded: &mut usize,
) -> Result<bool> {
    let mut state = ctx
        .db
        .read(move |conn| {
            Ok(conn
                .query_row(
                    "SELECT sync_state FROM ews_folder_state WHERE folder_id = ?1",
                    params![folder_id],
                    |row| row.get::<_, String>(0),
                )
                .optional()?)
        })
        .await?;
    loop {
        let changes = match client::sync_items(transport, remote_id, state.as_deref()).await {
            Ok(changes) => changes,
            Err(error) if state.is_some() && client::is_invalid_state(&error) => {
                state = None;
                continue;
            }
            Err(error) => return Err(error),
        };
        // Which of the listed messages this device doesn't have yet, and
        // which are within the mail history the account keeps.
        let listed: Vec<Item> = changes.items.clone();
        let known = {
            let ids: Vec<String> = listed.iter().map(|item| item.id.clone()).collect();
            ctx.db
                .read(move |conn| repo::messages::stored_jmap_ids(conn, account_id, &ids))
                .await?
        };
        let known: std::collections::HashSet<String> = known.into_iter().collect();
        let (existing, fresh): (Vec<Item>, Vec<Item>) = listed
            .into_iter()
            .partition(|item| known.contains(&item.id));
        let fresh: Vec<Item> = fresh
            .into_iter()
            .filter(|item| {
                cutoff.is_none_or(|cutoff| item.received_ms.is_none_or(|at| at >= cutoff))
            })
            .collect();
        let live_since = ingest::live_since(started);
        for batch in fresh.chunks(client::MIME_BATCH) {
            let ids: Vec<String> = batch.iter().map(|item| item.id.clone()).collect();
            let originals = client::mime_of(transport, &ids).await?;
            for (item, original) in batch.iter().zip(originals) {
                let Some(raw) = original else { continue };
                let live = !first_sync && item.received_ms.is_none_or(|at| at >= live_since);
                store(ctx, account_id, folder_id, role, item, raw, live).await?;
                *downloaded += 1;
            }
        }
        let new_state = changes.state.clone();
        let deleted = changes.deleted;
        let read_changes = changes.read_changes;
        let threads = ctx
            .db
            .write(move |conn| {
                let tx = conn.transaction()?;
                let mut threads = Vec::new();
                let mut touch = |tx: &rusqlite::Transaction<'_>,
                                 id: &str,
                                 read: Option<bool>,
                                 flagged: Option<bool>|
                 -> Result<()> {
                    let Some(row) = repo::messages::by_jmap_id(tx, account_id, id)? else {
                        return Ok(());
                    };
                    if let Some(read) = read {
                        tx.execute(
                            "UPDATE messages SET is_read = ?2 WHERE id = ?1",
                            params![row.id, read],
                        )?;
                    }
                    if let Some(flagged) = flagged {
                        tx.execute(
                            "UPDATE messages SET is_starred = ?2 WHERE id = ?1",
                            params![row.id, flagged],
                        )?;
                    }
                    if let Some(thread_id) = row.thread_id {
                        repo::threads::recompute(tx, thread_id)?;
                        threads.push(thread_id);
                    }
                    Ok(())
                };
                for item in &existing {
                    touch(&tx, &item.id, Some(item.is_read), Some(item.flagged))?;
                }
                for (id, read) in &read_changes {
                    touch(&tx, id, Some(*read), None)?;
                }
                for id in &deleted {
                    if let Some(row) = repo::messages::by_jmap_id(&tx, account_id, id)? {
                        repo::messages::delete(&tx, row.id)?;
                        if let Some(thread_id) = row.thread_id {
                            repo::threads::recompute(&tx, thread_id)?;
                            threads.push(thread_id);
                        }
                    }
                }
                tx.execute(
                    "INSERT INTO ews_folder_state (folder_id, sync_state) VALUES (?1, ?2)
                     ON CONFLICT(folder_id) DO UPDATE SET sync_state = excluded.sync_state",
                    params![folder_id, new_state],
                )?;
                tx.commit()?;
                Ok(threads)
            })
            .await?;
        if !threads.is_empty() {
            ctx.bus.emit(CoreEvent::MailUpdated {
                thread_ids: threads,
            });
        }
        state = Some(changes.state);
        if changes.complete {
            return Ok(true);
        }
        if *downloaded >= PASS_MESSAGES {
            return Ok(false);
        }
    }
}

fn new_original_path(ctx: &SyncCtx, account_id: i64) -> std::path::PathBuf {
    ctx.paths
        .mail_dir(account_id)
        .join(format!("{:032x}{ORIGINAL_SUFFIX}", rand::random::<u128>()))
}

/// Keep a downloaded message: its original on stable storage first, then
/// one transaction that makes it part of the account.
async fn store(
    ctx: &SyncCtx,
    account_id: i64,
    folder_id: i64,
    role: Option<&str>,
    item: &Item,
    raw: Vec<u8>,
    live: bool,
) -> Result<()> {
    let (parsed, raw) = tokio::task::spawn_blocking(move || (ingest::parse_or_text(&raw), raw))
        .await
        .map_err(|error| CoreError::Other(error.to_string()))?;
    let path = new_original_path(ctx, account_id);
    crate::file_io::write_durable(&path, &raw, "Exchange message").await?;
    let arrival = role == Some(roles::INBOX);
    let header_fields = arrival.then(|| crate::mime::header_fields(&raw));
    drop(raw);
    let calendar_events = ingest::calendar_parts(&parsed);
    let path_string = path.to_string_lossy().into_owned();
    let remote_id = item.id.clone();
    let (is_read, flagged, size, received_ms) =
        (item.is_read, item.flagged, item.size, item.received_ms);
    let has_attachments = item.has_attachments
        || parsed
            .attachments
            .iter()
            .any(crate::mime::ParsedAttachment::is_file);
    let role_owned = role.map(str::to_owned);
    let committed = ctx
        .db
        .write_durable(move |tx| {
            // A message the account already has stays where it is, such as
            // the Sent copy of mail the user sent to themselves.
            if repo::messages::by_jmap_id(tx, account_id, &remote_id)?.is_some() {
                return Ok(None);
            }
            let mut importer = Importer::new(tx, account_id)?;
            let imported = importer.insert(
                tx,
                &parsed.headers,
                &Delivery {
                    folder_id,
                    folder_role: role_owned.as_deref(),
                    uid: None,
                    received_ms,
                    seen: is_read,
                    flagged,
                    draft: role_owned.as_deref() == Some(roles::DRAFTS),
                    has_attachments,
                    size,
                    receipt_handled: false,
                },
            )?;
            repo::messages::set_jmap_remote(tx, imported.message_id, &remote_id, None)?;
            let receipt_threads =
                ingest::store_body(tx, imported.message_id, &path_string, &parsed)?;
            repo::threads::recompute(tx, imported.thread_id)?;
            if !crate::turn_away(tx, imported.message_id)? {
                let sorted = if arrival {
                    crate::rules::Sorter::load(tx, account_id)?.arrived(
                        tx,
                        imported.message_id,
                        crate::rules::Arrival {
                            headers: header_fields,
                            text: parsed.text.clone(),
                            attachments_known: true,
                        },
                    )?
                } else {
                    Default::default()
                };
                if !sorted.unwanted {
                    importer.learn_contacts(tx, &parsed.headers, &imported)?;
                }
                importer.announce(tx, &imported, live && !sorted.silent())?;
            }
            let message_id = imported.message_id;
            let (mut thread_ids, fresh) = importer.finish(tx)?;
            for thread_id in receipt_threads {
                if !thread_ids.contains(&thread_id) {
                    thread_ids.push(thread_id);
                }
            }
            Ok(Some((message_id, thread_ids, fresh)))
        })
        .await;
    let (message_id, thread_ids, fresh) = match committed {
        Ok(Some(inserted)) => inserted,
        Ok(None) => {
            let _ = tokio::fs::remove_file(&path).await;
            return Ok(());
        }
        Err(error) => {
            let _ = tokio::fs::remove_file(&path).await;
            return Err(error);
        }
    };
    if let Err(error) = ingest::store_calendar_events(
        ctx,
        account_id,
        vec![(message_id, calendar_events)],
        ingest::Arrival::Received,
    )
    .await
    {
        tracing::warn!(account_id, message_id, %error, "could not record an Exchange message's invitations");
    }
    ctx.bus.emit(CoreEvent::MailUpdated { thread_ids });
    if !fresh.is_empty() {
        ctx.bus.emit(CoreEvent::MailNew {
            account_id,
            thread_ids: fresh,
        });
    }
    Ok(())
}
