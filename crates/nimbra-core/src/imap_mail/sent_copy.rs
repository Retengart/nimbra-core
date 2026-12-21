//! Keep the exact SMTP payload until filing is confirmed. Recovery never uses SMTP.
use super::*;

const PREFIX: &str = "sent-copy-";
/// How long a copy that could not be filed is kept. Recovery is for the days after sending:
/// older copies go, so that sent mail does not pile up on disk.
const KEEP: Duration = Duration::from_secs(14 * 24 * 60 * 60);

/// The claim prevents Reload from racing a submission or its first APPEND.
struct Pending {
    store: Arc<Store>,
    name: String,
    _claim: std::fs::File,
}

fn receipt(name: &str) -> String {
    format!("ok-{name}")
}

fn clear(store: &Store, name: &str) -> Result<()> {
    // Keep the receipt while the payload exists. Without it recovery becomes read-only.
    store.try_remove(name)?;
    store.try_remove(&receipt(name))
}

impl Pending {
    fn prepare(store: Arc<Store>, raw: &[u8]) -> Result<Self> {
        forget_old(&store);
        let name = format!("{PREFIX}{}", crate::mail::random_hex(16)?);
        let claim = store
            .claim(&name)
            .context("could not reserve the Sent copy")?;
        if let Err(error) = store.checkpoint_bytes(&name, raw) {
            store.remove(&name);
            return Err(error);
        }
        Ok(Self {
            store,
            name,
            _claim: claim,
        })
    }

    fn accepted(&self) -> bool {
        self.store.checkpoint(&receipt(&self.name), &true).is_ok()
    }

    fn clear(&self) {
        if clear(&self.store, &self.name).is_err() {
            eprintln!("nimbra: could not remove the local Sent copy");
        }
    }

    fn submission_failed(&self, error: &anyhow::Error) {
        // The server may have accepted DATA before the connection closed.
        if !error.is::<MayHaveArrived>() {
            self.clear();
        }
    }
}

/// Only a successful negative search authorizes APPEND. A lost APPEND reply may
/// mean the copy is already there, so retry only the read, never the write.
fn file_sent(
    filed_by_graph: bool,
    mut search: impl FnMut() -> Result<bool>,
    append: impl FnOnce() -> Result<()>,
) -> SentCopy {
    match look_for_copy(&mut search) {
        Ok(true) => return SentCopy::Confirmed,
        _ if filed_by_graph => return SentCopy::ProviderManaged,
        Err(_) => return SentCopy::Unconfirmed,
        Ok(false) => {}
    }
    if append().is_ok() || matches!(look_for_copy(search), Ok(true)) {
        SentCopy::Confirmed
    } else {
        SentCopy::Unconfirmed
    }
}

/// A slow IMAP request counts against the polling window. Never multiply a timeout by five.
fn look_for_copy(mut search: impl FnMut() -> Result<bool>) -> Result<bool> {
    let deadline = Instant::now() + SENT_LOOK_EVERY * SENT_LOOKS as u32;
    for _ in 1..SENT_LOOKS {
        let reply = search();
        if matches!(reply, Ok(true)) || Instant::now() >= deadline {
            return reply;
        }
    }
    search()
}

impl Client {
    pub(super) fn submit_smtp(
        &self,
        id: &str,
        raw: Vec<u8>,
        recipients: &[String],
    ) -> Result<SentCopy> {
        if self.servers.is_gmail() {
            self.send_over_smtp(&raw, recipients)?;
            crate::mail::delivered();
            return Ok(SentCopy::ProviderManaged);
        }
        let store = self.store.lock().unwrap().clone();
        // Without a copy on disk it is sent all the same, as before: only a later retry of
        // its filing is lost.
        let pending = store.and_then(|store| match Pending::prepare(store, &raw) {
            Ok(pending) => Some(pending),
            Err(_) => {
                eprintln!("nimbra: could not keep a local Sent copy");
                None
            }
        });
        if let Err(error) = self.send_over_smtp(&raw, recipients) {
            if let Some(record) = pending {
                record.submission_failed(&error);
            }
            return Err(error);
        }
        // A failed receipt write must never turn SMTP acceptance into a send error.
        let saved = pending.as_ref().is_some_and(Pending::accepted);
        crate::mail::delivered();
        let result = self.file_sent(false, id, &raw);
        if result == SentCopy::Confirmed {
            if let Some(record) = pending {
                record.clear();
            }
            return Ok(result);
        }
        if saved {
            eprintln!("nimbra: SMTP accepted the message, Sent unconfirmed, copy kept locally");
            Ok(SentCopy::SavedLocally)
        } else {
            eprintln!("nimbra: SMTP accepted the message, Sent recovery unavailable");
            Ok(SentCopy::Unconfirmed)
        }
    }

    pub(super) fn file_sent(&self, graph: bool, id: &str, raw: &[u8]) -> SentCopy {
        file_sent(
            graph,
            || {
                std::thread::sleep(SENT_LOOK_EVERY);
                self.in_sent(id)
            },
            || self.append_sent(id, raw),
        )
    }

    fn append_sent(&self, id: &str, raw: &[u8]) -> Result<()> {
        self.append(Role::Sent, raw, id, &[::imap::types::Flag::Seen])
            .map(|_| ())
    }

    pub(super) fn retry_copies(&self) -> Option<SentCopy> {
        let store = self.store.lock().unwrap().clone()?;
        let mut refresh = true;
        let result = recover(
            &store,
            |id| {
                if refresh {
                    // A stale LIST without Sent may be what prevented filing.
                    *self.folders.lock().unwrap() = None;
                    refresh = false;
                }
                self.in_sent(id)
            },
            |id, raw| self.append_sent(id, raw),
        );
        if result.is_some() && !refresh {
            self.writes.fetch_add(1, Ordering::Relaxed);
            self.index_sent();
        }
        result
    }
}

/// Copies written longer ago than `KEEP` go, filed or not.
fn forget_old(store: &Store) {
    for name in store.names(PREFIX) {
        let old = store
            .written(&name)
            .is_some_and(|at| at.elapsed().is_ok_and(|age| age > KEEP));
        if old
            && let Some(_claim) = store.claim(&name)
            && clear(store, &name).is_err()
        {
            eprintln!("nimbra: could not remove an old local Sent copy");
        }
    }
}

fn recover(
    store: &Store,
    mut search: impl FnMut(&str) -> Result<bool>,
    mut append: impl FnMut(&str, &[u8]) -> Result<()>,
) -> Option<SentCopy> {
    forget_old(store);
    let mut result = None;
    for name in store.names(PREFIX) {
        // A second window or process may be reloading the same account.
        let Some(_claim) = store.claim(&name) else {
            continue;
        };
        let copy = store
            .load_bytes(&name)
            .and_then(|raw| Some((header_message_id(&raw)?, raw)));
        let Some((id, raw)) = copy else {
            result = Some(SentCopy::Unconfirmed);
            continue;
        };
        let accepted = store.load::<bool>(&receipt(&name)) == Some(true);
        let filed = match search(&id) {
            Ok(true) => true,
            Ok(false) if accepted => append(&id, &raw).is_ok(),
            _ => false,
        };
        if filed {
            if clear(store, &name).is_err() {
                eprintln!("nimbra: filed a message but could not remove the local Sent copy");
            }
            result.get_or_insert(SentCopy::Confirmed);
        } else if !accepted {
            result = Some(SentCopy::Unconfirmed);
        } else if result != Some(SentCopy::Unconfirmed) {
            result = Some(SentCopy::SavedLocally);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    const ID: &str = "<unique@example.org>";
    fn prepared(store: &Arc<Store>, id: &str) -> Pending {
        let raw = format!("Message-ID: {id}\r\n\r\nbody");
        Pending::prepare(store.clone(), raw.as_bytes()).unwrap()
    }

    /// A copy the server accepted, as a send whose filing failed leaves it.
    fn kept(store: &Arc<Store>, id: &str) {
        assert!(prepared(store, id).accepted());
    }

    #[test]
    fn raw_mime_survives_storage_and_reload_byte_for_byte() {
        let store = Arc::new(Store::temp());
        let raw = b"Message-ID: <unique@example.org>\r\n\r\n\xff\x00\r\n";
        let pending = Pending::prepare(store.clone(), raw).unwrap();
        assert!(pending.accepted());
        drop(pending);
        assert_eq!(
            recover(
                &store,
                |_| Ok(false),
                |id, bytes| {
                    assert_eq!(id, ID);
                    assert_eq!(bytes, raw);
                    Ok(())
                }
            ),
            Some(SentCopy::Confirmed)
        );
    }

    #[test]
    fn lost_smtp_reply_preserves_a_read_only_copy_but_a_refusal_does_not() {
        let store = Arc::new(Store::temp());
        let pending = prepared(&store, ID);
        pending.submission_failed(&anyhow!(Offline).context(MayHaveArrived));
        drop(pending);
        assert_eq!(store.names(PREFIX).len(), 1);
        assert_eq!(
            recover(&store, |_| Ok(false), |_, _| panic!("unknown acceptance")),
            Some(SentCopy::Unconfirmed)
        );
        assert_eq!(
            recover(&store, |_| Ok(true), |_, _| panic!("already present")),
            Some(SentCopy::Confirmed)
        );
        let refused = prepared(&store, ID);
        refused.submission_failed(&anyhow!("rejected before delivery"));
        assert!(store.names(PREFIX).is_empty());
    }

    #[test]
    fn failed_cleanup_keeps_the_receipt_and_can_be_retried() {
        let store = Arc::new(Store::temp());
        let pending = prepared(&store, ID);
        assert!(pending.accepted());
        let name = pending.name.clone();
        drop(pending);
        let path = store.dir().join(format!("{name}.bin"));
        let backup = path.with_extension("backup");
        std::fs::rename(&path, &backup).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(clear(&store, &name).is_err());
        assert_eq!(store.load::<bool>(&receipt(&name)), Some(true));
        std::fs::remove_dir(&path).unwrap();
        std::fs::rename(&backup, &path).unwrap();
        clear(&store, &name).unwrap();
        clear(&store, &name).unwrap();
        assert!(store.names(PREFIX).is_empty());
        assert!(store.names("ok-sent-copy-").is_empty());
    }

    #[test]
    fn interruption_before_smtp_acceptance_never_creates_a_sent_message() {
        let store = Arc::new(Store::temp());
        let pending = prepared(&store, ID);
        assert_eq!(
            recover(
                &store,
                |_| panic!("still sending"),
                |_, _| panic!("duplicate")
            ),
            None
        );
        drop(pending);
        assert_eq!(
            recover(&store, |_| Ok(false), |_, _| panic!("no receipt")),
            Some(SentCopy::Unconfirmed)
        );
        assert_eq!(
            recover(&store, |_| Ok(true), |_, _| panic!("already filed")),
            Some(SentCopy::Confirmed)
        );
        assert!(store.names(PREFIX).is_empty());
    }

    #[test]
    fn a_failed_copy_does_not_block_recovery_of_other_messages() {
        let (store, release) = Store::temp_held();
        drop(release);
        for id in [ID, "<second@example.org>"] {
            let pending = prepared(&store, id);
            assert!(pending.accepted());
        }
        let reopened = Store::temp_like(&store);
        let mut writes = 0;
        let result = recover(
            &reopened,
            |_| Ok(false),
            |_, _| {
                writes += 1;
                if writes == 1 {
                    bail!("first rejected");
                }
                Ok(())
            },
        );
        assert_eq!(writes, 2);
        assert_eq!(result, Some(SentCopy::SavedLocally));
        assert_eq!(reopened.names(PREFIX).len(), 1);
        assert_eq!(reopened.names("ok-sent-copy-").len(), 1);
        assert_eq!(
            recover(&reopened, |_| Ok(false), |_, _| Ok(())),
            Some(SentCopy::Confirmed)
        );
        assert!(reopened.names(PREFIX).is_empty());
        assert!(reopened.names("ok-sent-copy-").is_empty());
    }

    #[test]
    fn search_errors_are_not_evidence_of_a_copy_or_permission_to_append() {
        let copy = file_sent(false, || bail!("timeout"), || panic!("unknown"));
        assert_eq!(copy, SentCopy::Unconfirmed);
        let mut calls = 0;
        let copy = file_sent(
            false,
            || {
                calls += 1;
                if calls == SENT_LOOKS {
                    bail!("last search failed");
                }
                Ok(false)
            },
            || panic!("stale negative"),
        );
        assert_eq!(copy, SentCopy::Unconfirmed);
    }

    #[test]
    fn a_transient_failure_does_not_hide_a_missing_copy() {
        let mut calls = 0;
        let mut writes = 0;
        let result = file_sent(
            false,
            || {
                calls += 1;
                if calls == 1 {
                    bail!("temporary");
                }
                Ok(false)
            },
            || {
                writes += 1;
                Ok(())
            },
        );
        assert_eq!(calls, SENT_LOOKS);
        assert_eq!(writes, 1);
        assert_eq!(result, SentCopy::Confirmed);
    }

    #[test]
    fn a_delayed_server_copy_and_graph_never_get_an_extra_append() {
        let mut calls = 0;
        let copy = file_sent(
            false,
            || {
                calls += 1;
                Ok(calls == SENT_LOOKS)
            },
            || panic!("duplicate"),
        );
        assert_eq!(copy, SentCopy::Confirmed);
        assert_eq!(
            file_sent(true, || Ok(false), || panic!("Graph files it")),
            SentCopy::ProviderManaged
        );
    }

    #[test]
    fn a_lost_append_reply_is_reconciled_by_reading_only() {
        let mut calls = 0;
        let copy = file_sent(
            false,
            || {
                calls += 1;
                Ok(calls > SENT_LOOKS)
            },
            || bail!("lost reply"),
        );
        assert_eq!(copy, SentCopy::Confirmed);
        assert_eq!(calls, SENT_LOOKS + 1);
        assert_eq!(
            file_sent(false, || Ok(false), || bail!("rejected")),
            SentCopy::Unconfirmed
        );
    }

    #[test]
    fn a_copy_survives_restart_and_is_only_removed_after_confirmation() {
        let (store, release) = Store::temp_held();
        drop(release);
        kept(&store, ID);
        let store = Store::temp_like(&store);
        assert_eq!(
            recover(&store, |_| bail!("offline"), |_, _| panic!("unknown")),
            Some(SentCopy::SavedLocally)
        );
        assert_eq!(
            recover(
                &store,
                |_| Ok(false),
                |id, raw| {
                    assert_eq!(id, ID);
                    assert_eq!(raw, format!("Message-ID: {ID}\r\n\r\nbody").as_bytes());
                    bail!("quota")
                }
            ),
            Some(SentCopy::SavedLocally)
        );
        assert_eq!(
            recover(&store, |id| Ok(id == ID), |_, _| panic!("already filed")),
            Some(SentCopy::Confirmed)
        );
        assert!(store.names(PREFIX).is_empty());
        assert!(store.names("ok-sent-copy-").is_empty());
    }

    #[test]
    fn an_unreadable_copy_or_one_without_a_message_id_never_authorizes_an_append() {
        let store = Arc::new(Store::temp());
        let anonymous = Pending::prepare(store.clone(), b"Subject: none\r\n\r\nbody").unwrap();
        assert!(anonymous.accepted());
        drop(anonymous);
        store.save("sent-copy-broken", &"other format").unwrap();
        assert_eq!(
            recover(
                &store,
                |_| panic!("invalid record"),
                |_, _| panic!("invalid record")
            ),
            Some(SentCopy::Unconfirmed)
        );
        assert_eq!(store.names(PREFIX).len(), 2);
    }

    #[test]
    fn concurrent_reloads_do_not_both_append_the_same_record() {
        let store = Arc::new(Store::temp());
        kept(&store, ID);
        let held = store.claim(&store.names(PREFIX)[0]).unwrap();
        assert_eq!(
            recover(
                &store,
                |_| panic!("already claimed"),
                |_, _| panic!("duplicate")
            ),
            None
        );
        drop(held);
        assert_eq!(
            recover(&store, |_| Ok(true), |_, _| panic!("already filed")),
            Some(SentCopy::Confirmed)
        );
    }

    #[test]
    fn a_retry_after_a_negative_search_files_the_original_once() {
        let store = Arc::new(Store::temp());
        kept(&store, ID);
        let mut writes = 0;
        for expected in [Some(SentCopy::Confirmed), None] {
            assert_eq!(
                recover(
                    &store,
                    |_| Ok(false),
                    |_, raw| {
                        assert_eq!(raw, format!("Message-ID: {ID}\r\n\r\nbody").as_bytes());
                        writes += 1;
                        Ok(())
                    }
                ),
                expected
            );
        }
        assert_eq!(writes, 1);
    }

    #[test]
    fn old_copies_go_whether_filed_or_not() {
        let store = Arc::new(Store::temp());
        kept(&store, ID);
        let lost = prepared(&store, "<lost@example.org>");
        lost.submission_failed(&anyhow!(Offline).context(MayHaveArrived));
        drop(lost);
        let weeks_ago = std::time::SystemTime::now() - KEEP - Duration::from_secs(60);
        for name in store.names(PREFIX) {
            store.set_written(&name, weeks_ago);
        }
        // Each send clears out what is too old before it keeps its own copy.
        let next = prepared(&store, "<next@example.org>");
        assert_eq!(store.names(PREFIX), std::slice::from_ref(&next.name));
        assert!(store.names("ok-sent-copy-").is_empty());
        next.clear();
        kept(&store, ID);
        store.set_written(&store.names(PREFIX)[0], weeks_ago);
        assert_eq!(
            recover(&store, |_| panic!("too old"), |_, _| panic!("too old")),
            None
        );
        assert!(store.names(PREFIX).is_empty());
        assert!(store.names("ok-sent-copy-").is_empty());
    }

    #[test]
    fn a_message_the_server_never_took_leaves_no_copy() {
        let servers = Servers {
            username: "me".into(),
            imap: crate::servers::Server::new("localhost", 1, Security::Tls),
            smtp: crate::servers::Server::new("localhost", 1, Security::Tls),
        };
        let client = Client::new(
            String::new(),
            "me@example.org".into(),
            servers,
            Credential::Password("secret".into()),
        );
        let store = Arc::new(Store::temp());
        *client.store.lock().unwrap() = Some(store.clone());
        let raw = format!("Message-ID: {ID}\r\n\r\nbody").into_bytes();
        let error = client
            .submit_smtp(ID, raw, &["ana@example.com".into()])
            .unwrap_err();
        assert!(!error.is::<MayHaveArrived>(), "{error:#}");
        assert!(store.names(PREFIX).is_empty());
        assert!(store.names("ok-sent-copy-").is_empty());
    }
}
