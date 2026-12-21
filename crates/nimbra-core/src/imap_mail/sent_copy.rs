//! The server already accepted the message. Recovery only touches IMAP, never SMTP.
use super::*;

const PREFIX: &str = "sent-copy-";

#[derive(Serialize, Deserialize)]
struct LocalCopy {
    message_id: String,
    #[serde(with = "crate::mail::file_bytes")]
    raw: Vec<u8>,
}

/// Only a successful negative search authorizes APPEND. A lost APPEND reply may
/// mean the copy is already there, so retry only the read, never the write.
fn file_sent(
    filed_by_graph: bool,
    mut search: impl FnMut() -> Result<bool>,
    append: impl FnOnce() -> Result<()>,
) -> SentCopy {
    for attempt in 1..=SENT_LOOKS {
        match search() {
            Ok(true) => return SentCopy::Confirmed,
            _ if attempt < SENT_LOOKS => continue,
            _ if filed_by_graph => return SentCopy::ProviderManaged,
            Err(_) => return SentCopy::Unconfirmed,
            Ok(false) => break,
        }
    }
    if append().is_ok() || (0..SENT_LOOKS).any(|_| matches!(search(), Ok(true))) {
        SentCopy::Confirmed
    } else {
        SentCopy::Unconfirmed
    }
}

impl Client {
    pub(super) fn file_sent(&self, graph: bool, id: &str, message: &[u8]) -> SentCopy {
        let copy = file_sent(
            graph,
            || {
                std::thread::sleep(SENT_LOOK_EVERY);
                self.in_sent(id)
            },
            || self.append_sent(id, &crate::mail::without_bcc(message)),
        );
        if copy != SentCopy::Unconfirmed {
            return copy;
        }
        let store = self.store.lock().unwrap().clone();
        if let Some(store) = store
            && keep_copy(&store, id, message).is_ok()
        {
            eprintln!("nimbra: SMTP accepted the message, Sent unconfirmed, copy kept locally");
            return SentCopy::SavedLocally;
        }
        eprintln!("nimbra: SMTP accepted the message, Sent unconfirmed, local copy unavailable");
        SentCopy::Unconfirmed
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
        if result == Some(SentCopy::Confirmed) {
            self.writes.fetch_add(1, Ordering::Relaxed);
            self.index_sent();
        }
        result
    }
}

fn keep_copy(store: &Store, id: &str, message: &[u8]) -> Result<()> {
    let name = format!("{PREFIX}{}", crate::mail::random_hex(16)?);
    store.save(
        &name,
        &LocalCopy {
            message_id: id.into(),
            raw: crate::mail::without_bcc(message),
        },
    )
}

fn recover(
    store: &Store,
    mut search: impl FnMut(&str) -> Result<bool>,
    mut append: impl FnMut(&str, &[u8]) -> Result<()>,
) -> Option<SentCopy> {
    let mut result = None;
    for name in store.names(PREFIX) {
        // A second window or process may be reloading the same account.
        let Some(_claim) = store.claim(&name) else {
            continue;
        };
        let Some(copy) = store.load::<LocalCopy>(&name) else {
            result = Some(SentCopy::Unconfirmed);
            continue;
        };
        let id = &copy.message_id;
        // A missing or mismatched Message-ID cannot rule out an earlier successful APPEND.
        if header_message_id(&copy.raw).as_ref() != Some(id) {
            result = Some(SentCopy::Unconfirmed);
            continue;
        }
        let filed = match search(id) {
            Ok(true) => true,
            Ok(false) => append(id, &copy.raw).is_ok(),
            Err(_) => false,
        };
        if !filed {
            return Some(if result == Some(SentCopy::Unconfirmed) {
                SentCopy::Unconfirmed
            } else {
                SentCopy::SavedLocally
            });
        }
        store.remove(&name);
        result.get_or_insert(SentCopy::Confirmed);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    const ID: &str = "<unique@example.org>";
    const MAIL: &[u8] = b"Message-ID: <unique@example.org>\r\nBcc: private@example.org\r\nSubject: report\r\n\r\nbody\r\n";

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
        keep_copy(&store, ID, MAIL).unwrap();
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
                    assert_eq!(
                        raw,
                        b"Message-ID: <unique@example.org>\r\nSubject: report\r\n\r\nbody\r\n"
                    );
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
    }

    #[test]
    fn an_unreadable_copy_or_wrong_message_id_never_authorizes_an_append() {
        let store = Store::temp();
        keep_copy(&store, "<other@example.org>", MAIL).unwrap();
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
        let store = Store::temp();
        keep_copy(&store, ID, MAIL).unwrap();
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
        let store = Store::temp();
        keep_copy(&store, ID, MAIL).unwrap();
        let mut writes = 0;
        for expected in [Some(SentCopy::Confirmed), None] {
            assert_eq!(
                recover(
                    &store,
                    |_| Ok(false),
                    |_, raw| {
                        assert_eq!(raw, crate::mail::without_bcc(MAIL));
                        writes += 1;
                        Ok(())
                    }
                ),
                expected
            );
        }
        assert_eq!(writes, 1);
    }
}
