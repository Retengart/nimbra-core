//! Send later. Each account's store has its list, which is the truth: whoever sends from
//! it takes the message out there and then, whichever account is shown by that time.

use serde::{Deserialize, Serialize};

use crate::mail;
use crate::store::Store;

const LIST: &str = "scheduled";

/// A message to send later: its saved draft and when.
#[derive(Clone, Serialize, Deserialize)]
pub struct Scheduled {
    pub draft_id: String,
    pub at_ms: i64,
    pub subject: String,
    /// The account the draft is in, when not the one whose store keeps this list.
    #[serde(default)]
    pub account: Option<String>,
}

#[derive(Debug, PartialEq)]
pub enum Outcome {
    Sent,
    /// Its draft is gone: sent already, or deleted.
    Gone,
}

/// What became of a scheduled send (`send_with_report`).
#[derive(Debug, PartialEq)]
pub enum SendReport {
    /// Sent, and what became of its copy in Sent.
    Sent(mail::SentCopy),
    /// A previous submission may have reached the server. Never submit the draft again automatically.
    Unknown,
    /// Not sent, as what is needed to send it only once could not be saved: tried again.
    NotSaved,
    /// Its draft is gone: sent already, or deleted.
    Gone,
}

pub fn list(store: &Store) -> Vec<Scheduled> {
    store.load(LIST).unwrap_or_default()
}

pub fn add(store: &Store, item: Scheduled) -> anyhow::Result<()> {
    store.update(LIST, |list: &mut Vec<Scheduled>| {
        list.retain(|kept| kept.draft_id != item.draft_id);
        list.push(item);
    })?;
    Ok(())
}

/// The same, handed to the store's writer: on disk before quitting ends. The answer says
/// whether it was written.
pub fn add_soon(
    store: &std::sync::Arc<Store>,
    item: Scheduled,
) -> futures::channel::oneshot::Receiver<anyhow::Result<()>> {
    store.update_soon(LIST, move |list: &mut Vec<Scheduled>| {
        list.retain(|kept| kept.draft_id != item.draft_id);
        list.push(item);
    })
}

/// Takes one off the list without sending it (its draft stays). Blocking.
pub fn remove(store: &Store, draft_id: &str) -> anyhow::Result<()> {
    // Commit list removal before releasing the on-disk submission marker.
    store.update_record(
        LIST,
        |list: &mut Vec<Scheduled>| {
            list.retain(|kept| kept.draft_id != draft_id);
        },
        true,
    )?;
    Ok(())
}

/// Sends one, unless someone else is on it or has sent it. `None`: nothing came of it.
/// Blocking.
/// As before `send_with_report`: a send whose answer never came is tried again on a later
/// check, as `None`.
pub fn send(store: &Store, client: &mail::Client, draft_id: &str) -> Option<Outcome> {
    send_once(store, draft_id, false, || {
        client.send_saved_with_copy(draft_id)
    })
    .and_then(SendReport::completed)
}

impl SendReport {
    /// Legacy callers, including the Swift bridge, treat every Some as sent or gone.
    fn completed(self) -> Option<Outcome> {
        match self {
            Self::Sent(_) => Some(Outcome::Sent),
            Self::Gone => Some(Outcome::Gone),
            Self::Unknown | Self::NotSaved => None,
        }
    }
}

/// Like `send`, with separate outcomes for filing and an interrupted submission. A send
/// whose answer never came (or that a crash cut short) is never tried again: it leaves the
/// schedule as `Unknown`, its draft kept, for the app to tell the user to check Sent.
pub fn send_with_report(
    store: &Store,
    client: &mail::Client,
    draft_id: &str,
) -> Option<SendReport> {
    send_once(store, draft_id, true, || {
        client.send_saved_with_copy(draft_id)
    })
}

/// `once`: never submit a second time after an unclear answer (`send_with_report`).
/// Without it, such a send is tried again on a later check, as `send` always did.
fn send_once(
    store: &Store,
    draft_id: &str,
    once: bool,
    submit: impl FnOnce() -> anyhow::Result<mail::SentCopy>,
) -> Option<SendReport> {
    let name = claim_name(draft_id);
    let _claim = store.claim(&name)?;
    let Some(item) = list(store)
        .into_iter()
        .find(|item| item.draft_id == draft_id)
    else {
        // Done with already: what is left of it goes.
        store.remove(&name);
        return None;
    };
    // A crash between submission and list removal must not schedule a second submission.
    let outcome = match store.has_record(&name) {
        Ok(true) if once => SendReport::Unknown,
        Err(_) if once => return Some(SendReport::NotSaved),
        _ => {
            if once && store.checkpoint(&name, &item.at_ms).is_err() {
                store.remove(&name);
                return Some(SendReport::NotSaved);
            }
            match submit() {
                Ok(copy) => SendReport::Sent(copy),
                Err(error) if once && error.is::<mail::MayHaveArrived>() => SendReport::Unknown,
                Err(error) if mail::is_gone(&error) => SendReport::Gone,
                Err(_) => {
                    store.remove(&name);
                    return None;
                }
            }
        }
    };
    if remove(store, draft_id).is_ok() {
        store.remove(&name);
    } else {
        eprintln!("nimbra: could not save the send-later list");
    }
    Some(outcome)
}

/// The times Send later offers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Later {
    /// An hour from now, on the minute.
    InAnHour,
    /// 18:00 today, before 17:00.
    ThisEvening,
    /// 8:00 tomorrow.
    TomorrowMorning,
    /// 8:00 next Monday, unless that is tomorrow.
    MondayMorning,
}

/// The times Send later offers from `now`, in order.
pub fn later_times(
    now: chrono::DateTime<chrono::Local>,
) -> Vec<(Later, chrono::DateTime<chrono::Local>)> {
    use chrono::{Datelike, Duration as Days, Local, TimeZone, Timelike, Weekday};
    let at = |date: chrono::NaiveDate, hour: u32| {
        Local
            .from_local_datetime(&date.and_hms_opt(hour, 0, 0).unwrap_or_default())
            .single()
    };
    let mut choices = Vec::new();
    choices.push((
        Later::InAnHour,
        (now + Days::hours(1)).with_second(0).unwrap_or(now),
    ));
    if now.hour() < 17
        && let Some(when) = at(now.date_naive(), 18)
    {
        choices.push((Later::ThisEvening, when));
    }
    let tomorrow = now.date_naive() + Days::days(1);
    if let Some(when) = at(tomorrow, 8) {
        choices.push((Later::TomorrowMorning, when));
    }
    let mut monday = now.date_naive() + Days::days(1);
    while monday.weekday() != Weekday::Mon {
        monday += Days::days(1);
    }
    if monday != tomorrow
        && let Some(when) = at(monday, 8)
    {
        choices.push((Later::MondayMorning, when));
    }
    choices
}

/// When the next one is due, if any: when to look again.
pub fn next_due(store: &Store) -> Option<i64> {
    list(store).iter().map(|item| item.at_ms).min()
}

fn claim_name(draft_id: &str) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(draft_id.as_bytes());
    let id: String = hash[..16].iter().map(|b| format!("{b:02x}")).collect();
    format!("due-{id}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn queued() -> Store {
        let store = Store::temp();
        add(
            &store,
            Scheduled {
                draft_id: "draft".into(),
                at_ms: 10,
                subject: String::new(),
                account: None,
            },
        )
        .unwrap();
        store
    }

    #[test]
    fn only_sent_or_gone_drafts_are_reported_as_completed_to_legacy_callers() {
        assert_eq!(SendReport::NotSaved.completed(), None);
        assert_eq!(SendReport::Unknown.completed(), None);
        assert_eq!(SendReport::Gone.completed(), Some(Outcome::Gone));
        assert_eq!(
            SendReport::Sent(mail::SentCopy::SavedLocally).completed(),
            Some(Outcome::Sent)
        );
    }

    #[test]
    fn an_unclear_answer_is_tried_again_by_send_as_before() {
        let store = queued();
        let unclear = || Err(anyhow::anyhow!(mail::Offline).context(mail::MayHaveArrived));
        assert_eq!(send_once(&store, "draft", false, unclear), None);
        assert_eq!(list(&store).len(), 1);
        // Nor does what `send_with_report` noted of an earlier try stop `send`.
        let fake = crate::testing::Fake::new("me@example.org");
        let draft = {
            use crate::mail::Provider;
            fake.save_draft(None, &mail::Outgoing::default())
                .unwrap()
                .id
        };
        let store = {
            let store = Store::temp();
            add(
                &store,
                Scheduled {
                    draft_id: draft.clone(),
                    at_ms: 10,
                    subject: String::new(),
                    account: None,
                },
            )
            .unwrap();
            store.checkpoint(&claim_name(&draft), &10).unwrap();
            store
        };
        assert_eq!(send(&store, &*fake, &draft), Some(Outcome::Sent));
        assert_eq!(fake.sent.lock().unwrap().len(), 1);
        assert!(list(&store).is_empty());
        assert!(!store.has_record(&claim_name(&draft)).unwrap());
    }

    #[test]
    fn lost_smtp_reply_is_never_retried_even_if_the_connection_went_offline() {
        let store = queued();
        let outcome = send_once(&store, "draft", true, || {
            Err(anyhow::anyhow!(mail::Offline).context(mail::MayHaveArrived))
        });
        assert_eq!(outcome, Some(SendReport::Unknown));
        assert_eq!(
            send_once(&store, "draft", true, || panic!("duplicate")),
            None
        );
    }

    #[test]
    fn a_background_account_reports_the_copy_instead_of_silently_discarding_it() {
        use crate::mail::Provider;
        use std::sync::atomic::Ordering;
        let fake = crate::testing::Fake::new("me@example.org");
        fake.sent_copy_missing.store(true, Ordering::SeqCst);
        let draft = fake.save_draft(None, &mail::Outgoing::default()).unwrap();
        let store = Store::temp();
        add(
            &store,
            Scheduled {
                draft_id: draft.id,
                at_ms: 10,
                subject: String::new(),
                account: None,
            },
        )
        .unwrap();
        let client: std::sync::Arc<mail::Client> = fake.clone();
        let connected = std::collections::HashMap::from([("away".to_string(), client)]);
        let mut outcomes = Vec::new();
        for _ in 0..2 {
            crate::snooze::carry_out_due_with_report(
                "away",
                &store,
                &connected,
                || (),
                |outcome| outcomes.push(outcome),
            );
        }
        assert_eq!(outcomes, [SendReport::Sent(mail::SentCopy::SavedLocally)]);
        assert_eq!(fake.sent.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_draft_no_longer_scheduled_leaves_nothing_behind() {
        let store = Store::temp();
        let name = claim_name("draft");
        store.checkpoint(&name, &10).unwrap();
        assert_eq!(
            send_once(&store, "draft", true, || panic!("not scheduled")),
            None
        );
        assert!(!store.has_record(&name).unwrap());
    }

    #[test]
    fn interrupted_submission_is_taken_off_the_schedule() {
        let store = queued();
        store.checkpoint(&claim_name("draft"), &10).unwrap();
        assert_eq!(
            send_once(&store, "draft", true, || panic!("duplicate")),
            Some(SendReport::Unknown)
        );
        assert!(list(&store).is_empty());
    }

    #[test]
    fn offline_before_submission_waits_and_preserves_the_filing_result() {
        let store = queued();
        assert_eq!(
            send_once(&store, "draft", true, || Err(mail::Offline.into())),
            None
        );
        let copy = mail::SentCopy::SavedLocally;
        assert_eq!(
            send_once(&store, "draft", true, || Ok(copy)),
            Some(SendReport::Sent(copy))
        );
        assert_eq!(
            send_once(&store, "draft", true, || panic!("duplicate")),
            None
        );
    }
}
