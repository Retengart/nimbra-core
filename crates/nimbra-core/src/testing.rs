//! A mail server in memory, for tests here and in the apps (`test-support`): threads with
//! labels, a scripted change feed, and a record of what was asked of it. Nothing leaves the
//! process.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use anyhow::{Result, anyhow};

use crate::mail::{
    Busy, Change, Changes, Draft, DraftGone, HistoryExpired, Label, Message, Offline, Outgoing,
    Person, Provider, RateLimited, SavedDraft, SearchCount, Summary, View,
};
use crate::store::Store;

mod keychain;
pub use keychain::keychain_in_memory;

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The change feed point that is too old (`HistoryExpired`).
pub const EXPIRED: &str = "expired";

/// A provider in memory.
pub struct Fake {
    pub email: String,
    /// Every thread, as rows.
    pub threads: Mutex<Vec<Summary>>,
    /// Every message added with `add_message`, as its own row (`mail::message_row_id`):
    /// their threads' rows are made from them. None: the fake lists only threads.
    pub messages: Mutex<Vec<Summary>>,
    /// What the change feed says next, whatever point it is read from (but `EXPIRED`).
    pub changes: Mutex<Changes>,
    /// The feed's point now.
    pub latest: Mutex<String>,
    /// Labels.
    pub labels: Mutex<Vec<Label>>,
    /// Every change asked for, in order.
    pub asked: Mutex<Vec<(String, String)>>,
    /// Messages sent.
    pub sent: Mutex<Vec<Outgoing>>,
    /// Drafts by id.
    pub drafts: Mutex<HashMap<String, Outgoing>>,
    /// The thread each draft is in now, by draft id. As on Gmail, a save puts a draft that
    /// is not a reply in a new thread.
    pub draft_threads: Mutex<HashMap<String, String>>,
    /// Everything fails as offline.
    pub offline: AtomicBool,
    /// Everything fails as the server saying to slow down (`RateLimited`).
    pub rate_limited: AtomicBool,
    /// Bytes "downloaded" (`Provider::downloaded`): a thousand for each thread read.
    pub downloaded: AtomicU64,
    /// Changes to these threads fail as offline while the server answers the rest (a
    /// server that drops the connection on one request).
    pub unreachable_threads: Mutex<Vec<String>>,
    /// Changes to these threads are refused (the server says no) while it answers the rest.
    pub refused_threads: Mutex<Vec<String>>,
    /// These threads come with no messages, as an IMAP server answers a thread it no
    /// longer has.
    pub empty_threads: Mutex<Vec<String>>,
    /// Sending fails as offline while the server answers the rest (its SMTP server, say).
    pub sending_unreachable: AtomicBool,
    /// The server accepts submissions but filing in Sent cannot be confirmed.
    pub sent_copy_missing: AtomicBool,
    /// Changes and sending fail as `Busy` (the server had no room for them) while the
    /// server answers the rest.
    pub busy: AtomicBool,
    /// `wait_for_change` says there was one.
    pub changed: AtomicBool,
    /// How many times `counts` was asked.
    pub counts_asked: AtomicU64,
    /// It keeps tags (`Provider::keeps_tags`), as an IMAP server with keywords does. Off
    /// unless a test turns it on.
    pub keeps_tags: AtomicBool,
    /// The names `create_tag` was asked for, in order (refused ones too).
    pub tags_asked: Mutex<Vec<String>>,
    /// How many times `message_rows` was asked.
    pub message_rows_asked: AtomicU64,
    /// `message_rows` fails (the server had no room for it) while the rest is answered.
    pub message_rows_fail: AtomicBool,
    /// Each message listed costs a request of its own, as on Gmail
    /// (`lists_messages_cheaply` false).
    pub messages_cost: AtomicBool,
    /// The rows the background fill lists in a step (`Provider::fill_page`).
    pub fill_page: AtomicUsize,
    clock: crate::listing::CountClock,
    serial: AtomicU64,
}

impl Fake {
    fn filing_result(&self) -> crate::mail::SentCopy {
        if self.sent_copy_missing.load(Ordering::SeqCst) {
            crate::mail::SentCopy::SavedLocally
        } else {
            crate::mail::SentCopy::ProviderManaged
        }
    }

    pub fn new(email: &str) -> Arc<Self> {
        Arc::new(Fake {
            email: email.to_string(),
            threads: Mutex::new(Vec::new()),
            messages: Mutex::new(Vec::new()),
            changes: Mutex::new(Changes::default()),
            latest: Mutex::new("1".into()),
            labels: Mutex::new(Vec::new()),
            asked: Mutex::new(Vec::new()),
            sent: Mutex::new(Vec::new()),
            drafts: Mutex::new(HashMap::new()),
            draft_threads: Mutex::new(HashMap::new()),
            offline: AtomicBool::new(false),
            rate_limited: AtomicBool::new(false),
            downloaded: AtomicU64::new(0),
            unreachable_threads: Mutex::new(Vec::new()),
            refused_threads: Mutex::new(Vec::new()),
            empty_threads: Mutex::new(Vec::new()),
            sending_unreachable: AtomicBool::new(false),
            sent_copy_missing: AtomicBool::new(false),
            busy: AtomicBool::new(false),
            changed: AtomicBool::new(false),
            counts_asked: AtomicU64::new(0),
            keeps_tags: AtomicBool::new(false),
            tags_asked: Mutex::new(Vec::new()),
            message_rows_asked: AtomicU64::new(0),
            message_rows_fail: AtomicBool::new(false),
            messages_cost: AtomicBool::new(false),
            fill_page: AtomicUsize::new(50),
            clock: crate::listing::CountClock::default(),
            serial: AtomicU64::new(0),
        })
    }

    /// A thread row with these labels, from `sender`, at `at`.
    pub fn thread(id: &str, labels: &[&str], at: i64) -> Summary {
        Summary {
            id: id.into(),
            sender: format!("Sender {id}"),
            sender_address: format!("{id}@example.com"),
            brand_domain: None,
            authenticity: Default::default(),
            subject: format!("Subject {id}"),
            snippet: format!("Snippet {id}"),
            timestamp_ms: at,
            message_count: 1,
            unread: labels.contains(&"UNREAD"),
            starred: labels.contains(&"STARRED"),
            labels: labels.iter().map(|l| l.to_string()).collect(),
            message_labels: vec![labels.iter().map(|l| l.to_string()).collect()],
            senders: vec![format!("{id}@example.com")],
            message_ids: Vec::new(),
            has_attachments: None,
            has_invite: None,
            people: Vec::new(),
        }
    }

    /// Adds message `message` to thread `thread` (made when new), with these labels, at
    /// `at`: listed on its own by `messages_page`, and in its thread's row, which is made
    /// again from its messages (`regroup`). From then on the fake lists messages too.
    pub fn add_message(&self, thread: &str, message: &str, labels: &[&str], at: i64) {
        let id = crate::mail::message_row_id(thread, message);
        let mut row = Fake::thread(&id, labels, at);
        row.sender = format!("Sender {message}");
        row.sender_address = format!("{message}@example.com");
        row.subject = format!("Subject {thread}");
        row.snippet = format!("Snippet {message}");
        row.senders = vec![row.sender_address.clone()];
        {
            let mut messages = locked(&self.messages);
            messages.retain(|m| m.id != id);
            messages.push(row);
        }
        self.regroup(thread);
    }

    /// A thread's messages, oldest first.
    pub fn messages_of(&self, thread: &str) -> Vec<Summary> {
        let mut found: Vec<Summary> = locked(&self.messages)
            .iter()
            .filter(|m| crate::mail::message_row(&m.id).is_some_and(|(t, _)| t == thread))
            .cloned()
            .collect();
        found.sort_by_key(|m| m.timestamp_ms);
        found
    }

    /// Makes a thread's row again from its messages (`add_message`); takes it out when it
    /// has none left. A thread with no messages added is left as it is.
    fn regroup(&self, thread: &str) {
        let messages = self.messages_of(thread);
        let mut threads = locked(&self.threads);
        threads.retain(|t| t.id != thread);
        let Some(latest) = messages.last() else {
            return;
        };
        let mut row = Fake::thread(thread, &[], latest.timestamp_ms);
        row.sender = latest.sender.clone();
        row.sender_address = latest.sender_address.clone();
        row.snippet = latest.snippet.clone();
        row.message_count = messages.len();
        row.message_labels = messages.iter().map(|m| m.labels.clone()).collect();
        row.labels = Vec::new();
        for label in row.message_labels.iter().flatten() {
            if !row.labels.contains(label) {
                row.labels.push(label.clone());
            }
        }
        row.unread = row.labels.iter().any(|l| l == "UNREAD");
        row.starred = row.labels.iter().any(|l| l == "STARRED");
        row.senders = messages.iter().flat_map(|m| m.senders.clone()).collect();
        threads.push(row);
    }

    pub fn add(&self, summary: Summary) {
        let mut threads = locked(&self.threads);
        threads.retain(|t| t.id != summary.id);
        threads.push(summary);
    }

    pub fn labels_of(&self, id: &str) -> Vec<String> {
        locked(&self.threads)
            .iter()
            .find(|t| t.id == id)
            .map(|t| t.labels.clone())
            .unwrap_or_default()
    }

    /// The changes asked for, as `(thread, what)`.
    pub fn asked(&self) -> Vec<(String, String)> {
        locked(&self.asked).clone()
    }

    fn online(&self) -> Result<()> {
        if self.offline.load(Ordering::SeqCst) {
            return Err(Offline.into());
        }
        if self.rate_limited.load(Ordering::SeqCst) {
            return Err(RateLimited.into());
        }
        Ok(())
    }

    fn edit(&self, id: &str, add: &[&str], remove: &[&str]) -> Result<()> {
        // A message row is that message alone; a thread made of messages, each of them.
        let thread = crate::mail::thread_of_row(id);
        let messages: Vec<String> = match crate::mail::message_row(id) {
            Some(_) => vec![id.to_string()],
            None => self.messages_of(id).into_iter().map(|m| m.id).collect(),
        };
        if !messages.is_empty() || crate::mail::message_row(id).is_some() {
            {
                let mut all = locked(&self.messages);
                let mut found = false;
                for message in all.iter_mut().filter(|m| messages.contains(&m.id)) {
                    found = true;
                    relabelled(message, add, remove);
                }
                if !found {
                    return Err(anyhow!("Gmail error 404: no such message"));
                }
            }
            self.regroup(thread);
            return Ok(());
        }
        let mut threads = locked(&self.threads);
        let thread = threads
            .iter_mut()
            .find(|t| t.id == id)
            .ok_or_else(|| anyhow!("Gmail error 404: no such thread"))?;
        relabelled(thread, add, remove);
        Ok(())
    }

    /// `threads_page`'s choice and paging, of these rows.
    fn listed(
        rows: &[Summary],
        view: View,
        label_id: Option<&str>,
        limit: usize,
        page: Option<&str>,
    ) -> (Vec<Summary>, Option<String>) {
        let mut rows: Vec<Summary> = rows
            .iter()
            .filter(|t| match view {
                View::Search => label_id.is_some_and(|q| t.subject.contains(q)),
                View::Snoozed | View::Reminders | View::Scheduled => false,
                view => view.takes(t, label_id),
            })
            .cloned()
            .collect();
        rows.sort_by_key(|t| std::cmp::Reverse(t.timestamp_ms));
        let from: usize = page.map_or(0, |p| p.parse().unwrap_or(0));
        let next = (from + limit < rows.len()).then(|| (from + limit).to_string());
        (rows.into_iter().skip(from).take(limit).collect(), next)
    }

    /// A message of a row, as `thread` and `message` give it.
    fn message_of(&self, id: &str, summary: &Summary) -> Message {
        let from = Person {
            name: summary.sender.clone(),
            address: summary.sender_address.clone(),
        };
        Message {
            key: crate::mail::message_row(id).map_or_else(|| format!("{id}-1"), |(_, m)| m.into()),
            from: from.clone(),
            to: vec![Person {
                name: String::new(),
                address: self.email.clone(),
            }],
            cc: Vec::new(),
            bcc: Vec::new(),
            reply_to: None,
            attachments: Vec::new(),
            unsubscribe: None,
            address: from.address.clone(),
            message_id: format!("<{id}@example.com>"),
            references: Vec::new(),
            others: Vec::new(),
            sender: summary.sender.clone(),
            snippet: summary.snippet.clone(),
            timestamp_ms: summary.timestamp_ms,
            blocks: crate::rich::from_text(vec![format!("Body of {id}")]),
            html: None,
            authenticity: Default::default(),
            own_copy: summary.labels.iter().any(|l| l == "SENT" || l == "DRAFT"),
            unread: false,
            bin: crate::mail::Bin::of_labels(&summary.labels),
            delivered_to: Vec::new(),
            security: Default::default(),
        }
    }
}

/// A row with labels added and taken off, its flags and each message's labels with them.
fn relabelled(row: &mut Summary, add: &[&str], remove: &[&str]) {
    row.labels.retain(|l| !remove.contains(&l.as_str()));
    for label in add {
        if !row.labels.iter().any(|l| l == label) {
            row.labels.push(label.to_string());
        }
    }
    row.message_labels = vec![row.labels.clone()];
    row.unread = row.labels.iter().any(|l| l == "UNREAD");
    row.starred = row.labels.iter().any(|l| l == "STARRED");
}

impl Provider for Fake {
    fn profile(&self) -> Result<(String, String)> {
        self.online()?;
        Ok((self.email.clone(), locked(&self.latest).clone()))
    }
    fn writes(&self) -> u64 {
        locked(&self.asked).len() as u64
    }
    fn downloaded(&self) -> u64 {
        self.downloaded.load(Ordering::SeqCst)
    }
    fn forget_rows(&self) {}
    fn keep_rows_in(&self, _: &Arc<Store>) {}
    fn history(&self, start: &str) -> Result<Changes> {
        self.online()?;
        if start == EXPIRED {
            return Err(HistoryExpired.into());
        }
        let changes = std::mem::take(&mut *locked(&self.changes));
        let latest = if changes.latest.is_empty() {
            locked(&self.latest).clone()
        } else {
            changes.latest.clone()
        };
        *locked(&self.latest) = latest.clone();
        Ok(Changes { latest, ..changes })
    }
    fn wait_for_change(&self, _: std::time::Duration) -> bool {
        self.changed.swap(false, Ordering::SeqCst)
    }
    /// What each thread's row says of its files, as Gmail's own list would answer.
    fn attachment_flags(
        &self,
        _view: View,
        _label_id: Option<&str>,
        ids: &[String],
        _newest_ms: i64,
    ) -> Result<Vec<crate::mail::Attached>> {
        self.online()?;
        let threads = locked(&self.threads);
        Ok(ids
            .iter()
            .map(|id| {
                let thread = threads.iter().find(|t| &t.id == id);
                crate::mail::Attached {
                    files: thread.and_then(|t| t.has_attachments),
                    invite: thread.and_then(|t| t.has_invite),
                }
            })
            .collect())
    }
    /// The threads whose subject has `query` in it, as `threads_page` finds them; none
    /// for a blank query, as Gmail and IMAP count it.
    fn search_count(&self, query: &str) -> Result<Option<SearchCount>> {
        self.online()?;
        if query.trim().is_empty() {
            return Ok(Some(SearchCount::NONE));
        }
        let results = locked(&self.threads)
            .iter()
            .filter(|t| t.subject.contains(query))
            .count();
        Ok(Some(SearchCount {
            results,
            exact: true,
        }))
    }
    fn threads_page(
        &self,
        view: View,
        label_id: Option<&str>,
        limit: usize,
        page: Option<&str>,
    ) -> Result<(Vec<Summary>, Option<String>)> {
        self.online()?;
        let threads = locked(&self.threads).clone();
        Ok(Fake::listed(&threads, view, label_id, limit, page))
    }
    /// Once a message was added (`add_message`).
    fn lists_messages(&self) -> bool {
        !locked(&self.messages).is_empty()
    }
    fn lists_messages_cheaply(&self) -> bool {
        !self.messages_cost.load(Ordering::SeqCst)
    }
    fn fill_page(&self) -> usize {
        self.fill_page.load(Ordering::SeqCst)
    }
    fn messages_page(
        &self,
        view: View,
        label_id: Option<&str>,
        limit: usize,
        page: Option<&str>,
    ) -> Result<(Vec<Summary>, Option<String>)> {
        self.online()?;
        let messages = locked(&self.messages).clone();
        Ok(Fake::listed(&messages, view, label_id, limit, page))
    }
    fn message_rows(
        &self,
        threads: &[String],
        _recipient: bool,
    ) -> Result<Vec<Option<Vec<Summary>>>> {
        self.online()?;
        self.message_rows_asked.fetch_add(1, Ordering::SeqCst);
        if self.message_rows_fail.load(Ordering::SeqCst) {
            return Err(Busy.into());
        }
        let known = locked(&self.threads).clone();
        Ok(threads
            .iter()
            .map(|id| {
                known
                    .iter()
                    .any(|t| &t.id == id)
                    .then(|| self.messages_of(id))
            })
            .collect())
    }
    fn message(&self, id: &str) -> Result<Message> {
        self.online()?;
        let summary = locked(&self.messages)
            .iter()
            .find(|m| m.id == id)
            .cloned()
            .ok_or_else(|| anyhow!(crate::mail::Answered::gone("no such message")))?;
        Ok(self.message_of(id, &summary))
    }
    fn page_after(
        &self,
        view: View,
        label_id: Option<&str>,
        count: usize,
    ) -> Result<Option<String>> {
        let (all, _) = self.threads_page(view, label_id, usize::MAX / 2, None)?;
        Ok((count < all.len()).then(|| count.to_string()))
    }
    fn summary(&self, id: &str, _: bool) -> Result<Summary> {
        self.online()?;
        locked(&self.threads)
            .iter()
            .find(|t| t.id == id)
            .cloned()
            .ok_or_else(|| {
                crate::mail::Answered {
                    code: 404,
                    text: "no such thread".into(),
                    from: Some("Gmail"),
                }
                .into()
            })
    }
    /// The thread one of whose messages has this Message-ID (`Summary::message_ids`), as
    /// a server finds it.
    fn find_message(&self, message_id: &str) -> Result<Option<String>> {
        let Some(id) = crate::mail::normal_message_id(message_id) else {
            return Ok(None);
        };
        Ok(self
            .threads
            .lock()
            .unwrap()
            .iter()
            .find(|thread| thread.message_ids.contains(&id))
            .map(|thread| thread.id.clone()))
    }
    fn thread(&self, id: &str) -> Result<Vec<Message>> {
        let summary = self.summary(id, false)?;
        self.downloaded.fetch_add(1_000, Ordering::SeqCst);
        if locked(&self.empty_threads).iter().any(|t| t == id) {
            return Ok(Vec::new());
        }
        let messages = self.messages_of(id);
        if messages.is_empty() {
            return Ok(vec![self.message_of(id, &summary)]);
        }
        Ok(messages.iter().map(|m| self.message_of(&m.id, m)).collect())
    }
    fn download(&self, _: &str, _: &str) -> Result<Vec<u8>> {
        self.online()?;
        Ok(b"file".to_vec())
    }
    fn change(&self, id: &str, change: Change) -> Result<()> {
        self.online()?;
        if self.busy.load(Ordering::SeqCst) {
            return Err(Busy.into());
        }
        if locked(&self.unreachable_threads).iter().any(|t| t == id) {
            return Err(anyhow!(Offline).context("the server closed the connection"));
        }
        if locked(&self.refused_threads).iter().any(|t| t == id) {
            return Err(anyhow!("the server refused the change"));
        }
        locked(&self.asked).push((id.to_string(), format!("{change:?}")));
        let (add, remove): (&[&str], &[&str]) = match change {
            Change::Archive => (&[], &["INBOX"]),
            Change::Unarchive => (&["INBOX"], &[]),
            Change::Trash => (&["TRASH"], &["INBOX"]),
            Change::Untrash => (&[], &["TRASH"]),
            Change::Star => (&["STARRED"], &[]),
            Change::Unstar => (&[], &["STARRED"]),
            Change::MarkRead => (&[], &["UNREAD"]),
            Change::MarkUnread => (&["UNREAD"], &[]),
            Change::Spam => (&["SPAM"], &["INBOX"]),
            Change::NotSpam => (&["INBOX"], &["SPAM"]),
        };
        self.edit(id, add, remove)
    }
    /// The draft in the thread a save last put it in; [`DraftGone`] when none is.
    fn draft_for_thread(&self, thread_id: &str) -> Result<Draft> {
        self.online()?;
        let id = locked(&self.draft_threads)
            .iter()
            .find(|(_, thread)| *thread == thread_id)
            .map(|(id, _)| id.clone())
            .ok_or(DraftGone)?;
        self.draft(&id)
    }
    fn draft(&self, id: &str) -> Result<Draft> {
        self.online()?;
        let out = locked(&self.drafts).get(id).cloned().ok_or(DraftGone)?;
        let thread_id = locked(&self.draft_threads)
            .get(id)
            .cloned()
            .unwrap_or_default();
        Ok(Draft {
            id: id.to_string(),
            thread_id,
            from: out.from,
            to: out.to,
            cc: out.cc,
            bcc: out.bcc,
            attachments: out.kept,
            subject: out.subject,
            body: out.body,
            quoted: None,
            html: out.html,
            reply: out.reply,
            protection: out.protection,
        })
    }
    /// Over a draft that is gone (sent or discarded) it fails with `DraftGone`, as Gmail's
    /// does. Each save is a new message; one that is not a reply is in a new thread too.
    fn save_draft(&self, id: Option<&str>, outgoing: &Outgoing) -> Result<SavedDraft> {
        self.online()?;
        if let Some(id) = id
            && !locked(&self.drafts).contains_key(id)
        {
            return Err(crate::mail::DraftGone.into());
        }
        let serial = self.serial.fetch_add(1, Ordering::SeqCst);
        let id = id
            .map(String::from)
            .unwrap_or_else(|| format!("draft-{serial}"));
        let thread_id = match &outgoing.reply {
            Some(reply) if !reply.thread_id.is_empty() => reply.thread_id.clone(),
            _ => format!("draft-thread-{serial}"),
        };
        locked(&self.drafts).insert(id.clone(), outgoing.clone());
        locked(&self.draft_threads).insert(id.clone(), thread_id.clone());
        Ok(SavedDraft {
            id,
            message_id: format!("draft-message-{serial}"),
            thread_id,
        })
    }
    fn send_draft(&self, id: &str, outgoing: &Outgoing) -> Result<()> {
        self.online()?;
        if self.busy.load(Ordering::SeqCst) {
            return Err(Busy.into());
        }
        if !locked(&self.drafts).contains_key(id) {
            return Err(crate::mail::DraftGone.into());
        }
        locked(&self.drafts).remove(id);
        locked(&self.draft_threads).remove(id);
        locked(&self.sent).push(outgoing.clone());
        Ok(())
    }
    fn keep_as_draft(&self, id: Option<&str>, outgoing: &Outgoing) -> Result<SavedDraft> {
        self.save_draft(id, outgoing)
    }
    fn send_saved_draft(&self, id: &str) -> Result<()> {
        self.online()?;
        locked(&self.draft_threads).remove(id);
        let draft = locked(&self.drafts)
            .remove(id)
            .ok_or_else(|| anyhow!("Gmail error 404: no such draft"))?;
        locked(&self.sent).push(draft);
        Ok(())
    }
    fn delete_draft(&self, id: &str) -> Result<()> {
        self.online()?;
        locked(&self.drafts).remove(id);
        locked(&self.draft_threads).remove(id);
        Ok(())
    }
    fn send_with_copy(
        &self,
        draft: Option<&str>,
        outgoing: &Outgoing,
    ) -> Result<crate::mail::SentCopy> {
        match draft {
            Some(id) => self.send_draft(id, outgoing)?,
            None => self.send_message(outgoing)?,
        }
        Ok(self.filing_result())
    }
    fn send_saved_with_copy(&self, id: &str) -> Result<crate::mail::SentCopy> {
        self.send_saved_draft(id)?;
        Ok(self.filing_result())
    }
    fn send_message(&self, outgoing: &Outgoing) -> Result<()> {
        self.online()?;
        if self.busy.load(Ordering::SeqCst) {
            return Err(Busy.into());
        }
        if self.sending_unreachable.load(Ordering::SeqCst) {
            return Err(anyhow!(Offline).context("the mail server closed the connection"));
        }
        locked(&self.sent).push(outgoing.clone());
        Ok(())
    }
    /// A message row's id deletes that message alone.
    fn delete_thread(&self, id: &str) -> Result<()> {
        self.online()?;
        let thread = crate::mail::thread_of_row(id).to_string();
        locked(&self.messages).retain(|m| {
            m.id != id
                && (crate::mail::message_row(id).is_some()
                    || crate::mail::thread_of_row(&m.id) != id)
        });
        if crate::mail::message_row(id).is_some() {
            self.regroup(&thread);
        } else {
            locked(&self.threads).retain(|t| t.id != id);
        }
        Ok(())
    }
    fn labels(&self) -> Result<Vec<Label>> {
        self.online()?;
        Ok(locked(&self.labels).clone())
    }
    fn create_label(&self, name: &str) -> Result<Label> {
        self.online()?;
        let label = Label {
            id: format!("Label_{}", self.serial.fetch_add(1, Ordering::SeqCst)),
            name: name.to_string(),
            color: None,
            proton: None,
            shared: None,
            fixed: false,
            kind: crate::mail::LabelKind::Folder,
        };
        locked(&self.labels).push(label.clone());
        Ok(label)
    }
    fn keeps_tags(&self) -> bool {
        self.keeps_tags.load(Ordering::SeqCst)
    }
    /// Recorded (`tags_asked`), then made with the id an IMAP account gives it (`k` and its
    /// keyword in hex) and listed by `labels`; one already listed is returned as it is.
    fn create_tag(&self, name: &str) -> Result<Label> {
        locked(&self.tags_asked).push(name.to_string());
        if !self.keeps_tags() {
            anyhow::bail!("This mail server does not keep tags.");
        }
        self.online()?;
        let id = crate::imap_mail::tag_label_id(name)?;
        let mut labels = locked(&self.labels);
        if let Some(kept) = labels.iter().find(|l| l.id == id) {
            return Ok(kept.clone());
        }
        let label = Label::tag(id, name.trim());
        labels.push(label.clone());
        Ok(label)
    }
    fn rename_label(&self, id: &str, name: &str) -> Result<()> {
        self.online()?;
        for label in locked(&self.labels).iter_mut().filter(|l| l.id == id) {
            label.name = name.to_string();
        }
        Ok(())
    }
    fn delete_label(&self, id: &str) -> Result<()> {
        self.online()?;
        locked(&self.labels).retain(|l| l.id != id);
        Ok(())
    }
    fn add_label(&self, id: &str, label_id: &str) -> Result<()> {
        self.relabel(id, &[label_id], &[])
    }
    fn remove_label(&self, id: &str, label_id: &str) -> Result<()> {
        self.relabel(id, &[], &[label_id])
    }
    fn relabel(&self, id: &str, add: &[&str], remove: &[&str]) -> Result<()> {
        self.online()?;
        locked(&self.asked).push((id.to_string(), format!("relabel +{add:?} -{remove:?}")));
        self.edit(id, add, remove)
    }
    fn counts(&self, label_ids: &[String]) -> HashMap<String, (u32, u32)> {
        self.counts_asked.fetch_add(1, Ordering::SeqCst);
        let threads = locked(&self.threads);
        let counts: HashMap<String, (u32, u32)> = label_ids
            .iter()
            .map(|id| {
                let with: Vec<&Summary> =
                    threads.iter().filter(|t| t.labels.contains(id)).collect();
                let unread = with.iter().filter(|t| t.unread).count() as u32;
                (id.clone(), (unread, with.len() as u32))
            })
            .collect();
        self.clock.counted(counts.keys());
        counts
    }
    fn count_clock(&self) -> Option<&crate::listing::CountClock> {
        Some(&self.clock)
    }
    /// Unread threads with one of `labels` (the user's own) and none of the inbox, Spam,
    /// Trash, Sent, Drafts or Blocked.
    fn unread_elsewhere(&self) -> Result<u32> {
        self.online()?;
        let labels = locked(&self.labels);
        let (blocked, own): (Vec<&Label>, Vec<&Label>) = labels
            .iter()
            .partition(|l| crate::blocking::is_label(&l.name));
        let own: Vec<&str> = own.iter().map(|l| l.id.as_str()).collect();
        let mut away = vec!["INBOX", "SPAM", "TRASH", "SENT", "DRAFT"];
        away.extend(blocked.iter().map(|l| l.id.as_str()));
        let threads = locked(&self.threads);
        let count = threads
            .iter()
            .filter(|t| t.unread)
            .filter(|t| t.labels.iter().any(|l| own.contains(&l.as_str())))
            .filter(|t| !t.labels.iter().any(|l| away.contains(&l.as_str())))
            .count();
        Ok(count as u32)
    }
}
