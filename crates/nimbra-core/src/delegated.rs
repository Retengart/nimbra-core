//! A Microsoft account's shared mailboxes (a Microsoft 365 mailbox its user has Full Access
//! to, such as support@ or billing@), read over IMAP beside its own mailbox. Exchange shows
//! an IMAP session only the signed-in user's own mailbox, and has no shared namespaces:
//! Microsoft's way in is a sign-in to the shared mailbox itself, with the user's own token
//! and the mailbox's address as XOAUTH2's user name (`imap_mail::Client::shared_mailbox`).
//!
//! - `Delegated` is every Microsoft account's connection (`accounts::imap_connection`): its
//!   own mailbox's client, and one client for each shared mailbox
//!   (`settings::AccountRef::shared_mailboxes`), each with its one connection (Exchange
//!   limits how many a user holds). With none, it hands everything to the account's own.
//! - A shared mailbox's ids leave with its id before them (`scoping`): `a1b2c3;f494e...`
//!   for its Inbox's label, so an `INBOX` of its and the account's own never meet. Its
//!   folders are labels with `mail::Label::shared` set, its rows carry `mail::SHARED`, and
//!   nothing of it is in the account's own mailboxes, counts, unread badge or
//!   notifications (`mail::View::holds`).
//! - Read, star, archive, trash, spam and move within it go to its client, which finds its
//!   own Inbox, Archive, Trash and Spam; a move or label between it and another mailbox is
//!   refused (`mail::OtherMailbox`). Search, sending, new labels and the people met stay the
//!   account's own: a draft kept in it is sent from the account's own address.
//! - The point in the change feed is the account's own alone while it reads none, else
//!   every mailbox's (`scoping::Points`). One that fails (its sign-in refused:
//!   `Unavailable`; offline) is left out of that check, its point kept, and its labels are
//!   the ones it had: the account's own mail goes on.
//! - Each keeps its index in a store inside the account's (`store::Store::within`), so it
//!   goes with the account's store. One no longer read has its store deleted when the
//!   connection takes up the account's store, and its threads are said changed, to be found
//!   gone.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, anyhow};

use crate::mail::{
    Bin, Change, Changes, Draft, HistoryExpired, Label, Message, Met, OtherMailbox, Outgoing,
    OutgoingFile, Photo, Provider, SavedDraft, SearchCount, Summary, View,
};
use crate::scoping::{
    Points, Route, Scoped, Unscoped, each, is_system_label, refs, scoped, split, split_row,
};
use crate::store::Store;

/// The longest point in the change feed taken: each mailbox's, at most 1024 bytes, and its
/// key.
const MOST_POINT: usize = (crate::settings::MOST_SHARED_MAILBOXES + 1) * (1024 + 64) + 64;

/// Microsoft did not let the account's user into a shared mailbox: Exchange answers
/// "AUTHENTICATE failed" both when the user has no Full Access to it and when IMAP is off
/// for it, so the words cover both. Not `mail::SignedOut`: the account's own mail still
/// works, and it is not signed out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unavailable {
    /// The shared mailbox's address.
    pub address: String,
}

impl Unavailable {
    pub(crate) fn of(address: &str) -> anyhow::Error {
        Unavailable {
            address: crate::mail::sanitize_address(address),
        }
        .into()
    }
}

impl std::fmt::Display for Unavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Microsoft didn't let you open {}. Check that you have Full Access to it and that IMAP is on for it (your admin can check both). A new permission can take up to an hour to work.",
            self.address
        )
    }
}

impl std::error::Error for Unavailable {}

/// A shared mailbox the account reads, and its client.
pub struct Share {
    /// Its id (`settings::SharedMailbox::id`), which its ids are scoped with.
    pub id: String,
    /// Its address.
    pub address: String,
    pub client: Arc<crate::mail::Client>,
}

/// A Microsoft account's connection while it opens shared mailboxes (`accounts::
/// imap_connection`): its own mailbox's, and each shared mailbox's (see the module).
pub struct Delegated {
    own: Arc<crate::mail::Client>,
    shares: Vec<Share>,
    clock: crate::listing::CountClock,
    /// Each shared mailbox's labels as last listed, for a round it fails in.
    kept_labels: Mutex<HashMap<String, Vec<Label>>>,
    /// The threads of shared mailboxes no longer read (`keep_rows_in`), to be said changed
    /// at the next look, and found gone.
    departed: Mutex<Vec<String>>,
}

impl Delegated {
    /// The account's own client and its shared mailboxes'. Nothing is asked of a server.
    pub fn new(own: Arc<crate::mail::Client>, shares: Vec<Share>) -> Self {
        Delegated {
            own,
            shares,
            clock: crate::listing::CountClock::default(),
            kept_labels: Mutex::default(),
            departed: Mutex::default(),
        }
    }

    fn share(&self, id: &str) -> Option<&Share> {
        self.shares.iter().find(|share| share.id == id)
    }

    /// The client of a mailbox: a shared one's, or the account's own (`None`).
    fn client<'a>(&'a self, share: Option<&'a Share>) -> &'a crate::mail::Client {
        share.map_or(&*self.own, |share| &*share.client)
    }

    /// Which client a thread's, message row's, message's or draft's id is for: an id with
    /// no mailbox's id before it is the account's own (an IMAP id has no `;`), one of a
    /// mailbox no longer read is gone.
    fn route(&self, id: &str) -> Route<&Share> {
        match split_row(id) {
            None => Route::Own,
            Some((key, rest)) => self
                .share(key)
                .map_or(Route::Gone, |share| Route::Shared(share, rest)),
        }
    }

    /// Which client a label is for, as `route`.
    fn route_label(&self, label: &str) -> Route<&Share> {
        match split(label) {
            None => Route::Own,
            Some((key, rest)) => self
                .share(key)
                .map_or(Route::Gone, |share| Route::Shared(share, rest.to_string())),
        }
    }

    /// `f` of the client `route` says, with the id it knows, what it gives made the
    /// account's; `what` gone for a mailbox no longer read. Blocking (`f`'s).
    fn run<T: Scoped>(
        &self,
        route: Route<&Share>,
        id: &str,
        what: &str,
        f: impl FnOnce(Option<&Share>, &str) -> Result<T>,
    ) -> Result<T> {
        match route {
            Route::Own => f(None, id),
            Route::Shared(share, id) => f(Some(share), &id).map(|t| t.scoped(&share.id)),
            Route::Gone => Err(gone(what)),
        }
    }

    fn routed<T: Scoped>(
        &self,
        id: &str,
        f: impl FnOnce(&crate::mail::Client, &str) -> Result<T>,
    ) -> Result<T> {
        self.run(self.route(id), id, "conversation", |share, id| {
            f(self.client(share), id)
        })
    }

    fn routed_label<T: Scoped>(
        &self,
        label: &str,
        f: impl FnOnce(&crate::mail::Client, &str) -> Result<T>,
    ) -> Result<T> {
        self.run(self.route_label(label), label, "label", |share, label| {
            f(self.client(share), label)
        })
    }

    /// `f` of each mailbox's client for the ids it is for, together in the order given;
    /// `gone` for each of a mailbox no longer read. A shared mailbox that fails fails it, as
    /// the account's own does: never said gone, as its rows would be taken out. Blocking
    /// (`f`'s, once per client).
    fn routed_many<T: Scoped>(
        &self,
        ids: &[String],
        gone: impl Fn() -> T,
        f: impl Fn(Option<&Share>, &[String]) -> Result<Vec<T>>,
    ) -> Result<Vec<T>> {
        let mut found: Vec<Option<T>> = ids.iter().map(|_| None).collect();
        let mut groups: Vec<(Option<&Share>, Vec<usize>, Vec<String>)> = Vec::new();
        for (at, id) in ids.iter().enumerate() {
            let (share, id) = match self.route(id) {
                Route::Own => (None, id.clone()),
                Route::Shared(share, id) => (Some(share), id),
                Route::Gone => {
                    found[at] = Some(gone());
                    continue;
                }
            };
            let same = |s: &Option<&Share>| s.map(|s| &s.id) == share.map(|s| &s.id);
            match groups.iter_mut().find(|(s, _, _)| same(s)) {
                Some((_, places, asked)) => {
                    places.push(at);
                    asked.push(id);
                }
                None => groups.push((share, vec![at], vec![id])),
            }
        }
        for (share, places, asked) in groups {
            let theirs = f(share, &asked)?;
            for (at, t) in places.into_iter().zip(theirs) {
                found[at] = Some(match share {
                    Some(share) => t.scoped(&share.id),
                    None => t,
                });
            }
        }
        found
            .into_iter()
            .map(|t| t.ok_or_else(|| anyhow!("The mail server did not answer.")))
            .collect()
    }

    /// `f` of the client a mailbox is for (a shared mailbox's for one of its labels, the
    /// account's own for every other), with the label as it knows it. Blocking (`f`'s).
    fn in_label<T: Scoped>(
        &self,
        view: View,
        label_id: Option<&str>,
        f: impl FnOnce(&crate::mail::Client, Option<&str>) -> Result<T>,
    ) -> Result<T> {
        if let (View::Label(_), Some(label)) = (view, label_id) {
            match self.route_label(label) {
                Route::Shared(share, label) => {
                    return f(&*share.client, Some(&label)).map(|t| t.scoped(&share.id));
                }
                Route::Gone => return Err(gone("label")),
                Route::Own => {}
            }
        }
        f(&*self.own, label_id)
    }

    /// The labels to add or remove on a thread of `share` (`None`: the account's own), as
    /// its client knows them. The labels every mailbox has (`INBOX`, `TRASH`, `UNREAD`...)
    /// are its own; another mailbox's folder is refused (`OtherMailbox`).
    fn labels_for(&self, share: Option<&Share>, labels: &[&str]) -> Result<Vec<String>> {
        labels
            .iter()
            .map(|label| match (self.route_label(label), share) {
                (Route::Own, None) => Ok(label.to_string()),
                (Route::Own, Some(_)) if is_system_label(label) => Ok(label.to_string()),
                (Route::Shared(theirs, label), Some(share)) if theirs.id == share.id => Ok(label),
                _ => Err(OtherMailbox.into()),
            })
            .collect()
    }

    fn labels_both(
        &self,
        share: Option<&Share>,
        add: &[&str],
        remove: &[&str],
    ) -> Result<(Vec<String>, Vec<String>)> {
        Ok((
            self.labels_for(share, add)?,
            self.labels_for(share, remove)?,
        ))
    }

    /// A message as the client of `share` (`None`: the account's own) saves or sends it:
    /// the files kept from its own messages named as it knows them, and those of another
    /// mailbox's (whose ids may be its own too) downloaded here and attached anew. Blocking
    /// (network: those downloads).
    fn outgoing_for<'a>(
        &self,
        share: Option<&Share>,
        outgoing: &'a Outgoing,
    ) -> Result<Cow<'a, Outgoing>> {
        let mine = |message_id: &str| match (split(message_id), share) {
            (None, None) => Some(message_id.to_string()),
            (Some((key, id)), Some(share)) if key == share.id => Some(id.to_string()),
            _ => None,
        };
        if outgoing
            .kept
            .iter()
            .all(|file| mine(&file.message_id).as_deref() == Some(file.message_id.as_str()))
        {
            return Ok(Cow::Borrowed(outgoing));
        }
        let mut own = outgoing.clone();
        for mut file in std::mem::take(&mut own.kept) {
            match mine(&file.message_id) {
                Some(id) => {
                    file.message_id = id;
                    own.kept.push(file);
                }
                None => own.files.push(OutgoingFile {
                    bytes: self.download(&file.message_id, &file.attachment_id)?,
                    name: file.name,
                    mime: file.mime,
                }),
            }
        }
        Ok(Cow::Owned(own))
    }

    /// The point in every mailbox's change feed now: a shared mailbox that fails is left
    /// out, to start from its point the next time (`history`). Blocking (network).
    fn point_now(&self) -> Result<(String, String)> {
        let (email, own) = self.own.profile()?;
        let mut points = Points {
            own,
            shared: BTreeMap::new(),
        };
        for share in &self.shares {
            match share.client.profile() {
                Ok((_, point)) => {
                    points.shared.insert(share.id.clone(), point);
                }
                Err(error) => skipped(&error),
            }
        }
        Ok((email, points.text()))
    }

    /// Takes up each shared mailbox's store inside the account's (`Store::within`), and
    /// deletes those of shared mailboxes no longer read, their threads kept to be said
    /// changed (`departed`). Blocking (disk).
    fn keep_shares_in(&self, store: &Store) {
        for id in store.within_ids() {
            if self.share(&id).is_some() {
                continue;
            }
            if let Ok(gone) = store.within(&id) {
                let threads = crate::imap_mail::indexed_threads(&gone);
                self.departed
                    .lock()
                    .unwrap()
                    .extend(threads.iter().map(|thread| scoped(&id, thread)));
            }
            store.remove_within(&id);
        }
        for share in &self.shares {
            match store.within(&share.id) {
                Ok(within) => share.client.keep_rows_in(&Arc::new(within)),
                Err(_) => eprintln!("nimbra: a shared mailbox's store could not be opened"),
            }
        }
    }
}

/// What was asked for is not there any more (`mail::is_gone`).
fn gone(what: &str) -> anyhow::Error {
    anyhow!(crate::mail::Answered::gone(format!(
        "That {what} is not here any more."
    )))
}

/// Says a shared mailbox was left out of this round, naming no address (the error's own
/// words may hold one).
fn skipped(error: &anyhow::Error) {
    let why = if error.is::<Unavailable>() {
        "refused the sign-in"
    } else if crate::mail::retry_later(error) {
        "could not be reached"
    } else {
        "failed"
    };
    eprintln!("nimbra: a shared mailbox {why}; it is read again on the next check");
}

impl Provider for Delegated {
    fn profile(&self) -> Result<(String, String)> {
        self.point_now()
    }

    fn profile_photo(&self) -> Result<Photo> {
        self.own.profile_photo()
    }

    fn send_as(&self) -> Result<Vec<crate::settings::Alias>> {
        self.own.send_as()
    }

    fn writes(&self) -> u64 {
        self.shares
            .iter()
            .fold(self.own.writes(), |all, share| all + share.client.writes())
    }

    fn forget_rows(&self) {
        self.own.forget_rows();
        for share in &self.shares {
            share.client.forget_rows();
        }
    }

    fn keep_rows_in(&self, store: &Arc<Store>) {
        self.own.keep_rows_in(store);
        self.keep_shares_in(store);
    }

    fn keep_listed_in(&self, db: &Arc<crate::mailstore::MailStore>) {
        self.own.keep_listed_in(db);
    }

    /// The account's own changes, and each shared mailbox's threads, never among the new
    /// mail to tell of. A shared mailbox new since `start` starts from its point now; one
    /// that fails keeps its point and is asked again next time. Blocking (network: as each
    /// client's `history`).
    fn history(&self, start: &str) -> Result<Changes> {
        if start.len() > MOST_POINT {
            return Err(HistoryExpired.into());
        }
        let points = Points::read(start);
        let mut changes = self.own.history(&points.own)?;
        let mut latest = Points {
            own: std::mem::take(&mut changes.latest),
            shared: BTreeMap::new(),
        };
        for share in &self.shares {
            let since = points.shared.get(&share.id);
            let point = match since {
                Some(since) => share.client.history(since).map(|theirs| {
                    for thread in theirs.threads {
                        let thread = scoped(&share.id, &thread);
                        if !changes.threads.contains(&thread) {
                            changes.threads.push(thread);
                        }
                    }
                    theirs.latest
                }),
                None => share.client.profile().map(|(_, point)| point),
            };
            match point {
                Ok(point) => {
                    latest.shared.insert(share.id.clone(), point);
                }
                // Too far back to go on from: every mailbox is listed afresh, as for the
                // account's own.
                Err(error) if error.is::<HistoryExpired>() => return Err(error),
                Err(error) => {
                    skipped(&error);
                    if let Some(since) = since {
                        latest.shared.insert(share.id.clone(), since.clone());
                    }
                }
            }
        }
        for thread in std::mem::take(&mut *self.departed.lock().unwrap()) {
            if !changes.threads.contains(&thread) {
                changes.threads.push(thread);
            }
        }
        changes.latest = latest.text();
        Ok(changes)
    }

    /// The account's own: a shared mailbox has no IDLE connection, and is looked at on each
    /// check.
    fn wait_for_change(&self, timeout: Duration) -> bool {
        self.own.wait_for_change(timeout)
    }

    fn reset_watch(&self) {
        self.own.reset_watch();
        for share in &self.shares {
            share.client.reset_watch();
        }
    }

    fn watch_elsewhere(&self, on: bool) {
        self.own.watch_elsewhere(on);
    }

    /// The mailbox open goes to its client, as it knows it; every other is told none is.
    fn watch_open(&self, open: Option<(View, Option<&str>)>) {
        let (share, label) = match open {
            Some((View::Label(_), Some(label))) => match self.route_label(label) {
                Route::Shared(share, label) => (Some(share), label),
                _ => (None, String::new()),
            },
            _ => (None, String::new()),
        };
        match share {
            Some(share) => {
                self.own.watch_open(None);
                for other in &self.shares {
                    match other.id == share.id {
                        true => other
                            .client
                            .watch_open(open.map(|(view, _)| (view, Some(label.as_str())))),
                        false => other.client.watch_open(None),
                    }
                }
            }
            None => {
                self.own.watch_open(open);
                for other in &self.shares {
                    other.client.watch_open(None);
                }
            }
        }
    }

    fn threads_page(
        &self,
        view: View,
        label_id: Option<&str>,
        limit: usize,
        page: Option<&str>,
    ) -> Result<(Vec<Summary>, Option<String>)> {
        self.in_label(view, label_id, |client, label| {
            client.threads_page(view, label, limit, page)
        })
    }

    fn lists_messages(&self) -> bool {
        self.own.lists_messages()
    }

    fn lists_messages_cheaply(&self) -> bool {
        self.own.lists_messages_cheaply()
    }

    fn fill_page(&self) -> usize {
        self.own.fill_page()
    }

    fn downloaded(&self) -> u64 {
        self.own.downloaded()
    }

    fn messages_page(
        &self,
        view: View,
        label_id: Option<&str>,
        limit: usize,
        page: Option<&str>,
    ) -> Result<(Vec<Summary>, Option<String>)> {
        self.in_label(view, label_id, |client, label| {
            client.messages_page(view, label, limit, page)
        })
    }

    fn message_rows(
        &self,
        threads: &[String],
        recipient: bool,
    ) -> Result<Vec<Option<Vec<Summary>>>> {
        self.routed_many(
            threads,
            || None,
            |share, threads| self.client(share).message_rows(threads, recipient),
        )
    }

    fn message(&self, id: &str) -> Result<Message> {
        self.routed(id, |client, id| client.message(id))
    }

    fn inbox_threads_with(&self, label_id: &str, limit: usize) -> Result<Vec<Summary>> {
        self.routed_label(label_id, |client, label| {
            client.inbox_threads_with(label, limit)
        })
    }

    fn page_after(
        &self,
        view: View,
        label_id: Option<&str>,
        count: usize,
    ) -> Result<Option<String>> {
        self.in_label(view, label_id, |client, label| {
            client.page_after(view, label, count)
        })
    }

    fn summary(&self, id: &str, recipient: bool) -> Result<Summary> {
        self.summaries(&[id.to_string()], recipient)?
            .pop()
            .flatten()
            .ok_or_else(|| gone("conversation"))
    }

    fn summaries(&self, ids: &[String], recipient: bool) -> Result<Vec<Option<Summary>>> {
        self.routed_many(
            ids,
            || None,
            |share, ids| self.client(share).summaries(ids, recipient),
        )
    }

    /// The account's own mail: a link names an email the account was sent, not one in a
    /// mailbox it was given (those are found when kept, `MailStore::find_message`).
    fn find_message(&self, message_id: &str) -> Result<Option<String>> {
        self.own.find_message(message_id)
    }

    /// The account's own: search looks there alone.
    fn search_count(&self, query: &str) -> Result<Option<SearchCount>> {
        self.own.search_count(query)
    }

    fn attachment_flags(
        &self,
        view: View,
        label_id: Option<&str>,
        ids: &[String],
        newest_ms: i64,
    ) -> Result<Vec<crate::mail::Attached>> {
        match (view, label_id.map(|label| self.route_label(label))) {
            (View::Label(_), Some(Route::Shared(..) | Route::Gone)) => {
                Ok(vec![Default::default(); ids.len()])
            }
            _ => self.own.attachment_flags(view, label_id, ids, newest_ms),
        }
    }

    fn thread(&self, id: &str) -> Result<Vec<Message>> {
        self.routed(id, |client, id| client.thread(id))
    }

    fn download(&self, message_id: &str, attachment_id: &str) -> Result<Vec<u8>> {
        self.routed(message_id, |client, id| {
            client.download(id, attachment_id).map(Unscoped)
        })
        .map(|bytes| bytes.0)
    }

    fn change(&self, id: &str, change: Change) -> Result<()> {
        self.routed(id, |client, id| client.change(id, change))
    }

    fn change_many(&self, ids: &[String], change: Change) -> Vec<Result<()>> {
        each(
            ids,
            self.routed_many(
                ids,
                || Err(gone("conversation")),
                |share, ids| Ok(self.client(share).change_many(ids, change)),
            ),
        )
    }

    fn draft_for_thread(&self, thread_id: &str) -> Result<Draft> {
        self.routed(thread_id, |client, id| client.draft_for_thread(id))
    }

    fn draft(&self, id: &str) -> Result<Draft> {
        self.routed(id, |client, id| client.draft(id))
    }

    fn save_draft(&self, id: Option<&str>, outgoing: &Outgoing) -> Result<SavedDraft> {
        match id {
            Some(id) => self.run(self.route(id), id, "draft", |share, id| {
                let outgoing = self.outgoing_for(share, outgoing)?;
                self.client(share).save_draft(Some(id), &outgoing)
            }),
            None => self
                .own
                .save_draft(None, &*self.outgoing_for(None, outgoing)?),
        }
    }

    /// From the account's own address; a draft kept in a shared mailbox is deleted there
    /// once sent.
    fn send_draft(&self, id: &str, outgoing: &Outgoing) -> Result<()> {
        self.send_with_copy(Some(id), outgoing).map(|_| ())
    }

    fn retry_sent_copies(&self) -> Option<crate::mail::SentCopy> {
        self.own.retry_sent_copies()
    }

    fn send_with_copy(
        &self,
        draft: Option<&str>,
        outgoing: &Outgoing,
    ) -> Result<crate::mail::SentCopy> {
        let outgoing = self.outgoing_for(None, outgoing)?;
        if let Some(id) = draft
            && !matches!(self.route(id), Route::Own)
        {
            let copy = self.own.send_with_copy(None, &outgoing)?;
            if let Err(error) = self.delete_draft(id)
                && !crate::mail::is_gone(&error)
            {
                eprintln!("nimbra: a sent message's draft was left in a shared mailbox");
            }
            return Ok(copy);
        }
        self.own.send_with_copy(draft, &outgoing)
    }

    fn keep_as_draft(&self, id: Option<&str>, outgoing: &Outgoing) -> Result<SavedDraft> {
        match id {
            Some(id) => self.run(self.route(id), id, "draft", |share, id| {
                let outgoing = self.outgoing_for(share, outgoing)?;
                self.client(share).keep_as_draft(Some(id), &outgoing)
            }),
            None => self
                .own
                .keep_as_draft(None, &*self.outgoing_for(None, outgoing)?),
        }
    }

    fn draft_exists(&self, id: &str) -> Result<bool> {
        match self.route(id) {
            Route::Own => self.own.draft_exists(id),
            Route::Shared(share, id) => share.client.draft_exists(&id),
            Route::Gone => Ok(false),
        }
    }

    fn send_saved_draft(&self, id: &str) -> Result<()> {
        self.send_saved_with_copy(id).map(|_| ())
    }

    fn send_saved_with_copy(&self, id: &str) -> Result<crate::mail::SentCopy> {
        match self.route(id) {
            Route::Own => self.own.send_saved_with_copy(id),
            _ => self.send_with_copy(Some(id), &Outgoing::from(&self.draft(id)?)),
        }
    }

    fn delete_draft(&self, id: &str) -> Result<()> {
        self.routed(id, |client, id| client.delete_draft(id))
    }

    fn send_message(&self, outgoing: &Outgoing) -> Result<()> {
        self.own.send_message(&*self.outgoing_for(None, outgoing)?)
    }

    fn delete_thread(&self, id: &str) -> Result<()> {
        self.routed(id, |client, id| client.delete_thread(id))
    }

    /// The account's own Trash or Spam.
    fn empty_bin(&self, bin: Bin) -> Result<usize> {
        self.own.empty_bin(bin)
    }

    /// The account's own, then each shared mailbox's: one that fails gives the labels it
    /// had (none, if never listed). Blocking (network: a LIST each).
    fn labels(&self) -> Result<Vec<Label>> {
        let mut labels = self.own.labels()?;
        for share in &self.shares {
            let theirs = match share.client.labels() {
                Ok(theirs) => {
                    let theirs = theirs.scoped(&share.id);
                    self.kept_labels
                        .lock()
                        .unwrap()
                        .insert(share.id.clone(), theirs.clone());
                    theirs
                }
                Err(error) => {
                    skipped(&error);
                    self.kept_labels
                        .lock()
                        .unwrap()
                        .get(&share.id)
                        .cloned()
                        .unwrap_or_default()
                }
            };
            labels.extend(theirs);
        }
        Ok(labels)
    }

    fn folders_only(&self) -> bool {
        self.own.folders_only()
    }
    fn keeps_tags(&self) -> bool {
        self.own.keeps_tags()
    }
    /// In the account's own mailbox.
    fn create_tag(&self, name: &str) -> Result<Label> {
        self.own.create_tag(name)
    }

    fn role_folders(&self) -> Vec<(crate::mail::Role, crate::mail::Label)> {
        self.own.role_folders()
    }

    /// In the account's own mailbox.
    fn create_label(&self, name: &str) -> Result<Label> {
        self.own.create_label(name)
    }

    fn rename_label(&self, id: &str, name: &str) -> Result<()> {
        self.routed_label(id, |client, id| client.rename_label(id, name))
    }

    fn keeps_label_colors(&self) -> bool {
        self.own.keeps_label_colors()
    }

    fn set_label_color(&self, id: &str, color: Option<&str>) -> Result<()> {
        self.routed_label(id, |client, id| client.set_label_color(id, color))
    }

    fn delete_label(&self, id: &str) -> Result<()> {
        self.routed_label(id, |client, id| client.delete_label(id))
    }

    fn add_label(&self, id: &str, label_id: &str) -> Result<()> {
        self.relabel(id, &[label_id], &[])
    }

    fn remove_label(&self, id: &str, label_id: &str) -> Result<()> {
        self.relabel(id, &[], &[label_id])
    }

    /// Within the thread's own mailbox; refused across mailboxes (`labels_for`).
    fn relabel(&self, id: &str, add: &[&str], remove: &[&str]) -> Result<()> {
        self.run(self.route(id), id, "conversation", |share, id| {
            let (add, remove) = self.labels_both(share, add, remove)?;
            self.client(share).relabel(id, &refs(&add), &refs(&remove))
        })
    }

    fn relabel_many(&self, ids: &[String], add: &[&str], remove: &[&str]) -> Vec<Result<()>> {
        each(
            ids,
            self.routed_many(
                ids,
                || Err(gone("conversation")),
                |share, ids| {
                    Ok(match self.labels_both(share, add, remove) {
                        Ok((add, remove)) => {
                            self.client(share)
                                .relabel_many(ids, &refs(&add), &refs(&remove))
                        }
                        Err(error) => each(ids, Err(error)),
                    })
                },
            ),
        )
    }

    /// Each label's from its own mailbox's client. A shared mailbox that fails counts none
    /// of its labels, to be counted next time.
    fn counts(&self, label_ids: &[String]) -> HashMap<String, (u32, u32)> {
        let mut asked: Vec<(Option<&Share>, Vec<String>)> = Vec::new();
        for label in label_ids {
            let (share, label) = match self.route_label(label) {
                Route::Own => (None, label.clone()),
                Route::Shared(share, label) => (Some(share), label),
                Route::Gone => continue,
            };
            let same = |s: &Option<&Share>| s.map(|s| &s.id) == share.map(|s| &s.id);
            match asked.iter_mut().find(|(s, _)| same(s)) {
                Some((_, labels)) => labels.push(label),
                None => asked.push((share, vec![label])),
            }
        }
        let mut counts = HashMap::new();
        for (share, labels) in asked {
            let theirs = self.client(share).counts(&labels);
            counts.extend(theirs.into_iter().map(|(label, count)| match share {
                Some(share) => (scoped(&share.id, &label), count),
                None => (label, count),
            }));
        }
        self.clock.counted(counts.keys());
        counts
    }

    fn count_clock(&self) -> Option<&crate::listing::CountClock> {
        Some(&self.clock)
    }

    /// The account's own: a shared mailbox's unread is never in the badge.
    fn unread_elsewhere(&self) -> Result<u32> {
        self.own.unread_elsewhere()
    }

    fn people_page(&self, sent: bool, page: Option<&str>) -> Result<(Vec<Met>, Option<String>)> {
        self.own.people_page(sent, page)
    }
}

#[cfg(test)]
mod tests;
