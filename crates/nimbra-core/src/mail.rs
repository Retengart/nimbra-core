//! The mail model the app works with, whichever provider an account is with: threads,
//! messages, people, labels and the changes made to them, the errors a connection can end
//! in, and building a message to send (RFC 5322 with MIME).
//!
//! A provider's module (`gmail.rs`) turns its own answers into these.

use anyhow::{Context as _, Result, anyhow, bail};
use base64::Engine as _;
use serde::{Deserialize, Serialize};

/// Gmail refuses messages over 25 MB of attachments.
pub const ATTACHMENT_LIMIT: u64 = 25 * 1024 * 1024;

/// The change feed cannot be used from the given point (too old, or too much changed).
#[derive(Debug)]
pub struct HistoryExpired;

impl std::fmt::Display for HistoryExpired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("mailbox history is too old to sync from")
    }
}

impl std::error::Error for HistoryExpired {}

/// The thread has no draft in the account's Drafts (`Provider::draft_for_thread`), the
/// draft asked for by its id is not there (`Provider::draft`), or a save over it found it
/// gone (`Provider::save_draft`, Gmail): it was sent, discarded or moved to Trash.
#[derive(Debug)]
pub struct DraftGone;

/// A forwarded message's files could not be read for its draft or its send: the message is
/// no longer where it was on the server (moved or deleted since it was opened). Not the
/// draft being gone, so never [`is_gone`].
#[derive(Debug)]
pub struct ForwardedGone;

impl std::fmt::Display for ForwardedGone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "The forwarded message is no longer on the server, so its attachments can't be \
             added. Open it again and forward it, or remove its attachments.",
        )
    }
}

impl std::error::Error for ForwardedGone {}

impl std::fmt::Display for DraftGone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("That draft is no longer in Gmail.")
    }
}

impl std::error::Error for DraftGone {}

/// What changed since a point in the change feed.
#[derive(Default, Debug)]
pub struct Changes {
    /// The point to sync from next time.
    pub latest: String,
    /// Threads with any change: new or deleted messages, or labels added or removed.
    pub threads: Vec<String>,
    /// Threads that received a new unread message in the inbox (for notifications).
    pub new_unread_inbox: Vec<String>,
    /// Threads that received a new unread message in one of the user's own folders or
    /// labels and not in the inbox (for notifications, when they are wanted for every
    /// folder): never Spam, Trash, Sent, Drafts or Archive, and none of `new_unread_inbox`'s.
    /// Blocked senders' are here like any: the app's screen puts them away
    /// (`notifying::new_mail`).
    pub new_unread_elsewhere: Vec<String>,
}

impl View {
    /// Every account's inbox together.
    pub const ALL_INBOXES: View = View::every(View::Inbox);

    /// `base` in every account together. A mailbox that is already every account's stays
    /// as it is.
    pub const fn every(base: View) -> View {
        match base {
            View::Every(_) => base,
            base => View::Every(base.number()),
        }
    }

    /// The mailbox each account lists for this one: itself, or for every account's
    /// mailbox the one it is made of.
    pub fn base(self) -> View {
        match self {
            View::Every(number) => View::from_number(number),
            view => view,
        }
    }

    /// Whether it mixes every account's mail.
    pub fn is_every(self) -> bool {
        matches!(self, View::Every(_))
    }

    /// A stable number per mailbox: its record in the store (and the Mac's element ids).
    pub const fn number(self) -> usize {
        match self {
            View::Every(base) => 10_000 + base,
            View::Inbox => 0,
            View::Primary => 1,
            View::Updates => 2,
            View::Promotions => 3,
            View::Social => 4,
            View::Starred => 5,
            View::Snoozed => 6,
            View::Reminders => 15,
            View::Scheduled => 16,
            View::Drafts => 7,
            View::Sent => 8,
            View::Done => 9,
            View::Search => 10,
            View::AllMail => 11,
            View::Important => 12,
            View::Spam => 13,
            View::Trash => 14,
            View::Label(index) => 100 + index,
        }
    }

    /// The mailbox with this `number` (not every account's: that is never nested).
    pub(crate) fn from_number(number: usize) -> View {
        match number {
            1 => View::Primary,
            2 => View::Updates,
            3 => View::Promotions,
            4 => View::Social,
            5 => View::Starred,
            6 => View::Snoozed,
            7 => View::Drafts,
            8 => View::Sent,
            9 => View::Done,
            10 => View::Search,
            11 => View::AllMail,
            12 => View::Important,
            13 => View::Spam,
            14 => View::Trash,
            15 => View::Reminders,
            16 => View::Scheduled,
            100..10_000 => View::Label(number - 100),
            _ => View::Inbox,
        }
    }

    /// Gmail's own mailboxes, which an account with its own servers (IMAP) does not have:
    /// every account's of these lists only the Gmail accounts.
    pub fn gmail_only(self) -> bool {
        matches!(
            self.base(),
            View::Primary | View::Updates | View::Promotions | View::Social | View::Important
        )
    }

    /// Whether a thread with these labels belongs in this mailbox. `None` for mailboxes
    /// that are a search rather than a label (Done, Snoozed, search results), which are
    /// always fetched afresh. A shared mailbox's row (`SHARED`) is held only by its own
    /// folders' labels.
    pub fn holds(&self, labels: &[String], label_id: Option<&str>) -> Option<bool> {
        let has = |l: &str| labels.iter().any(|x| x == l);
        let held = match self {
            // Mixes accounts: always listed afresh.
            View::Every(_) => return None,
            View::Inbox => has("INBOX"),
            View::Primary => has("INBOX") && has("CATEGORY_PERSONAL"),
            View::Updates => has("INBOX") && has("CATEGORY_UPDATES"),
            View::Promotions => has("INBOX") && has("CATEGORY_PROMOTIONS"),
            View::Social => has("INBOX") && has("CATEGORY_SOCIAL"),
            View::Starred => has("STARRED"),
            View::Drafts => has("DRAFT"),
            View::Sent => has("SENT"),
            View::Label(_) => has(label_id?),
            View::Important => has("IMPORTANT"),
            View::Spam => has("SPAM"),
            View::Trash => has("TRASH"),
            View::Snoozed
            | View::Reminders
            | View::Scheduled
            | View::Done
            | View::Search
            | View::AllMail => {
                return None;
            }
        };
        Some(held && (matches!(self, View::Label(_)) || !has(SHARED)))
    }

    /// Whether the change feed can keep this mailbox up to date. Done and All Mail are
    /// searches, but ones that can be answered from a thread's labels.
    pub fn syncs(&self, label_id: Option<&str>) -> bool {
        matches!(self, View::Done | View::AllMail) || self.holds(&[], label_id).is_some()
    }

    /// Whether a changed thread is in this mailbox. A shared mailbox's (`SHARED`) is in its
    /// own folders' alone.
    pub fn takes(&self, thread: &Summary, label_id: Option<&str>) -> bool {
        if !matches!(self, View::Label(_)) && thread.labels.iter().any(|l| l == SHARED) {
            return false;
        }
        // Gmail searches message by message: one that qualifies brings its thread.
        let none_of = |out: &[&str]| {
            thread
                .message_labels
                .iter()
                .any(|labels| !labels.iter().any(|label| out.contains(&label.as_str())))
        };
        match self {
            View::Done => none_of(&["INBOX", "SENT", "DRAFT", "CHAT", "SPAM", "TRASH"]),
            View::AllMail => none_of(&["SPAM", "TRASH"]),
            view => {
                view.holds(&thread.labels, label_id) == Some(true)
                    && view
                        .own_label(label_id)
                        .is_none_or(|own| outside_spam_and_trash(thread, own))
            }
        }
    }

    /// The label a message needs to be in this mailbox (`None` for Spam and Trash, and
    /// mailboxes that are searches).
    fn own_label<'a>(&self, label_id: Option<&'a str>) -> Option<&'a str> {
        match self {
            View::Inbox | View::Primary | View::Updates | View::Promotions | View::Social => {
                Some("INBOX")
            }
            View::Starred => Some("STARRED"),
            View::Drafts => Some("DRAFT"),
            View::Sent => Some("SENT"),
            View::Important => Some("IMPORTANT"),
            View::Label(_) => label_id,
            _ => None,
        }
    }
}

/// Whether a message of the thread has `label` and is in neither Spam nor Trash. Gmail
/// lists a mailbox without what is in those two: a draft moved to Trash keeps its DRAFT
/// label, but it is no longer in Drafts (nor counted there).
fn outside_spam_and_trash(thread: &Summary, label: &str) -> bool {
    let whole = [thread.labels.clone()];
    let messages = if thread.message_labels.is_empty() {
        &whole[..]
    } else {
        &thread.message_labels[..]
    };
    messages.iter().any(|labels| {
        labels.iter().any(|l| l == label) && !labels.iter().any(|l| l == "SPAM" || l == "TRASH")
    })
}

/// Returned when Google no longer accepts the stored sign-in (revoked, or the weekly
/// expiry of an app in Testing mode). The app reacts by asking the user to sign in again.
#[derive(Debug)]
pub struct SignedOut {
    /// Whose sign-in: several accounts are connected at once, and only the one named may
    /// be signed out for it. Empty while a sign-in is not yet any account's.
    pub account: String,
}

impl std::fmt::Display for SignedOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Your sign-in has expired")
    }
}

impl std::error::Error for SignedOut {}

/// Whose servers want an app password (`NeedsAppPassword`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppPasswordProvider {
    /// Gmail, with 2-Step Verification on.
    Google,
    Yahoo,
    Aol,
    /// iCloud Mail (an app-specific password, from account.apple.com).
    Apple,
}

impl AppPasswordProvider {
    /// The provider's name, as it is shown.
    pub fn name(self) -> &'static str {
        match self {
            AppPasswordProvider::Google => "Google",
            AppPasswordProvider::Yahoo => "Yahoo",
            AppPasswordProvider::Aol => "AOL",
            AppPasswordProvider::Apple => "iCloud",
        }
    }
}

/// Next to a refused sign-in (`SignedOut`, `smtp::AuthFailed`): the password was most
/// likely the account's own, where the provider's IMAP and SMTP servers take only an app
/// password. Google says so in its refusal (with 2-Step Verification on); Yahoo, AOL and
/// iCloud only say the credentials are wrong, so any refused password to their servers
/// carries it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NeedsAppPassword(pub AppPasswordProvider);

impl NeedsAppPassword {
    /// Why a password sign-in was refused, when it was for an app password: to Gmail's
    /// servers (`google`) only when the refusal (`said`) asks for one, to Yahoo's or AOL's
    /// (`server`) always.
    pub(crate) fn for_refusal(
        google: bool,
        server: &crate::servers::Server,
        said: &str,
    ) -> Option<Self> {
        if google {
            asks_for_app_password(said).then_some(NeedsAppPassword(AppPasswordProvider::Google))
        } else {
            server.app_password_provider().map(NeedsAppPassword)
        }
    }
}

impl std::fmt::Display for NeedsAppPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            AppPasswordProvider::Apple => f.write_str(
                "iCloud needs an app-specific password here, not your Apple Account password.",
            ),
            provider => write!(
                f,
                "{} needs an app password here, not the account’s own password.",
                provider.name()
            ),
        }
    }
}

impl std::error::Error for NeedsAppPassword {}

/// Whether a server's refusal says it takes only an app password, as Gmail's does
/// ("[ALERT] Application-specific password required", "534-5.7.9 Application-specific
/// password required"). Only the start of the text is read.
pub(crate) fn asks_for_app_password(said: &str) -> bool {
    const PHRASE: &str = "application-specific password";
    let start = said
        .char_indices()
        .nth(256)
        .map_or(said, |(end, _)| &said[..end]);
    start.to_ascii_lowercase().contains(PHRASE)
}

/// Gmail (or Google's sign-in) could not be reached at all: no network, most likely.
#[derive(Debug)]
pub struct Offline;

impl std::fmt::Display for Offline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("You’re offline. Nimbra will catch up when the connection is back.")
    }
}

impl std::error::Error for Offline {}

/// The connection failed once a request may already have reached Gmail, so it may have
/// been carried out: a send like this is never made again by itself.
#[derive(Debug)]
pub struct MayHaveArrived;

impl std::fmt::Display for MayHaveArrived {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Gmail’s answer did not arrive. Check your connection.")
    }
}

/// The server said to slow down (Gmail's rate limit), still after the retries it was
/// given. Worth trying again a little later; nothing was changed.
#[derive(Debug)]
pub struct RateLimited;

impl std::fmt::Display for RateLimited {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Gmail is busy right now (too many requests). Try again in a minute.")
    }
}

impl std::error::Error for RateLimited {}

/// The server answered but had no room for the request in time: worth trying again soon;
/// nothing was changed. Not `Offline`: the account is reachable. A JMAP request that waited
/// too long for one of the account's request slots (the server's limit stayed taken by the
/// account's other requests) gives up with this before it leaves.
#[derive(Debug)]
pub struct Busy;

impl std::fmt::Display for Busy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("The mail server is busy; try again in a moment.")
    }
}

impl std::error::Error for Busy {}

/// A move or label that would take mail from its own mailbox into another: between the
/// account's own and a shared mailbox (`Shared`), or between two shared ones. Not made;
/// nothing was changed.
#[derive(Debug)]
pub struct OtherMailbox;

impl std::fmt::Display for OtherMailbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Mail can't be moved between a shared mailbox and another mailbox yet.")
    }
}

impl std::error::Error for OtherMailbox {}

/// Not made, and worth making again later by itself: the server could not be reached
/// (`Offline`), said to slow down (`RateLimited`) or had no room for the request (`Busy`).
pub fn retry_later(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|c| c.is::<Offline>() || c.is::<RateLimited>() || c.is::<Busy>())
}

/// One failure, given to each thread of a batch it ended (`Provider::change_many`): the
/// first gets the error itself, the others the same message, still marked `Offline`,
/// `RateLimited` or `Busy` where it was, which is what callers look for.
pub(crate) struct Errors {
    first: Option<anyhow::Error>,
    message: String,
    offline: bool,
    limited: bool,
    busy: bool,
}

impl Errors {
    /// The error itself goes to the first thread asked for.
    pub(crate) fn new(error: anyhow::Error) -> Self {
        Self {
            message: format!("{error:#}"),
            offline: error.chain().any(|c| c.is::<Offline>()),
            limited: error.chain().any(|c| c.is::<RateLimited>()),
            busy: error.chain().any(|c| c.is::<Busy>()),
            first: Some(error),
        }
    }

    /// The next thread's error.
    pub(crate) fn next(&mut self) -> anyhow::Error {
        if let Some(error) = self.first.take() {
            return error;
        }
        let again = anyhow::anyhow!("{}", self.message);
        if self.offline {
            again.context(Offline)
        } else if self.limited {
            again.context(RateLimited)
        } else if self.busy {
            again.context(Busy)
        } else {
            again
        }
    }
}

/// An error the server answered with: Gmail's API, or one the engine tells the same way
/// for any account (`gone`, for what is not on the server any more).
#[derive(Debug)]
pub(crate) struct Answered {
    pub(crate) code: u16,
    pub(crate) text: String,
    /// Whose answer it is, named in the message (`Gmail error 404: …`). None for the
    /// engine's own words, which are shown as they are: an IMAP or JMAP account's error
    /// does not say Gmail.
    pub(crate) from: Option<&'static str>,
}

impl Answered {
    /// What was asked for is not on the server any more (`is_gone`), in the words given.
    pub(crate) fn gone(text: impl Into<String>) -> Self {
        Answered {
            code: 404,
            text: text.into(),
            from: None,
        }
    }
}

impl std::fmt::Display for Answered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.from {
            Some(from) => write!(f, "{from} error {}: {}", self.code, self.text),
            None => f.write_str(&self.text),
        }
    }
}

impl std::error::Error for Answered {}

std::thread_local! {
    static DELIVERED: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Runs `send` with `hook` called (once, on this thread) as soon as the server has taken
/// the message: on IMAP before what follows it (filing it in Sent, deleting its draft), so
/// the app can say it was sent while that still runs; on the others, which do nothing
/// after, when `send` returns `Ok`. Never when it fails.
pub fn when_delivered<T, E>(
    hook: impl FnMut() + 'static,
    send: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    /// Takes the hook back however `send` ends (a panic too), so a later send on this
    /// thread never calls it.
    struct Clear;
    impl Drop for Clear {
        fn drop(&mut self) {
            DELIVERED.with(|d| d.borrow_mut().take());
        }
    }
    DELIVERED.with(|d| *d.borrow_mut() = Some(Box::new(hook)));
    let _clear = Clear;
    let result = send();
    if result.is_ok() {
        // Still here when the provider did not say so itself (it was taken with the reply).
        delivered();
    }
    result
}

/// The server took the message being sent (see [`when_delivered`]).
pub(crate) fn delivered() {
    if let Some(mut hook) = DELIVERED.with(|d| d.borrow_mut().take()) {
        hook();
    }
}

/// Whether what was asked for is not on the server (sent or deleted, say).
pub fn is_gone(error: &anyhow::Error) -> bool {
    error.is::<DraftGone>()
        || error
            .downcast_ref::<Answered>()
            .is_some_and(|e| e.code == 404)
}

/// For the step that sends: Gmail failing (5xx, or giving up on waiting) does not say that
/// the message was not sent.
pub(crate) fn while_sending(error: anyhow::Error) -> anyhow::Error {
    match error.downcast_ref::<Answered>() {
        Some(answer) if answer.code >= 500 || answer.code == 408 => error.context(MayHaveArrived),
        _ => error,
    }
}

/// For the steps before the one that sends: whatever became of them, nothing was sent.
pub(crate) fn before_sending(error: anyhow::Error) -> anyhow::Error {
    if error.is::<MayHaveArrived>() {
        return Offline.into();
    }
    error
}

/// Account ids: empty for the first account (stored as it always was), or a short random
/// hex id for each account added after it.
pub fn is_account_id(id: &str) -> bool {
    id.len() <= 16 && id.chars().all(|c| c.is_ascii_hexdigit())
}

/// A new id for an account being added.
pub fn new_account_id() -> Result<String> {
    random_hex(6)
}

/// Where a draft is once saved, from the save's answer. Gmail gives a draft a new message
/// at every save and, for one that is not a reply, often a new thread too: Drafts lists it
/// under `thread_id` from then on, and the draft keeps its `id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedDraft {
    pub id: String,
    pub message_id: String,
    /// The thread Drafts lists it in; empty where the provider did not say.
    pub thread_id: String,
}

/// A saved draft, opened for editing.
pub struct Draft {
    pub id: String,
    /// The thread Drafts lists it in; empty where it is not known.
    pub thread_id: String,
    /// Who it is from, as saved: the account or one of its aliases. `None` when the draft
    /// says no one (or nothing that is an address).
    pub from: Option<Person>,
    pub to: String,
    pub cc: String,
    pub bcc: String,
    /// Files already attached to the draft.
    pub attachments: Vec<Attachment>,
    pub subject: String,
    /// The part the user wrote (including any signature).
    pub body: String,
    /// The earlier message it quotes or forwards, kept collapsed in the composer.
    pub quoted: Option<String>,
    /// The draft's HTML, when it was written with formatting.
    pub html: Option<String>,
    pub reply: Option<ReplyTo>,
    /// The S/MIME protection it was saved asking for.
    pub protection: crate::smime::Protection,
}

impl From<&Draft> for Outgoing {
    /// The draft as it is sent: what was written with what it quotes below, the files kept
    /// on it, and the protection it asks for.
    fn from(draft: &Draft) -> Self {
        let mut body = draft.body.clone();
        if let Some(quoted) = &draft.quoted {
            body.push_str("\n\n");
            body.push_str(quoted);
        }
        Outgoing {
            to: draft.to.clone(),
            cc: draft.cc.clone(),
            bcc: draft.bcc.clone(),
            subject: draft.subject.clone(),
            body,
            html: draft.html.clone(),
            files: Vec::new(),
            kept: draft.attachments.clone(),
            reply: draft.reply.clone(),
            from: draft.from.clone(),
            reply_to: None,
            protection: draft.protection,
        }
    }
}

/// Splits a draft's text into what the user wrote and the quoted earlier message.
pub(crate) fn split_quote(text: &str) -> (String, Option<String>) {
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.iter().position(|line| {
        let line = line.trim();
        line.starts_with('>')
            || (line.starts_with("On ") && line.ends_with("wrote:"))
            || line.contains("Forwarded message")
            || line.starts_with("-----Original Message")
    });
    // The attribution above the first quoted line goes with the quote, also when it has no
    // "On " ("Ana wrote:") or Gmail's plain text wrapped it: "On …, Ana <ana@example.com>"
    // then "wrote:" on a line of its own.
    let start = start.map(|start| {
        let mut above = start;
        while above > 0 && lines[above - 1].trim().is_empty() {
            above -= 1;
        }
        let Some(last) = above.checked_sub(1) else {
            return start;
        };
        if !lines[last].trim_end().ends_with("wrote:") {
            return start;
        }
        match last.checked_sub(1) {
            Some(first) if lines[first].trim_start().starts_with("On ") => first,
            _ => last,
        }
    });
    let join = |part: &[&str]| part.join("\n").trim_end().to_string();
    match start {
        Some(start) => (
            join(&lines[..start]),
            Some(join(&lines[start..])).filter(|q| !q.is_empty()),
        ),
        None => (join(&lines), None),
    }
}

/// A message the user wrote.
#[derive(Clone, Default, serde::Serialize, Deserialize)]
pub struct Outgoing {
    pub to: String,
    pub cc: String,
    pub bcc: String,
    pub subject: String,
    pub body: String,
    /// The same message as HTML, when it was written with formatting.
    pub html: Option<String>,
    /// Files picked in the composer.
    pub files: Vec<OutgoingFile>,
    /// Attachments already on the draft being edited; downloaded again when it is saved.
    pub kept: Vec<Attachment>,
    pub reply: Option<ReplyTo>,
    /// Who it is from, when it is not the account's own address alone: one of its aliases
    /// (`settings::Alias`), or the account's address with a name. `None`: the account's
    /// address (Gmail fills in its name). Only the From header carries it: the SMTP
    /// envelope stays the account's address.
    #[serde(default)]
    pub from: Option<Person>,
    /// Where replies should go, when not to `from` (`AccountRef::reply_to`): written as
    /// Reply-To.
    #[serde(default)]
    pub reply_to: Option<Person>,
    /// Signed and/or encrypted with S/MIME (`smime::seal`).
    #[serde(default)]
    pub protection: crate::smime::Protection,
}

/// A file to attach, read into memory.
#[derive(Clone, serde::Serialize, Deserialize)]
pub struct OutgoingFile {
    pub name: String,
    pub mime: String,
    #[serde(with = "file_bytes")]
    pub bytes: Vec<u8>,
}

/// A file's bytes as base64 text: as a list of numbers, the JSON a message being sent is
/// kept as was 3.5 times their size. Reads that list too, from what was kept before.
mod file_bytes {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use serde::de::{Error, SeqAccess, Visitor};
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        struct Bytes;
        impl<'de> Visitor<'de> for Bytes {
            type Value = Vec<u8>;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("base64 text or a list of bytes")
            }

            fn visit_str<E: Error>(self, text: &str) -> Result<Vec<u8>, E> {
                STANDARD.decode(text).map_err(E::custom)
            }

            fn visit_bytes<E: Error>(self, bytes: &[u8]) -> Result<Vec<u8>, E> {
                Ok(bytes.to_vec())
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Vec<u8>, A::Error> {
                let mut bytes = Vec::with_capacity(list.size_hint().unwrap_or(0).min(1 << 20));
                while let Some(byte) = list.next_element::<u8>()? {
                    bytes.push(byte);
                }
                Ok(bytes)
            }
        }
        deserializer.deserialize_any(Bytes)
    }
}

/// Every address in a To, Cc or Bcc field, each validated.
pub fn addresses(list: &str) -> Result<Vec<String>> {
    let addresses: Vec<String> = list
        .split([',', ';'])
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(address_of)
        .collect();
    for address in &addresses {
        if !is_address(address) {
            bail!(
                "“{}” is not a valid email address.",
                sanitize_address(address)
            );
        }
    }
    Ok(addresses)
}

/// A content type for a file name, from its extension.
pub fn mime_for(name: &str) -> &'static str {
    let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "heic" => "image/heic",
        "svg" => "image/svg+xml",
        "txt" | "md" => "text/plain",
        "csv" => "text/csv",
        "html" | "htm" => "text/html",
        "zip" => "application/zip",
        "json" => "application/json",
        "doc" => "application/msword",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xls" => "application/vnd.ms-excel",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "ppt" => "application/vnd.ms-powerpoint",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "key" => "application/x-iwork-keynote-sffkey",
        "pages" => "application/x-iwork-pages-sffpages",
        "numbers" => "application/x-iwork-numbers-sffnumbers",
        "mp4" => "video/mp4",
        "mov" => "video/quicktime",
        "mp3" => "audio/mpeg",
        "ics" => "text/calendar",
        _ => "application/octet-stream",
    }
}

pub fn random_hex(bytes: usize) -> Result<String> {
    let mut buffer = vec![0u8; bytes];
    getrandom::fill(&mut buffer).map_err(|e| anyhow!("no secure random source: {e}"))?;
    Ok(buffer.iter().map(|b| format!("{b:02x}")).collect())
}

/// Appends `data` base64-encoded in 76-character lines.
/// A picture kept in outgoing HTML as a `data:` URL, sent as an inline part.
struct Picture {
    cid: String,
    mime: &'static str,
    bytes: Vec<u8>,
}

/// Decodes a `data:image/<kind>;base64,...` URL into its MIME type and bytes.
fn decode_data_image(url: &str) -> Option<(&'static str, Vec<u8>)> {
    use base64::engine::general_purpose::STANDARD;
    url.strip_prefix("data:image/")
        .and_then(|r| r.split_once(";base64,"))
        .and_then(|(kind, data)| {
            let mime = match kind.to_ascii_lowercase().as_str() {
                "png" => "image/png",
                "jpeg" | "jpg" => "image/jpeg",
                "gif" => "image/gif",
                "webp" => "image/webp",
                _ => return None,
            };
            Some((mime, STANDARD.decode(data).ok()?))
        })
}

/// Counts unique embedded `data:image/...` pictures in `html` and their total decoded size,
/// matching `embedded_pictures`.
fn inline_pictures_summary(html: &str) -> (usize, u64) {
    const PREFIX: &str = "src=\"data:image/";
    let html = &*crate::signature_pictures::embed(html);
    if !html.contains(PREFIX) {
        return (0, 0);
    }
    let mut seen: Vec<&str> = Vec::new();
    let mut bytes = 0u64;
    let mut rest = html;
    while let Some(at) = rest.find(PREFIX) {
        let value_start = at + "src=\"".len();
        let Some(len) = rest[value_start..].find('"') else {
            break;
        };
        let url = &rest[value_start..value_start + len];
        if !seen.contains(&url)
            && let Some((_, decoded)) = decode_data_image(url)
        {
            seen.push(url);
            bytes = bytes.saturating_add(decoded.len() as u64);
        }
        rest = &rest[value_start + len..];
    }
    (seen.len(), bytes)
}

/// `html` with each `src="data:image/…;base64,…"` (PNG, JPEG, GIF or WebP; how a read
/// message's embedded pictures are kept, and so a forward's), and each signature picture
/// (`nimbra-sig:`, `signature_pictures::embed`), pointing at an inline part
/// (`cid:`) instead, and those parts: Gmail and Outlook show no `data:` images in mail.
/// The same picture twice is one part. One that does not decode is left as it was.
fn embedded_pictures(html: &str) -> Result<(String, Vec<Picture>)> {
    const PREFIX: &str = "src=\"data:image/";
    // A signature's own picture (`signature_pictures`) goes the same way.
    let html = &*crate::signature_pictures::embed(html);
    if !html.contains(PREFIX) {
        return Ok((html.to_string(), Vec::new()));
    }
    let mut out = String::with_capacity(html.len());
    let mut pictures: Vec<(String, Picture)> = Vec::new();
    let mut rest = html;
    while let Some(at) = rest.find(PREFIX) {
        let value_start = at + "src=\"".len();
        let Some(len) = rest[value_start..].find('"') else {
            break;
        };
        let url = &rest[value_start..value_start + len];
        let decoded = decode_data_image(url);
        out.push_str(&rest[..value_start]);
        match decoded {
            Some((mime, bytes)) => {
                let cid = match pictures.iter().find(|(seen, _)| seen == url) {
                    Some((_, picture)) => picture.cid.clone(),
                    None => {
                        let cid = format!("{}@nimbra", random_hex(12)?);
                        let picture = Picture {
                            cid: cid.clone(),
                            mime,
                            bytes,
                        };
                        pictures.push((url.to_string(), picture));
                        cid
                    }
                };
                out.push_str("cid:");
                out.push_str(&cid);
            }
            None => out.push_str(url),
        }
        rest = &rest[value_start + len..];
    }
    out.push_str(rest);
    Ok((out, pictures.into_iter().map(|(_, p)| p).collect()))
}

pub(crate) fn push_base64(message: &mut String, data: &[u8]) {
    use base64::engine::general_purpose::STANDARD;
    let encoded = STANDARD.encode(data);
    for line in encoded.as_bytes().chunks(76) {
        message.push_str(std::str::from_utf8(line).unwrap_or_default());
        message.push_str("\r\n");
    }
}

/// The longest line a message may have, without its CRLF (RFC 5322).
const LINE_LIMIT: usize = 998;

/// A whole message (`message/rfc822`) as it can go in a part as it is: its encoding
/// ("7bit", or "8bit" for UTF-8) and its text with every line ending CRLF. `None` when
/// it cannot: bytes that are not UTF-8, a NUL, a lone CR, a line over 998 octets, or a
/// line that would end the part early (`boundary`).
fn message_as_is(bytes: &[u8], boundary: &str) -> Option<(&'static str, String)> {
    let text = std::str::from_utf8(bytes).ok()?;
    let ending = format!("--{boundary}");
    let mut out = String::with_capacity(text.len() + text.len() / 32 + 2);
    for line in text.split_inclusive('\n') {
        let line = line.strip_suffix('\n').unwrap_or(line);
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.len() > LINE_LIMIT || line.contains(['\0', '\r']) || line.starts_with(&ending) {
            return None;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    if out.is_empty() {
        return None;
    }
    let encoding = if out.is_ascii() { "7bit" } else { "8bit" };
    Some((encoding, out))
}

/// RFC 2231 file name parameter value: percent-encoded UTF-8.
pub(crate) fn encode_filename(name: &str) -> String {
    name.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

#[derive(Clone, serde::Serialize, Deserialize)]
pub struct ReplyTo {
    pub thread_id: String,
    /// Message-ID of the message being answered.
    pub message_id: String,
    /// The answered message's own References, oldest first: the reply's are these and its
    /// Message-ID, so the reply keeps the thread's root (RFC 5322 3.6.4). Empty where it is
    /// not known (a message kept before this was, until its thread is read again).
    #[serde(default)]
    pub references: Vec<String>,
}

/// The most Message-IDs a References header keeps: the thread's root and the closest.
pub(crate) const MAX_REFERENCES: usize = 200;

/// Message-IDs in the text of a References or In-Reply-To header, oldest first, each in
/// angle brackets; malformed ones are dropped.
pub(crate) fn message_ids(text: &str) -> Vec<String> {
    text.split('<')
        .skip(1)
        .filter_map(|part| part.split_once('>'))
        .map(|(id, _)| format!("<{}>", id.trim()))
        .filter(|id| id.len() > 2 && is_message_id(id))
        .collect()
}

/// At most `MAX_REFERENCES`: the first (the thread's root) and the last (the closest).
pub(crate) fn capped_references(mut references: Vec<String>) -> Vec<String> {
    if references.len() > MAX_REFERENCES {
        let tail = references.split_off(references.len() - (MAX_REFERENCES - 1));
        references.truncate(1);
        references.extend(tail);
    }
    references
}

impl ReplyTo {
    /// The reply's References: the answered message's own, then its Message-ID.
    pub(crate) fn references_header(&self) -> Vec<String> {
        let mut chain: Vec<String> = Vec::new();
        for id in &self.references {
            if is_message_id(id) && *id != self.message_id && !chain.contains(id) {
                chain.push(id.clone());
            }
        }
        chain.push(self.message_id.clone());
        capped_references(chain)
    }
}

impl Outgoing {
    /// To, Cc and Bcc, validated. Rejects anything that is not a plain address, which also
    /// rules out smuggling extra headers in through these fields.
    pub fn recipients(&self) -> Result<(Vec<String>, Vec<String>, Vec<String>)> {
        let (to, cc, bcc) = (
            addresses(&self.to)?,
            addresses(&self.cc)?,
            addresses(&self.bcc)?,
        );
        if to.is_empty() && cc.is_empty() && bcc.is_empty() {
            bail!("Add at least one recipient.");
        }
        Ok((to, cc, bcc))
    }

    /// Total decoded size of inline `data:image/...` pictures embedded in `html`.
    pub fn inline_image_size(&self) -> u64 {
        self.html
            .as_deref()
            .map_or(0, |html| inline_pictures_summary(html).1)
    }

    /// Whether `html` contains at least one valid inline `data:image/...` picture.
    pub fn has_inline_images(&self) -> bool {
        self.html
            .as_deref()
            .is_some_and(|html| inline_pictures_summary(html).0 > 0)
    }

    /// Total size of the attached files and inline embedded pictures.
    pub fn attachment_size(&self) -> u64 {
        self.files
            .iter()
            .map(|f| f.bytes.len() as u64)
            .sum::<u64>()
            .saturating_add(self.kept.iter().map(|a| a.size).sum::<u64>())
            .saturating_add(self.inline_image_size())
    }

    /// Builds the RFC 5322 message, with `extra` files (the kept ones, downloaded), as
    /// Gmail takes it: From only when `from` is set (Gmail fills in the account's own, and
    /// takes an alias it has verified), and no Date. A draft may still have no (or
    /// unfinished) recipients; a message being sent may not. Signed and encrypted with
    /// `keys` as `protection` asks.
    pub(crate) fn to_rfc822(
        &self,
        draft: bool,
        extra: &[OutgoingFile],
        keys: &crate::smime::Keys,
    ) -> Result<Vec<u8>> {
        let sender = self
            .from
            .as_ref()
            .map_or(keys.address(), |from| from.address.as_str());
        self.build(self.from.as_ref(), sender, draft, extra, keys)
    }

    /// The message, with a From header for `from` when given; sealed as from `sender`.
    fn build(
        &self,
        from: Option<&Person>,
        sender: &str,
        draft: bool,
        extra: &[OutgoingFile],
        keys: &crate::smime::Keys,
    ) -> Result<Vec<u8>> {
        use base64::engine::general_purpose::STANDARD;
        let (to, cc, bcc) = match self.recipients() {
            Ok(lists) => lists,
            Err(_) if draft => {
                let valid = |list: &str| -> Vec<String> {
                    list.split([',', ';'])
                        .map(|p| address_of(p.trim()))
                        .filter(|a| is_address(a))
                        .collect()
                };
                (valid(&self.to), valid(&self.cc), valid(&self.bcc))
            }
            Err(error) => return Err(error),
        };
        let files: Vec<&OutgoingFile> = self.files.iter().chain(extra).collect();
        // Pictures kept in the HTML itself (a forwarded message's) go as inline parts.
        let (html, pictures) = match &self.html {
            Some(html) => {
                let (html, pictures) = embedded_pictures(html)?;
                (Some(html), pictures)
            }
            None => (None, Vec::new()),
        };
        let size: u64 = files.iter().map(|f| f.bytes.len() as u64).sum::<u64>()
            + pictures.iter().map(|p| p.bytes.len() as u64).sum::<u64>();
        if size > ATTACHMENT_LIMIT {
            bail!("Attachments are over Gmail’s 25 MB limit.");
        }
        let mut message = String::new();
        if let Some(from) = from {
            message.push_str(&format!("From: {}\r\n", from_header(from)?));
        }
        if let Some(reply_to) = &self.reply_to {
            message.push_str(&format!("Reply-To: {}\r\n", from_header(reply_to)?));
        }
        for (name, list) in [("To", &to), ("Cc", &cc), ("Bcc", &bcc)] {
            if !list.is_empty() {
                message.push_str(&format!("{name}: {}\r\n", list.join(", ")));
            }
        }
        // Encoded-word form keeps the header ASCII and free of line breaks whatever was typed.
        message.push_str(&format!(
            "Subject: =?UTF-8?B?{}?=\r\n",
            STANDARD.encode(clean_header(&self.subject))
        ));
        if let Some(reply) = &self.reply
            && is_message_id(&reply.message_id)
        {
            message.push_str(&format!("In-Reply-To: {}\r\n", reply.message_id));
            // One ID a line: a long chain stays within the line limit.
            message.push_str(&format!(
                "References: {}\r\n",
                reply.references_header().join("\r\n ")
            ));
        }
        if draft && self.protection.any() {
            message.push_str(&format!(
                "{}: {}\r\n",
                crate::smime::PROTECTION_HEADER,
                self.protection.header_value()
            ));
        }
        message.push_str("MIME-Version: 1.0\r\n");
        // The body, with its own Content-* headers: what S/MIME signs and encrypts.
        let mut entity = String::new();
        let text = self.body.replace("\r\n", "\n").replace('\n', "\r\n");
        let body_part = |message: &mut String| -> Result<()> {
            match &html {
                Some(html) => {
                    let boundary = format!("alt-{}", random_hex(12)?);
                    message.push_str(&format!(
                        "Content-Type: multipart/alternative; boundary=\"{boundary}\"\r\n\r\n"
                    ));
                    message.push_str(&format!("--{boundary}\r\n"));
                    message.push_str("Content-Type: text/plain; charset=UTF-8\r\n");
                    message.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
                    push_base64(message, text.as_bytes());
                    message.push_str(&format!("--{boundary}\r\n"));
                    // With pictures: the HTML and its pictures together (multipart/related).
                    let related = if pictures.is_empty() {
                        None
                    } else {
                        Some(format!("rel-{}", random_hex(12)?))
                    };
                    if let Some(related) = &related {
                        message.push_str(&format!(
                            "Content-Type: multipart/related; boundary=\"{related}\"\r\n\r\n"
                        ));
                        message.push_str(&format!("--{related}\r\n"));
                    }
                    message.push_str("Content-Type: text/html; charset=UTF-8\r\n");
                    message.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
                    push_base64(message, html.as_bytes());
                    if let Some(related) = &related {
                        for picture in &pictures {
                            message.push_str(&format!("--{related}\r\n"));
                            message.push_str(&format!("Content-Type: {}\r\n", picture.mime));
                            message.push_str("Content-Transfer-Encoding: base64\r\n");
                            message.push_str(&format!("Content-ID: <{}>\r\n", picture.cid));
                            message.push_str("Content-Disposition: inline\r\n\r\n");
                            push_base64(message, &picture.bytes);
                        }
                        message.push_str(&format!("--{related}--\r\n"));
                    }
                    message.push_str(&format!("--{boundary}--\r\n"));
                }
                None => {
                    message.push_str("Content-Type: text/plain; charset=UTF-8\r\n");
                    message.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
                    push_base64(message, text.as_bytes());
                }
            }
            Ok(())
        };
        if files.is_empty() {
            body_part(&mut entity)?;
        } else {
            let boundary = format!("mixed-{}", random_hex(12)?);
            entity.push_str(&format!(
                "Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n"
            ));
            entity.push_str(&format!("--{boundary}\r\n"));
            body_part(&mut entity)?;
            for file in files {
                let name = safe_file_name(&file.name);
                // A content type that came from outside is only kept if it looks like one.
                let mime = if file.mime.len() < 100
                    && file.mime.contains('/')
                    && file
                        .mime
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "/.+-".contains(c))
                {
                    file.mime.as_str()
                } else {
                    "application/octet-stream"
                };
                // A message goes as it is (RFC 2046 has no base64 for message/rfc822), or,
                // when its bytes cannot, as a plain file.
                let whole = (mime == "message/rfc822")
                    .then(|| message_as_is(&file.bytes, &boundary))
                    .flatten();
                let mime = match whole {
                    None if mime == "message/rfc822" => "application/octet-stream",
                    _ => mime,
                };
                let encoded = encode_filename(&name);
                entity.push_str(&format!("--{boundary}\r\n"));
                entity.push_str(&format!("Content-Type: {mime}; name*=UTF-8''{encoded}\r\n"));
                entity.push_str(&format!(
                    "Content-Disposition: attachment; filename*=UTF-8''{encoded}\r\n"
                ));
                match whole {
                    Some((encoding, text)) => {
                        entity.push_str(&format!("Content-Transfer-Encoding: {encoding}\r\n\r\n"));
                        entity.push_str(&text);
                    }
                    None => {
                        entity.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
                        push_base64(&mut entity, &file.bytes);
                    }
                }
            }
            entity.push_str(&format!("--{boundary}--\r\n"));
        }
        let recipients: Vec<String> = to.into_iter().chain(cc).chain(bcc).collect();
        let entity = crate::smime::seal(
            entity.into_bytes(),
            self.protection,
            keys,
            sender,
            &recipients,
            draft,
        )?;
        let mut message = message.into_bytes();
        message.extend_from_slice(&entity);
        Ok(message)
    }
}

impl Outgoing {
    /// The message as it is sent over SMTP or saved over IMAP, where nothing fills in the
    /// headers Gmail adds: From (`from`, with its name), Date and Message-ID come first.
    /// Bcc stays only in a draft: in a sent message it would show every recipient who was
    /// meant to be hidden.
    pub(crate) fn to_rfc822_from(
        &self,
        from: &Person,
        message_id: &str,
        draft: bool,
        extra: &[OutgoingFile],
        keys: &crate::smime::Keys,
    ) -> Result<Vec<u8>> {
        let message = self.to_rfc822_with_bcc_from(from, message_id, draft, extra, keys)?;
        Ok(if draft {
            message
        } else {
            without_bcc(&message)
        })
    }

    /// The same, its Bcc header kept also when it is sent: for Microsoft Graph, which takes
    /// the recipients from the message and leaves Bcc out of what it delivers.
    pub(crate) fn to_rfc822_with_bcc_from(
        &self,
        from: &Person,
        message_id: &str,
        draft: bool,
        extra: &[OutgoingFile],
        keys: &crate::smime::Keys,
    ) -> Result<Vec<u8>> {
        if !is_message_id(message_id) {
            bail!("unexpected sender or message id");
        }
        let sender = from.address.clone();
        let from = from_header(from)?;
        let body = self.build(None, &sender, draft, extra, keys)?;
        let mut message = format!(
            "From: {from}\r\nDate: {}\r\nMessage-ID: {message_id}\r\n",
            chrono::Local::now().to_rfc2822()
        )
        .into_bytes();
        message.extend_from_slice(&body);
        Ok(message)
    }
}

/// The most delivery addresses read from one message.
const MAX_DELIVERED_TO: usize = 20;

/// The addresses a message was delivered to, from its Delivered-To headers' values,
/// topmost (the last hop's) first, else from its X-Original-To ones (Postfix's): only
/// plain addresses, each once (any case).
pub(crate) fn delivered_to(delivered: &[String], original: &[String]) -> Vec<String> {
    let of = |values: &[String]| -> Vec<String> {
        let mut addresses: Vec<String> = Vec::new();
        for value in values {
            let address = address_of(value);
            if addresses.len() < MAX_DELIVERED_TO
                && is_address(&address)
                && !addresses.iter().any(|a| a.eq_ignore_ascii_case(&address))
            {
                addresses.push(address);
            }
        }
        addresses
    };
    let addresses = of(delivered);
    if addresses.is_empty() {
        of(original)
    } else {
        addresses
    }
}

/// The longest display name written in a From header, in characters.
const FROM_NAME_CHARS: usize = 100;

/// A From header's value for `from`: the bare address when it has no name, else the name
/// and the address in angle brackets. A name in plain ASCII is written as it is, or in
/// quotes (with `\` and `"` escaped) when it holds anything but letters, digits, spaces and
/// the few marks an atom allows; any other name is RFC 2047 encoded words (UTF-8, base64),
/// each under 76 characters. The address must be a plain one (`is_address`): nothing typed
/// can break out of the header.
pub(crate) fn from_header(from: &Person) -> Result<String> {
    let address = from.address.trim();
    if !is_address(address) {
        bail!("unexpected sender or message id");
    }
    let name: String = clean_header(&from.name)
        .chars()
        .take(FROM_NAME_CHARS)
        .collect();
    let name = name.trim();
    if name.is_empty() {
        return Ok(address.to_string());
    }
    let atext = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+-/=?^_`{|}~ ".contains(c);
    let phrase = if name.chars().all(atext) {
        name.to_string()
    } else if name.chars().all(|c| c.is_ascii() && !c.is_ascii_control()) {
        format!("\"{}\"", name.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        encoded_words(name)
    };
    Ok(format!("{phrase} <{address}>"))
}

/// Text as RFC 2047 encoded words (UTF-8, base64), split between characters so that each
/// word stays under the 75 characters it may have.
fn encoded_words(text: &str) -> String {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    // 45 bytes are 60 in base64: with "=?UTF-8?B?" and "?=", 72 in all.
    const CHUNK: usize = 45;
    let mut words = Vec::new();
    let mut chunk = String::new();
    for c in text.chars() {
        if chunk.len() + c.len_utf8() > CHUNK {
            words.push(format!("=?UTF-8?B?{}?=", STANDARD.encode(&chunk)));
            chunk.clear();
        }
        chunk.push(c);
    }
    if !chunk.is_empty() {
        words.push(format!("=?UTF-8?B?{}?=", STANDARD.encode(&chunk)));
    }
    words.join(" ")
}

/// A new Message-ID for a message sent from `from` (its domain after the random part).
pub(crate) fn new_message_id(from: &str) -> Result<String> {
    let domain = from.rsplit_once('@').map_or("nimbra.invalid", |(_, d)| d);
    Ok(format!("<{}@{domain}>", random_hex(16)?))
}

/// The message without its Bcc header (only the header block is looked at).
pub(crate) fn without_bcc(message: &[u8]) -> Vec<u8> {
    let end = message
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(message.len(), |at| at + 2);
    let (head, body) = message.split_at(end);
    let mut out = Vec::with_capacity(message.len());
    let mut skipping = false;
    for line in head.split_inclusive(|&b| b == b'\n') {
        let folded = line.first().is_some_and(|b| *b == b' ' || *b == b'\t');
        if !folded {
            skipping = line.len() >= 4 && line[..4].eq_ignore_ascii_case(b"bcc:");
        }
        if !skipping {
            out.extend_from_slice(line);
        }
    }
    out.extend_from_slice(body);
    out
}

/// Collapses a typed header value to one line without control characters.
pub(crate) fn clean_header(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// `Name <a@b.co>` or `a@b.co` to `a@b.co`.
/// A sender or recipient: display name (may be empty) and address.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, Deserialize)]
pub struct Person {
    pub name: String,
    pub address: String,
}

impl Person {
    /// The name if there is one, else the address.
    pub fn label(&self) -> &str {
        if self.name.is_empty() {
            &self.address
        } else {
            &self.name
        }
    }
}

/// A file attached to a message.
#[derive(Clone, Debug, PartialEq, serde::Serialize, Deserialize)]
pub struct Attachment {
    /// Gmail's id of the message it belongs to.
    pub message_id: String,
    pub attachment_id: String,
    pub name: String,
    pub mime: String,
    pub size: u64,
    /// The Message-ID header of the message it belongs to, in angle brackets: an IMAP
    /// forward's file is found by it when the message moved since (desktop#739). `None`
    /// where not known (Gmail's, or one kept before this was).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rfc_message_id: Option<String>,
}

/// The attachment id that stands for a whole message as it arrived: `Provider::download`
/// gives its raw bytes (RFC 5322), for forwarding it as an attachment.
pub const ORIGINAL: &str = "nimbra-original";

impl Attachment {
    /// The whole message `message_key` (`Message::key`) as an attachment, `message/rfc822`
    /// named after its subject ("Message.eml" when it has none). Its size is not known
    /// until it is downloaded.
    pub fn original(message_key: &str, subject: &str) -> Attachment {
        let subject = clean_header(subject);
        let subject = subject.trim();
        let name = if subject.is_empty() {
            "Message".to_string()
        } else {
            safe_file_name(subject)
        };
        Attachment {
            message_id: message_key.to_string(),
            attachment_id: ORIGINAL.to_string(),
            name: format!("{name}.eml"),
            mime: "message/rfc822".to_string(),
            size: 0,
            rfc_message_id: None,
        }
    }
}

pub(crate) fn person(value: &str) -> Person {
    let address = address_of(value);
    let name = value
        .split('<')
        .next()
        .unwrap_or("")
        .trim()
        .trim_matches('"')
        .trim()
        .to_string();
    let name = if name == address { String::new() } else { name };
    Person {
        name: decode_entities(&name),
        address,
    }
}

/// Splits an address list on commas that are not inside quotes, keeping valid addresses.
pub(crate) fn people(list: &str) -> Vec<Person> {
    let mut parts = Vec::new();
    let (mut start, mut quoted) = (0, false);
    for (i, c) in list.char_indices() {
        match c {
            '"' => quoted = !quoted,
            ',' if !quoted => {
                parts.push(&list[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&list[start..]);
    parts
        .into_iter()
        .filter(|p| !p.trim().is_empty())
        .map(person)
        .filter(|p| is_address(&p.address))
        .collect()
}

/// A file name that is safe to create in a folder: no path separators, no leading dots,
/// no control characters, nothing invisible that reorders or hides its letters (a
/// right-to-left override turns "fdp.app" into "ppa.pdf"), and not too long.
pub fn safe_file_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|&c| !is_format(c))
        .map(|c| {
            if c.is_control() || "/\\:".contains(c) {
                '_'
            } else {
                c
            }
        })
        .collect();
    let cleaned = cleaned.trim().trim_start_matches('.').trim();
    let cleaned: String = cleaned.chars().take(120).collect();
    if cleaned.is_empty() {
        "attachment".to_string()
    } else {
        cleaned
    }
}

/// Unicode's invisible format characters (category Cf), except the joiners some scripts
/// and emoji need to be spelled right.
fn is_format(c: char) -> bool {
    matches!(
        c,
        '\u{AD}'
            | '\u{600}'..='\u{605}'
            | '\u{61C}'
            | '\u{6DD}'
            | '\u{70F}'
            | '\u{890}'..='\u{891}'
            | '\u{8E2}'
            | '\u{180E}'
            | '\u{200B}'
            | '\u{200E}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

/// The largest HTML body shown in the web view: reports with big tables, inline CSS and
/// SVG run to several megabytes. Larger ones stay in the native reader only.
pub const MAX_HTML_BYTES: usize = 16 * 1024 * 1024;
/// How much of an HTML body is read natively (text, styled blocks, previews): the web view
/// shows the rest.
pub const MAX_READ_HTML_BYTES: usize = 2 * 1024 * 1024;
/// How much embedded images (`cid:` links) may add to a message's HTML.
pub const INLINE_IMAGE_BUDGET: usize = 24 * 1024 * 1024;

/// At most `max` bytes of `text`, cut at a character boundary.
pub fn prefix(text: &str, max: usize) -> &str {
    let mut end = max.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.get(..end).unwrap_or_default()
}

/// Whether one of `html` shows the part with this Content-ID (`<id>` or `id`) through a
/// `cid:` link: an image in the body, not a file, whatever its disposition says.
pub fn shown_by_cid<'a>(mut html: impl Iterator<Item = &'a str>, content_id: &str) -> bool {
    let cid = content_id.trim().trim_matches(['<', '>']).trim();
    if cid.is_empty() {
        return false;
    }
    let link = format!("cid:{cid}");
    html.any(|html| html.contains(&link))
}

/// Replaces every `cid:` link to one embedded image with its data, when what that adds fits
/// in `budget`, which it then takes from. Counted per link: one image linked a thousand
/// times would otherwise grow the HTML a thousandfold.
pub fn inline_image(
    html: &mut String,
    cid: &str,
    mime: &str,
    bytes: &[u8],
    budget: &mut usize,
) -> bool {
    let reference = format!("cid:{cid}");
    let links = html.matches(&reference).count();
    let data_len = base64::encoded_len(bytes.len(), true)
        .unwrap_or(usize::MAX)
        .saturating_add(format!("data:{mime};base64,").len());
    let Some(cost) = data_len.checked_mul(links).filter(|cost| *cost <= *budget) else {
        return false;
    };
    *budget -= cost;
    let data = format!(
        "data:{mime};base64,{}",
        base64::engine::general_purpose::STANDARD.encode(bytes)
    );
    *html = html.replace(&reference, &data);
    true
}

/// The message a `mailto:` unsubscribe link asks for.
pub struct UnsubscribeMail {
    pub to: String,
    pub subject: String,
    pub body: String,
}

/// Reads a `mailto:` unsubscribe link (RFC 6068). The sender wrote it, so only one address,
/// a subject and a plain-text body are taken from it: never a Cc or a Bcc.
pub fn unsubscribe_mail(link: &str) -> Option<UnsubscribeMail> {
    let url = url::Url::parse(link)
        .ok()
        .filter(|u| u.scheme() == "mailto")?;
    // In a mailto a plus is a plus, not a space as in a form.
    let decode = |query: String| -> Vec<(String, String)> {
        url::form_urlencoded::parse(query.replace('+', "%2B").as_bytes())
            .map(|(key, value)| (key.to_ascii_lowercase(), value.into_owned()))
            .collect()
    };
    let to = decode(format!("to={}", url.path())).into_iter().next()?.1;
    if to.contains([',', ';', '<', '>']) || !is_address(&to) {
        return None;
    }
    let fields = decode(url.query().unwrap_or("").to_string());
    let field = |name: &str| fields.iter().find(|(key, _)| key == name).map(|(_, v)| v);
    let subject: String = field("subject")
        .map_or("unsubscribe", String::as_str)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(300)
        .collect();
    let body: String = field("body")
        .map_or("", String::as_str)
        .chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .take(2000)
        .collect();
    Some(UnsubscribeMail {
        to,
        subject: if subject.trim().is_empty() {
            "unsubscribe".into()
        } else {
            subject
        },
        body,
    })
}

/// The best way out of a mailing list: an https link if offered, else a mailto address.
pub(crate) fn unsubscribe_link(header: &str) -> Option<String> {
    // Each is in angle brackets (RFC 2369): commas may be inside one, and so may the
    // whitespace of a folded header, which is not part of it. Some senders omit them.
    let links: Vec<String> = if header.contains('<') {
        header
            .split('<')
            .skip(1)
            .filter_map(|part| part.split_once('>'))
            .map(|(link, _)| link.split_ascii_whitespace().collect())
            .collect()
    } else {
        header.split(',').map(|p| p.trim().to_string()).collect()
    };
    links
        .iter()
        .find(|l| l.to_ascii_lowercase().starts_with("https://"))
        .or_else(|| {
            links
                .iter()
                .find(|l| l.to_ascii_lowercase().starts_with("mailto:"))
        })
        .filter(|l| l.len() <= 2000 && !l.chars().any(|c| c.is_whitespace() || c.is_control()))
        .map(|l| l.to_string())
}

pub fn address_of(value: &str) -> String {
    let value = value.trim();
    match (value.rfind('<'), value.rfind('>')) {
        (Some(open), Some(close)) if open < close => value[open + 1..close].trim().to_string(),
        _ => value.to_string(),
    }
}

/// A deliberately strict address check: one `@`, a dotted domain, and only characters
/// that cannot break out of a header.
pub fn is_address(address: &str) -> bool {
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    let ok = |part: &str, extra: &str| {
        !part.is_empty()
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
    };
    address.len() <= 254
        && ok(local, ".!#$%&'*+/=?^_`{|}~-")
        && ok(domain, ".-")
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
}

/// The search word for mail exchanged with someone: `with:` and their address, which
/// finds what they sent, and what was sent to them or copied to them (From, To or Cc).
/// Gmail has no `with:` of its own; each provider's search turns it into its own words
/// (`gmail_query`, and IMAP SEARCH's `OR`). `None` when it is not one address that can be
/// searched for this way.
pub fn people_search_query(address: &str) -> Option<String> {
    searchable_address(address).map(|address| format!("with:{address}"))
}

/// An address a `with:` word can hold: one `is_address` passes, without the braces that
/// would close Gmail's group of words around it.
pub(crate) fn searchable_address(address: &str) -> Option<&str> {
    let address = address.trim();
    (is_address(address) && !address.contains(['{', '}'])).then_some(address)
}

/// Gmail's word for a search that looks everywhere, Trash and Spam too.
pub const ANYWHERE: &str = "in:anywhere";

/// Whether a search looks in Trash and Spam too: it has Gmail's `in:anywhere` (any case).
/// Gmail reads the word itself; IMAP and JMAP search their Trash and Junk for it.
pub fn searches_anywhere(query: &str) -> bool {
    query
        .split_whitespace()
        .any(|word| word.eq_ignore_ascii_case(ANYWHERE))
}

/// A Message-ID in the one form Nimbra keeps and compares them in: trimmed, in angle
/// brackets (added when it came without), or `None` when it is not one (`is_message_id`).
/// Its letters keep their case: a Message-ID's left part is case-sensitive.
pub fn normal_message_id(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let inner = raw
        .strip_prefix('<')
        .and_then(|rest| rest.strip_suffix('>'))
        .unwrap_or(raw)
        .trim();
    let id = format!("<{inner}>");
    (!inner.is_empty() && !inner.contains(['<', '>']) && is_message_id(&id)).then_some(id)
}

pub(crate) fn is_message_id(value: &str) -> bool {
    value.len() <= 998
        && value.starts_with('<')
        && value.ends_with('>')
        && value.chars().all(|c| c.is_ascii_graphic())
}

/// How a message row's id starts (`message_row_id`), to tell it from a thread's.
pub const MESSAGE_ROW: &str = "m:";

/// The row id of one message listed on its own (`Provider::messages_page`): `m:`, its
/// thread's id, `:` and the provider's id of the message (Gmail's message id, the hash of
/// an IMAP message's Message-ID, a JMAP email id). Never a thread's id, so whatever is
/// kept by row id (the mail store, pending changes, snoozes) never takes a message for its
/// thread, and a change or delete given this id touches only the message
/// (`Provider::change`, `relabel`, `delete_thread`).
pub fn message_row_id(thread: &str, message: &str) -> String {
    format!("{MESSAGE_ROW}{thread}:{message}")
}

/// Whether a row's id is a message row's (`message_row_id`): every id that starts with
/// `MESSAGE_ROW` is, well formed or not (`message_row` reads the well formed ones), and no
/// provider hands out a thread id that does. The mail store says the same in SQL.
pub fn is_message_row(id: &str) -> bool {
    id.starts_with(MESSAGE_ROW)
}

/// A message row's thread id and message id (`message_row_id`), or `None` for a thread's
/// row (and for a message row's id that is not well formed). A message id never has a colon in it (a JMAP thread id may), so the last one ends
/// the thread's.
pub fn message_row(id: &str) -> Option<(&str, &str)> {
    let (thread, message) = id.strip_prefix(MESSAGE_ROW)?.rsplit_once(':')?;
    (!thread.is_empty() && !message.is_empty()).then_some((thread, message))
}

/// The thread a row is in: a thread's row is its own; a message row's, its thread's.
pub fn thread_of_row(id: &str) -> &str {
    message_row(id).map_or(id, |(thread, _)| thread)
}

/// The mailboxes the sidebar can show.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum View {
    /// One mailbox of every signed-in account together, listed account by account as its
    /// `base`. Made with `View::every`, it holds the base's `number`. All inboxes is
    /// `View::ALL_INBOXES`, every account's Inbox.
    Every(usize),
    Inbox,
    /// Gmail's inbox categories.
    Primary,
    Updates,
    Promotions,
    Social,
    /// One of the user's own labels, by position in the fetched label list.
    Label(usize),
    /// Results of a search; the query travels alongside.
    Search,
    Starred,
    Snoozed,
    /// Threads put away until later unless someone replies (kept on this Mac).
    Reminders,
    /// Messages waiting to be sent later (kept on this Mac, by the app that sends them).
    Scheduled,
    Drafts,
    Sent,
    Done,
    /// Everything except Spam and Trash.
    AllMail,
    Important,
    Spam,
    Trash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, Deserialize)]
pub enum Change {
    Archive,
    Unarchive,
    Trash,
    Untrash,
    Star,
    Unstar,
    MarkRead,
    MarkUnread,
    Spam,
    NotSpam,
}

impl Change {
    /// The change that reverses this one, for undo.
    pub fn inverse(self) -> Option<Change> {
        match self {
            Change::Archive => Some(Change::Unarchive),
            Change::Unarchive => Some(Change::Archive),
            Change::Trash => Some(Change::Untrash),
            Change::Untrash => Some(Change::Trash),
            Change::Star => Some(Change::Unstar),
            Change::Unstar => Some(Change::Star),
            Change::MarkRead | Change::MarkUnread => None,
            Change::Spam => Some(Change::NotSpam),
            Change::NotSpam => Some(Change::Spam),
        }
    }
}

#[derive(Clone, serde::Serialize, Deserialize)]
pub struct Label {
    pub id: String,
    pub name: String,
    /// Its colour as the mail server keeps it (`#rrggbb`, `label_colors`): Gmail's labels
    /// have one, if it was given one. `None` elsewhere: a colour picked there is kept on
    /// the device (`Settings::label_colors`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    /// On Proton Mail Bridge, which of its two places it is in: its folders ("Folders/Work",
    /// where a message is in one at most) or its labels ("Labels/Todo", any number). Its
    /// name is the whole one; `Proton::shown` is it without Bridge's part. `None` on any
    /// other server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proton: Option<Proton>,
    /// The shared mailbox it is a folder of (`Shared`): listed under that mailbox, never
    /// among the account's own labels. `None` for the account's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared: Option<Shared>,
    /// One of the server's own folders that it lists like the user's, and refuses to rename
    /// or delete: NetEase's Ads, Subscriptions and Virus folders. The apps offer neither.
    /// `false` for the user's own.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fixed: bool,
    /// What it is on the server: a folder (or Gmail's label, Proton's place), or a tag the
    /// server keeps as a keyword on each message (IMAP, `Provider::keeps_tags`). A tag
    /// never moves a message: adding or removing it leaves the message where it is.
    #[serde(default, skip_serializing_if = "LabelKind::is_folder")]
    pub kind: LabelKind,
}

/// What a label is on the server (`Label::kind`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LabelKind {
    /// A folder, or a label the server keeps as one (Gmail's, Proton Bridge's).
    #[default]
    Folder,
    /// A tag kept as an IMAP keyword on each message: any number per message, and adding
    /// or removing one never moves the message.
    Tag,
}

impl LabelKind {
    /// Whether it is a folder (`LabelKind::Folder`).
    pub fn is_folder(&self) -> bool {
        *self == LabelKind::Folder
    }
}

impl Label {
    /// A label without a colour.
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Label {
        Label {
            id: id.into(),
            name: name.into(),
            color: None,
            proton: None,
            shared: None,
            fixed: false,
            kind: LabelKind::Folder,
        }
    }

    /// A tag (`LabelKind::Tag`) without a colour.
    pub fn tag(id: impl Into<String>, name: impl Into<String>) -> Label {
        Label {
            kind: LabelKind::Tag,
            ..Label::new(id, name)
        }
    }

    /// Whether it is a tag (`LabelKind::Tag`) rather than a folder.
    pub fn is_tag(&self) -> bool {
        self.kind == LabelKind::Tag
    }

    /// Whether its count is every thread rather than the unread ones: a shared mailbox's
    /// Drafts, as the account's own Drafts (`listing::count_of`).
    pub fn counts_total(&self) -> bool {
        self.shared
            .as_ref()
            .is_some_and(|shared| shared.role == Some(Role::Drafts))
    }
}

/// The label every row from a shared mailbox carries (`Shared`), beside its folders' own:
/// such a row is listed only in those folders (`View::Label`), never in the account's
/// Inbox, Starred, Sent, Drafts, Done, All Mail, Snoozed, Trash or Spam, nor in All
/// Inboxes, the badge or notifications.
pub const SHARED: &str = "SHARED";

/// A mailbox the account can open beside its own, such as a team's or another user's (a
/// JMAP account that is not the user's own, an IMAP folder under the "other users" or
/// "shared" namespace). Each of its folders is a label with this set.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Shared {
    /// Its id, the same for each of its folders and stable from one listing to the next.
    pub group: String,
    /// Its name as the apps show it.
    pub name: String,
    /// What the folder is for in it: its inbox, Sent, Drafts and so on. `None` for its
    /// other folders.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<Role>,
}

/// What a shared mailbox's folder is for (`Shared::role`). Such a folder never has the
/// account's own system label (`INBOX`, `SENT`, `DRAFT`, `TRASH`, `SPAM`, `ARCHIVE`), so
/// it stays out of the account's own mailboxes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Inbox,
    Sent,
    Drafts,
    Trash,
    Spam,
    Archive,
}

/// Proton Mail Bridge's two places for the user's own mailboxes. Bridge lists "Folders" and
/// "Labels" themselves as not selectable, with each of the user's folders inside the first
/// ("Folders/Work") and each label inside the second ("Labels/Todo"). A message is in one
/// folder at most (the inbox, Archive, Sent, Spam and Trash are folders too) and has any
/// number of labels: copied into a label it keeps its folder, and taken out of one it
/// loses that label alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proton {
    Folders,
    Labels,
}

impl Proton {
    pub const BOTH: [Proton; 2] = [Proton::Folders, Proton::Labels];

    /// Its name on the server, which its mailboxes' names start with, then "/".
    pub fn holder(self) -> &'static str {
        match self {
            Proton::Folders => "Folders",
            Proton::Labels => "Labels",
        }
    }

    /// The one named `name` on the server.
    pub fn named(name: &str) -> Option<Proton> {
        Self::BOTH.into_iter().find(|place| place.holder() == name)
    }

    /// Which of the two a mailbox is in, and its name there: (Folders, "Work/Clients") for
    /// "Folders/Work/Clients". None for the two themselves and anything else.
    pub fn part(name: &str) -> Option<(Proton, &str)> {
        Self::BOTH.into_iter().find_map(|place| {
            let rest = name.strip_prefix(place.holder())?.strip_prefix('/')?;
            (!rest.is_empty()).then_some((place, rest))
        })
    }

    /// A mailbox's name as the apps show it: without Bridge's part ("Work" for
    /// "Folders/Work"); any other name as it is.
    pub fn shown(name: &str) -> &str {
        Self::part(name).map_or(name, |(_, rest)| rest)
    }

    /// `name` (a path, "Work" or "Work/Clients") inside this one: "Folders/Work". One
    /// already inside either stays as it is.
    pub fn inside(self, name: &str) -> String {
        if Self::part(name).is_some() {
            name.to_string()
        } else {
            format!("{}/{name}", self.holder())
        }
    }
}

/// What a thread's row says is attached (`Provider::attachment_flags`): files
/// (`Summary::has_attachments`) and an invitation (`Summary::has_invite`), each `None` when
/// not known.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Attached {
    pub files: Option<bool>,
    pub invite: Option<bool>,
}

/// Whether a part is a calendar invitation (`Summary::has_invite`): one named `.ics`, or a
/// calendar's type (`text/calendar`, `application/ics`) with no name. A file only typed as
/// a calendar under another name stays a file.
pub fn is_invite_file(name: &str, mime: &str) -> bool {
    let (name, mime) = (name.trim(), mime.trim());
    let calendar =
        mime.eq_ignore_ascii_case("text/calendar") || mime.eq_ignore_ascii_case("application/ics");
    name.to_ascii_lowercase().ends_with(".ics") || (calendar && name.is_empty())
}

/// A thread's side of what each of its messages says (`Summary::has_attachments`,
/// `Summary::has_invite`): any one is enough; none only once every message says.
pub(crate) fn any_of(each: impl IntoIterator<Item = Option<bool>>) -> Option<bool> {
    let mut known = true;
    for one in each {
        match one {
            Some(true) => return Some(true),
            None => known = false,
            Some(false) => {}
        }
    }
    known.then_some(false)
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Summary {
    pub id: String,
    /// Who the row names: the latest message's sender, or in Sent and Drafts its first
    /// recipient.
    pub sender: String,
    /// The address of whoever `sender` names, as written (empty when the message has none).
    #[serde(default)]
    pub sender_address: String,
    /// The sender's domain when the latest message passed DMARC for it (`dmarc_domain`),
    /// so a brand logo may stand for the sender (`bimi`). `None` for a recipient's row.
    #[serde(default)]
    pub brand_domain: Option<String>,
    /// Whether the latest message's sender is vouched for (`authenticity`). `Unknown` for
    /// a recipient's row and for rows kept before it was read.
    #[serde(default)]
    pub authenticity: Authenticity,
    pub subject: String,
    pub snippet: String,
    pub timestamp_ms: i64,
    pub message_count: usize,
    pub unread: bool,
    pub starred: bool,
    /// Every label on any message in the thread, to tell which mailboxes it belongs to.
    pub labels: Vec<String>,
    /// Each message's own, for the mailboxes that are searches (`View::takes`).
    pub message_labels: Vec<Vec<String>>,
    /// Each message's sender, as a bare lowercase address (for blocked senders).
    #[serde(default)]
    pub senders: Vec<String>,
    /// Its messages' Message-IDs (`normal_message_id`), for links to an email (`links`):
    /// the store keeps them (`MailStore::find_message`). Empty when the provider gave none,
    /// or for a row kept before they were asked for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub message_ids: Vec<String>,
    /// Whether any of its messages has files attached other than an invitation's calendar
    /// (`is_invite_file`; images shown in the body are not files either), for a paperclip:
    /// an invitation alone shows only its calendar (`has_invite`). Gmail answers it for a
    /// page at a time (`has:attachment`), IMAP from each message's parts. `None` when not
    /// known: not answered yet, or a row kept before it was.
    #[serde(default)]
    pub has_attachments: Option<bool>,
    /// Whether any of its messages carries a calendar invitation (`is_invite_file`: an
    /// `.ics` file or a nameless calendar part), for a calendar on its row. Known and asked
    /// as `has_attachments` is (Gmail: `filename:ics`).
    #[serde(default)]
    pub has_invite: Option<bool>,
    /// Who each message was from and to, for address suggestions (`contacts.rs`), which
    /// learn them as the row is fetched. Not kept with the row: what was learnt is kept.
    #[serde(skip)]
    pub people: Vec<Met>,
}

/// The people of one message, for address suggestions (`contacts.rs`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Met {
    pub from: Person,
    pub to: Vec<Person>,
    pub cc: Vec<Person>,
    pub timestamp_ms: i64,
    /// Sent from the account (in Sent). One from its own address counts as well.
    #[serde(default)]
    pub sent: bool,
}

/// Who a list row can name (`Row::cast`), each person once by address: its messages'
/// senders, newest first, and the recipients (To, then Cc) of the latest message the
/// account sent, or else of the latest, for Sent and Drafts.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Cast {
    pub senders: Vec<Person>,
    pub recipients: Vec<Person>,
}

impl Cast {
    /// From each message's people (`Summary::people`), oldest first.
    pub fn of(people: &[Met]) -> Self {
        let mut cast = Cast::default();
        for met in people.iter().rev() {
            once(&mut cast.senders, &met.from);
        }
        if let Some(latest) = people.iter().rev().find(|m| m.sent).or(people.last()) {
            for person in latest.to.iter().chain(&latest.cc) {
                once(&mut cast.recipients, person);
            }
        }
        cast
    }

    pub fn is_empty(&self) -> bool {
        self.senders.is_empty() && self.recipients.is_empty()
    }
}

/// Adds `person` to `people` unless their address is there already (a name it lacked is
/// taken from them) or they have none.
fn once(people: &mut Vec<Person>, person: &Person) {
    let address = person.address.trim();
    if address.is_empty() {
        return;
    }
    match people
        .iter_mut()
        .find(|p| p.address.eq_ignore_ascii_case(address))
    {
        Some(known) if known.name.is_empty() => known.name = person.name.trim().to_string(),
        Some(_) => {}
        None => people.push(Person {
            name: person.name.trim().to_string(),
            address: address.to_string(),
        }),
    }
}

pub struct Message {
    /// The provider's id of the message: Gmail's message id, the IMAP or JMAP key that
    /// `Provider::download` takes.
    pub key: String,
    pub from: Person,
    pub to: Vec<Person>,
    pub cc: Vec<Person>,
    /// Who it was sent to unseen, when the mail says: only a sender's own copy does (Gmail
    /// keeps it there; a copy saved over IMAP leaves it out).
    pub bcc: Vec<Person>,
    pub reply_to: Option<Person>,
    pub attachments: Vec<Attachment>,
    /// Where to unsubscribe (`https:` or `mailto:`), from the List-Unsubscribe header.
    pub unsubscribe: Option<String>,
    /// The sender's bare email address, for replying.
    pub address: String,
    /// The RFC 5322 Message-ID header, for threading a reply.
    pub message_id: String,
    /// Its References header, oldest first, for a reply's (`ReplyTo::references`).
    pub references: Vec<String>,
    /// Everyone else the message was addressed to (To and Cc), for reply-all.
    pub others: Vec<String>,
    /// The addresses it was delivered to, as its Delivered-To headers say (topmost first;
    /// X-Original-To where there is none): which of the user's addresses it reached when
    /// that is in neither To nor Cc (`composing::sent_to`).
    pub delivered_to: Vec<String>,
    pub sender: String,
    pub snippet: String,
    pub timestamp_ms: i64,
    pub blocks: Vec<crate::rich::Block>,
    /// The original HTML body, if the message has one, for "Show original".
    pub html: Option<String>,
    /// Whether its sender is vouched for (`authenticity`).
    pub authenticity: Authenticity,
    /// The account's own copy of what the user wrote: Gmail labels it `SENT` or `DRAFT`,
    /// or over IMAP a copy of it is in the Sent or Drafts mailbox. Mail that arrived, mail
    /// to self as received, and anything not known is false, so the account's picture shows
    /// on it only as `accounts::Held::Received` allows.
    pub own_copy: bool,
    /// Not read yet: no copy of it that arrived is (the account's own Sent or Drafts copy never counts).
    /// Set by the backend; a thread opens on these (`listing::Earlier::expanded`).
    pub unread: bool,
    /// In Trash or Spam (every copy of it, over IMAP and JMAP), else `None`. A conversation
    /// listed elsewhere sets these aside, as Gmail does, and one listed in Trash or Spam shows
    /// only those (`listing::Row::fill`).
    pub bin: Option<Bin>,
    /// Its S/MIME signature and encryption, as checked when it was read.
    pub security: crate::smime::Security,
}

/// The most an empty of Trash or Spam deletes at once (`Provider::empty_bin`): what is past
/// it is left for the next.
pub const MOST_EMPTIED: usize = 100_000;

/// Where a message is set aside: Trash or Spam.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Bin {
    Trash,
    Spam,
}

impl Bin {
    /// A message's, from its labels: Trash wins over Spam, as a trashed message is gone.
    pub fn of_labels(labels: &[String]) -> Option<Bin> {
        if labels.iter().any(|l| l == "TRASH") {
            Some(Bin::Trash)
        } else if labels.iter().any(|l| l == "SPAM") {
            Some(Bin::Spam)
        } else {
            None
        }
    }

    /// The messages a mailbox shows of a conversation: Trash its trashed ones, Spam its
    /// spam, every other mailbox the rest (`None`). A shared mailbox's messages are in
    /// neither (its Trash and Spam are folders of its own, `Role`), so its folders show
    /// all of them.
    pub fn of_view(view: View) -> Option<Bin> {
        match view.base() {
            View::Trash => Some(Bin::Trash),
            View::Spam => Some(Bin::Spam),
            _ => None,
        }
    }
}

/// `"Mira Kovač" <mira@example.com>` becomes `Mira Kovač`; a bare address stays as is.
pub(crate) fn sender_name(from: &str) -> String {
    let name = from
        .split('<')
        .next()
        .unwrap_or("")
        .trim()
        .trim_matches('"')
        .trim();
    let name = if name.is_empty() {
        from.trim().trim_matches(['<', '>'])
    } else {
        name
    };
    if name.is_empty() {
        "Unknown sender".to_string()
    } else {
        name.to_string()
    }
}

/// When a message shows as sent, as Gmail shows it: the time its sender wrote on it (the
/// Date header), which for bulk mail can be most of an hour off from delivery; when it came
/// in instead when that is missing, not a date, or over a day after it came in (a clock far
/// off, or spam that wants to stay on top of the list). 0 for neither.
pub(crate) fn shown_time(written_ms: Option<i64>, arrived_ms: i64) -> i64 {
    const DAY_MS: i64 = 24 * 60 * 60 * 1000;
    match written_ms.filter(|&written| written > 0) {
        Some(written) if arrived_ms <= 0 || written <= arrived_ms.saturating_add(DAY_MS) => written,
        _ => arrived_ms.max(0),
    }
}

/// Gmail snippets are HTML-escaped.
pub(crate) fn decode_entities(text: &str) -> String {
    one_line(
        &text
            .replace("&#39;", "’")
            .replace("&quot;", "\"")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&nbsp;", " ")
            .replace("&amp;", "&"),
    )
}

/// Text for one line, such as a preview: without the characters that take no room, and
/// with each run of spaces (and line breaks) as one space. Newsletters pad their preview
/// with those characters, after the words they mean to show, to keep the rest of the email
/// out of it; kept, they would end the line in a long run of nothing.
pub(crate) fn one_line(text: &str) -> String {
    text.chars()
        .filter(|&c| !takes_no_room(c))
        // A line break or tab is a space between words; other control characters too.
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        // A "word" of nothing but joiners and marks is padding too (a run of joiners with
        // spaces between, say); an emoji keeps its own, as they sit in a visible word.
        .filter(|word| !word.chars().all(only_joins))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Characters that only change the one before or join it to the next: not seen alone.
fn only_joins(c: char) -> bool {
    matches!(
        c,
        '\u{200d}' // zero width joiner
            | '\u{fe00}'..='\u{fe0f}' // variation selectors
            | '\u{0300}'..='\u{036f}' // combining marks
            | '\u{1ab0}'..='\u{1aff}'
            | '\u{1dc0}'..='\u{1dff}'
            | '\u{20d0}'..='\u{20ff}'
            | '\u{fe20}'..='\u{fe2f}'
            | '\u{e0100}'..='\u{e01ef}'
    )
}

/// Characters that are not seen. Not the joiner and variation selectors emoji are made of.
fn takes_no_room(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}' // soft hyphen
            | '\u{034f}' // combining grapheme joiner
            | '\u{115f}' | '\u{1160}' | '\u{3164}' | '\u{ffa0}' // Hangul fillers
            | '\u{17b4}' | '\u{17b5}' // Khmer vowels that show nothing
            | '\u{180e}' // Mongolian vowel separator
            | '\u{200b}' | '\u{200c}' | '\u{200e}' | '\u{200f}' // zero width, direction marks
            | '\u{2060}'
            ..='\u{2064}' // word joiner and invisible operators
            | '\u{2800}' // blank Braille pattern
            | '\u{feff}' // zero width no-break space
    )
}

/// Splits a message into paragraphs and drops the quoted reply chain. Text past
/// `MAX_TEXT_CHARS` is left out.
pub(crate) fn paragraphs(text: &str) -> Vec<String> {
    let text: String = text.chars().take(MAX_TEXT_CHARS).collect();
    let mut out = Vec::new();
    let mut current = String::new();
    for line in text.lines() {
        let line = line.trim_end();
        let trimmed = line.trim_start();
        if trimmed.starts_with('>') {
            continue;
        }
        // "On Tue, ... wrote:" introduces the quoted history; stop there.
        if trimmed.starts_with("On ") && trimmed.ends_with("wrote:") {
            break;
        }
        if trimmed.is_empty() {
            if !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
        } else {
            if !current.is_empty() {
                current.push('\n');
            }
            current.push_str(line);
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}
/// How much of a message's text a preview is made from.
pub(crate) const MAX_BODY_CHARS: usize = 20_000;

/// How much of a plain-text message is kept to read: far more than any letter (a
/// server's log or a long report sent as text), short of one that would only fill memory.
/// The apps show the first part of a long one and the rest on asking.
pub(crate) const MAX_TEXT_CHARS: usize = 4_000_000;

/// As `sanitize`, for an address: its `@` and `+` kept, so "ana@example.com" does not
/// show as "anaexample.com".
pub(crate) fn sanitize_address(text: &str) -> String {
    text.chars()
        .filter(|c| c.is_ascii_alphanumeric() || " _-.@+".contains(*c))
        .take(80)
        .collect()
}

/// Keeps short, printable ASCII only, for text that came from outside and is shown in the UI.
pub(crate) fn sanitize(text: &str) -> String {
    text.chars()
        .filter(|c| c.is_ascii_alphanumeric() || " _-.".contains(*c))
        .take(80)
        .collect()
}

/// The account's profile photo.
pub enum Photo {
    /// Theirs.
    Image(Vec<u8>),
    /// What Google gives every app, which can be a letter it drew: the People API, which
    /// tells the two apart, could not be asked.
    Unchecked(Vec<u8>),
    /// The account has none (that Nimbra can see).
    NoPhoto,
    /// This sign-in does not include the profile (signed in before Nimbra asked for it).
    NotAllowed,
}

/// How many results a search finds in one account, for "See all N results".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SearchCount {
    /// What matches: conversations on Gmail (Gmail's estimate), messages on IMAP (a
    /// conversation of several matching messages counts each of them).
    pub results: usize,
    /// Whether `results` is the exact count, or the provider's estimate.
    pub exact: bool,
}

impl SearchCount {
    /// No results, exactly: the count of an empty search.
    pub const NONE: SearchCount = SearchCount {
        results: 0,
        exact: true,
    };
}

/// Filing after the server accepted a message. None of these outcomes calls for resending.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SentCopy {
    /// The provider handles filing itself.
    ProviderManaged,
    /// Found by Message-ID or accepted by IMAP APPEND.
    Confirmed,
    /// Accepted, with the original kept in the account store for an IMAP-only retry.
    SavedLocally,
    /// Accepted for delivery, but the copy could not be confirmed.
    Unconfirmed,
}

/// A connection to one account's mail, whichever provider it is with. Blocking: the app
/// calls it from background threads. Ids (threads, messages, drafts, labels) are the
/// provider's, and only ever handed back to the connection that gave them.
pub trait Provider: Send + Sync {
    /// The account's address, and the point in its change feed now.
    fn profile(&self) -> Result<(String, String)>;
    /// The point in the change feed, the labels and their counts in one request, for a
    /// first listing (`listing::first_page`, `mailstore::initial_page`). `None` (the
    /// default) when the provider cannot batch them: callers then ask for each on its own.
    /// Blocking (network).
    fn listing_snapshot(&self) -> Result<Option<crate::listing::Snapshot>> {
        Ok(None)
    }
    /// The account's own photo, where the provider has one.
    fn profile_photo(&self) -> Result<Photo> {
        Ok(Photo::NoPhoto)
    }
    /// The other addresses the account may send from, as the provider lists them (Gmail's
    /// verified "Send mail as" addresses, its own address left out), for
    /// `settings::AccountRef::set_gmail_aliases`. None where the provider cannot say (IMAP
    /// and Microsoft: their aliases are typed in). Blocking (network, where listed).
    fn send_as(&self) -> Result<Vec<crate::settings::Alias>> {
        Ok(Vec::new())
    }
    /// Changes asked for so far, so that what was listed before one is known to be old.
    fn writes(&self) -> u64;
    /// Bytes of messages fetched whole so far (IMAP's), for the background fill's daily
    /// budget (`mailstore::Pace::daily_bytes`). 0 where none is counted. Not blocking.
    fn downloaded(&self) -> u64 {
        0
    }
    /// Forgets the list rows kept in memory.
    fn forget_rows(&self);
    /// Takes up the rows kept in the account's store, and keeps them there from now on.
    fn keep_rows_in(&self, store: &std::sync::Arc<crate::store::Store>);
    /// Looks in the account's mail store for the rows of threads that have not moved since
    /// they were listed, before fetching them, and keeps the rows it fetches there
    /// (`MailStore::listed`): a search of older mail then costs the list alone. Nothing for
    /// a provider whose rows cost nothing more to list.
    fn keep_listed_in(&self, _db: &std::sync::Arc<crate::mailstore::MailStore>) {}
    /// What changed since a point in the change feed.
    fn history(&self, start: &str) -> Result<Changes>;
    /// Waits up to `timeout` for the server to say something changed, and says whether it
    /// did (IMAP IDLE). Blocking: never on the UI thread. False at once where the provider
    /// has no way to be told (Gmail), so the caller waits as it would have.
    fn wait_for_change(&self, _timeout: std::time::Duration) -> bool {
        false
    }
    /// Ends any in-flight wait (`wait_for_change`) and drops an idle push connection so it
    /// reconnects right away, after waking from sleep or a network change. Not blocking.
    fn reset_watch(&self) {}
    /// Whether new mail in the user's own folders is wanted as soon as it comes
    /// (`Changes::new_unread_elsewhere`, for notifications), not only when the provider
    /// next looks at those folders. IMAP then asks each of them for new mail on every look;
    /// Gmail and JMAP report it anyway. Not blocking.
    fn watch_elsewhere(&self, _on: bool) {}
    /// The mailbox the user has open (`None`: none of this account's), for a change made
    /// to it elsewhere (read on the phone) to show while it is open: IMAP looks at its
    /// folder on every look, not only every few minutes. Gmail and JMAP report every change
    /// anyway. Not blocking.
    fn watch_open(&self, _open: Option<(View, Option<&str>)>) {}
    /// A page of a mailbox's threads, newest first, and where the next page starts.
    fn threads_page(
        &self,
        view: View,
        label_id: Option<&str>,
        limit: usize,
        page: Option<&str>,
    ) -> Result<(Vec<Summary>, Option<String>)>;
    /// Whether `messages_page` lists each message on its own (rows `message_row_id`), for
    /// an app that lists messages rather than conversations (`Settings::conversations`
    /// off). False where the provider lists only threads. Not blocking.
    fn lists_messages(&self) -> bool {
        false
    }
    /// Whether `messages_page` lists messages with no request for each one (IMAP reads its
    /// index, JMAP has a page in one request), so listing every message of a mailbox costs
    /// about what its conversations do. False where each message is a request of its own
    /// (Gmail: its metadata, 5 quota units): the mail store then lists messages only as a
    /// list of them is opened, never all of All Mail's in the background. Not blocking.
    fn lists_messages_cheaply(&self) -> bool {
        true
    }
    /// How many rows the background fill lists in one step (`mailstore::Backfill`): more
    /// where a page costs about the same whatever its size (IMAP reads its own index, a
    /// pass over all of it for any page), so an account is listed in fewer passes. Not
    /// blocking.
    fn fill_page(&self) -> usize {
        50
    }
    /// A page of a mailbox's messages, one row each, newest first, and where the next page
    /// starts: as `threads_page`, each row a single message (`message_row_id`, a
    /// `message_count` of 1, the message's own labels). The default, where the provider
    /// lists only threads (`lists_messages` false), lists threads.
    /// - Gmail: `messages.list` (5 quota units) and each message's metadata in batch
    ///   requests (5 units each).
    /// - IMAP: from the index, as `threads_page`, a row for each Message-ID.
    /// - JMAP: one `Email/query` (not collapsed into threads) and its messages.
    fn messages_page(
        &self,
        view: View,
        label_id: Option<&str>,
        limit: usize,
        page: Option<&str>,
    ) -> Result<(Vec<Summary>, Option<String>)> {
        self.threads_page(view, label_id, limit, page)
    }
    /// The message rows of these threads, as `messages_page` lists them, oldest first:
    /// for the mail store to keep message lists up to date from the change feed. `None`
    /// for a thread the server no longer has. `recipient` as for `summary`. Blocking
    /// (network: Gmail a thread's metadata each, in batches; JMAP one request; IMAP none).
    /// The default has none.
    fn message_rows(
        &self,
        threads: &[String],
        _recipient: bool,
    ) -> Result<Vec<Option<Vec<Summary>>>> {
        Ok(threads.iter().map(|_| Some(Vec::new())).collect())
    }
    /// One message, for a message row (`id` its row id, `message_row_id`): what a
    /// conversation of it alone holds. The default reads its thread and keeps the message
    /// whose key is the row's (Gmail's and JMAP's are). Blocking (network).
    fn message(&self, id: &str) -> Result<Message> {
        let (thread, message) = message_row(id).context("unexpected message id")?;
        self.thread(thread)?
            .into_iter()
            .find(|m| m.key == message)
            .ok_or_else(|| anyhow!(Answered::gone("That message is not here any more.")))
    }
    /// The newest threads (at most `limit`) that are both in the inbox and under the label
    /// `label_id`, for blocked mail left in the inbox (`blocking::sweep`). Blocking
    /// (network):
    /// the label's newest `limit` threads, those also in the inbox (Gmail: one list
    /// request, 10 quota units, and the rows of those that changed since they were last
    /// listed, 10 units each). A provider that can ask for both labels at once may do so.
    fn inbox_threads_with(&self, label_id: &str, limit: usize) -> Result<Vec<Summary>> {
        let (threads, _) = self.threads_page(View::Label(0), Some(label_id), limit, None)?;
        Ok(threads
            .into_iter()
            .filter(|t| t.labels.iter().any(|l| l == "INBOX"))
            .collect())
    }
    /// Where the page after the first `count` threads starts.
    fn page_after(
        &self,
        view: View,
        label_id: Option<&str>,
        count: usize,
    ) -> Result<Option<String>>;
    /// One thread's row. `recipient`: name the recipient rather than the sender (Sent).
    fn summary(&self, id: &str, recipient: bool) -> Result<Summary>;
    /// Several threads' rows, fresh, in the order given: each its row, or `None` when the
    /// thread is gone. Fails on the first other error, as `summary` would. Gmail asks for
    /// them in batch requests (one request per 50 threads, `gmail::Client::summaries`);
    /// other providers, one by one. Blocking (network).
    fn summaries(&self, ids: &[String], recipient: bool) -> Result<Vec<Option<Summary>>> {
        ids.iter()
            .map(|id| match self.summary(id, recipient) {
                Ok(row) => Ok(Some(row)),
                Err(error) if is_gone(&error) => Ok(None),
                Err(error) => Err(error),
            })
            .collect()
    }
    /// How many results a search has (`query` as `threads_page` takes it for
    /// `View::Search`), counted without fetching any row (`SearchCount`). `None` where
    /// the provider cannot say; on Gmail and IMAP an empty or blank query is `Some(0)`,
    /// exact, with no request.
    /// Blocking; whether it goes to the network depends on the provider:
    /// - Gmail: one `threads.list` request (10 quota units, foreground priority).
    /// - IMAP: none right after the same search (its total is kept for 2 minutes);
    ///   otherwise a SELECT and a UID SEARCH in each folder the search looks in.
    /// - Others: none (`None`).
    fn search_count(&self, _query: &str) -> Result<Option<SearchCount>> {
        Ok(None)
    }
    /// Whether threads have files attached and invitations (`Summary::has_attachments`,
    /// `Summary::has_invite`), for rows that do not say: `ids` are a run of a mailbox's
    /// rows (`view`, and `label_id` as for `threads_page`) in their listed order, the
    /// newest of them dated `newest_ms`. Each `None` when not known. Asked apart from the
    /// rows, so a page never waits for it.
    /// - Gmail: one `has:attachment` list of the same mailbox (`gmail::Client::
    ///   attachment_flags`), then a `filename:ics` one when any has files, at most two
    ///   pages each, and the parts of each thread on both (network, 10 quota units each).
    /// - Others: their rows already say (IMAP reads each message's parts with it).
    fn attachment_flags(
        &self,
        _view: View,
        _label_id: Option<&str>,
        ids: &[String],
        _newest_ms: i64,
    ) -> Result<Vec<Attached>> {
        Ok(vec![Attached::default(); ids.len()])
    }
    /// The thread that holds the email with this Message-ID (`links`), asked of the server
    /// for one not kept here (`MailStore::find_message` is asked first): its id as `thread`
    /// takes it, or `None` when the account has no such email. Only finds, never changes.
    /// - Gmail: one `threads.list` with `rfc822msgid:` (network, 10 quota units).
    /// - IMAP: a UID SEARCH HEADER Message-ID in All Mail where the server has one, else
    ///   in the Inbox, Sent and Archive, then the other folders, until it is found
    ///   (network).
    /// - JMAP: one `Email/query` with a header filter and an `Email/get` (network).
    /// - Others: none (`None`).
    fn find_message(&self, _message_id: &str) -> Result<Option<String>> {
        Ok(None)
    }
    /// A thread's messages, oldest first.
    fn thread(&self, id: &str) -> Result<Vec<Message>>;
    /// `thread` for each of several threads, for the background fill (`mailstore::Backfill`):
    /// a result for each id, in order, or for the first few, up to and with one that
    /// failed. Servers that fetch many messages in a request (IMAP) do; the others ask for
    /// each thread on its own, stopping at a failure. Blocking (network).
    fn threads(&self, ids: &[String]) -> Vec<Result<Vec<Message>>> {
        let mut all = Vec::new();
        for id in ids {
            let thread = crate::quota::go_on()
                .map_err(anyhow::Error::from)
                .and_then(|()| self.thread(id));
            let failed = thread.is_err();
            all.push(thread);
            if failed {
                break;
            }
        }
        all
    }
    /// How many threads one step of the background fill fetches the messages of
    /// (`threads`): more where they come in a few requests whatever their number (IMAP).
    /// Not blocking.
    fn fill_threads(&self) -> usize {
        10
    }
    /// An attachment's content; with `ORIGINAL`, the whole message as it arrived.
    fn download(&self, message_id: &str, attachment_id: &str) -> Result<Vec<u8>>;
    /// Archives, trashes, stars, marks read… a thread; given a message row's id
    /// (`message_row_id`), only that message.
    fn change(&self, id: &str, change: Change) -> Result<()>;
    /// `change` for many threads at once: one result for each id, in order, each thread
    /// named once. Servers that can send it in a few requests (IMAP's UID sets) do; the
    /// others go one thread at a time. Callers send a few hundred at most, so a batch that
    /// fails costs little to send again. Blocking (network).
    fn change_many(&self, ids: &[String], change: Change) -> Vec<Result<()>> {
        ids.iter().map(|id| self.change(id, change)).collect()
    }
    /// The draft in a thread (Drafts lists threads). Fails with [`DraftGone`] when the
    /// account's Drafts has none for it.
    fn draft_for_thread(&self, thread_id: &str) -> Result<Draft>;
    /// A draft by its id, which a save keeps (its message and thread may change: see
    /// [`SavedDraft`]). Fails with [`DraftGone`] when the account's Drafts no longer has it.
    fn draft(&self, id: &str) -> Result<Draft>;
    /// Saves a draft, new or over `id`; where it is now.
    fn save_draft(&self, id: Option<&str>, outgoing: &Outgoing) -> Result<SavedDraft>;
    /// Saves the edits over a draft and sends it.
    fn send_draft(&self, id: &str, outgoing: &Outgoing) -> Result<()>;
    /// Keeps a message that was not sent as a draft (over `id`, or new if that is gone).
    fn keep_as_draft(&self, id: Option<&str>, outgoing: &Outgoing) -> Result<SavedDraft>;
    /// After a save over a draft failed with [`DraftGone`]: whether a message in its thread
    /// was sent at or after `since_ms` (the last save, in milliseconds since 1970), so the
    /// draft was sent elsewhere rather than discarded. Blocking (network for Gmail; other
    /// providers keep their drafts as they are saved and say no).
    fn sent_since(&self, _thread_id: &str, _since_ms: i64) -> Result<bool> {
        Ok(false)
    }
    /// Whether Drafts still has the draft `id` (it may have been sent or discarded
    /// elsewhere). Blocking (network). Reads the draft unless the provider has a lighter way.
    fn draft_exists(&self, id: &str) -> Result<bool> {
        match self.draft(id) {
            Ok(_) => Ok(true),
            Err(error) if is_gone(&error) => Ok(false),
            Err(error) => Err(error),
        }
    }
    /// Sends a draft as it is saved.
    fn send_saved_draft(&self, id: &str) -> Result<()>;
    /// The same, saying what became of its copy in Sent. Blocking (network).
    fn send_saved_with_copy(&self, id: &str) -> Result<SentCopy> {
        self.send_saved_draft(id)?;
        Ok(SentCopy::ProviderManaged)
    }
    fn delete_draft(&self, id: &str) -> Result<()>;
    fn send_message(&self, outgoing: &Outgoing) -> Result<()>;
    /// Files in Sent the copies an IMAP account kept of messages it sent (`SavedLocally`),
    /// never sending one again; for when the user reloads Sent. `None`: there were none.
    /// Blocking (network).
    fn retry_sent_copies(&self) -> Option<SentCopy> {
        None
    }
    /// Sends a message (and deletes its draft, when it has one) once, saying what became of
    /// its copy in Sent apart from whether it was sent. Blocking (network).
    fn send_with_copy(&self, draft: Option<&str>, outgoing: &Outgoing) -> Result<SentCopy> {
        match draft {
            Some(id) => self.send_draft(id, outgoing)?,
            None => self.send_message(outgoing)?,
        }
        Ok(SentCopy::ProviderManaged)
    }
    /// Deletes a thread for good; given a message row's id (`message_row_id`), only that
    /// message.
    fn delete_thread(&self, id: &str) -> Result<()>;
    /// Empties Trash or Spam: deletes everything in it for good, every page of it, not
    /// only what a list has shown. How many it deleted: messages where the provider deletes
    /// messages, conversations here. Blocking (network), and long for a big folder: never
    /// on the UI thread. A failure part way leaves the rest where it is.
    /// - Gmail: lists the folder's messages, 500 a request (5 quota units), and deletes
    ///   them, 1000 a request (`messages.batchDelete`, 50 units). Needs full mail access
    ///   ([`NeedsFullAccess`]).
    /// - IMAP: each Trash or Junk folder's messages flagged deleted and expunged, a SELECT,
    ///   a STORE and an EXPUNGE each, then the folder read again.
    /// - JMAP: the mailbox's messages found and destroyed, as many requests as the server's
    ///   limits need.
    /// - Others: the conversations listed, page by page, each deleted (`delete_thread`).
    fn empty_bin(&self, bin: Bin) -> Result<usize> {
        let view = match bin {
            Bin::Trash => View::Trash,
            Bin::Spam => View::Spam,
        };
        let mut ids = Vec::new();
        let mut page: Option<String> = None;
        loop {
            let (rows, next) = self.threads_page(view, None, 100, page.as_deref())?;
            ids.extend(rows.into_iter().map(|row| row.id));
            match next {
                Some(next) if ids.len() < MOST_EMPTIED => page = Some(next),
                _ => break,
            }
        }
        let mut deleted = 0;
        for id in &ids {
            match self.delete_thread(id) {
                // Already gone: deleted all the same.
                Err(error) if !is_gone(&error) => return Err(error),
                _ => deleted += 1,
            }
        }
        Ok(deleted)
    }
    fn labels(&self) -> Result<Vec<Label>>;
    /// Whether the account keeps each message in one folder (Zoho, or a server seen to move
    /// a message it was asked to copy): a label is then a folder a conversation moves to,
    /// not one it is added to, so the app offers Move to rather than labels. Not blocking:
    /// what is known so far.
    fn folders_only(&self) -> bool {
        false
    }
    /// The folder doing each job that Settings can give another one (`settings::Mailboxes`),
    /// named as it would be as one of the user's labels: its label id then, which is what
    /// Settings keeps, and its path. Not blocking: what is known so far, empty before the
    /// folders are listed, and where those jobs are the server's own (Gmail's labels).
    fn role_folders(&self) -> Vec<(Role, Label)> {
        Vec::new()
    }
    fn create_label(&self, name: &str) -> Result<Label>;
    /// Whether the account keeps tags (`LabelKind::Tag`) beside its folders: an IMAP server
    /// that lets a client make its own keywords (INBOX's PERMANENTFLAGS has `\*`), and is
    /// neither Gmail nor Proton Mail Bridge nor seen to keep each message in one folder.
    /// `labels` then lists its tags after its folders, and a tag's id may be added or
    /// removed with `relabel` like a label's, without moving anything. Not blocking: what
    /// is known so far (`false` before the inbox was first opened).
    fn keeps_tags(&self) -> bool {
        false
    }
    /// A new tag called `name` (`Label::tag`), only where `keeps_tags`. Nothing is written
    /// to the server until a message gets it. Not blocking.
    fn create_tag(&self, _name: &str) -> Result<Label> {
        anyhow::bail!("This mail server does not keep tags.")
    }
    fn rename_label(&self, id: &str, name: &str) -> Result<()>;
    /// Whether the server keeps label colours (Gmail): a colour is then set with
    /// `set_label_color` and read back in `Label::color`. Elsewhere the app keeps it
    /// (`Settings::set_label_color`).
    fn keeps_label_colors(&self) -> bool {
        false
    }
    /// Gives a label a colour on the server (`#rrggbb`, one of `label_colors::PALETTE`), or
    /// takes it off (`None`). Only where `keeps_label_colors`. Blocking (network).
    fn set_label_color(&self, _id: &str, _color: Option<&str>) -> Result<()> {
        anyhow::bail!("This mail server does not keep label colours.")
    }
    fn delete_label(&self, id: &str) -> Result<()>;
    fn add_label(&self, id: &str, label_id: &str) -> Result<()>;
    fn remove_label(&self, id: &str, label_id: &str) -> Result<()>;
    /// Adds and removes labels in one change (a move: add the label, leave the inbox). As
    /// `change`, `add_label` and `remove_label`, a message row's id changes only it.
    fn relabel(&self, id: &str, add: &[&str], remove: &[&str]) -> Result<()>;
    /// `relabel` for many threads at once, as `change_many`. Blocking (network).
    fn relabel_many(&self, ids: &[String], add: &[&str], remove: &[&str]) -> Vec<Result<()>> {
        ids.iter().map(|id| self.relabel(id, add, remove)).collect()
    }
    /// Unread and total threads for these label ids (for the sidebar).
    fn counts(&self, label_ids: &[String]) -> std::collections::HashMap<String, (u32, u32)>;
    /// When this connection last counted each label (`counts`), so the sidebar's counts are
    /// asked for once a session even when nothing changed, and again every
    /// `listing::COUNT_EVERY` (`listing::counts_due`). `None` where it is not kept: counts
    /// are then asked for only when something changed. Not blocking.
    fn count_clock(&self) -> Option<&crate::listing::CountClock> {
        None
    }
    /// Unread conversations in the user's own folders or labels that are not also in the
    /// inbox: what the Dock badge adds to the inboxes' unread when it counts every folder
    /// (`settings::BadgeCount::AllFolders`). Never Spam, Trash, Sent, Drafts, Archive or All
    /// Mail. Blocking (network).
    fn unread_elsewhere(&self) -> Result<u32>;
    /// A page of the newest messages' people, in Sent (`sent`) or of the mail that came in,
    /// and where the next page starts: only the headers that name people. Nothing where
    /// the provider has no way to ask.
    fn people_page(&self, _sent: bool, _page: Option<&str>) -> Result<(Vec<Met>, Option<String>)> {
        Ok((Vec::new(), None))
    }
    /// The people this connection has learnt the account writes with (`contacts.rs`).
    fn contacts(&self) -> Option<&std::sync::Arc<crate::contacts::Contacts>> {
        None
    }
}

/// The connection the app holds for an account.
pub type Client = dyn Provider;

/// Whether the receiving provider vouches for the From address's domain, as its own
/// `Authentication-Results` say (`provider_results`). Decides which pictures may stand for the sender
/// (`avatars`): none for `Fail`, so a forged message never wears the real sender's face.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Authenticity {
    /// DMARC passed, aligned with the From domain.
    Pass,
    /// DMARC (or Microsoft's composite authentication) failed for the From domain.
    Fail,
    /// Nothing either way: no results, no DMARC record, a temporary error, or kept before
    /// it was read.
    #[default]
    Unknown,
}

/// The provider that took the user's mail in, whose `Authentication-Results` alone are
/// believed: one it did not add (none at all, or the sender's own, written to look like a
/// provider's) says nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Receiver {
    /// Gmail's API: Google's own results, as `mx.google.com`.
    Gmail,
    /// An IMAP account at this IMAP host: results whose authserv-id is under the host's
    /// organisational domain, or a known provider's for it (`provider_ids`).
    Imap(String),
    /// No one, as for a message opened from a file: no results are believed.
    Nobody,
}

impl Receiver {
    /// Whether `results` (an `Authentication-Results` value) was added by this provider,
    /// as its authserv-id (the name before the first `;`) says.
    pub fn added(&self, results: &str) -> bool {
        let id = authserv_id(results);
        match self {
            Receiver::Gmail => id.as_deref() == Some(GOOGLE),
            Receiver::Imap(host) => {
                let Some(host) = organisation(host) else {
                    return false;
                };
                let ids = provider_ids(&host);
                match id {
                    Some(id) if ids.google => id == GOOGLE,
                    Some(id) => organisation(&id)
                        .is_some_and(|id| id == host || ids.organisations.contains(&id.as_str())),
                    None => ids.without_id && results.contains('='),
                }
            }
            Receiver::Nobody => false,
        }
    }

    /// Whether this provider writes each result in a header of its own (`ProviderIds::split`).
    fn splits(&self) -> bool {
        match self {
            Receiver::Imap(host) => {
                organisation(host).is_some_and(|host| provider_ids(&host).split)
            }
            Receiver::Gmail | Receiver::Nobody => false,
        }
    }
}

/// Google's authserv-id, on Gmail and on Gmail over IMAP.
const GOOGLE: &str = "mx.google.com";

/// The authserv-ids a provider's mail servers sign their results with, by the
/// organisational domain of its IMAP host.
struct ProviderIds {
    /// Only Google's own id (`GOOGLE`).
    google: bool,
    /// Organisational domains of its ids, besides the IMAP host's own.
    organisations: &'static [&'static str],
    /// Results with no authserv-id at all, which is how Microsoft writes them
    /// (`spf=pass ...; dmarc=pass ...; compauth=pass`).
    ///
    /// The limit: with no id, nothing in the header itself tells Microsoft's from one the
    /// sender wrote. It is believed only as the topmost `Authentication-Results`, which
    /// Microsoft adds above anything the sender wrote as it takes mail in; a message it
    /// added none to (as may be mail inside one organisation) would be judged by the
    /// sender's own. No header Microsoft adds beside it marks its
    /// results in a way IMAP clients reliably see, so this is not narrowed further.
    without_id: bool,
    /// Each method's result in an `Authentication-Results` of its own, as iCloud writes
    /// them (`provider_results`), rather than all in the topmost.
    split: bool,
}

fn provider_ids(host: &str) -> ProviderIds {
    type Ids = (bool, &'static [&'static str], bool, bool);
    let (google, organisations, without_id, split): Ids = match host {
        "gmail.com" | "googlemail.com" => (true, &[], false, false),
        "outlook.com" | "office365.com" | "hotmail.com" | "live.com" => {
            (false, &["outlook.com", "microsoft.com"], true, false)
        }
        // iCloud: imap.mail.me.com, results by bimi.icloud.com, dmarc.icloud.com,
        // dkim-verifier.icloud.com and spf.icloud.com, one header each.
        "me.com" | "icloud.com" | "mac.com" => (false, &["icloud.com"], false, true),
        // Fastmail: imap.fastmail.com, results by mx.messagingengine.com.
        "fastmail.com" => (false, &["messagingengine.com"], false, false),
        // AOL runs on Yahoo's mail servers.
        "aol.com" => (false, &["yahoo.com"], false, false),
        "zoho.com" => (false, &["zohomail.com"], false, false),
        "zoho.eu" => (false, &["zohomail.eu"], false, false),
        "zoho.in" => (false, &["zohomail.in"], false, false),
        _ => (false, &[], false, false),
    };
    ProviderIds {
        google,
        organisations,
        without_id,
        split,
    }
}

/// The results the user's provider (`receiver`) wrote, as one `Authentication-Results`
/// value for `authenticity` and `dmarc_domain`, from all of a message's, topmost first
/// (`all`). Most providers write every result in the topmost. One that splits them
/// (`ProviderIds::split`) has the run of its own at the top read as one, where only each
/// method's topmost result counts: one the sender wrote under the provider's name, below
/// the provider's own, never overrides it.
///
/// The limit: a method the provider wrote no result for at all could be taken from such a
/// forged header right under its run, as Microsoft's without an id can (`without_id`).
pub fn provider_results(all: &[String], receiver: &Receiver) -> String {
    let Some(topmost) = all.first() else {
        return String::new();
    };
    if !receiver.splits() || !receiver.added(topmost) {
        return topmost.clone();
    }
    let mut names: Vec<String> = Vec::new();
    let mut joined = authserv_id(topmost).unwrap_or_default();
    for results in all.iter().take_while(|results| receiver.added(results)) {
        for method in methods(results) {
            let Some(name) = verdict(method).and_then(|v| Some(v.split_once('=')?.0.to_string()))
            else {
                continue;
            };
            if names.contains(&name) {
                continue;
            }
            names.push(name);
            joined.push_str("; ");
            joined.push_str(&method.split_whitespace().collect::<Vec<_>>().join(" "));
        }
    }
    joined
}

/// A method's result as `method=result` in lowercase (`dmarc=pass`), with a comment after it
/// left off whether a space comes before it or not (Yahoo writes `dmarc=pass(p=REJECT)`).
fn verdict(method: &str) -> Option<String> {
    let word = method.split_whitespace().next()?;
    let word = word.split('(').next().unwrap_or(word);
    word.contains('=').then(|| word.to_ascii_lowercase())
}

/// The authserv-id of an `Authentication-Results` value, in lowercase without a root dot:
/// what comes before the first `;`, less comments and the optional version number. `None`
/// when that is already a result (`spf=pass ...`), as Microsoft writes them.
fn authserv_id(results: &str) -> Option<String> {
    let first = results.split(';').next()?;
    let mut depth = 0usize;
    let mut plain = String::new();
    for c in first.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => plain.push(c),
            _ => {}
        }
    }
    let id = plain.split_whitespace().next()?;
    if id.contains('=') {
        return None;
    }
    Some(id.trim_end_matches('.').to_ascii_lowercase())
}

/// The results of the methods in an `Authentication-Results` value, after its authserv-id
/// (all of them when it has none, as Microsoft's).
fn methods(results: &str) -> impl Iterator<Item = &str> {
    let skip = usize::from(authserv_id(results).is_some() || !results.contains('='));
    results.split(';').skip(skip)
}

/// How far the user's provider (`receiver`) vouches for the From address (`Authenticity`),
/// from the topmost `Authentication-Results` (`results`) as `dmarc_domain` reads it:
/// `Unknown` when `receiver` did not add it.
pub fn authenticity(results: &str, from_address: &str, receiver: &Receiver) -> Authenticity {
    if dmarc_domain(results, from_address, receiver).is_some() {
        return Authenticity::Pass;
    }
    let Some(from) = from_domain(from_address) else {
        return Authenticity::Unknown;
    };
    if !receiver.added(results) {
        return Authenticity::Unknown;
    }
    let failed = methods(results).any(|method| {
        let method = method.to_ascii_lowercase();
        let Some(result) = verdict(&method) else {
            return false;
        };
        if result != "dmarc=fail" && result != "compauth=fail" {
            return false;
        }
        header_from(&method).is_none_or(|domain| domain == from)
    });
    if failed {
        Authenticity::Fail
    } else {
        Authenticity::Unknown
    }
}

/// The domain a method was checked for (`header.from=`), as `ascii_domain` writes it.
/// `None` when it names none, or not a domain.
fn header_from(method: &str) -> Option<String> {
    method
        .split_whitespace()
        .find_map(|word| word.strip_prefix("header.from="))
        .map(|domain| domain.trim_matches(|c| c == '"' || c == ';'))
        .and_then(ascii_domain)
}

/// The From address's domain, as `ascii_domain` writes it.
fn from_domain(from_address: &str) -> Option<String> {
    from_address
        .trim()
        .rsplit_once('@')
        .and_then(|(_, domain)| ascii_domain(domain.trim_end_matches('>')))
}

/// The organisational domain of `domain` (lowercase ASCII, international names in their
/// `xn--` form): its registrable domain under the Public Suffix List, as `shop.co.uk` for
/// `news.shop.co.uk`. `None` for a public suffix itself or a name under no known suffix.
pub fn organisation(domain: &str) -> Option<String> {
    let domain = ascii_domain(domain)?;
    let found = psl::domain(domain.as_bytes())?;
    if !found.suffix().is_known() {
        return None;
    }
    std::str::from_utf8(found.as_bytes())
        .ok()
        .map(str::to_string)
}

/// `domain` in lowercase ASCII (`xn--` labels for an international name), without a root
/// dot, when it is a host name with at least two labels.
pub fn ascii_domain(domain: &str) -> Option<String> {
    let domain = domain.trim().trim_end_matches('.');
    if domain.is_empty() || domain.len() > 253 || domain.contains(['/', ':', '@', '[', '%']) {
        return None;
    }
    match url::Host::parse(domain).ok()? {
        url::Host::Domain(domain) if domain.contains('.') => Some(domain.to_ascii_lowercase()),
        _ => None,
    }
}

/// The sender's domain, when the user's provider (`receiver`) says the message passed
/// DMARC for it. Only the topmost `Authentication-Results` (`results`) counts, and only
/// when `receiver` added it (`Receiver::added`): it is the provider's own, added last,
/// while any below it came with the message and could say anything. The domain DMARC
/// passed for (`header.from`) must be the From address's.
pub fn dmarc_domain(results: &str, from_address: &str, receiver: &Receiver) -> Option<String> {
    let from = from_domain(from_address)?;
    if !receiver.added(results) {
        return None;
    }
    methods(results).find_map(|method| {
        if verdict(method)? != "dmarc=pass" {
            return None;
        }
        (header_from(method)? == from).then_some(from.clone())
    })
}

#[cfg(test)]
mod references_tests {
    use super::*;

    #[test]
    fn message_ids_from_header_text() {
        assert_eq!(
            message_ids(" <a@x>\r\n\t<b@y> junk <> <c d@z> <e@w>"),
            ["<a@x>", "<b@y>", "<e@w>"]
        );
        assert!(message_ids("").is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_shown_keeps_its_at() {
        assert_eq!(
            sanitize_address(" ana+news@example.com"),
            " ana+news@example.com"
        );
        assert_eq!(sanitize_address("a\r\nb\"<x>@y"), "abx@y");
        assert_eq!(sanitize("ana@example.com"), "anaexample.com");
    }

    #[test]
    fn an_invitation_is_a_nameless_calendar_or_an_ics_file() {
        assert!(is_invite_file("", "text/calendar"));
        assert!(is_invite_file("", "Application/ICS"));
        assert!(is_invite_file("invite.ics", "text/calendar"));
        assert!(is_invite_file(" Meeting.ICS ", "application/octet-stream"));
        // Typed as a calendar under another name: a file.
        assert!(!is_invite_file("notes.txt", "text/calendar"));
        assert!(!is_invite_file("Plan.pdf", "application/pdf"));
        assert!(!is_invite_file("", "text/plain"));
        // Any one message is enough; none only once all of them say.
        assert_eq!(any_of([Some(false), None, Some(true)]), Some(true));
        assert_eq!(any_of([Some(false), None]), None);
        assert_eq!(any_of([Some(false), Some(false)]), Some(false));
    }

    #[test]
    fn delivered_is_called_once_and_only_after_a_send_that_worked() {
        use std::cell::Cell;
        use std::rc::Rc;
        let calls = Rc::new(Cell::new(0));
        let count = |calls: &Rc<Cell<u32>>| {
            let calls = calls.clone();
            move || calls.set(calls.get() + 1)
        };
        // The provider says so itself (IMAP), then returns Ok: once.
        let sent: Result<(), ()> = when_delivered(count(&calls), || {
            delivered();
            Ok(())
        });
        assert!(sent.is_ok());
        assert_eq!(calls.get(), 1);
        // It doesn't (Gmail, Microsoft, JMAP): once, on Ok.
        let _: Result<(), ()> = when_delivered(count(&calls), || Ok(()));
        assert_eq!(calls.get(), 2);
        // A send that failed: never.
        let _: Result<(), ()> = when_delivered(count(&calls), || Err(()));
        assert_eq!(calls.get(), 2);
        // A send that panicked leaves nothing for the next one on this thread.
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _: Result<(), ()> = when_delivered(count(&calls), || panic!("lost"));
        }));
        assert!(caught.is_err());
        delivered();
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn in_anywhere_is_one_word_in_any_case() {
        assert!(searches_anywhere("x11 in:anywhere"));
        assert!(searches_anywhere("IN:Anywhere"));
        assert!(!searches_anywhere("x11"));
        assert!(!searches_anywhere("in:trash x11"));
        assert!(!searches_anywhere("\"in:anywhere-else\""));
    }

    #[test]
    fn pictures_in_the_html_go_as_inline_parts_and_read_back() {
        use base64::engine::general_purpose::STANDARD;
        let png = STANDARD.encode([137u8, 80, 78, 71, 1, 2, 3]);
        let gif = STANDARD.encode(b"GIF89a-x");
        let mail = Outgoing {
            to: "ana@example.com".into(),
            subject: "Fwd: Sale".into(),
            body: "Sale".into(),
            html: Some(format!(
                "<p>Sale</p><img src=\"data:image/png;base64,{png}\">\
                 <img src=\"data:image/gif;base64,{gif}\"><img src=\"data:image/png;base64,{png}\">\
                 <img src=\"data:image/png;base64,!!\">"
            )),
            ..Outgoing::default()
        };
        let raw = mail
            .to_rfc822(false, &[], &crate::smime::Keys::none())
            .unwrap();
        let text = String::from_utf8(raw.clone()).unwrap();
        assert!(text.contains("Content-Type: multipart/related; boundary=\"rel-"));
        // One part per picture (the same one twice is one part), each with its Content-ID.
        assert_eq!(text.matches("Content-Disposition: inline").count(), 2);
        assert_eq!(text.matches("Content-ID: <").count(), 2);
        assert!(
            text.contains("Content-Type: image/png\r\n")
                && text.contains("Content-Type: image/gif\r\n")
        );
        // The HTML points at them; a picture that does not decode stays as it was.
        let (html, pictures) = embedded_pictures(mail.html.as_deref().unwrap()).unwrap();
        assert_eq!(pictures.len(), 2);
        assert_eq!(html.matches("src=\"cid:").count(), 3);
        assert!(html.contains("data:image/png;base64,!!"));
        assert_eq!(pictures[0].bytes, [137u8, 80, 78, 71, 1, 2, 3]);
        // Read back (a draft or the sent copy), the pictures show again.
        let receiver = Receiver::Imap("imap.example.net".into());
        let read = crate::mime::message(&raw, "k", &receiver, &crate::smime::Keys::none()).unwrap();
        let shown = read.html.unwrap();
        assert!(
            shown.contains(&format!("data:image/png;base64,{png}")),
            "{shown}"
        );
        assert!(!shown.contains("cid:") || shown.contains("!!"));
        assert!(read.attachments.is_empty());
        // Without pictures, a formatted message is as before.
        let plain = Outgoing {
            html: Some("<b>x</b>".into()),
            ..mail.clone()
        };
        let text = String::from_utf8(
            plain
                .to_rfc822(false, &[], &crate::smime::Keys::none())
                .unwrap(),
        )
        .unwrap();
        assert!(!text.contains("multipart/related"));
    }

    #[test]
    fn a_whole_message_attachment_is_named_after_its_subject() {
        let original = Attachment::original("18c2f", "Plan: Q3/Q4");
        assert_eq!(original.message_id, "18c2f");
        assert_eq!(original.attachment_id, ORIGINAL);
        assert_eq!(original.name, "Plan_ Q3_Q4.eml");
        assert_eq!(original.mime, "message/rfc822");
        assert_eq!(original.size, 0);
        assert_eq!(Attachment::original("k", "").name, "Message.eml");
        assert_eq!(Attachment::original("k", " \r\n ").name, "Message.eml");
        assert_eq!(Attachment::original("k", "..\\a\nb").name, "_a b.eml");
        assert_eq!(
            Attachment::original("k", "\u{202E}fdp.exe").name,
            "fdp.exe.eml"
        );
        assert!(Attachment::original("k", &"x".repeat(500)).name.len() <= 124);
    }

    /// A forward with `inner` attached as a whole message, and the message it builds.
    fn forward_with(inner: &[u8]) -> (String, Vec<u8>) {
        let mail = Outgoing {
            to: "ben@example.com".into(),
            subject: "Fwd: Inner".into(),
            body: "FYI".into(),
            ..Outgoing::default()
        };
        let original = Attachment::original("k", "Inner");
        let file = OutgoingFile {
            name: original.name,
            mime: original.mime,
            bytes: inner.to_vec(),
        };
        let raw = mail
            .to_rfc822(false, &[file], &crate::smime::Keys::none())
            .unwrap();
        (String::from_utf8_lossy(&raw).into_owned(), raw)
    }

    #[test]
    fn a_forwarded_message_goes_as_it_is_and_reads_back_whole() {
        let inner = "From: Ana <ana@example.com>\nTo: me@example.com\nSubject: Inner\n\
                     Message-ID: <inner@example.com>\nContent-Type: text/plain\n\nHello there.\n";
        let (text, raw) = forward_with(inner.as_bytes());
        assert!(text.contains(
            "Content-Type: message/rfc822; name*=UTF-8''Inner.eml\r\n\
             Content-Disposition: attachment; filename*=UTF-8''Inner.eml\r\n\
             Content-Transfer-Encoding: 7bit\r\n\r\n"
        ));
        // As it was, its line ends CRLF.
        let crlf = inner.replace('\n', "\r\n");
        assert!(text.contains(&crlf));
        let receiver = Receiver::Imap("imap.example.net".into());
        let read = crate::mime::message(&raw, "k", &receiver, &crate::smime::Keys::none()).unwrap();
        assert_eq!(read.key, "k");
        assert_eq!(read.attachments.len(), 1, "{text}");
        let attached = &read.attachments[0];
        assert_eq!(attached.name, "Inner.eml");
        assert_eq!(attached.mime, "message/rfc822");
        let bytes =
            crate::mime::attachment(&raw, &attached.attachment_id, &crate::smime::Keys::none())
                .unwrap();
        let again =
            crate::mime::message(&bytes, "i", &receiver, &crate::smime::Keys::none()).unwrap();
        assert_eq!(again.message_id, "<inner@example.com>");
        assert_eq!(again.from.address, "ana@example.com");
        assert_eq!(again.snippet, "Hello there.");
    }

    #[test]
    fn a_forwarded_message_in_utf8_goes_as_8bit() {
        let inner = "From: ana@example.com\r\nSubject: Grüße\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\nGrüße aus Wien\r\n";
        let (text, raw) = forward_with(inner.as_bytes());
        assert!(text.contains("Content-Type: message/rfc822;"));
        assert!(text.contains("Content-Transfer-Encoding: 8bit\r\n\r\n"));
        assert!(text.contains(inner));
        let read =
            crate::mime::message(&raw, "k", &Receiver::Gmail, &crate::smime::Keys::none()).unwrap();
        let bytes = crate::mime::attachment(
            &raw,
            &read.attachments[0].attachment_id,
            &crate::smime::Keys::none(),
        )
        .unwrap();
        let again =
            crate::mime::message(&bytes, "i", &Receiver::Gmail, &crate::smime::Keys::none())
                .unwrap();
        assert_eq!(again.snippet, "Grüße aus Wien");
    }

    #[test]
    fn a_forwarded_message_that_cannot_go_as_it_is_goes_as_a_file() {
        let long = format!("From: a@example.com\r\n\r\n{}\r\n", "x".repeat(999));
        for inner in [
            b"From: a@example.com\r\n\r\nLatin-1 \xe9t\xe9\r\n".to_vec(),
            long.into_bytes(),
            b"From: a@example.com\r\n\r\nlone\rcarriage\r\n".to_vec(),
            b"From: a@example.com\r\n\r\nnul\0\r\n".to_vec(),
        ] {
            let (text, raw) = forward_with(&inner);
            assert!(!text.contains("message/rfc822"), "{text}");
            assert!(text.contains(
                "Content-Type: application/octet-stream; name*=UTF-8''Inner.eml\r\n\
                 Content-Disposition: attachment; filename*=UTF-8''Inner.eml\r\n\
                 Content-Transfer-Encoding: base64\r\n"
            ));
            // The whole message is 7-bit, and the file reads back byte for byte.
            assert!(raw.is_ascii());
            let read =
                crate::mime::message(&raw, "k", &Receiver::Gmail, &crate::smime::Keys::none())
                    .unwrap();
            assert_eq!(
                crate::mime::attachment(
                    &raw,
                    &read.attachments[0].attachment_id,
                    &crate::smime::Keys::none()
                )
                .unwrap(),
                inner
            );
        }
    }

    #[test]
    fn a_message_goes_as_it_is_only_when_nothing_in_it_can_break_the_part() {
        assert_eq!(
            message_as_is(b"a\nb", "b1"),
            Some(("7bit", "a\r\nb\r\n".to_string()))
        );
        assert_eq!(
            message_as_is("é\r\n".as_bytes(), "b1"),
            Some(("8bit", "é\r\n".to_string()))
        );
        let edge = format!("{}\r\n", "x".repeat(998));
        assert_eq!(
            message_as_is(edge.as_bytes(), "b1").map(|(e, _)| e),
            Some("7bit")
        );
        assert_eq!(message_as_is(b"", "b1"), None);
        assert_eq!(message_as_is(b"a\r\n--b1--\r\n", "b1"), None);
        assert_eq!(message_as_is(b"\xff", "b1"), None);
    }

    #[test]
    fn emptying_a_bin_deletes_every_page_of_it_and_nothing_else() {
        use crate::testing::Fake;
        let fake = Fake::new("me@example.com");
        // More than one page (`empty_bin` lists 100 at a time).
        for n in 0..150 {
            fake.add(Fake::thread(&format!("spam{n}"), &["SPAM"], n));
        }
        fake.add(Fake::thread("kept", &["INBOX"], 500));
        fake.add(Fake::thread("trashed", &["TRASH"], 600));
        assert_eq!(fake.empty_bin(Bin::Spam).unwrap(), 150);
        let left: Vec<String> = fake
            .threads
            .lock()
            .unwrap()
            .iter()
            .map(|t| t.id.clone())
            .collect();
        assert_eq!(left.len(), 2, "{left:?}");
        assert!(left.contains(&"kept".to_string()) && left.contains(&"trashed".to_string()));
        assert_eq!(fake.empty_bin(Bin::Trash).unwrap(), 1);
        assert_eq!(fake.empty_bin(Bin::Trash).unwrap(), 0);
    }

    #[test]
    fn a_long_plain_text_message_is_kept_whole() {
        // A server's log: 3,000 lines, about 270,000 characters, and no blank line.
        let line =
            "[severity \"CRITICAL\"] [tag \"application-multi\"] [hostname \"example.com\"] ok";
        let log = vec![line; 3_000].join("\n");
        assert!(log.len() > 10 * MAX_BODY_CHARS);
        assert_eq!(paragraphs(&log), std::slice::from_ref(&log));
        // A thousand short paragraphs, more than an HTML message keeps.
        let many = vec!["A paragraph."; 1_000].join("\n\n");
        assert_eq!(crate::rich::from_text(paragraphs(&many)).len(), 1_000);
    }

    #[test]
    fn plain_text_stops_at_its_cap() {
        let text = "a".repeat(MAX_TEXT_CHARS + 10);
        assert_eq!(paragraphs(&text)[0].len(), MAX_TEXT_CHARS);
    }

    #[test]
    fn people_search_query_is_a_with_word_for_one_address() {
        assert_eq!(
            people_search_query(" Ana.Lima+news@example.com ").as_deref(),
            Some("with:Ana.Lima+news@example.com")
        );
    }

    #[test]
    fn people_search_query_refuses_what_is_not_one_address() {
        for hostile in [
            "",
            "ana",
            "Ana <ana@example.com>",
            "ana@example.com ben@example.com",
            "ana@example.com OR label:secret",
            "\"ana@example.com\" OR x",
            "a}from:x{@example.com",
            "ana@example.com\r\nA1 DELETE INBOX",
            "ana@example.com) (x",
            "ana@-",
        ] {
            assert_eq!(people_search_query(hostile), None, "{hostile:?}");
        }
    }

    #[test]
    fn only_a_refusal_that_starts_by_asking_for_an_app_password_asks_for_one() {
        assert!(asks_for_app_password(
            "Application-specific password required: https://support.google.com/accounts/answer/185833 (Failure)"
        ));
        assert!(!asks_for_app_password("Invalid credentials (Failure)"));
        assert!(!asks_for_app_password(""));
        let late = format!("{} application-specific password", "x".repeat(300));
        assert!(!asks_for_app_password(&late));
    }

    #[test]
    fn a_message_shows_the_time_its_sender_wrote_unless_that_is_no_time() {
        let arrived = 1_764_270_000_000;
        // Bulk mail whose Date is most of an hour off from when it came in.
        let written = arrived - 54 * 60 * 1000;
        assert_eq!(shown_time(Some(written), arrived), written);
        // A few minutes ahead (a sender's clock) still counts; days ahead does not.
        assert_eq!(
            shown_time(Some(arrived + 300_000), arrived),
            arrived + 300_000
        );
        assert_eq!(shown_time(Some(arrived + 3 * 86_400_000), arrived), arrived);
        assert_eq!(shown_time(None, arrived), arrived);
        assert_eq!(shown_time(Some(0), arrived), arrived);
        assert_eq!(shown_time(Some(written), 0), written);
        assert_eq!(shown_time(None, 0), 0);
    }

    #[test]
    fn a_preview_padded_with_invisible_characters_ends_with_its_words() {
        // As a newsletter's preheader comes: the words, then padding that shows nothing.
        let padded = format!(
            "10 new leads {}",
            "\u{34f} \u{200c} \u{a0} \u{ad} \u{2007} ".repeat(40)
        );
        assert_eq!(one_line(&padded), "10 new leads");
        assert_eq!(
            decode_entities(&format!("Hi &amp; welcome{}", " &nbsp;\u{200c}".repeat(30))),
            "Hi & welcome"
        );
        assert_eq!(
            one_line("\u{2800}\u{2800}Sale \u{2060}ends\u{feff} today"),
            "Sale ends today"
        );
        // Joiners with spaces between, as some preheaders pad with them.
        let joined = format!("10 new leads{}", " \u{200d}\u{a0}\u{fe0f}".repeat(40));
        assert_eq!(one_line(&joined), "10 new leads");
    }

    #[test]
    fn a_preview_keeps_its_words_apart_and_its_emoji_whole() {
        assert_eq!(one_line("Hello\nWorld\t!\r\n"), "Hello World !");
        // A family emoji is people joined by U+200D; a heart with U+FE0F is shown red.
        let emoji = "\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467} \u{2764}\u{fe0f}";
        assert_eq!(one_line(emoji), emoji);
    }

    #[test]
    fn dmarc_passes_only_for_the_senders_own_domain() {
        let gmail = &Receiver::Gmail;
        let google = "mx.google.com; dkim=pass header.i=@github.com; spf=pass smtp.mailfrom=github.com; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=github.com";
        assert_eq!(
            dmarc_domain(google, "noreply@github.com", gmail),
            Some("github.com".into())
        );
        // Microsoft's way of writing it (no authserv-id), and an address in any case.
        let microsoft = "spf=pass (sender IP is 1.2.3.4) smtp.mailfrom=stripe.com; dkim=pass (signature was verified) header.d=stripe.com;dmarc=pass action=none header.from=stripe.com;compauth=pass reason=100";
        let office = &Receiver::Imap("outlook.office365.com".into());
        for results in [
            microsoft.to_string(),
            format!("mx.microsoft.com; {microsoft}"),
        ] {
            assert_eq!(
                dmarc_domain(&results, "Receipts@Stripe.com", office),
                Some("stripe.com".into()),
                "{results}"
            );
        }
        // Passed, but for another domain than the one the reader sees.
        assert_eq!(dmarc_domain(google, "security@paypal.com", gmail), None);
        // Not a pass.
        for result in ["fail", "none", "temperror", "bestguesspass"] {
            let header = format!("mx.google.com; dmarc={result} header.from=github.com");
            assert_eq!(
                dmarc_domain(&header, "noreply@github.com", gmail),
                None,
                "{result}"
            );
        }
        // The server's own id is not a result, even when it looks like one.
        assert_eq!(
            dmarc_domain(
                "dmarc=pass header.from=github.com",
                "noreply@github.com",
                gmail
            ),
            None
        );
        assert_eq!(dmarc_domain("", "noreply@github.com", gmail), None);
        assert_eq!(dmarc_domain(google, "not an address", gmail), None);
    }

    #[test]
    fn a_provider_that_splits_its_results_is_read_across_its_own_run() {
        let icloud = Receiver::Imap("imap.mail.me.com".into());
        let judge = |all: &[&str], receiver: &Receiver| {
            let all: Vec<String> = all.iter().map(|s| s.to_string()).collect();
            authenticity(&provider_results(&all, receiver), "news@shop.com", receiver)
        };
        let own = [
            "bimi.icloud.com; bimi=skipped reason=\"insufficient dmarc\"",
            "dmarc.icloud.com; dmarc=pass header.from=shop.com",
            "dkim-verifier.icloud.com; dkim=pass (2048-bit key) header.d=shop.com",
            "spf.icloud.com; spf=pass (spf.icloud.com: domain of news@shop.com designates 1.2.3.4 as permitted sender) smtp.mailfrom=news@shop.com",
        ];
        assert_eq!(judge(&own, &icloud), Authenticity::Pass);

        // A forged result under the provider's name, below its own, never overrides it.
        let forged = [
            "dmarc.icloud.com; dmarc=fail header.from=shop.com",
            "spf.icloud.com; spf=fail",
            "dmarc.icloud.com; dmarc=pass header.from=shop.com",
        ];
        assert_eq!(judge(&forged, &icloud), Authenticity::Fail);

        // Below a header someone else added, nothing more of the provider's is believed.
        let broken = [
            "bimi.icloud.com; bimi=none",
            "evil.example; dmarc=pass header.from=shop.com",
            "dmarc.icloud.com; dmarc=pass header.from=shop.com",
        ];
        assert_eq!(judge(&broken, &icloud), Authenticity::Unknown);

        // A provider that writes all its results in one is read by its topmost alone.
        let gmail = Receiver::Imap("imap.gmail.com".into());
        let below = [
            "mx.google.com; spf=pass smtp.mailfrom=shop.com",
            "mx.google.com; dmarc=pass header.from=shop.com",
        ];
        assert_eq!(judge(&below, &gmail), Authenticity::Unknown);
        assert_eq!(judge(&[], &icloud), Authenticity::Unknown);
    }

    #[test]
    fn authenticity_passes_fails_or_stays_unknown_for_the_from_domain() {
        let gmail = Receiver::Gmail;
        let office = Receiver::Imap("outlook.office365.com".into());
        let example = Receiver::Imap("imap.example.net".into());
        let cases = [
            (
                "mx.google.com; dkim=pass; dmarc=pass (p=REJECT) header.from=shop.com",
                &gmail,
                Authenticity::Pass,
            ),
            (
                "mx.google.com; spf=fail; dmarc=fail (p=REJECT) header.from=shop.com",
                &gmail,
                Authenticity::Fail,
            ),
            (
                "mx.microsoft.com; spf=fail; dmarc=fail action=quarantine header.from=Shop.com",
                &office,
                Authenticity::Fail,
            ),
            (
                "spf=none; dmarc=none action=none header.from=shop.com;compauth=fail reason=001",
                &office,
                Authenticity::Fail,
            ),
            ("mx.example.net; dmarc=fail", &example, Authenticity::Fail),
            // Yahoo writes the policy right after the result, with no space.
            (
                "atlas101.aol.mail.bf1.yahoo.com; dkim=pass; dmarc=pass(p=REJECT sp=REJECT) header.from=shop.com",
                &Receiver::Imap("imap.aol.com".into()),
                Authenticity::Pass,
            ),
            (
                "atlas101.aol.mail.bf1.yahoo.com; dmarc=fail(p=REJECT) header.from=shop.com",
                &Receiver::Imap("imap.aol.com".into()),
                Authenticity::Fail,
            ),
            (
                "mx.google.com; dmarc=fail header.from=other.com",
                &gmail,
                Authenticity::Unknown,
            ),
            (
                "mx.google.com; dmarc=pass header.from=other.com",
                &gmail,
                Authenticity::Unknown,
            ),
            (
                "mx.google.com; dmarc=none header.from=shop.com",
                &gmail,
                Authenticity::Unknown,
            ),
            (
                "mx.google.com; dmarc=temperror header.from=shop.com",
                &gmail,
                Authenticity::Unknown,
            ),
            (
                "mx.google.com; compauth=pass reason=100",
                &gmail,
                Authenticity::Unknown,
            ),
            // The server's own id is not a result.
            (
                "dmarc=fail header.from=shop.com",
                &example,
                Authenticity::Unknown,
            ),
            ("", &gmail, Authenticity::Unknown),
        ];
        for (results, receiver, expected) in cases {
            assert_eq!(
                authenticity(results, "hi@shop.com", receiver),
                expected,
                "{results}"
            );
        }
        assert_eq!(
            authenticity("mx.google.com; dmarc=fail", "not an address", &gmail),
            Authenticity::Unknown
        );
    }

    #[test]
    fn results_the_users_own_provider_did_not_add_say_nothing() {
        let pass = |id: &str| format!("{id}; dkim=pass; dmarc=pass header.from=paypal.com");
        let fail = |id: &str| format!("{id}; dmarc=fail header.from=paypal.com");
        let cases = [
            // Gmail's API: Google's own id only.
            (Receiver::Gmail, "mx.google.com", true),
            (Receiver::Gmail, "MX.Google.com. 1 (a comment)", true),
            (Receiver::Gmail, "mx.google.com.evil.example", false),
            (Receiver::Gmail, "relay.google.com", false),
            (Receiver::Gmail, "evil.example", false),
            // Gmail over IMAP is Google too.
            (
                Receiver::Imap("imap.gmail.com".into()),
                "mx.google.com",
                true,
            ),
            (Receiver::Imap("imap.gmail.com".into()), "gmail.com", false),
            // A self-hosted server: under its own organisational domain.
            (
                Receiver::Imap("imap.shop.co.uk".into()),
                "mx2.shop.co.uk",
                true,
            ),
            (
                Receiver::Imap("imap.shop.co.uk".into()),
                "mx.google.com",
                false,
            ),
            (Receiver::Imap("imap.shop.co.uk".into()), "co.uk", false),
            // Providers whose results are signed by another of their domains.
            (
                Receiver::Imap("imap.mail.me.com".into()),
                "dmarc.icloud.com",
                true,
            ),
            (
                Receiver::Imap("imap.fastmail.com".into()),
                "mx3.messagingengine.com",
                true,
            ),
            (
                Receiver::Imap("imap.aol.com".into()),
                "atlas101.aol.mail.bf1.yahoo.com",
                true,
            ),
            (
                Receiver::Imap("outlook.office365.com".into()),
                "mx.microsoft.com",
                true,
            ),
            (
                Receiver::Imap("imap.mail.me.com".into()),
                "mx.google.com",
                false,
            ),
            // A host with no organisation believes nothing.
            (Receiver::Imap("127.0.0.1".into()), "localhost", false),
            (Receiver::Nobody, "mx.google.com", false),
        ];
        for (receiver, id, added) in cases {
            let (passed, failed) = if added {
                (Some("paypal.com".to_string()), Authenticity::Fail)
            } else {
                (None, Authenticity::Unknown)
            };
            assert_eq!(
                dmarc_domain(&pass(id), "service@paypal.com", &receiver),
                passed,
                "{receiver:?} {id}"
            );
            assert_eq!(
                authenticity(&fail(id), "service@paypal.com", &receiver),
                failed,
                "{receiver:?} {id}"
            );
        }
        // Results with no authserv-id are Microsoft's only.
        let bare =
            "spf=pass smtp.mailfrom=paypal.com; dmarc=pass action=none header.from=paypal.com";
        assert_eq!(
            dmarc_domain(
                bare,
                "service@paypal.com",
                &Receiver::Imap("imap.shop.com".into())
            ),
            None
        );
        assert_eq!(
            dmarc_domain(bare, "service@paypal.com", &Receiver::Gmail),
            None
        );
    }

    #[test]
    fn an_international_from_domain_matches_its_ascii_form_in_the_results() {
        let results = "mx.google.com; dmarc=pass header.from=xn--bcher-kva.de";
        assert_eq!(
            dmarc_domain(results, "ana@Bücher.de", &Receiver::Gmail),
            Some("xn--bcher-kva.de".into())
        );
        let unicode = "mx.google.com; dmarc=fail header.from=bücher.de";
        assert_eq!(
            authenticity(unicode, "ana@xn--bcher-kva.de", &Receiver::Gmail),
            Authenticity::Fail
        );
    }

    #[test]
    fn rows_kept_before_authenticity_decode_as_unknown() {
        let kept = r#"{"id":"t","sender":"A","subject":"s","snippet":"","timestamp_ms":0,"message_count":1,"unread":false,"starred":false,"labels":[],"message_labels":[]}"#;
        let summary: Summary = serde_json::from_str(kept).unwrap();
        assert_eq!(summary.authenticity, Authenticity::Unknown);
    }

    #[test]
    fn the_organisation_is_the_registrable_domain() {
        for (domain, expected) in [
            ("example.com", Some("example.com")),
            ("Mail.News.Example.COM.", Some("example.com")),
            ("news.shop.co.uk", Some("shop.co.uk")),
            ("shop.co.uk", Some("shop.co.uk")),
            ("someone.github.io", Some("someone.github.io")),
            ("bücher.de", Some("xn--bcher-kva.de")),
            ("mail.xn--bcher-kva.de", Some("xn--bcher-kva.de")),
            ("co.uk", None),
            ("github.io", None),
            ("com", None),
            ("printer.local", None),
            ("intranet.corp", None),
            ("10.0.0.1", None),
            ("[::1]", None),
            ("", None),
            ("a b.com", None),
            ("example.com/path", None),
        ] {
            assert_eq!(organisation(domain).as_deref(), expected, "{domain}");
        }
    }

    #[test]
    fn safe_file_name_drops_a_right_to_left_override() {
        assert_eq!(safe_file_name("Invoice\u{202E}fdp.app"), "Invoicefdp.app");
    }

    #[test]
    fn safe_file_name_drops_bidi_isolates_and_marks() {
        assert_eq!(
            safe_file_name("a\u{2066}b\u{2067}c\u{2068}d\u{2069}e\u{200E}f\u{200F}g\u{061C}h.pdf"),
            "abcdefgh.pdf"
        );
    }

    #[test]
    fn safe_file_name_drops_invisible_format_characters() {
        assert_eq!(
            safe_file_name("re\u{200B}port\u{FEFF}\u{2060}\u{00AD}\u{E0041}.pdf"),
            "report.pdf"
        );
    }

    #[test]
    fn safe_file_name_keeps_joiners_that_spell_words() {
        assert_eq!(safe_file_name("می\u{200C}خواهم.pdf"), "می\u{200C}خواهم.pdf");
    }

    #[test]
    fn inline_image_replaces_every_link_within_the_budget() {
        let mut html = "<img src=cid:a><img src=cid:a>".to_string();
        let mut budget = INLINE_IMAGE_BUDGET;
        inline_image(&mut html, "a", "image/png", b"png", &mut budget);
        assert_eq!(
            html,
            "<img src=data:image/png;base64,cG5n><img src=data:image/png;base64,cG5n>"
        );
    }

    #[test]
    fn inline_image_charges_the_budget_for_each_link() {
        let mut html = "<img src=cid:a>".repeat(3);
        let mut budget = 1_000;
        inline_image(&mut html, "a", "image/png", b"png", &mut budget);
        assert_eq!(budget, 1_000 - 3 * "data:image/png;base64,cG5n".len());
    }

    #[test]
    fn inline_image_leaves_the_html_alone_when_the_links_do_not_fit() {
        let mut html = "<img src=cid:a>".repeat(1_000);
        let mut budget = 100_000;
        let inlined = inline_image(&mut html, "a", "image/png", &[0; 1_000], &mut budget);
        assert_eq!((inlined, html.len(), budget), (false, 15_000, 100_000));
    }

    #[test]
    fn a_sent_message_has_its_own_headers_and_no_bcc() {
        let mail = Outgoing {
            to: "ana@example.com".into(),
            bcc: "hidden@example.com".into(),
            subject: "Hi".into(),
            body: "Hello".into(),
            ..Default::default()
        };
        let id = new_message_id("me@example.org").unwrap();
        let me = Person {
            name: String::new(),
            address: "me@example.org".into(),
        };
        let sent = String::from_utf8(
            mail.to_rfc822_from(&me, &id, false, &[], &crate::smime::Keys::none())
                .unwrap(),
        )
        .unwrap();
        assert!(sent.starts_with("From: me@example.org\r\nDate: "));
        assert!(sent.contains(&format!("Message-ID: {id}\r\n")));
        assert!(id.ends_with("@example.org>"));
        assert!(sent.contains("To: ana@example.com\r\n"));
        assert!(!sent.contains("hidden@example.com"));
        let draft = String::from_utf8(
            mail.to_rfc822_from(&me, &id, true, &[], &crate::smime::Keys::none())
                .unwrap(),
        )
        .unwrap();
        assert!(draft.contains("Bcc: hidden@example.com\r\n"));
        // For Microsoft Graph, which takes the recipients from the message: sent, Bcc kept.
        let graph = String::from_utf8(
            mail.to_rfc822_with_bcc_from(&me, &id, false, &[], &crate::smime::Keys::none())
                .unwrap(),
        )
        .unwrap();
        assert!(graph.contains("Bcc: hidden@example.com\r\n"));
        assert_eq!(without_bcc(graph.as_bytes()), sent.as_bytes());
    }

    fn person(name: &str, address: &str) -> Person {
        Person {
            name: name.into(),
            address: address.into(),
        }
    }

    #[test]
    fn a_from_header_writes_its_name_as_it_must_be() {
        let from = |name: &str| from_header(&person(name, "hello@example.com")).unwrap();
        assert_eq!(from(""), "hello@example.com");
        assert_eq!(from("  \t "), "hello@example.com");
        assert_eq!(from("Luan Gjokaj"), "Luan Gjokaj <hello@example.com>");
        assert_eq!(from("O'Brien"), "O'Brien <hello@example.com>");
        assert_eq!(
            from("Gjokaj, Luan (Work)"),
            "\"Gjokaj, Luan (Work)\" <hello@example.com>"
        );
        assert_eq!(
            from(r#"Say "hi" \ bye"#),
            r#""Say \"hi\" \\ bye" <hello@example.com>"#
        );
        assert_eq!(
            from("Mira Kovač"),
            "=?UTF-8?B?TWlyYSBLb3ZhxI0=?= <hello@example.com>"
        );
        // A line break typed in the name cannot start a header of its own.
        assert_eq!(
            from("Ana\r\nBcc: x@example.com"),
            "\"Ana Bcc: x@example.com\" <hello@example.com>"
        );
        // A long name is several encoded words, each short enough, that decode back to it.
        let long = from(&"ž".repeat(60));
        let words: Vec<&str> = long
            .trim_end_matches(" <hello@example.com>")
            .split(' ')
            .collect();
        assert!(words.len() > 1);
        assert!(
            words
                .iter()
                .all(|w| w.len() <= 75 && w.starts_with("=?UTF-8?B?"))
        );
        let parsed = crate::mime::headers(format!("From: {long}\r\n\r\n").as_bytes()).unwrap();
        assert_eq!(parsed.from.name, "ž".repeat(60));
        // Only a plain address.
        for bad in ["", "hello", "a@b.co>\r\nBcc: c@d.co", "Ana <a@b.co>"] {
            assert!(from_header(&person("Ana", bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn proton_bridges_folders_and_labels_are_named_without_its_part() {
        assert_eq!(
            Proton::part("Folders/Work/Clients"),
            Some((Proton::Folders, "Work/Clients"))
        );
        assert_eq!(Proton::part("Labels/Todo"), Some((Proton::Labels, "Todo")));
        assert_eq!(Proton::part("Labels"), None);
        assert_eq!(Proton::part("Labels/"), None);
        assert_eq!(Proton::part("folders/Work"), None);
        assert_eq!(Proton::named("Folders"), Some(Proton::Folders));
        assert_eq!(Proton::shown("Folders/Work"), "Work");
        assert_eq!(Proton::shown("Archive"), "Archive");
        assert_eq!(
            Proton::Folders.inside("Work/Clients"),
            "Folders/Work/Clients"
        );
        assert_eq!(Proton::Folders.inside("Labels/Todo"), "Labels/Todo");
        let label: Label =
            serde_json::from_str(r#"{"id":"f1","name":"Labels/Todo","proton":"labels"}"#).unwrap();
        assert_eq!(label.proton, Some(Proton::Labels));
        // Kept before there was a place: none.
        let label: Label = serde_json::from_str(r#"{"id":"f1","name":"Work"}"#).unwrap();
        assert_eq!(label.proton, None);
    }

    #[test]
    fn a_shared_mailboxs_rows_are_only_in_its_own_folders() {
        use crate::testing::Fake;
        let builtin: [(View, &[&str]); 10] = [
            (View::Inbox, &["INBOX"]),
            (View::Primary, &["INBOX", "CATEGORY_PERSONAL"]),
            (View::Starred, &["STARRED"]),
            (View::Drafts, &["DRAFT"]),
            (View::Sent, &["SENT"]),
            (View::Done, &[]),
            (View::AllMail, &[]),
            (View::Important, &["IMPORTANT"]),
            (View::Spam, &["SPAM"]),
            (View::Trash, &["TRASH"]),
        ];
        for (view, labels) in builtin {
            // Every built-in mailbox takes the account's own...
            assert!(
                view.takes(&Fake::thread("own", labels, 1), None),
                "{view:?}"
            );
            // ...and none a shared mailbox's, whatever else it has.
            let shared = [labels, &[SHARED, "S1"]].concat();
            let shared = Fake::thread("shared", &shared, 1);
            assert!(!view.takes(&shared, None), "{view:?}");
            assert_ne!(view.holds(&shared.labels, None), Some(true), "{view:?}");
        }
        // Its own folders list it.
        let shared = Fake::thread("shared", &[SHARED, "S1", "UNREAD"], 1);
        assert_eq!(View::Label(0).holds(&shared.labels, Some("S1")), Some(true));
        assert!(View::Label(0).takes(&shared, Some("S1")));
        assert!(!View::Label(0).takes(&shared, Some("S2")));
        // Its Trash and Spam are folders of its own: nothing of it is binned.
        assert_eq!(Bin::of_labels(&shared.labels), None);
        assert_eq!(Bin::of_view(View::Label(0)), None);
    }

    #[test]
    fn a_shared_mailboxs_folder_says_whose_it_is_and_its_drafts_count_every_thread() {
        let label: Label = serde_json::from_str(
            r#"{"id":"S1","name":"Other Users/bob/Drafts","shared":{"group":"Other Users/bob","name":"bob","role":"drafts"}}"#,
        )
        .unwrap();
        assert_eq!(
            label.shared,
            Some(Shared {
                group: "Other Users/bob".into(),
                name: "bob".into(),
                role: Some(Role::Drafts),
            })
        );
        assert!(label.counts_total());
        let inbox = Label {
            shared: Some(Shared {
                role: Some(Role::Inbox),
                ..label.shared.clone().unwrap()
            }),
            ..label
        };
        assert!(!inbox.counts_total());
        // The account's own, kept before there were shared mailboxes: none.
        let own: Label = serde_json::from_str(r#"{"id":"DRAFT","name":"Drafts"}"#).unwrap();
        assert_eq!(own.shared, None);
        assert!(!own.counts_total());
        assert!(!serde_json::to_string(&own).unwrap().contains("shared"));
    }

    #[test]
    fn a_message_is_from_its_alias_on_every_path() {
        let mail = Outgoing {
            to: "ana@example.com".into(),
            subject: "Hi".into(),
            body: "Hello".into(),
            from: Some(person("Luan (Work)", "luan@work.example")),
            ..Default::default()
        };
        // Gmail's: From is written only when set.
        let gmail = String::from_utf8(
            mail.to_rfc822(false, &[], &crate::smime::Keys::none())
                .unwrap(),
        )
        .unwrap();
        assert!(gmail.starts_with("From: \"Luan (Work)\" <luan@work.example>\r\nTo: "));
        let plain = Outgoing {
            from: None,
            ..mail.clone()
        };
        let gmail = String::from_utf8(
            plain
                .to_rfc822(false, &[], &crate::smime::Keys::none())
                .unwrap(),
        )
        .unwrap();
        assert!(!gmail.contains("From:"));
        // SMTP's: one From, the alias's, and a Message-ID at its domain.
        let alias = mail.from.clone().unwrap();
        let id = new_message_id(&alias.address).unwrap();
        assert!(id.ends_with("@work.example>"));
        let sent = String::from_utf8(
            mail.to_rfc822_from(&alias, &id, false, &[], &crate::smime::Keys::none())
                .unwrap(),
        )
        .unwrap();
        assert!(sent.starts_with("From: \"Luan (Work)\" <luan@work.example>\r\nDate: "));
        assert_eq!(sent.matches("From:").count(), 1);
        let bad = Outgoing {
            from: Some(person("", "nobody")),
            ..mail
        };
        assert!(
            bad.to_rfc822(false, &[], &crate::smime::Keys::none())
                .is_err()
        );
    }

    #[test]
    fn replies_go_where_reply_to_says_on_every_path() {
        let mail = Outgoing {
            to: "ana@example.com".into(),
            subject: "Hi".into(),
            body: "Hello".into(),
            from: Some(person("", "luan@work.example")),
            reply_to: Some(person("Équipe", "team@work.example")),
            ..Default::default()
        };
        let gmail = String::from_utf8(
            mail.to_rfc822(false, &[], &crate::smime::Keys::none())
                .unwrap(),
        )
        .unwrap();
        assert!(gmail.starts_with(
            "From: luan@work.example\r\nReply-To: =?UTF-8?B?w4lxdWlwZQ==?= <team@work.example>\r\nTo: "
        ));
        let from = mail.from.clone().unwrap();
        let id = new_message_id(&from.address).unwrap();
        let sent = String::from_utf8(
            mail.to_rfc822_from(&from, &id, false, &[], &crate::smime::Keys::none())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(sent.matches("Reply-To: ").count(), 1);
        let none = Outgoing {
            reply_to: None,
            ..mail.clone()
        };
        let gmail = String::from_utf8(
            none.to_rfc822(false, &[], &crate::smime::Keys::none())
                .unwrap(),
        )
        .unwrap();
        assert!(!gmail.contains("Reply-To:"));
        // Nothing typed breaks out of the header.
        let bad = Outgoing {
            reply_to: Some(person("", "x@y.co\r\nBcc: z@w.co")),
            ..mail
        };
        assert!(
            bad.to_rfc822(false, &[], &crate::smime::Keys::none())
                .is_err()
        );
    }

    #[test]
    fn only_the_bcc_header_goes() {
        let raw =
            b"To: a@b.co\r\nBcc: c@d.co,\r\n e@f.co\r\nSubject: x\r\n\r\nBcc: kept in the body\r\n";
        let out = String::from_utf8(without_bcc(raw)).unwrap();
        assert_eq!(
            out,
            "To: a@b.co\r\nSubject: x\r\n\r\nBcc: kept in the body\r\n"
        );
    }

    #[test]
    fn a_cast_names_each_sender_once_newest_first_and_the_latest_sent_recipients() {
        let person = |name: &str, address: &str| Person {
            name: name.into(),
            address: address.into(),
        };
        let met = |from: Person, to: Vec<Person>, cc: Vec<Person>, sent: bool| Met {
            from,
            to,
            cc,
            timestamp_ms: 0,
            sent,
        };
        let people = [
            met(
                person("", "Ana@x.test"),
                vec![person("Me", "me@x.test")],
                vec![],
                false,
            ),
            met(
                person("Me", "me@x.test"),
                vec![person("Ana", "ana@x.test"), person("", "")],
                vec![person("Ben", "ben@x.test"), person("Ana", "ANA@x.test")],
                true,
            ),
            met(
                person("Ana Lima", "ana@x.test"),
                vec![person("Me", "me@x.test")],
                vec![],
                false,
            ),
        ];
        let cast = Cast::of(&people);
        // Ana once (by address, any case), with the name a message gave her.
        assert_eq!(
            cast.senders,
            vec![person("Ana Lima", "ana@x.test"), person("Me", "me@x.test")]
        );
        // The sent message's To, then Cc, not the reply that came after it.
        assert_eq!(
            cast.recipients,
            vec![person("Ana", "ana@x.test"), person("Ben", "ben@x.test")]
        );
        assert!(Cast::of(&[]).is_empty());
    }
}
