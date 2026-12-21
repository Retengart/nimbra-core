//! Mail over IMAP (reading) and SMTP (sending), for accounts that are not Gmail: Zoho,
//! iCloud, Fastmail, a company's own server. It gives the app the same model Gmail does.
//!
//! - Folders are labels: INBOX, Sent (SENT), Drafts (DRAFT), Trash (TRASH), Junk (SPAM),
//!   Archive (ARCHIVE), and every other folder a label of its own. A message in two folders
//!   is one message with two labels, as Gmail is over IMAP. Taking the last label off a
//!   message moves it to Archive, which is what Done is.
//! - \Seen and \Flagged are UNREAD and STARRED.
//! - Threads are built here, from Message-ID, In-Reply-To and References.
//! - A local index (the newest few hundred messages of each folder, more as the list is
//!   scrolled) is kept in the account's encrypted store, and comparing it with the server
//!   is the change feed: each difference found moves its position on by one.
//! - Where the server has CONDSTORE (RFC 7162), a look at a folder asks only for the flags
//!   that changed since the last one, and a folder where nothing moved is skipped.
//! - Where it has IDLE (RFC 2177), a second connection waits on the inbox in a thread of
//!   its own and wakes the app as soon as the server says something changed.
//!
//! Security notes:
//! - Every connection is TLS (`tls.rs`): from the start, or after STARTTLS, which is
//!   required. The password (or, for a Microsoft account, its access token, with
//!   AUTHENTICATE XOAUTH2) is only ever sent over it, and is never logged.
//! - Everything put into a command (folder names, search words) is checked or quoted, and
//!   ids handed back by the app are parsed strictly.
//! - Mail is parsed by `mime.rs`, which treats it as hostile input.
//! - The IDLE thread holds a copy of the credential (to sign in again after a drop) and
//!   nothing else of the client; it stops when the client goes. A refused password stops
//!   it for good, so it never tries the same wrong password again and again. A refused
//!   token is dropped and a new one asked for at the next try; a sign-in Microsoft has
//!   ended stops it for good.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context as _, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::imap_compress::{Ask as CompressAsk, Wire};
use crate::mail::{
    Change, Changes, Draft, DraftGone, Errors, HistoryExpired, Label, MayHaveArrived, Message, Met,
    Offline, OtherMailbox, Outgoing, OutgoingFile, Person, Proton, Provider, RateLimited,
    SavedDraft, SearchCount, SentCopy, Shared, SignedOut, Summary, View,
};
use crate::query::{Flag, Place, Query, Term, What};
use crate::servers::{Secret, Security, Server, Servers};
use crate::store::{Json, Store};
use crate::tls::{self, TlsStream};

mod sent_copy;

type Session = ::imap::Session<Wire<TlsStream>>;

/// How many of a folder's newest messages are indexed at first: one FETCH, so a first
/// page shows after it alone, however large the folder.
const FIRST: usize = 100;
/// How many older ones are added each time the list needs more, or the inbox is filled
/// (`WINDOW`).
const MORE: usize = 100;
/// How many of the inbox's newest messages are indexed in the background after its first
/// page (`MORE` a look), so a scroll down finds them here.
const WINDOW: usize = 300;
/// How many older messages of a folder a change looks through, past what is indexed, for
/// a conversation it doesn't find (`reach_back`), before it takes it for gone.
const REACH_BACK: usize = 3000;
/// A connection unused this long is asked a NOOP before it is used: a router or a sleep
/// can drop one without a word, and a read on it would wait `tls::IO_TIMEOUT` to find out.
const PROBE_AFTER: Duration = Duration::from_secs(60);
/// How long that NOOP is given.
const PROBE_WAIT: Duration = Duration::from_secs(5);
/// A sign-in that has not answered in this long gets a second one beside it, on a new
/// connection; the first to sign in is used.
const HEDGE_AFTER: Duration = Duration::from_secs(10);
/// The most folders indexed for their labels (beyond the special ones).
const MAX_LABEL_FOLDERS: usize = 60;
/// The newest matches of a search taken from each folder.
const SEARCH_MATCHES: usize = 200;
/// The most replies to an old thread found in Sent or Drafts below what they are indexed
/// back to, each time the thread is opened (`Client::older_replies`).
const OLDER_REPLIES: usize = 50;
/// How long a search's total stands for its count (`SearchTotals`).
const SEARCH_TOTAL_FRESH: Duration = Duration::from_secs(2 * 60);
/// The connections a search uses side by side: the account's own, and spare ones kept
/// for searches (servers allow ten or more per account; IDLE has one more).
const SEARCH_CONNECTIONS: usize = 3;
/// A spare connection unused this long is opened anew: servers end idle ones (after 30
/// minutes at the least, RFC 3501 5.4).
const SPARE_IDLE: Duration = Duration::from_secs(10 * 60);
/// Changes kept in the feed: older positions answer `HistoryExpired`.
const LOG_KEEP: usize = 5000;
/// Folders other than the inbox, Sent and Drafts are looked at this often by the feed.
const SLOW_SYNC: Duration = Duration::from_secs(300);
/// How often a check that changed nothing in the index still saves it (`save_due`), for what
/// it learned of each folder (where it is up to, when it was last looked at).
const SAVE_EVERY: Duration = Duration::from_secs(300);
/// How often a folder's newest flags are all read again (`sweep_due`), where a look
/// otherwise asks only for what CONDSTORE says changed: some servers leave a change out.
const SWEEP_EVERY: Duration = Duration::from_secs(600);
/// The newest messages a sweep reads the flags of.
const SWEEP_NEWEST: usize = 200;
/// The folders one look sweeps at most, so many due at once (after an update, or a long
/// sleep) are spread over the looks that follow.
const SWEEPS_A_LOOK: usize = 2;
/// After sending, Sent is looked at this often, this many times, for the copy a server
/// files itself (some take a few seconds) before Nimbra files one.
const SENT_LOOK_EVERY: Duration = Duration::from_secs(1);
const SENT_LOOKS: usize = 5;
/// How long a look for changes goes on indexing folders not indexed yet (always one at
/// least): the rest wait for the next look, so the connection is not held for long.
const FILL_FOR: Duration = Duration::from_secs(5);
/// Raw messages kept in memory (for attachments of a thread just opened).
const RAW_KEPT: usize = 40;
/// At most this much of them: one with large attachments is fetched again instead.
const RAW_KEPT_BYTES: usize = 64 * 1024 * 1024;
/// The background fill's threads (`Provider::threads`) fetched together: in requests of
/// at most this many bytes of messages each, and threads of this many in all a step.
const RAWS_AT_ONCE: usize = 4 * 1024 * 1024;
const RAWS_A_STEP: usize = 32 * 1024 * 1024;
/// The fill's messages larger than this are fetched without their large files
/// (`Slim`): the app keeps only a file's name and size, and fetches it when opened.
const SLIM_FROM: usize = 256 * 1024;
/// A part of a message fetched `Slim` that is fetched all the same, whatever it is.
const SLIM_KEEPS: usize = 16 * 1024;
/// Why a shared mailbox's folder is not renamed or deleted here.
const SHARED_FOLDER: &str = "A shared mailbox's folders are changed by whoever shares it.";
/// Why one of the server's own folders (an Inbox, a Trash, `NETEASE_FOLDERS`) is not
/// renamed or deleted.
const SERVER_FOLDER: &str = "That folder is one the account needs.";
/// The store record of the index.
const INDEX: &str = "imap-index";
/// The index's format (`State::format`): 1 `Entry::authenticity`, and `Entry::dmarc_domain`
/// read only from the user's own provider's `Authentication-Results` (`mail::Receiver`);
/// 2 those read from all of a provider's results (`mail::provider_results`), not only
/// its topmost, which on iCloud is seldom the one with DMARC's.
/// An index kept in an older one is not taken up (`keep_rows_in`): its entries were read by
/// code that believed what a sender wrote, so each folder is indexed afresh.
const INDEX_FORMAT: u32 = 2;
/// What a list row needs: flags, date, the header, the start of the text for a snippet,
/// and the parts' outline, to tell whether files are attached (`has_attachment`).
const ROW_FETCH: &str =
    "(UID FLAGS INTERNALDATE BODY.PEEK[HEADER] BODY.PEEK[TEXT]<0.2048> BODYSTRUCTURE)";
/// A row without its BODYSTRUCTURE, the part of a reply most often described in a way the
/// IMAP library cannot read (`fetch_readable`): the row then waits to learn its files.
const ROW_FETCH_PLAIN: &str = "(UID FLAGS INTERNALDATE BODY.PEEK[HEADER] BODY.PEEK[TEXT]<0.2048>)";
/// `ROW_FETCH` and `ROW_FETCH_PLAIN` on Gmail's servers: the message's labels as well.
const GMAIL_ROW_FETCH: &str =
    "(UID FLAGS INTERNALDATE BODY.PEEK[HEADER] BODY.PEEK[TEXT]<0.2048> BODYSTRUCTURE X-GM-LABELS)";
const GMAIL_ROW_FETCH_PLAIN: &str =
    "(UID FLAGS INTERNALDATE BODY.PEEK[HEADER] BODY.PEEK[TEXT]<0.2048> X-GM-LABELS)";
/// A row the server sends in a form that cannot be read even plain, asked for again alone
/// with less in it, and what each leaves out (`readable`): it is listed with what reads
/// rather than passed over. Never without its flags, which would show it new.
const ROW_FETCH_ALONE: &[(&str, &str)] = &[
    (
        "(UID FLAGS BODY.PEEK[HEADER] BODY.PEEK[TEXT]<0.2048>)",
        "its date",
    ),
    ("(UID FLAGS BODY.PEEK[HEADER])", "its date and preview"),
];
const GMAIL_ROW_FETCH_ALONE: &[(&str, &str)] = &[
    (
        "(UID FLAGS BODY.PEEK[HEADER] BODY.PEEK[TEXT]<0.2048> X-GM-LABELS)",
        "its date",
    ),
    (
        "(UID FLAGS BODY.PEEK[HEADER] X-GM-LABELS)",
        "its date and preview",
    ),
    // Last, without its labels: a label the parser cannot read would otherwise pass the
    // message over. It still shows in the folder it was read from.
    (
        "(UID FLAGS BODY.PEEK[HEADER])",
        "its date, preview and labels",
    ),
];
/// Most messages indexed before their attachments were looked at (by an older version) that
/// one look checks, newest first: an index kept then catches up over a few looks.
const RECOUNT: usize = 500;
/// How much of a message's text `ROW_FETCH` asks for.
const ROW_TEXT_BYTES: usize = 2048;
/// A preview shorter than this, made from text cut at `ROW_TEXT_BYTES`, says little of the
/// message: a text version that is only links cleans down to almost nothing, and an HTML
/// one can be all styles that far. It is made again in the background (`preview_due`).
const SHORT_PREVIEW: usize = 40;
/// How much of an HTML version a short preview is made again from (`fill_previews`).
const HTML_PREVIEW_BYTES: usize = 32 * 1024;
/// What address suggestions need of a message: who it was from and to, and when.
const PEOPLE_FETCH: &str = "(UID INTERNALDATE BODY.PEEK[HEADER.FIELDS (FROM TO CC DATE)])";
/// Messages a page of `people_page` fetches.
const PEOPLE_PAGE: usize = 200;
/// How long one IDLE lasts before it is ended and started again. RFC 2177: servers may
/// drop a client idle for 30 minutes, and routers forget quiet connections much sooner.
const IDLE_RENEW: Duration = Duration::from_secs(4 * 60);
/// How long a read on the IDLE connection may wait outside an IDLE (as in `tls.rs`).
const IDLE_IO: Duration = Duration::from_secs(60);
/// Waits before connecting again after the IDLE connection failed: the first, the most.
const RETRY_FIRST: Duration = Duration::from_secs(5);
const RETRY_MOST: Duration = Duration::from_secs(5 * 60);

/// What a folder is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Role {
    Inbox,
    Sent,
    Drafts,
    Trash,
    Junk,
    Archive,
    /// Gmail's All Mail (`\All`): every message once, whatever its labels, which Gmail
    /// says with X-GM-LABELS (`Entry::labels`). Gmail's servers only.
    All,
    Label,
    /// A shared mailbox's folder (`Folder::shared`, which says its role there): never one
    /// of the account's own, whatever it is named or flagged.
    Shared,
}

impl Role {
    /// The label id the app knows it by (a user label's id is its folder's).
    fn system_label(self) -> Option<&'static str> {
        Some(match self {
            Role::Inbox => "INBOX",
            Role::Sent => "SENT",
            Role::Drafts => "DRAFT",
            Role::Trash => "TRASH",
            Role::Junk => "SPAM",
            Role::Archive => "ARCHIVE",
            Role::All | Role::Label | Role::Shared => return None,
        })
    }

    /// The role of the app's (`mail::Role`).
    fn of(role: crate::mail::Role) -> Role {
        use crate::mail::Role as R;
        match role {
            R::Inbox => Role::Inbox,
            R::Sent => Role::Sent,
            R::Drafts => Role::Drafts,
            R::Trash => Role::Trash,
            R::Spam => Role::Junk,
            R::Archive => Role::Archive,
        }
    }

    /// The role a shared mailbox's folder has there (`Shared::role`).
    fn shared(self) -> Option<crate::mail::Role> {
        use crate::mail::Role as R;
        Some(match self {
            Role::Inbox => R::Inbox,
            Role::Sent => R::Sent,
            Role::Drafts => R::Drafts,
            Role::Trash => R::Trash,
            Role::Junk => R::Spam,
            Role::Archive => R::Archive,
            Role::All | Role::Label | Role::Shared => return None,
        })
    }
}

/// A folder on the server.
#[derive(Clone, Debug)]
struct Folder {
    /// Its name on the server (modified UTF-7), as commands take it.
    name: String,
    role: Role,
    /// The shared mailbox it is a folder of, its role being `Role::Shared`; `None` for the
    /// account's own.
    shared: Option<Shared>,
}

impl Folder {
    /// One of the account's own.
    fn own(name: impl Into<String>, role: Role) -> Self {
        Folder {
            name: name.into(),
            role,
            shared: None,
        }
    }

    fn label(&self) -> String {
        self.role
            .system_label()
            .map_or_else(|| label_id(&self.name), str::to_string)
    }

    /// The shared mailbox it is in (`Shared::group`); `None` for the account's own.
    fn group(&self) -> Option<&str> {
        self.shared.as_ref().map(|shared| shared.group.as_str())
    }

    /// As it is within its own mailbox (`in_place`): a shared mailbox's folder with its role
    /// there, as though it were the account's own (its Trash `Role::Trash`, labelled TRASH),
    /// so a change inside that mailbox finds its Inbox, Trash, Spam and Archive the way one
    /// in the account's own finds the account's.
    fn in_place(&self) -> Folder {
        Folder {
            role: self.role_in_place(),
            ..self.clone()
        }
    }

    /// Its role within its own mailbox (`in_place`).
    fn role_in_place(&self) -> Role {
        let Some(shared) = &self.shared else {
            return self.role;
        };
        match shared.role {
            Some(crate::mail::Role::Inbox) => Role::Inbox,
            Some(crate::mail::Role::Sent) => Role::Sent,
            Some(crate::mail::Role::Drafts) => Role::Drafts,
            Some(crate::mail::Role::Trash) => Role::Trash,
            Some(crate::mail::Role::Spam) => Role::Junk,
            Some(crate::mail::Role::Archive) => Role::Archive,
            None => Role::Label,
        }
    }
}

/// The folders of one mailbox, as they are within it (`Folder::in_place`): the account's
/// own (`group` `None`), or a shared mailbox's.
fn in_place(folders: &[Folder], group: Option<&str>) -> Vec<Folder> {
    folders
        .iter()
        .filter(|folder| folder.group() == group)
        .map(Folder::in_place)
        .collect()
}

/// One message in a folder, as indexed.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Entry {
    /// Message-ID (or one made up from where it is, if it has none).
    message_id: String,
    thread: String,
    from: Person,
    to: Vec<Person>,
    /// (Indexes saved before this was kept still load.)
    #[serde(default)]
    cc: Vec<Person>,
    subject: String,
    timestamp_ms: i64,
    snippet: String,
    seen: bool,
    flagged: bool,
    /// The sender's domain when the message passed DMARC for it (`mail::dmarc_domain`).
    /// (Indexes saved before this was kept still load.)
    #[serde(default)]
    dmarc_domain: Option<String>,
    /// Whether the sender is vouched for (`mail::authenticity`). Indexes kept before it was
    /// read are not taken up (`INDEX_FORMAT`).
    #[serde(default)]
    authenticity: crate::mail::Authenticity,
    /// Whether files are attached (`has_attachment`). `None` for an entry indexed before
    /// they were looked at, until `recheck_attachments` does.
    #[serde(default)]
    has_attachments: Option<bool>,
    /// Whether it carries a calendar invitation (`has_invite`), `None` until looked at as
    /// `has_attachments` is.
    #[serde(default)]
    invite: Option<bool>,
    /// On Gmail's servers, the message's labels as the app knows them (INBOX, SENT, DRAFT,
    /// a label's id), read with X-GM-LABELS: one copy says all of them, so the folders of
    /// every label need not be looked at. `None` elsewhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    labels: Option<Vec<String>>,
    /// A preview the start of the text could not make (`preview_due`), to be asked of the
    /// server (`fill_previews`). Taken off once asked, whatever came back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    preview_due: Option<PreviewDue>,
    /// Its tags: the keywords it has that a tag can be (`keywords_of`), by key
    /// (`keyword_key`), sorted. Never read on Gmail's servers or Proton Mail Bridge
    /// (`Client::reads_keywords`). (Indexes saved before this was kept still load, and
    /// are read again once: `Indexed::keywords_read`.)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    keywords: Vec<String>,
}

/// What `fill_previews` needs of a row it asks the server's preview of.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct PreviewDue {
    /// The message has an HTML version beside its text: link addresses in the server's
    /// preview are the text version's, not words of the message (`mime::plain_snippet`).
    alternative: bool,
    /// Its HTML version, where it has one (`html_part`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    html: Option<HtmlPart>,
}

/// Where a message's HTML version is, and what it needs to be read.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct HtmlPart {
    /// Its section (`BODY[1.2]`).
    section: String,
    /// Its Content-Type and Content-Transfer-Encoding header lines.
    head: String,
}

impl Entry {
    /// Indexed before its parts were looked at for files or an invitation
    /// (`recheck_attachments`).
    fn unlooked(&self) -> bool {
        self.has_attachments.is_none() || self.invite.is_none()
    }

    /// Sets whether it has files and an invitation from its BODYSTRUCTURE
    /// (`recheck_attachments`), and says whether that changes what its row shows: not
    /// known is drawn as none, so only a paperclip or a calendar coming or going is a
    /// change (an index from before invitations were looked at: a lone `.ics` counted as
    /// a file).
    fn look_at(&mut self, structure: &imap_proto::BodyStructure) -> bool {
        let shown = |e: &Self| (e.has_attachments == Some(true), e.invite == Some(true));
        let before = shown(self);
        self.has_attachments = Some(has_attachment(structure));
        self.invite = Some(has_invite(structure));
        shown(self) != before
    }

    /// `Pass` with a `dmarc_domain`, which is only read when DMARC passed for the sender.
    fn authenticity(&self) -> crate::mail::Authenticity {
        if self.dmarc_domain.is_some() {
            crate::mail::Authenticity::Pass
        } else {
            self.authenticity
        }
    }
}

/// What is known of one folder.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Indexed {
    uid_validity: u32,
    /// The UID the next message will get: anything at or over it is new.
    uid_next: u32,
    /// The oldest UID indexed; everything from it up is. Below it are only the replies an
    /// old thread found when it was opened (`Client::older_replies`).
    oldest: u32,
    /// Indexed back to its first message.
    complete: bool,
    messages: BTreeMap<u32, Entry>,
    /// HIGHESTMODSEQ at the last look, where the server has CONDSTORE: flags changed since
    /// are all that is asked for. (Defaults: indexes saved before still load.)
    #[serde(default)]
    mod_seq: Option<u64>,
    /// How many messages the folder had at the last look (EXISTS).
    #[serde(default)]
    exists: Option<u32>,
    /// When the feed last compared it with the server, in seconds since 1970: kept, so a
    /// launch does not look at every folder again at once. (None in an index saved before.)
    #[serde(default)]
    synced: Option<u64>,
    /// When its newest flags were last all read (`sweep_due`), in seconds since 1970.
    #[serde(default)]
    swept: Option<u64>,
    /// The shared mailbox (`Shared::group`) its threads are kept apart in (`thread_in`);
    /// none for the account's own folders, and in indexes saved before (`State::rescope`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    group: Option<String>,
    /// Its messages' keywords (`Entry::keywords`) were read: false in an index kept before
    /// they were, whose next look reads every indexed message's flags once (CONDSTORE
    /// would otherwise ask only for what changed since).
    #[serde(default)]
    keywords_read: bool,
}

impl Indexed {
    /// Indexed back to its first message.
    fn whole(&self) -> bool {
        self.complete || self.oldest <= 1
    }

    /// The date of the oldest message indexed from `oldest` up (replies found below it
    /// aside): the folder may hold older mail not indexed yet. None when none is.
    fn edge_ms(&self) -> Option<i64> {
        self.messages
            .range(self.oldest..)
            .map(|(_, entry)| entry.timestamp_ms)
            .min()
    }

    /// The UIDs a look at the folder asks about, for their flags and whether they went:
    /// everything from `oldest` up, and the replies found below it (`older_replies`), which
    /// would otherwise be taken for gone. Those are at most `UIDS_AT_ONCE` (`cap_below`),
    /// so the set stays one short command.
    fn looked_at(&self) -> String {
        let below: Vec<u32> = self
            .messages
            .range(..self.oldest)
            .map(|(uid, _)| *uid)
            .collect();
        if below.is_empty() {
            format!("{}:*", self.oldest)
        } else {
            format!("{},{}:*", uid_set(&below), self.oldest)
        }
    }

    /// Keeps at most `most` of the replies found below `oldest`: those of the thread just
    /// searched (`keep`) last of all, the others' oldest (lowest UID) first. The threads
    /// whose replies were taken out, other than `keep`, to be searched again when opened.
    fn cap_below(&mut self, most: usize, keep: &str) -> HashSet<String> {
        let mut below: Vec<(bool, u32)> = self
            .messages
            .range(..self.oldest)
            .map(|(uid, entry)| (entry.thread == keep, *uid))
            .collect();
        below.sort_unstable();
        let over = below.len().saturating_sub(most);
        below[..over]
            .iter()
            .filter_map(|(_, uid)| self.messages.remove(uid))
            .map(|entry| entry.thread)
            .filter(|thread| thread != keep)
            .collect()
    }

    /// Whether replies to a thread whose oldest message we have is from `first_ms` may be
    /// here but not indexed: the folder is not indexed whole, nor back to that date.
    fn behind(&self, first_ms: i64) -> bool {
        !self.whole() && self.edge_ms().is_none_or(|edge| first_ms < edge)
    }
}

/// Whether opening a thread searches Sent and Drafts for its old replies (`older_replies`):
/// not on Gmail's servers, whose All Mail has them and is what lists, nor for the
/// background fill, which indexes Sent as it lists All Mail. `gmail_way` is whether the
/// account reads Gmail's All Mail (`Client::gmail_way`).
fn searches_replies(gmail_way: bool, priority: crate::quota::Priority) -> bool {
    !gmail_way && priority != crate::quota::Priority::Background
}

/// The searches `older_replies` made, by thread, folder, UIDVALIDITY and the oldest UID
/// indexed then: one is not made again until the folder's index moves. Memory only.
#[derive(Debug, Default)]
struct RepliesSearched {
    made: HashSet<(String, String, u32, u32)>,
}

/// The most searches `RepliesSearched` remembers before it starts again.
const SEARCHES_KEPT: usize = 10_000;

impl RepliesSearched {
    /// Whether this search was not made yet; it is remembered as made.
    fn first(&mut self, thread: &str, folder: &str, validity: u32, oldest: u32) -> bool {
        if self.made.len() >= SEARCHES_KEPT {
            self.made.clear();
        }
        self.made
            .insert((thread.to_string(), folder.to_string(), validity, oldest))
    }

    /// Forgets the search made for a thread in a folder (it was cut short), to make it again.
    fn forget_in(&mut self, thread: &str, folder: &str) {
        self.made.retain(|(t, f, ..)| !(t == thread && f == folder));
    }

    /// Forgets the searches made for these threads (their replies were taken out).
    fn forget(&mut self, threads: &HashSet<String>) {
        self.made.retain(|(thread, ..)| !threads.contains(thread));
    }
}

/// The threads that messages just `found` join with a message not indexed before: those
/// with messages among `indexed`, when the one found is not another copy of one of them
/// (Gmail's All Mail beside the inbox, a message in two folders). Their rows count more.
fn joined<'a>(found: &[(u32, Entry)], indexed: impl Iterator<Item = &'a Entry>) -> HashSet<String> {
    let wanted: HashSet<&str> = found.iter().map(|(_, e)| e.thread.as_str()).collect();
    let mut known: HashMap<&str, HashSet<&str>> = HashMap::new();
    for entry in indexed {
        if wanted.contains(entry.thread.as_str()) {
            known
                .entry(entry.thread.as_str())
                .or_default()
                .insert(entry.message_id.as_str());
        }
    }
    found
        .iter()
        .filter(|(_, e)| {
            known
                .get(e.thread.as_str())
                .is_some_and(|ids| !ids.contains(e.message_id.as_str()))
        })
        .map(|(_, e)| e.thread.clone())
        .collect()
}

/// How far back a list may go (`listed`): the newest of the dates the folders shown are
/// indexed back to (`Indexed::edge_ms`), each `(whole, edge)`, among those not indexed
/// whole; one with nothing indexed holds every row back. A row older than it may lack
/// messages (your replies in Sent) or sort among rows not indexed yet. None when every
/// folder is whole.
fn horizon(edges: &[(bool, Option<i64>)]) -> Option<i64> {
    edges
        .iter()
        .filter(|(whole, _)| !whole)
        .map(|(_, edge)| edge.unwrap_or(i64::MAX))
        .max()
}

/// The rows no older than the `horizon` of the folders' `edges`. A row at the horizon's
/// very time stays: a message found later at that time, sorting above a page's cursor, is
/// told by the feed (`extend_folder`), and holding such rows back would index a folder
/// of messages of one date (an import) whole before its first page.
fn settled(rows: Vec<Summary>, edges: &[(bool, Option<i64>)]) -> Vec<Summary> {
    let Some(horizon) = horizon(edges) else {
        return rows;
    };
    rows.into_iter()
        .filter(|row| row.timestamp_ms >= horizon)
        .collect()
}

/// Whether a pass of `listed` moved anything, for the rows to be made again: a folder
/// indexed further back (`extended`), or one's edge or wholeness changed, as when the
/// last look finds it has no more (`extend_folder` says false then, though the horizon
/// moved). Nothing moved means every folder extended is whole, so `listed` never spins.
fn progressed(
    extended: bool,
    before: &[(bool, Option<i64>)],
    after: &[(bool, Option<i64>)],
) -> bool {
    extended || before != after
}

/// The folders (by place in `edges`) `listed` extends in one pass, for rows down to
/// `target`, the time of the row a page needs last were every folder indexed that far
/// (none when fewer rows are indexed at all): every one not indexed whole that is not
/// back to it yet. Never none while the horizon holds back a row the page needs.
fn to_extend(edges: &[(bool, Option<i64>)], target: Option<i64>) -> Vec<usize> {
    edges
        .iter()
        .enumerate()
        .filter(|(_, (whole, edge))| {
            !whole && target.is_none_or(|target| edge.unwrap_or(i64::MAX) > target)
        })
        .map(|(at, _)| at)
        .collect()
}

/// The index and the change feed, kept in the account's store.
#[derive(Serialize, Deserialize)]
struct State {
    /// The format it was kept in (`INDEX_FORMAT`); 0 for indexes kept before it was.
    #[serde(default)]
    format: u32,
    /// By folder name.
    folders: HashMap<String, Indexed>,
    /// Changes when an Inbox removal corrects Gmail's labels in other folders. An index
    /// read begun before that correction must be read again, not replace those labels.
    #[serde(skip)]
    gmail_inbox_generation: u64,
    /// The feed's position.
    seq: u64,
    /// Changes when a folder is indexed for the first time, forgotten, or its UIDVALIDITY,
    /// UIDNEXT, completeness or number of messages change, and when the index is forgotten
    /// or taken up (`Client::forget_rows`, `Client::keep_rows_in`): what the index must keep
    /// (`Client::save_due`) though the feed may not move (a first look at a folder notes no
    /// arrivals). Never goes back, so a place noted for an index before never matches one
    /// after.
    #[serde(skip)]
    reshaped: u64,
    /// Changes: position, thread, and whether it was an unread message arriving (`Arrival`).
    log: VecDeque<(u64, String, Arrival)>,
    /// Where a thread's messages were before Trash or Spam, to put them back: kept by
    /// thread before `kept_from` was, and still read for a thread trashed then.
    origins: HashMap<String, Vec<String>>,
    /// Where each message of a thread was before Trash or Spam (its folders' labels, by
    /// Message-ID), to put each back where it was. (None in an index saved before.)
    #[serde(default)]
    kept_from: HashMap<String, BTreeMap<String, Vec<String>>>,
    /// The server was seen to move a message it was asked to copy: it keeps each message
    /// in one folder (`Client::folders_only`).
    #[serde(default)]
    one_folder: bool,
    /// What the server said it can do, before and after signing in (`Known`), for the
    /// next launch's connections not to ask again.
    #[serde(default)]
    known: Option<Known>,
    /// What the server's NAMESPACE last said (`Client::namespaces`): taken when it can't
    /// say, so shared mailboxes' folders are never taken for the account's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    namespaces: Option<Namespaces>,
    /// The tags known beside those on messages indexed (`Client::labels`): made here
    /// (`create_tag`) and not yet on a message, or in a folder's FLAGS. By key
    /// (`keyword_key`), each as the server spells it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    tags: BTreeMap<String, String>,
    /// Tags deleted here (`delete_label`, `rename_label`): never listed from a folder's
    /// FLAGS or `tags` again, which servers keep after the last message loses one. A
    /// message found with it brings it back.
    #[serde(default, skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    tags_gone: std::collections::BTreeSet<String>,
    /// The names tags were given here (`create_tag`, `rename_label`), by key: a keyword is
    /// in lower case (`tag_keyword`), or hashed, so the name the user typed is kept.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    tag_names: BTreeMap<String, String>,
    /// Whether the inbox lets a client make its own keywords (its PERMANENTFLAGS has
    /// `\*`): what `Client::keeps_tags` needs. `None` until the inbox was first opened.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    keywords_ok: Option<bool>,
}

/// What an IMAP server said it can do (its CAPABILITY), upper case: `before` signing in
/// and `after`. Each one asked costs a round trip, so a connection opened again takes them
/// from here. The IDLE connection always asks after signing in, and keeps what it hears
/// (`Watch::keep_known`), so a server's change is taken up by the next connection; and a
/// sign-in that fails forgets them, so the next one asks.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Known {
    before: Vec<String>,
    after: Vec<String>,
}

/// Whether `abilities` (upper case, as `Known` keeps them) has `wanted`.
fn can(abilities: &[String], wanted: &str) -> bool {
    abilities.iter().any(|a| a.eq_ignore_ascii_case(wanted))
}

/// The capabilities as `Known` keeps them.
fn ability_names(capabilities: &::imap::types::Capabilities) -> Vec<String> {
    use imap_proto::types::Capability;
    capabilities
        .iter()
        .map(|c| match c {
            Capability::Imap4rev1 => "IMAP4REV1".to_string(),
            Capability::Auth(mechanism) => format!("AUTH={}", mechanism.to_ascii_uppercase()),
            Capability::Atom(atom) => atom.to_ascii_uppercase(),
        })
        .collect()
}

/// The capabilities a greeting says, as many servers do (`* OK [CAPABILITY …] ready`),
/// so they need not be asked. None when it says none (Gmail's).
fn greeting_abilities(greeting: &[u8]) -> Option<Vec<String>> {
    let text = String::from_utf8_lossy(greeting);
    let upper = text.to_ascii_uppercase();
    let start = upper.find("[CAPABILITY ")? + "[CAPABILITY ".len();
    let end = start + upper[start..].find(']')?;
    let names: Vec<String> = upper[start..end]
        .split_whitespace()
        .map(str::to_string)
        .collect();
    (!names.is_empty()).then_some(names)
}

impl Default for State {
    fn default() -> Self {
        State {
            format: INDEX_FORMAT,
            folders: HashMap::new(),
            gmail_inbox_generation: 0,
            seq: 0,
            reshaped: 0,
            log: VecDeque::new(),
            origins: HashMap::new(),
            kept_from: HashMap::new(),
            one_folder: false,
            known: None,
            namespaces: None,
            tags: BTreeMap::new(),
            tags_gone: std::collections::BTreeSet::new(),
            tag_names: BTreeMap::new(),
            keywords_ok: None,
        }
    }
}

impl State {
    /// A tag's name: as it was given here (`tag_names`), else read from its keyword as the
    /// server spells it (`tag_name`).
    fn tag_shown(&self, key: &str, spelling: &str) -> String {
        self.tag_names
            .get(key)
            .cloned()
            .unwrap_or_else(|| tag_name(spelling))
    }

    /// The folder a read was for, only if neither its UID namespace nor the Gmail Inbox
    /// membership it read with has changed while the read was on the server.
    fn folder_for_read(
        &mut self,
        name: &str,
        validity: u32,
        generation: u64,
    ) -> Option<&mut Indexed> {
        if self.gmail_inbox_generation != generation {
            return None;
        }
        self.folders
            .get_mut(name)
            .filter(|known| known.uid_validity == validity)
    }

    /// Publishes a folder's new index. On Gmail, a UID confirmed gone from the Inbox
    /// takes its message's Inbox label off every indexed copy too. An older copy in All
    /// Mail would otherwise put it back in the Inbox's rows and the change feed's rows.
    fn keep_folder(
        &mut self,
        folder: &Folder,
        known: Indexed,
        gmail: bool,
        generation: u64,
        removed: &[(String, String)],
    ) -> bool {
        if self.gmail_inbox_generation != generation {
            return false;
        }
        if gmail && folder.role == Role::Inbox && !removed.is_empty() {
            let mut gone: HashSet<(&str, &str)> = removed
                .iter()
                .map(|(thread, message)| (thread.as_str(), message.as_str()))
                .collect();
            // Another UID of the same message may still be here (or have just arrived).
            for entry in known.messages.values() {
                gone.remove(&(entry.thread.as_str(), entry.message_id.as_str()));
            }
            // Reads begun before are void only when another folder's copy lost its label.
            let mut corrected = false;
            for (name, other) in &mut self.folders {
                if *name == folder.name {
                    continue;
                }
                for entry in other.messages.values_mut() {
                    if gone.contains(&(entry.thread.as_str(), entry.message_id.as_str()))
                        && let Some(labels) = &mut entry.labels
                    {
                        let before = labels.len();
                        labels.retain(|label| label != "INBOX");
                        corrected |= labels.len() < before;
                    }
                }
            }
            if corrected {
                self.gmail_inbox_generation += 1;
            }
        }
        let same = self.folders.get(&folder.name).is_some_and(|before| {
            (
                before.uid_validity,
                before.uid_next,
                before.complete,
                before.messages.len(),
            ) == (
                known.uid_validity,
                known.uid_next,
                known.complete,
                known.messages.len(),
            )
        });
        if !same {
            self.reshaped += 1;
        }
        self.folders.insert(folder.name.clone(), known);
        true
    }

    /// The index kept in the store, as this version takes it up: one in an older format
    /// (`INDEX_FORMAT`) starts afresh, keeping only where trashed threads came from. Its
    /// feed moves past every point it gave with an empty log, so a sync point from before
    /// is expired (`HistoryExpired`) and each mailbox is listed afresh, rather than every
    /// message indexed again counting as a change.
    fn taken_up(saved: State) -> State {
        if saved.format == INDEX_FORMAT {
            return saved;
        }
        State {
            seq: saved.seq + 1,
            origins: saved.origins,
            kept_from: saved.kept_from,
            one_folder: saved.one_folder,
            namespaces: saved.namespaces,
            ..State::default()
        }
    }

    /// Forgets each folder indexed as part of another mailbox than it is now (it became a
    /// shared mailbox's, or stopped being one), its threads told as changed: it is indexed
    /// again, its threads kept apart where they belong (`thread_in`). The account's own
    /// folders, indexed as such, are kept as they are.
    fn rescope(&mut self, folders: &[Folder]) {
        for folder in folders {
            let moved = self
                .folders
                .get(&folder.name)
                .is_some_and(|known| known.group.as_deref() != folder.group());
            if !moved {
                continue;
            }
            let Some(known) = self.folders.remove(&folder.name) else {
                continue;
            };
            self.reshaped += 1;
            let threads: HashSet<String> = known
                .messages
                .into_values()
                .map(|entry| entry.thread)
                .collect();
            for thread in threads {
                self.note(&thread, Arrival::No);
            }
        }
    }

    fn note(&mut self, thread: &str, arrival: Arrival) {
        self.seq += 1;
        self.log.push_back((self.seq, thread.to_string(), arrival));
        while self.log.len() > LOG_KEEP {
            self.log.pop_front();
        }
    }

    /// Where the index is: its feed's position and `reshaped`, which a save that is due
    /// (`Client::save_due`) goes by.
    fn place(&self) -> (u64, u64) {
        (self.seq, self.reshaped)
    }

    /// The oldest position the feed can answer from.
    fn floor(&self) -> u64 {
        self.log.front().map_or(self.seq, |(seq, _, _)| seq - 1)
    }
}

/// What the server can do, as it said after sign-in.
#[derive(Clone, Copy, Default)]
struct Abilities {
    uid_move: bool,
    uidplus: bool,
    /// CONDSTORE (or QRESYNC, which includes it): mod-sequences, CHANGEDSINCE.
    condstore: bool,
    /// QRESYNC (RFC 7162), turned on: a look at a folder learns what went (VANISHED) in
    /// the same round trip as the flags that changed.
    qresync: bool,
    /// PREVIEW (RFC 8970): the server makes a message's preview from all of it.
    preview: bool,
    /// LIST-STATUS (RFC 5819): every folder's STATUS in one command (`list_statuses`).
    list_status: bool,
    /// NAMESPACE (RFC 2342): where the account's own folders are, and other people's and
    /// shared ones (`Namespaces`).
    namespace: bool,
}

/// What SELECT said of a folder, as the feed compares it with what is known.
#[derive(Clone, Copy, Debug)]
struct Seen {
    next: u32,
    exists: u32,
    /// HIGHESTMODSEQ; none without CONDSTORE (or a folder the server keeps none for).
    mod_seq: Option<u64>,
}

/// Nothing moved since the last look: no flag changed (every change raises HIGHESTMODSEQ),
/// nothing came (UIDNEXT), and so nothing went either, as the count is the same (with
/// nothing new, the count can only fall by messages going). Only with CONDSTORE: without
/// it a flag change shows in nothing SELECT says.
/// Looks at the parts of up to `RECOUNT` of the newest messages indexed before their
/// attachments were looked at, from their BODYSTRUCTURE alone (a few hundred bytes each). A
/// thread with files goes into the feed, for its row to show them.
fn recheck_attachments(
    client: &Client,
    connection: &mut Connection,
    folder: &str,
    known: &mut Indexed,
    touched: &mut Vec<(String, bool)>,
) -> Result<()> {
    let uids: Vec<u32> = known
        .messages
        .iter()
        .rev()
        .filter(|(_, entry)| entry.unlooked())
        .map(|(uid, _)| *uid)
        .take(RECOUNT)
        .collect();
    client.fetch_readable(
        connection,
        folder,
        &uids,
        "(UID BODYSTRUCTURE)",
        None,
        &[],
        &mut |_, fetched| {
            for fetch in fetched.iter() {
                let (Some(uid), Some(structure)) = (fetch.uid, fetch.bodystructure()) else {
                    continue;
                };
                if let Some(entry) = known.messages.get_mut(&uid)
                    && entry.look_at(structure)
                {
                    touched.push((entry.thread.clone(), false));
                }
            }
        },
    )?;
    // One whose parts could not be read (or that went meanwhile) is not asked again on
    // every look: it shows no files.
    for uid in uids {
        if let Some(entry) = known.messages.get_mut(&uid) {
            entry.has_attachments.get_or_insert(false);
            entry.invite.get_or_insert(false);
        }
    }
    Ok(())
}

/// Whether a message carries a calendar invitation, from its BODYSTRUCTURE: a part named
/// `.ics`, or a nameless calendar (`text/calendar`, `application/ics`) as Outlook sends one
/// beside the text (`mail::is_invite_file`).
fn has_invite(structure: &imap_proto::BodyStructure) -> bool {
    use imap_proto::BodyStructure as Part;
    match structure {
        Part::Multipart { bodies, .. } => bodies.iter().any(has_invite),
        Part::Basic { common, .. } | Part::Text { common, .. } => is_calendar(common),
        Part::Message { .. } => false,
    }
}

/// One part's side of `has_invite` (`mail::is_invite_file`), which `has_attachment` leaves
/// out. A name split or encoded (RFC 2231: `filename*0*`) is read by its last piece, which
/// ends as the name does.
fn is_calendar(common: &imap_proto::BodyContentCommon) -> bool {
    let name = |params: &imap_proto::BodyParams| {
        params
            .iter()
            .flatten()
            .filter(|(key, _)| {
                let key = key.to_ascii_lowercase();
                ["name", "filename"].iter().any(|name| {
                    key.strip_prefix(name)
                        .is_some_and(|rest| rest.is_empty() || rest.starts_with('*'))
                })
            })
            .map(|(_, value)| value.to_string())
            .next_back()
    };
    let name = name(&common.ty.params)
        .or_else(|| common.disposition.as_ref().and_then(|d| name(&d.params)))
        .unwrap_or_default();
    let mime = format!("{}/{}", common.ty.ty, common.ty.subtype);
    crate::mail::is_invite_file(&name, &mime)
}

/// Whether files are attached to a message, from its BODYSTRUCTURE, by the rule a message
/// being read lists them with (`mime::is_attachment`): a part that is not multipart and
/// has a file name, unless it is inline with a Content-ID, or has one inside a
/// multipart/related (an image in the body). An attached message is a file; what is
/// inside it is not looked at.
fn has_attachment(structure: &imap_proto::BodyStructure) -> bool {
    any_attached(structure, false)
}

/// An S/MIME signature (`smime.p7s`): what signs the message, not a file sent with it.
fn is_signature(ty: &imap_proto::ContentType) -> bool {
    ty.ty.eq_ignore_ascii_case("application")
        && ["pkcs7-signature", "x-pkcs7-signature"]
            .iter()
            .any(|subtype| ty.subtype.eq_ignore_ascii_case(subtype))
}

/// `has_attachment` for one part, `related` when it sits in a multipart/related: there
/// a part with a Content-ID is what the HTML shows (Outlook's `image001.png`, often with
/// no disposition at all), as the reader finds through its `cid:` links.
fn any_attached(structure: &imap_proto::BodyStructure, related: bool) -> bool {
    use imap_proto::BodyStructure as Part;
    match structure {
        Part::Multipart { common, bodies, .. } => {
            let related = common.ty.subtype.eq_ignore_ascii_case("related");
            bodies.iter().any(|body| any_attached(body, related))
        }
        Part::Basic { common, other, .. } | Part::Text { common, other, .. } => {
            is_attached(common, other)
                && !(related && other.id.is_some())
                && !is_signature(&common.ty)
                && !is_calendar(common)
        }
        Part::Message { common, other, .. } => is_attached(common, other),
    }
}

/// One part's side of `has_attachment`. Names may be split or encoded (RFC 2231:
/// `filename*`, `filename*0*`), as servers pass them on.
fn is_attached(
    common: &imap_proto::BodyContentCommon,
    part: &imap_proto::BodyContentSinglePart,
) -> bool {
    fn named(params: &imap_proto::BodyParams, key: &str) -> bool {
        params.iter().flatten().any(|(name, value)| {
            let name = name.to_ascii_lowercase();
            (name == key
                || name
                    .strip_prefix(key)
                    .is_some_and(|rest| rest.starts_with('*')))
                && !value.trim().is_empty()
        })
    }
    let disposition = common.disposition.as_ref();
    let has_name = disposition.is_some_and(|d| named(&d.params, "filename"))
        || named(&common.ty.params, "name");
    let inline = disposition.is_some_and(|d| d.ty.eq_ignore_ascii_case("inline"));
    has_name && !(inline && part.id.is_some())
}

/// Whether to make a row's preview again (`PreviewDue`): the one made from the start of
/// the text is short (`SHORT_PREVIEW`) though the text went on past it, and the server can
/// make one (`Abilities::preview`) or the message has an HTML version. A row fetched
/// without its BODYSTRUCTURE is not known to have one.
fn preview_due(
    server_can: bool,
    snippet: &str,
    text: Option<&[u8]>,
    structure: Option<&imap_proto::BodyStructure>,
) -> Option<PreviewDue> {
    if snippet.chars().count() >= SHORT_PREVIEW
        || text.is_none_or(|text| text.len() < ROW_TEXT_BYTES)
    {
        return None;
    }
    let html = structure.and_then(|s| html_part(s, ""));
    (server_can || html.is_some()).then(|| PreviewDue {
        alternative: structure.is_some_and(has_alternative),
        html,
    })
}

/// The first HTML version of the text in a message's BODYSTRUCTURE, `at` the section of
/// `structure`: not a file, nor inside an attached message.
fn html_part(structure: &imap_proto::BodyStructure, at: &str) -> Option<HtmlPart> {
    use imap_proto::{BodyStructure as Part, ContentEncoding};
    match structure {
        Part::Multipart { bodies, .. } => bodies.iter().zip(1..).find_map(|(body, n)| {
            let section = if at.is_empty() {
                format!("{n}")
            } else {
                format!("{at}.{n}")
            };
            html_part(body, &section)
        }),
        Part::Text { common, other, .. }
            if common.ty.subtype.eq_ignore_ascii_case("html") && !is_attached(common, other) =>
        {
            // Only a name's characters, to go in a header line; none says US-ASCII, which
            // UTF-8 reads too.
            let charset: String = common
                .ty
                .params
                .iter()
                .flatten()
                .find(|(name, _)| name.eq_ignore_ascii_case("charset"))
                .map_or("utf-8", |(_, value)| value)
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || "-_.:".contains(*c))
                .collect();
            let encoding = match &other.transfer_encoding {
                ContentEncoding::Base64 => "base64",
                ContentEncoding::QuotedPrintable => "quoted-printable",
                _ => "8bit",
            };
            Some(HtmlPart {
                // A message of one part: its body is part 1.
                section: if at.is_empty() { "1".into() } else { at.into() },
                head: format!(
                    "Content-Type: text/html; charset=\"{charset}\"\r\n\
                     Content-Transfer-Encoding: {encoding}\r\n"
                ),
            })
        }
        _ => None,
    }
}

/// `BODY[1.2]`'s section, as the reply names it.
fn section_path(section: &str) -> imap_proto::SectionPath {
    imap_proto::SectionPath::Part(
        section.split('.').filter_map(|n| n.parse().ok()).collect(),
        None,
    )
}

/// The previews in a reply to `UID FETCH … (UID PREVIEW)`, by UID.
fn previews(reply: &[u8]) -> Vec<(u32, String)> {
    use imap_proto::{AttributeValue, Response};
    let mut found = Vec::new();
    let mut rest = reply;
    while let Ok((next, response)) = imap_proto::parser::parse_response(rest) {
        rest = next;
        let Response::Fetch(_, attributes) = response else {
            continue;
        };
        let uid = attributes.iter().find_map(|a| match a {
            AttributeValue::Uid(uid) => Some(*uid),
            _ => None,
        });
        let text = attributes.iter().find_map(|a| match a {
            AttributeValue::Preview(Some(text)) => Some(String::from_utf8_lossy(text)),
            _ => None,
        });
        if let (Some(uid), Some(text)) = (uid, text) {
            found.push((uid, text.into_owned()));
        }
    }
    found
}

/// Whether a message has versions of its text side by side (multipart/alternative).
fn has_alternative(structure: &imap_proto::BodyStructure) -> bool {
    match structure {
        imap_proto::BodyStructure::Multipart { common, bodies, .. } => {
            common.ty.subtype.eq_ignore_ascii_case("alternative")
                || bodies.iter().any(has_alternative)
        }
        _ => false,
    }
}

fn unchanged(known: &Indexed, now: Seen) -> bool {
    known.mod_seq.is_some()
        && known.mod_seq == now.mod_seq
        && known.uid_next == now.next
        && known.exists == Some(now.exists)
}

/// Whether a look at a folder can stop at what SELECT (or STATUS) said: numbered as indexed,
/// every message's attachments looked at, and nothing moved (`unchanged`).
fn stands(known: &Indexed, validity: u32, now: Seen) -> bool {
    known.uid_validity == validity
        && known.uid_next != 0
        && known.keywords_read
        && !known.messages.values().any(Entry::unlooked)
        && unchanged(known, now)
}

/// Every folder's STATUS `items` in one LIST-STATUS (RFC 5819), by folder name, where the
/// server has it; none without it, or when it fails (a broken connection then fails the
/// next command, as it would have). The selected folder is left out: STATUS is not for it
/// (RFC 3501), so it goes on its own as before.
fn list_statuses<S: std::io::Read + std::io::Write>(
    session: &mut ::imap::Session<S>,
    can: bool,
    selected: Option<&str>,
    items: &str,
) -> Option<HashMap<String, ::imap::types::Mailbox>> {
    if !can {
        return None;
    }
    let names = session.list_status(Some(""), Some("*"), items).ok()?;
    Some(
        names
            .iter()
            .filter(|(name, _)| selected != Some(name.name()))
            .filter_map(|(name, status)| Some((name.name().to_string(), status.clone()?)))
            .collect(),
    )
}

/// Seconds since 1970, as a folder's last look is kept (0 on a clock set before it).
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// What a look for changes knows of one folder, to say whether to open it (`wanted`).
#[derive(Clone, Copy, Debug)]
struct Look {
    role: Role,
    /// It was indexed before.
    indexed: bool,
    /// It was last looked at `SLOW_SYNC` ago or more (`looked_long_ago`).
    due: bool,
    /// Every indexed folder is wanted (a reload).
    everything: bool,
    /// It is the one the user has open (`Client::open_folder`).
    open: bool,
    /// The IDLE connection is listening to the inbox.
    listening: bool,
    /// It has announced nothing since the inbox was last looked at.
    quiet: bool,
}

impl Look {
    /// The inbox, Sent and Drafts are looked at every time, other folders when due or open.
    /// While the IDLE connection listens, the inbox only when it announced a change, and
    /// Sent and Drafts only when due or open: what changes there comes from this app
    /// mostly, and the rest within `SLOW_SYNC`. Each SELECT is a round trip, slow on a
    /// slow link.
    fn wanted(&self) -> bool {
        if !self.indexed {
            return matches!(self.role, Role::Inbox | Role::Sent | Role::Drafts);
        }
        if self.everything || self.due || self.open {
            return true;
        }
        match self.role {
            Role::Inbox => !(self.listening && self.quiet),
            Role::Sent | Role::Drafts => !self.listening,
            _ => false,
        }
    }
}

/// What a change in the feed is to notifications: an unread message arriving in the inbox,
/// or in one of the user's own folders (`Changes::new_unread_elsewhere`), or neither. Kept
/// as the index was before, `true` and `false`, so an index saved then is read as it is;
/// filed mail is kept as "elsewhere".
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Arrival {
    No,
    Inbox,
    Elsewhere,
}

impl Serialize for Arrival {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Arrival::No => serializer.serialize_bool(false),
            Arrival::Inbox => serializer.serialize_bool(true),
            Arrival::Elsewhere => serializer.serialize_str("elsewhere"),
        }
    }
}

impl<'de> Deserialize<'de> for Arrival {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Saved {
            Flag(bool),
            Word(String),
        }
        Ok(match Saved::deserialize(deserializer)? {
            Saved::Flag(true) => Arrival::Inbox,
            Saved::Word(word) if word == "elsewhere" => Arrival::Elsewhere,
            _ => Arrival::No,
        })
    }
}

/// On Gmail's servers, whether a message is in the inbox too (its X-GM-LABELS): it is new
/// there, not filed away.
fn in_gmail_inbox(entry: &Entry) -> bool {
    entry
        .labels
        .as_ref()
        .is_some_and(|labels| labels.iter().any(|l| l == "INBOX"))
}

/// A folder last looked at then (seconds since 1970) is due another look by now: never
/// looked at, `SLOW_SYNC` gone by, or a clock that went back.
fn looked_long_ago(synced: Option<u64>, now: u64) -> bool {
    synced.is_none_or(|at| at > now || now - at >= SLOW_SYNC.as_secs())
}

/// A folder known by CONDSTORE (`mod_seq`) is due a sweep of its newest flags: never swept,
/// `SWEEP_EVERY` gone by, or a clock that went back. Without CONDSTORE every look reads
/// every flag already.
fn sweep_due(known: &Indexed, now: u64) -> bool {
    known.mod_seq.is_some()
        && known
            .swept
            .is_none_or(|at| at > now || now - at >= SWEEP_EVERY.as_secs())
}

/// Whether a row on Gmail's servers is Done: in no inbox, and with a message that is not
/// only the account's own (Sent, Drafts), as Gmail's `-in:inbox -in:sent -in:drafts`.
fn gmail_done(row: &Summary) -> bool {
    !row.labels.iter().any(|l| l == "INBOX")
        && row
            .message_labels
            .iter()
            .any(|labels| !labels.iter().any(|l| l == "SENT" || l == "DRAFT"))
}

/// Which of the index's rows a list takes (`Client::rows`): `takes` says so of a row once
/// it is made, and before any is, `may_take_all` of every copy in a folder and `may_take`
/// of one copy, so only the rows of copies they say yes to are made. Neither says no to a
/// copy of a row `takes` takes: a row is made of its own copies alone (`summary`), so one
/// that none of them could put in the list is never in it.
trait Takes {
    fn may_take_all(&self, folder: &Folder) -> bool;
    fn may_take(&self, entry: &Entry) -> bool;
    fn takes(&self, row: &Summary) -> bool;
}

/// A mailbox's rows (`Client::listed`), told apart from the folders shown once for a
/// listing rather than again for each row.
struct Shown<'a> {
    view: View,
    label_id: Option<&'a str>,
    /// The labels of the folders shown: a row with one of them is in the mailbox.
    labels: Vec<String>,
    /// Gmail's All Mail is among them: Done is then Gmail's (`gmail_done`).
    all_mail: bool,
    /// A tag's mailbox (`tag_view`): the key of its keyword, which a copy has to be in it.
    tag: Option<String>,
}

impl<'a> Shown<'a> {
    fn new(view: View, label_id: Option<&'a str>, shown: &[Folder]) -> Self {
        let tag = tag_view(view, label_id);
        Self {
            view,
            label_id,
            // A tag's rows have its id among their labels (`summary`), from no folder.
            labels: match (&tag, label_id) {
                (Some(_), Some(id)) => vec![id.to_string()],
                _ => shown.iter().map(Folder::label).collect(),
            },
            all_mail: shown.iter().any(|f| f.role == Role::All),
            tag,
        }
    }
}

/// The folders a tag's mailbox lists from, and its count counts (`Client::tag_counts`):
/// those Starred looks in, the account's own but Trash, Junk and Drafts, up to
/// `MAX_LABEL_FOLDERS` besides the special ones (`capped`).
fn tag_folders(folders: &[Folder]) -> Vec<Folder> {
    capped(
        &folders
            .iter()
            .filter(|f| all_mail_of(f))
            .cloned()
            .collect::<Vec<_>>(),
    )
}

/// The key of the tag a mailbox is (`View::Label` with a tag's id, `tag_of_label`).
fn tag_view(view: View, label_id: Option<&str>) -> Option<String> {
    match view {
        View::Label(_) => tag_of_label(label_id?).ok(),
        _ => None,
    }
}

impl Takes for Shown<'_> {
    fn may_take_all(&self, folder: &Folder) -> bool {
        match self.view.base() {
            View::AllMail => folder.shared.is_none(),
            View::Starred => false,
            // A Done row has a message in no inbox that is not the account's own, so with
            // every copy outside the inbox, Sent and Drafts.
            View::Done if self.all_mail => {
                !matches!(folder.role, Role::Inbox | Role::Sent | Role::Drafts)
            }
            // A copy's folder is one of its row's labels, but for All Mail (`summary`).
            _ => folder.role != Role::All && self.labels.contains(&folder.label()),
        }
    }

    fn may_take(&self, entry: &Entry) -> bool {
        if let Some(tag) = &self.tag {
            return entry.keywords.contains(tag);
        }
        match self.view.base() {
            View::AllMail => true,
            // A row is starred by a flagged copy.
            View::Starred => entry.flagged,
            View::Done if self.all_mail => false,
            // On Gmail's servers a copy's labels are its row's too.
            _ => entry
                .labels
                .iter()
                .flatten()
                .any(|label| self.labels.contains(label)),
        }
    }

    fn takes(&self, row: &Summary) -> bool {
        // A shared mailbox's row is in its own folders alone (`View::takes`): the copies
        // looked at are every folder's, for a row's labels (`row_folders`).
        if !matches!(self.view, View::Label(_))
            && row.labels.iter().any(|l| l == crate::mail::SHARED)
        {
            return false;
        }
        let in_shown = row.labels.iter().any(|l| self.labels.contains(l));
        match self.view.base() {
            View::Starred => row.starred,
            View::AllMail => true,
            // Gmail's Done: not in the inbox, with a message that is not only the
            // account's own (Sent, Drafts), as Gmail's -in:inbox -in:sent -in:drafts.
            View::Done if self.all_mail => gmail_done(row),
            View::Done => in_shown,
            view => in_shown && view.holds(&row.labels, self.label_id) != Some(false),
        }
    }
}

/// A search's rows (`Client::search`): those of the messages found (thread and
/// `message_hash`), or for a thread's row, of their threads.
struct Found<'a> {
    messages: &'a HashSet<(String, String)>,
    threads: HashSet<&'a str>,
}

impl Takes for Found<'_> {
    fn may_take_all(&self, _: &Folder) -> bool {
        false
    }

    fn may_take(&self, entry: &Entry) -> bool {
        self.threads.contains(entry.thread.as_str())
    }

    fn takes(&self, row: &Summary) -> bool {
        match crate::mail::message_row(&row.id) {
            Some((thread, message)) => self
                .messages
                .contains(&(thread.to_string(), message.to_string())),
            None => self.threads.contains(row.id.as_str()),
        }
    }
}

/// All but Trash, Junk and shared mailboxes', up to a limit (`MAX_LABEL_FOLDERS` besides
/// the special ones), so an account with hundreds of folders is not looked at in every one.
fn capped(folders: &[Folder]) -> Vec<Folder> {
    let mut kept: Vec<Folder> = folders
        .iter()
        .filter(|f| !matches!(f.role, Role::Trash | Role::Junk | Role::Shared))
        .cloned()
        .collect();
    kept.truncate(MAX_LABEL_FOLDERS + 6);
    kept
}

/// Whether All Mail, Starred and search look in a folder: one of the account's own, but
/// Trash, Junk and Drafts.
fn all_mail_of(folder: &Folder) -> bool {
    !matches!(
        folder.role,
        Role::Trash | Role::Junk | Role::Drafts | Role::Shared
    )
}

/// Where a message that is not in `home` any more may be, in the order to look: `home`
/// (where it may have another UID), then the other folders of its mailbox (the account's
/// own, or the one shared mailbox's), Trash and Junk last.
fn places_to_look(folders: &[Folder], home: &Folder) -> Vec<Folder> {
    let mut others: Vec<Folder> = folders
        .iter()
        .filter(|folder| folder.group() == home.group() && folder.name != home.name)
        .cloned()
        .collect();
    others.sort_by_key(|folder| matches!(folder.role_in_place(), Role::Trash | Role::Junk));
    let mut places = vec![home.clone()];
    places.extend(others);
    places
}

/// The folders `shown`, then Sent and Drafts (from `all`), where a thread's replies are:
/// the account's own, or a shared mailbox's own when it is the one shown.
fn first_folders(shown: &[Folder], all: &[Folder]) -> Vec<Folder> {
    let mut first: Vec<Folder> = shown.to_vec();
    let group = shown.first().and_then(Folder::group);
    for folder in all {
        let wanted =
            matches!(folder.role_in_place(), Role::Sent | Role::Drafts) && folder.group() == group;
        if wanted && !first.iter().any(|f| f.name == folder.name) {
            first.push(folder.clone());
        }
    }
    first
}

/// Whether messages may have gone since the last look: there are fewer than there were
/// plus those that came. (Fewer is certain; more or the same cannot hide one.) Not known
/// how many there were (an index saved before this was kept): they may have.
fn may_have_gone(before: Option<u32>, came: usize, now: u32) -> bool {
    before.is_none_or(|before| u64::from(now) < u64::from(before) + came as u64)
}

/// Whether the inbox's `inbox_heard` state should schedule one follow-up look after IDLE
/// announced a change: `(next_heard, retry)`. When IDLE announced a new change (`prev`
/// differs from `heard`) and this connection saw nothing (`!changed`), one retry catches
/// replica lag without polling on every check after our own writes.
fn after_inbox_look(prev: Option<u64>, heard: Option<u64>, changed: bool) -> (Option<u64>, bool) {
    if changed || prev.is_none() || prev == heard {
        (heard, false)
    } else {
        (heard, true)
    }
}

/// The next `uid_next` and `exists` to record after an incremental folder look.
///
/// When SELECT reported a higher `UIDNEXT` and more messages exist than before, yet
/// `UID SEARCH` returned nothing (replication or indexing lag on the server), neither
/// cursor advances so the next look searches the same range again. When the server omits
/// `UIDNEXT` (`now_next == 0`), the cursor advances past the highest UID seen.
fn next_uid_cursor(
    known_next: u32,
    known_exists: Option<u32>,
    now_next: u32,
    now_exists: u32,
    max_found: Option<u32>,
) -> (u32, Option<u32>) {
    let lagging = now_next > known_next
        && max_found.is_none()
        && known_exists.is_some_and(|prev| now_exists > prev);
    if lagging {
        return (known_next, known_exists);
    }
    let from_found = max_found.map_or(0, |uid| uid.saturating_add(1));
    (now_next.max(from_found).max(known_next), Some(now_exists))
}

/// Whether something the server says during IDLE is a change to the mailbox: a message
/// came (EXISTS), went (EXPUNGE, VANISHED) or had its flags changed (FETCH).
fn announces_change(response: &::imap::types::UnsolicitedResponse) -> bool {
    use ::imap::types::UnsolicitedResponse as U;
    matches!(
        response,
        U::Exists(_) | U::Expunge(_) | U::Fetch { .. } | U::Vanished { .. }
    )
}

/// The wait before the next try, after one of `retry` failed: twice as long, to a limit.
fn next_retry(retry: Duration) -> Duration {
    (retry * 2).clamp(RETRY_FIRST, RETRY_MOST)
}

struct Connection {
    session: Session,
    abilities: Abilities,
    /// The folder selected, so the same one is not selected again.
    selected: Option<String>,
    /// The UIDVALIDITY its SELECT said.
    validity: u32,
    /// The server refused `CHARSET UTF-8` in a search: later searches go without it.
    no_charset: bool,
    /// Its socket, to give a NOOP a short limit (`alive`).
    socket: Option<std::net::TcpStream>,
    /// When it was last used (monotonic and wall-clock, because `Instant` pauses during
    /// macOS sleep), and the watch reset generation it was last known good under.
    used: Instant,
    used_at: SystemTime,
    watch_generation: u64,
}

impl Connection {
    /// Whether it still answers: one unused for `PROBE_AFTER` (by either monotonic or wall
    /// clock, so sleep always probes) or predating a watch reset is asked a NOOP, given
    /// `PROBE_WAIT`. A dropped connection then fails in seconds, not `tls::IO_TIMEOUT`.
    fn alive(&mut self, generation: u64) -> bool {
        if self.watch_generation == generation
            && self.used.elapsed() < PROBE_AFTER
            && self.used_at.elapsed().is_ok_and(|age| age < PROBE_AFTER)
        {
            return true;
        }
        let Some(socket) = &self.socket else {
            self.watch_generation = generation;
            return true;
        };
        if socket.set_read_timeout(Some(PROBE_WAIT)).is_err() {
            return false;
        }
        let answered = self.session.noop().is_ok();
        let restored = socket
            .set_read_timeout(Some(crate::tls::IO_TIMEOUT))
            .is_ok();
        self.used = Instant::now();
        self.used_at = SystemTime::now();
        self.watch_generation = generation;
        answered && restored
    }

    fn fetcher(&mut self) -> Fetcher<'_, Wire<TlsStream>> {
        Fetcher {
            session: &mut self.session,
            selected: &mut self.selected,
            validity: &mut self.validity,
        }
    }
}

/// A session and the folder it has open (`Connection::selected` and `validity`): what
/// reading a message by its key needs, apart from the rest of `Connection` so tests can
/// script it.
struct Fetcher<'a, S: Read + Write> {
    session: &'a mut ::imap::Session<S>,
    selected: &'a mut Option<String>,
    validity: &'a mut u32,
}

impl<S: Read + Write> Fetcher<'_, S> {
    fn select(&mut self, folder: &str) -> Result<::imap::types::Mailbox> {
        // Not known until the server says: a SELECT that fails may still have changed it.
        *self.selected = None;
        let mailbox = select_folder(self.session, folder)?;
        *self.selected = Some(folder.to_string());
        *self.validity = mailbox.uid_validity.unwrap_or(0);
        Ok(mailbox)
    }

    /// The raw message at `uid` in `folder`, whose UIDVALIDITY was `validity` when it was
    /// read; `None` when the folder has no message with that UID. Gone when the folder has
    /// another UIDVALIDITY now.
    fn raw(&mut self, folder: &str, validity: u32, uid: u32) -> Result<Option<Vec<u8>>> {
        // The folder open already (a thread's messages are mostly in one) is not opened
        // again: on a slow link each SELECT is a wait of its own.
        let open = self.selected.as_deref() == Some(folder);
        if !open {
            self.select(folder)?;
        }
        let raw = self.fetch(validity, uid)?;
        if raw.is_some() || !open {
            return Ok(raw);
        }
        // Dovecot may not show a session that had the folder open a message that came
        // after its last look there, until the folder is opened again (desktop#739).
        self.select(folder)?;
        self.fetch(validity, uid)
    }

    /// `raw` in the folder open.
    fn fetch(&mut self, validity: u32, uid: u32) -> Result<Option<Vec<u8>>> {
        let current = *self.validity;
        if current != 0 && current != validity {
            // Which of the two, for a report (#739 in the desktop app): no folder name.
            eprintln!(
                "nimbra: imap: a message's folder has another UIDVALIDITY now \
                 ({validity} when it was read, {current} on the server)"
            );
            bail!(crate::mail::Answered::gone(
                "That message is not here any more."
            ));
        }
        let fetched = self
            .session
            .uid_fetch(uid.to_string(), "(UID BODY.PEEK[])")?;
        Ok(body_of(&fetched, uid))
    }

    /// The sizes of these messages of `folder`, in a few requests: none when the folder
    /// has another UIDVALIDITY now (or they are gone), for `raw` to fetch one by one.
    fn sizes(&mut self, folder: &str, validity: u32, uids: &[u32]) -> Result<Vec<(u32, usize)>> {
        let mut sizes = Vec::new();
        if self.selected.as_deref() != Some(folder) {
            self.select(folder)?;
        }
        if *self.validity != 0 && *self.validity != validity {
            return Ok(sizes);
        }
        for set in uid_sets(uids.to_vec()) {
            let fetched = self.session.uid_fetch(set, "(UID RFC822.SIZE)")?;
            sizes.extend(
                fetched
                    .iter()
                    .filter_map(|f| Some((f.uid?, f.size? as usize))),
            );
        }
        Ok(sizes)
    }

    /// `raw` for many messages of `folder` (with their `sizes`), in parts of
    /// `RAWS_AT_ONCE` bytes at most (a larger message alone). Any it leaves out are for
    /// `raw` to fetch one by one.
    fn raws(
        &mut self,
        folder: &str,
        validity: u32,
        sizes: &[(u32, usize)],
    ) -> Result<HashMap<u32, Vec<u8>>> {
        let mut raws = HashMap::new();
        if self.selected.as_deref() != Some(folder) {
            self.select(folder)?;
        }
        if *self.validity != 0 && *self.validity != validity {
            return Ok(raws);
        }
        let mut parts: Vec<Vec<u32>> = Vec::new();
        let mut bytes = 0;
        for &(uid, size) in sizes {
            if parts.is_empty() || bytes + size > RAWS_AT_ONCE {
                parts.push(Vec::new());
                bytes = 0;
            }
            parts.last_mut().expect("pushed above").push(uid);
            bytes += size;
        }
        for part in parts {
            crate::quota::go_on()?;
            let fetched = self
                .session
                .uid_fetch(uid_set(&part), "(UID BODY.PEEK[])")?;
            for fetch in fetched.iter() {
                if let (Some(uid), Some(body)) = (fetch.uid, fetch.body()) {
                    raws.insert(uid, body.to_vec());
                }
            }
        }
        Ok(raws)
    }

    /// Message `uid` of `folder` as `slim` says: its header, the MIME header of each part
    /// and the content of those it keeps, put together again with each one left out
    /// empty. `None` when the server does not give it so, for `raw` to fetch it whole.
    fn slim(
        &mut self,
        folder: &str,
        validity: u32,
        uid: u32,
        slim: &Slim,
    ) -> Result<Option<Vec<u8>>> {
        if self.selected.as_deref() != Some(folder) {
            self.select(folder)?;
        }
        if *self.validity != 0 && *self.validity != validity {
            return Ok(None);
        }
        let mut items = vec!["UID".to_string(), "BODY.PEEK[HEADER]".to_string()];
        slim.part.items(&mut items);
        let fetched = self
            .session
            .uid_fetch(uid.to_string(), format!("({})", items.join(" ")))?;
        Ok(fetched
            .iter()
            .filter(|fetch| fetch.uid == Some(uid))
            .find_map(|fetch| slim.put_together(fetch)))
    }

    /// The newest message in `folder` with this Message-ID: its UID there.
    fn find(&mut self, folder: &str, message_id: &str) -> Result<Option<u32>> {
        if self.select(folder)?.exists == 0 {
            return Ok(None);
        }
        find_by_message_id(self.session, message_id)
    }
}

/// How an account signs in to its servers.
#[derive(Clone)]
pub enum Credential {
    /// Its password (or app password), from the keychain.
    Password(String),
    /// A Microsoft sign-in, which hands out access tokens for XOAUTH2.
    Microsoft(Arc<crate::microsoft::Tokens>),
}

impl Credential {
    /// What to send for one sign-in. For a Microsoft account this may renew the access
    /// token, and is `SignedOut` when Microsoft has ended the sign-in.
    fn secret(&self) -> Result<Secret> {
        match self {
            Credential::Password(password) => Ok(Secret::Password(password.clone())),
            Credential::Microsoft(tokens) => Ok(Secret::Bearer(tokens.access_token()?)),
        }
    }

    /// A server refused `secret`. A token is dropped, so the next sign-in has a new one,
    /// and true is returned: that one is worth a try. A password is not tried again.
    fn refused(&self, secret: &Secret) -> bool {
        match (self, secret) {
            (Credential::Microsoft(tokens), Secret::Bearer(token)) => {
                tokens.forget_access(token);
                true
            }
            _ => false,
        }
    }
}

/// Sends a Microsoft account's message through Microsoft Graph, which files it in Sent Items
/// itself (true), or, when Graph did not take it (a sign-in never asked to send there, a
/// message too large for it, a refusal), over SMTP (`smtp`, given it without its
/// Bcc header). Graph failing once the message may have reached it is `MayHaveArrived`, and
/// it is never sent again over SMTP.
fn send_microsoft(
    access: &dyn crate::graph::Bearer,
    deadline: Option<Instant>,
    message: &[u8],
    smtp: impl FnOnce(Vec<u8>) -> Result<()>,
) -> Result<bool> {
    use crate::graph::Unsent;
    let unsent = match crate::graph::send_mail(access, message, deadline)? {
        Ok(()) => return Ok(true),
        Err(unsent) => unsent,
    };
    smtp(crate::mail::without_bcc(message)).map_err(|error| {
        if !error.is::<crate::smtp::TurnedOff>() {
            return error;
        }
        // Signing in again would not help when Graph was asked and did not take it.
        match unsent {
            Unsent::NotAllowed => error,
            Unsent::TooLarge => anyhow!(
                "This message is too large to send through Microsoft (over 3 MB), and Microsoft does not allow sending over SMTP for this account."
            ),
            Unsent::Refused(graph) => graph,
        }
    })?;
    Ok(false)
}

/// A new access token was refused as well. Microsoft's sign-in itself works (it just gave
/// that token), so signing out and in again would not help. What the server said, when it
/// said something (`ServerSaid`), goes along: it tells IMAP turned off from an address
/// the mailbox does not answer to.
fn token_refused(which: &str, refusal: Option<&anyhow::Error>) -> anyhow::Error {
    let said = refusal
        .and_then(|error| error.downcast_ref::<ServerSaid>())
        .map(|said| said.0.trim())
        .filter(|said| !said.is_empty());
    match said {
        Some(said) => anyhow!(
            "Microsoft signed Nimbra in, but its {which} server did not let it in. It said: \"{said}\". The account may have {which} turned off."
        ),
        None => anyhow!(
            "Microsoft signed Nimbra in, but its {which} server did not let it in. The account may have {which} turned off."
        ),
    }
}

pub struct Client {
    account: String,
    email: String,
    servers: Servers,
    credential: Credential,
    connection: Mutex<Option<Connection>>,
    /// A second connection, for reading a message while the first is busy (`with_free`).
    reader: Mutex<Option<Connection>>,
    /// The connection for work in the background (`quota::background`: the fill of older
    /// mail), so it never holds up a page someone is waiting for.
    background: Mutex<Option<Connection>>,
    /// One lock per folder, held while its index is brought up to date or extended: two
    /// connections never index the same folder at once (one would undo the other's work).
    folder_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    /// Spare connections a search keeps, to search folders side by side, and when each
    /// was last used.
    spares: Mutex<Vec<(Connection, Instant)>>,
    /// The last few searches' totals, for their counts without asking the server again.
    search_totals: Mutex<SearchTotals>,
    /// The folders, found once per connection.
    folders: Mutex<Option<Vec<Folder>>>,
    /// The folders as last listed, kept past a dropped connection (`role_folders`).
    listed: Mutex<Vec<Folder>>,
    /// How the server writes a folder inside another, as the folders were last listed.
    hierarchy: Mutex<Hierarchy>,
    state: Mutex<State>,
    store: Mutex<Option<Arc<Store>>>,
    /// The index as it was last saved (its feed's place, `State::seq`, and
    /// `State::reshaped`), and when.
    saved: Mutex<Option<((u64, u64), Instant)>>,
    raw: Mutex<VecDeque<(String, Arc<Vec<u8>>)>>,
    /// Forwarded messages that were not at their key any more (`kept_raw`): where each was
    /// found again, or `None` when it was looked for and not found. Memory only.
    moved: Mutex<HashMap<String, Option<String>>>,
    writes: AtomicU64,
    /// Bytes of messages fetched whole so far (`Provider::downloaded`).
    downloaded: AtomicU64,
    /// Shared with the IDLE thread.
    watch: Arc<Watch>,
    /// The changes the IDLE connection had announced when the inbox was last looked at
    /// (`Watch::heard`): while it listens and has announced none since, the inbox is as
    /// it was, and a look for changes need not open it.
    inbox_heard: Mutex<Option<u64>>,
    /// One follow-up inbox look is pending after IDLE announced a change that this
    /// connection did not yet observe (`after_inbox_look`).
    inbox_retry: Mutex<bool>,
    /// Refused passwords in a row: no sign-in is tried until the wait after the last ends.
    refusals: crate::watching::Refusals,
    /// The user's own folders are looked at each time for new mail too, not only every
    /// `SLOW_SYNC` (`Provider::watch_elsewhere`): mail filed there notifies.
    elsewhere: std::sync::atomic::AtomicBool,
    /// The server is Proton Mail Bridge, as its folders were last listed (`bridge_layout`)
    /// and as it says itself (`says_proton`): a label there is one of its folders or one of
    /// its labels (`mail::Proton`).
    proton: std::sync::atomic::AtomicBool,
    /// What the server's IMAP ID said, once asked: whether it is Proton's
    /// (`says_proton`). Asked only of a server laid out as Bridge is.
    said_proton: Mutex<Option<bool>>,
    /// What the server's NAMESPACE said, once asked (`namespaces`).
    namespaces: Mutex<Option<Namespaces>>,
    /// Shared namespaces the server listed nothing in, or refused to list, this session
    /// (`unlisted_names`).
    unlisted: Mutex<HashSet<String>>,
    /// The mailbox the user has open, its folder looked at on every look
    /// (`Provider::watch_open`).
    open: Mutex<Option<(View, Option<String>)>>,
    /// When each label was last counted (`Provider::count_clock`).
    clock: crate::listing::CountClock,
    /// The log already said Gmail's All Mail is not shown in IMAP (`unread_elsewhere`).
    no_all_mail_said: std::sync::atomic::AtomicBool,
    /// The last count of Gmail's unread outside the inbox without All Mail
    /// (`gmail_elsewhere_by_folder`), which is not counted again until due.
    elsewhere_kept: Mutex<ElsewhereKept>,
    /// The searches for old threads' replies made (`older_replies`).
    replies_searched: Mutex<RepliesSearched>,
    /// A whole mailbox read as a shared one (`Client::shared_mailbox`): every folder is a
    /// folder of this `Shared` (`whole_mailbox`). `None` for an account's own mailbox.
    delegate: Option<Shared>,
    /// The folders chosen in Settings for Archive, Trash and the rest (`chosen_roles`).
    mailboxes: crate::settings::Mailboxes,
    /// On Gmail's servers, the threads (or message rows) Done gave the chosen archive label
    /// that did not have it before, for Undo (`gmail_archive`). Kept in memory only: after a
    /// restart, Undo leaves the label on.
    done_labelled: Mutex<HashSet<String>>,
    /// The Message-IDs of the drafts last saved, by the id each was saved under: the server
    /// may give one a new UID by itself before the index has it (`remove_draft`).
    saved_drafts: Mutex<VecDeque<(String, String)>>,
}

/// How many saved drafts' Message-IDs are kept (`Client::saved_drafts`).
const SAVED_DRAFTS_KEPT: usize = 256;

/// A count of the unread outside the inbox, kept so that the next ones return it until it
/// is due again: never counted on this connection, the change feed moved since (`seq`, the
/// index's change log), or older than `listing::COUNT_EVERY`.
#[derive(Debug, Default)]
struct ElsewhereKept {
    /// When it was counted, the change log's point then, and the count.
    last: Option<(Instant, u64, u32)>,
}

impl ElsewhereKept {
    /// The kept count, while it is not due at `now`, with the change log at `seq`.
    fn fresh(&self, now: Instant, seq: u64, every: Duration) -> Option<u32> {
        let (at, at_seq, unread) = self.last?;
        (seq == at_seq && now.saturating_duration_since(at) < every).then_some(unread)
    }

    fn keep(&mut self, at: Instant, seq: u64, unread: u32) {
        self.last = Some((at, seq, unread));
    }
}

/// How many messages the last few searches found in all the folders they looked in
/// (every UID SEARCH match, before the newest `SEARCH_MATCHES` a folder were taken), by
/// their criteria, and when. `search_count` answers with a total while it is fresh, so a
/// count asked for right after its search sends no command. Several are kept so an
/// older search that ends after a newer one does not push the newer one's total out.
#[derive(Debug, Default)]
struct SearchTotals {
    /// Oldest first, one for each criteria, at most `SEARCH_TOTALS_KEPT`.
    kept: VecDeque<SearchTotal>,
}

#[derive(Debug)]
struct SearchTotal {
    criteria: String,
    matches: usize,
    at: Instant,
}

/// How many searches' totals `SearchTotals` keeps.
const SEARCH_TOTALS_KEPT: usize = 4;

impl SearchTotals {
    /// Keeps a search's total, found at `now`: it replaces one kept for the same
    /// criteria, and the oldest goes when there are more than `SEARCH_TOTALS_KEPT`.
    fn keep(&mut self, criteria: String, matches: usize, now: Instant) {
        self.kept.retain(|total| total.criteria != criteria);
        self.kept.push_back(SearchTotal {
            criteria,
            matches,
            at: now,
        });
        while self.kept.len() > SEARCH_TOTALS_KEPT {
            self.kept.pop_front();
        }
    }

    /// The total kept for these criteria, when it is not older than
    /// `SEARCH_TOTAL_FRESH` at `now`.
    fn total(&self, criteria: &str, now: Instant) -> Option<usize> {
        let total = self.kept.iter().find(|total| total.criteria == criteria)?;
        let fresh = now.saturating_duration_since(total.at) <= SEARCH_TOTAL_FRESH;
        fresh.then_some(total.matches)
    }
}

/// What the IDLE thread and the client share. The thread holds this, never the client, so
/// the client can go; when it does, it stops the thread.
#[derive(Default)]
struct Watch {
    state: Mutex<Watching>,
    /// Signalled when a change is announced, and when the thread stops or gives up.
    wake: Condvar,
}

#[derive(Default)]
struct Watching {
    /// Whether the server can IDLE, as the main connection found (none before sign-in).
    can_idle: Option<bool>,
    started: bool,
    /// The thread gave up for good (the server cannot IDLE, or refused the password).
    off: bool,
    /// The client is gone.
    stop: bool,
    /// Changes the server announced, and how many of them a wait has returned for.
    announced: u64,
    seen: u64,
    /// Bumped on wake from sleep or network change to drop stale sockets and end waits.
    resets: u64,
    /// The IDLE connection has the inbox open and is listening: a change there is
    /// announced (`heard`).
    listening: bool,
    /// The IDLE connection's socket, to cut it short when the client goes.
    socket: Option<TcpStream>,
    /// What the server can do, as last heard (`Known`): shared with the IDLE thread,
    /// which asks each time it signs in.
    known: Option<Known>,
}

impl Watch {
    fn announce(&self) {
        self.state.lock().unwrap().announced += 1;
        self.wake.notify_all();
    }

    fn stopped(&self) -> bool {
        self.state.lock().unwrap().stop
    }

    fn resets(&self) -> u64 {
        self.state.lock().unwrap().resets
    }

    /// Drops the current IDLE socket (if any), marks IDLE as not listening, and wakes both
    /// any waiter (`wait_for_change`) and any backoff pause so the thread reconnects at once.
    fn reset(&self) {
        let mut state = self.state.lock().unwrap();
        state.listening = false;
        state.resets += 1;
        if let Some(socket) = state.socket.take() {
            let _ = socket.shutdown(Shutdown::Both);
        }
        drop(state);
        self.wake.notify_all();
    }

    /// The changes announced so far, while the IDLE connection is listening; `None` while
    /// it is not, when a change in the inbox may go untold.
    fn heard(&self) -> Option<u64> {
        let state = self.state.lock().unwrap();
        (state.listening && !state.off && !state.stop).then_some(state.announced)
    }

    fn listening(&self, listening: bool) {
        self.state.lock().unwrap().listening = listening;
    }

    fn known(&self) -> Option<Known> {
        self.state.lock().unwrap().known.clone()
    }

    /// Keeps what the server can do (none: forgets it, so the next sign-in asks).
    fn keep_known(&self, known: Option<Known>) {
        self.state.lock().unwrap().known = known;
    }

    fn give_up(&self) {
        self.state.lock().unwrap().off = true;
        self.wake.notify_all();
    }

    /// Ends the thread: a read it is blocked in returns at once, as the socket is shut.
    fn stop(&self) {
        let mut state = self.state.lock().unwrap();
        state.stop = true;
        if let Some(socket) = state.socket.take() {
            let _ = socket.shutdown(Shutdown::Both);
        }
        drop(state);
        self.wake.notify_all();
    }

    /// Waits for `wait`, or less if stopped or reset meanwhile. Returns `(keep_going, reset)`.
    fn pause_until_reset(&self, wait: Duration) -> (bool, bool) {
        let state = self.state.lock().unwrap();
        let resets = state.resets;
        let (state, _) = self
            .wake
            .wait_timeout_while(state, wait, |s| !s.stop && s.resets == resets)
            .unwrap();
        (!state.stop, state.resets != resets)
    }

    /// Waits for `wait`, or less if stopped meanwhile. False when stopped.
    #[cfg(test)]
    fn pause(&self, wait: Duration) -> bool {
        self.pause_until_reset(wait).0
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.watch.stop();
    }
}

impl Client {
    /// The thread of the indexed message with this Message-ID (`normal_message_id`'s
    /// form, as the index keeps them), if one is. Memory only.
    fn indexed_thread(&self, message_id: &str) -> Option<String> {
        let state = self.state.lock().unwrap();
        state
            .folders
            .values()
            .flat_map(|folder| folder.messages.values())
            .find(|entry| entry.message_id == message_id)
            .map(|entry| entry.thread.clone())
    }

    pub fn new(account: String, email: String, servers: Servers, credential: Credential) -> Self {
        Client {
            account,
            email,
            servers,
            credential,
            connection: Mutex::new(None),
            reader: Mutex::new(None),
            background: Mutex::new(None),
            folder_locks: Mutex::default(),
            spares: Mutex::new(Vec::new()),
            search_totals: Mutex::default(),
            folders: Mutex::new(None),
            listed: Mutex::new(Vec::new()),
            hierarchy: Mutex::new(Hierarchy::default()),
            state: Mutex::new(State::default()),
            store: Mutex::new(None),
            saved: Mutex::new(None),
            raw: Mutex::new(VecDeque::new()),
            moved: Mutex::default(),
            writes: AtomicU64::new(0),
            downloaded: AtomicU64::new(0),
            watch: Arc::default(),
            inbox_heard: Mutex::new(None),
            inbox_retry: Mutex::new(false),
            refusals: crate::watching::Refusals::default(),
            elsewhere: std::sync::atomic::AtomicBool::new(false),
            proton: std::sync::atomic::AtomicBool::new(false),
            said_proton: Mutex::new(None),
            namespaces: Mutex::new(None),
            unlisted: Mutex::default(),
            open: Mutex::new(None),
            clock: crate::listing::CountClock::default(),
            no_all_mail_said: std::sync::atomic::AtomicBool::new(false),
            elsewhere_kept: Mutex::default(),
            replies_searched: Mutex::default(),
            delegate: None,
            mailboxes: crate::settings::Mailboxes::default(),
            done_labelled: Mutex::default(),
            saved_drafts: Mutex::default(),
        }
    }

    /// With the folders chosen in Settings for Archive, Trash and the rest doing those jobs
    /// (`chosen_roles`).
    pub fn with_mailboxes(mut self, mailboxes: crate::settings::Mailboxes) -> Self {
        self.mailboxes = mailboxes;
        self
    }

    /// On Gmail's servers, the label chosen for Done to add as it archives: there a folder
    /// is a label, so Archive is the only job one can take (`chosen_roles` is not used).
    fn gmail_archive(&self) -> Option<&str> {
        self.mailboxes
            .archive
            .as_deref()
            .filter(|_| self.servers.is_gmail() && self.delegate.is_none())
    }

    /// A Microsoft 365 shared mailbox the account's user has Full Access to, read over IMAP
    /// with the account's own sign-in (`credential`, its tokens shared with the account's
    /// own connection): XOAUTH2 with the user's token and `address` as its user name, as
    /// Microsoft documents for shared mailboxes. `id` is the mailbox's
    /// (`settings::SharedMailbox::id`), its `Shared::group`; `servers` the account's.
    ///
    /// The whole mailbox is a shared one (`mail::Shared`): every folder, its Inbox too, is a
    /// label with `Label::shared` set and its role there, every row carries `mail::SHARED`,
    /// and its folders are never renamed or deleted here. Exchange limits the connections a
    /// user holds, so it has one alone: no reader, background, search or IDLE connection.
    /// A refused sign-in is `delegated::Unavailable` (never `SignedOut`, and the token is
    /// kept: it is the account's own, which the account's connection still uses), and is
    /// not tried again until a wait (`watching::Refusals`). Nothing is asked of the server
    /// until it is used.
    pub fn shared_mailbox(
        id: String,
        address: String,
        servers: &Servers,
        credential: Credential,
    ) -> Self {
        let servers = Servers {
            username: address.clone(),
            ..servers.clone()
        };
        let place = Shared {
            group: id.clone(),
            name: address.clone(),
            role: None,
        };
        let mut client = Client::new(id, address, servers, credential);
        client.delegate = Some(place);
        client
    }

    /// As though the server had just refused the sign-in (`watching::Refusals`), for tests
    /// elsewhere.
    #[cfg(test)]
    pub(crate) fn refuse_for_now(&self) {
        self.refusals.refused();
    }

    /// The shared mailbox's address, for a whole mailbox read as one (`shared_mailbox`).
    fn delegated_address(&self) -> Option<&str> {
        self.delegate.as_ref().map(|place| place.name.as_str())
    }

    // ---------------------------------------------------------------- connection

    /// Runs `work` on the connection, opening it first if there is none. A connection that
    /// broke is opened again once, for work that can safely be done twice (`again`).
    /// Work in the background (`quota::background`) has a connection of its own.
    fn with<R>(&self, again: bool, work: impl FnMut(&mut Connection) -> Result<R>) -> Result<R> {
        if crate::quota::current() == crate::quota::Priority::Background && self.delegate.is_none()
        {
            return self.run_on(&mut self.background.lock().unwrap(), again, work);
        }
        self.run_on(&mut self.connection.lock().unwrap(), again, work)
    }

    /// The lock of one folder's index (`folder_locks`).
    fn folder_lock(&self, folder: &str) -> Arc<Mutex<()>> {
        self.folder_locks
            .lock()
            .unwrap()
            .entry(folder.to_string())
            .or_default()
            .clone()
    }

    /// `with`, for reading what someone is waiting for: while the connection is busy (a
    /// look at every folder can take seconds), on the reader connection instead.
    ///
    /// Work in the background (fetching threads ahead of the reader) goes to the
    /// background connection, as in `with`: never in the way of what someone is waiting
    /// for.
    fn with_free<R>(&self, work: impl FnMut(&mut Connection) -> Result<R>) -> Result<R> {
        // A shared mailbox has its one connection alone (`shared_mailbox`).
        if self.delegate.is_some() {
            return self.run_on(&mut self.connection.lock().unwrap(), true, work);
        }
        if crate::quota::current() == crate::quota::Priority::Background {
            return self.run_on(&mut self.background.lock().unwrap(), true, work);
        }
        match self.connection.try_lock() {
            Ok(mut slot) => self.run_on(&mut slot, true, work),
            Err(_) => self.run_on(&mut self.reader.lock().unwrap(), true, work),
        }
    }

    /// `with` on this connection slot.
    fn run_on<R>(
        &self,
        slot: &mut Option<Connection>,
        again: bool,
        mut work: impl FnMut(&mut Connection) -> Result<R>,
    ) -> Result<R> {
        for attempt in 0..2 {
            let watch_gen = self.watch.resets();
            if slot
                .as_mut()
                .is_some_and(|connection| !connection.alive(watch_gen))
            {
                eprintln!(
                    "nimbra: a quiet connection to the mail server was gone; opening another"
                );
                *slot = None;
                *self.folders.lock().unwrap() = None;
            }
            if slot.is_none() {
                *slot = Some(self.open()?);
            }
            let connection = slot.as_mut().expect("opened above");
            let result = work(connection);
            connection.used = Instant::now();
            connection.used_at = SystemTime::now();
            match result {
                Ok(value) => return Ok(value),
                Err(error) if broken(&error) && self.servers.is_gmail() && limited(&error) => {
                    *slot = None;
                    *self.folders.lock().unwrap() = None;
                    return Err(error.context(RateLimited));
                }
                Err(error) if broken(&error) => {
                    *slot = None;
                    *self.folders.lock().unwrap() = None;
                    if attempt == 0 && again {
                        continue;
                    }
                    // A BYE that comes back is the server's doing, not the network's. The
                    // imap crate reports a reply it cannot read as one too: that is ours.
                    let host = &self.servers.imap.host;
                    return Err(if unreachable(&error) {
                        error.context(Offline)
                    } else if error.chain().any(|cause| {
                        cause
                            .downcast_ref::<::imap::Error>()
                            .is_some_and(unreadable)
                    }) || out_of_step(&error)
                    {
                        error.context(format!("Nimbra could not read a reply from {host}"))
                    } else {
                        error.context(format!("{host} ended the connection"))
                    });
                }
                // Gmail's limits (too much at once, too many connections, the day's
                // bandwidth): it is busy, and is tried again later, not now.
                Err(error) if self.servers.is_gmail() && limited(&error) => {
                    return Err(error.context(RateLimited));
                }
                Err(error) => return Err(error),
            }
        }
        unreachable!("the loop returns")
    }

    /// Whose `Authentication-Results` this account's mail is judged by: its IMAP host's.
    fn receiver(&self) -> crate::mail::Receiver {
        crate::mail::Receiver::Imap(self.servers.imap.host.clone())
    }

    /// The account's S/MIME certificates.
    fn keys(&self) -> crate::smime::Keys {
        crate::smime::Keys::of(&self.account, &self.email)
    }

    /// Connects, secures and signs in. A refused token is renewed and tried once more, on a
    /// new connection.
    fn open(&self) -> Result<Connection> {
        let known = self.watch.known();
        let attempt = |secret: &Secret| {
            let servers = self.servers.clone();
            let secret = secret.clone();
            let account = self.account.clone();
            let before = known.as_ref().map(|k| k.before.clone());
            hedged(HEDGE_AFTER, move || {
                let stream = secure_stream(&servers)?;
                let socket = stream.sock.try_clone().ok();
                let wire = Wire::new(stream);
                let ask = wire.ask();
                let (session, before) =
                    sign_in_knowing(&servers, &secret, &account, wire, before.as_deref())?;
                Ok((session, before, socket, ask))
            })
        };
        if let Some(address) = self.delegated_address() {
            // Refused a moment ago: asked again only after a wait, not on every look.
            if self.refusals.holding() {
                return Err(crate::delegated::Unavailable::of(address));
            }
            // A sign-in Microsoft ended is the account's own (`SignedOut`, its id).
            let secret = self.credential.secret()?;
            let signed_in = delegate_refused(attempt(&secret), address, &self.refusals);
            return self.signed_in(signed_in, known);
        }
        // Refused a moment ago: asked again only after a wait, not on every look.
        if self.refusals.holding() {
            return Err(SignedOut {
                account: self.account.clone(),
            }
            .into());
        }
        let secret = self.credential.secret()?;
        let signed_in = match attempt(&secret) {
            Err(error) if error.is::<SignedOut>() && self.credential.refused(&secret) => {
                let secret = self.credential.secret()?;
                attempt(&secret).map_err(|error| {
                    if error.is::<SignedOut>() {
                        self.credential.refused(&secret);
                        token_refused("IMAP", Some(&error))
                    } else {
                        error
                    }
                })
            }
            result => result,
        };
        if let Err(error) = &signed_in
            && error.is::<SignedOut>()
        {
            self.refusals.refused();
        }
        self.signed_in(signed_in, known)
    }

    /// The connection, once signed in (`open`): what the server can do, asked or as
    /// `known`, and CONDSTORE or QRESYNC turned on where it has them.
    fn signed_in(
        &self,
        signed_in: Result<(Session, Vec<String>, Option<TcpStream>, CompressAsk)>,
        known: Option<Known>,
    ) -> Result<Connection> {
        let (mut session, before, socket, ask) = match signed_in {
            Ok(signed_in) => {
                self.refusals.accepted();
                signed_in
            }
            Err(error) => {
                // What was known may be what failed: the next sign-in asks.
                if known.is_some() {
                    self.watch.keep_known(None);
                }
                return Err(error);
            }
        };
        let after = match known.as_ref().filter(|k| !k.after.is_empty()) {
            Some(known) => known.after.clone(),
            None => {
                let after = session
                    .capabilities()
                    .map(|c| ability_names(&c))
                    .unwrap_or_default();
                // What makes a big account quick to keep up with, for a diagnostics report:
                // without CONDSTORE every check reads every message's flags again.
                let says = |name: &str| if can(&after, name) { "yes" } else { "no" };
                eprintln!(
                    "nimbra: the mail server: CONDSTORE {}, QRESYNC {}, LIST-STATUS {}, PREVIEW {}",
                    says("CONDSTORE"),
                    says("QRESYNC"),
                    says("LIST-STATUS"),
                    says("PREVIEW")
                );
                self.watch.keep_known(Some(Known {
                    before,
                    after: after.clone(),
                }));
                after
            }
        };
        let c = |name: &str| can(&after, name);
        let (abilities, idle, enable, qresync) = (
            Abilities {
                uid_move: c("MOVE"),
                uidplus: c("UIDPLUS"),
                condstore: c("CONDSTORE") || c("QRESYNC"),
                qresync: false,
                preview: c("PREVIEW"),
                list_status: c("LIST-STATUS"),
                namespace: c("NAMESPACE"),
            },
            c("IDLE"),
            c("ENABLE"),
            c("QRESYNC"),
        );
        let mut abilities = abilities;
        let host = &self.servers.imap.host;
        if c("COMPRESS=DEFLATE") && crate::imap_compress::wanted(host) {
            compress(&mut session, &ask, host)?;
        }
        if qresync && enable && session.run_command_and_check_ok("ENABLE QRESYNC").is_ok() {
            // QRESYNC includes CONDSTORE: HIGHESTMODSEQ on every SELECT, and VANISHED.
            abilities.qresync = true;
        } else if abilities.condstore && enable {
            // So that every SELECT says HIGHESTMODSEQ (RFC 7162 3.1). Servers that keep
            // mod-sequences say it anyway; a refusal leaves the feed asking for all flags.
            let _ = session.run_command_and_check_ok("ENABLE CONDSTORE");
        }
        self.watch.state.lock().unwrap().can_idle = Some(idle);
        Ok(Connection {
            session,
            abilities,
            selected: None,
            validity: 0,
            no_charset: false,
            socket,
            used: Instant::now(),
            used_at: SystemTime::now(),
            watch_generation: self.watch.resets(),
        })
    }

    /// The server is Proton Mail Bridge, as its folders were last listed (`Client::proton`).
    fn is_bridge(&self) -> bool {
        self.proton.load(Ordering::Relaxed)
    }

    /// The account's tags, by key (`keyword_key`), each as the server spells it: those
    /// known (`State::tags`) but deleted here (`State::tags_gone`), and those on messages
    /// indexed in its own folders, at most `TAGS_MOST`; and each one's name
    /// (`State::tag_shown`).
    fn known_tags(&self) -> BTreeMap<String, (String, String)> {
        let state = self.state.lock().unwrap();
        let mut tags: BTreeMap<String, String> = state
            .tags
            .iter()
            .filter(|(key, _)| !state.tags_gone.contains(*key))
            .map(|(key, spelling)| (key.clone(), spelling.clone()))
            .collect();
        'folders: for known in state.folders.values().filter(|known| known.group.is_none()) {
            for key in known.messages.values().flat_map(|e| &e.keywords) {
                if tags.len() >= TAGS_MOST {
                    break 'folders;
                }
                if !tags.contains_key(key) {
                    let spelling = state.tags.get(key).cloned().unwrap_or_else(|| key.clone());
                    tags.insert(key.clone(), spelling);
                }
            }
        }
        tags.into_iter()
            .map(|(key, spelling)| {
                let name = state.tag_shown(&key, &spelling);
                (key, (spelling, name))
            })
            .collect()
    }

    /// The keyword of the tag called `name` (in any case), as the server spells it, where
    /// the account keeps tags and has no folder by that path (a folder's name wins):
    /// `label:` and `in:` then search for it (`imap_criteria`) rather than in a folder.
    fn tag_named(&self, name: &str) -> Option<String> {
        if !self.keeps_tags() {
            return None;
        }
        let folder = {
            let hierarchy = self.hierarchy.lock().unwrap().clone();
            self.folders
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|folders| {
                    folders.iter().any(|f| {
                        f.role == Role::Label && hierarchy.path(&f.name).eq_ignore_ascii_case(name)
                    })
                })
        };
        if folder {
            return None;
        }
        let wanted = name.trim().to_lowercase();
        self.known_tags()
            .into_values()
            .find(|(_, shown)| shown.to_lowercase() == wanted)
            .map(|(spelling, _)| spelling)
            .filter(|spelling| is_tag_keyword(spelling))
    }

    /// Unread and total threads with each tag asked for among `label_ids`, from the index
    /// (no network): those of its messages in the folders its mailbox lists from
    /// (`view_folders`: the account's own but Trash, Junk and Drafts, up to
    /// `MAX_LABEL_FOLDERS`), unread as a row shows it (a message outside Sent unseen). As
    /// the mailbox, it counts what the index has: a folder's newest `SEARCH_MATCHES`
    /// messages with it once the mailbox was opened (`tag_folder`), and those indexed.
    fn tag_counts(&self, folders: &[Folder], label_ids: &[String]) -> HashMap<String, (u32, u32)> {
        let mut counts = HashMap::new();
        let asked: Vec<(&String, String)> = label_ids
            .iter()
            .filter_map(|id| Some((id, tag_of_label(id).ok()?)))
            .collect();
        if asked.is_empty() {
            return counts;
        }
        let state = self.state.lock().unwrap();
        for (id, key) in asked {
            let mut all: HashSet<&str> = HashSet::new();
            let mut unread: HashSet<&str> = HashSet::new();
            for folder in tag_folders(folders) {
                let Some(known) = state.folders.get(&folder.name) else {
                    continue;
                };
                for entry in known
                    .messages
                    .values()
                    .filter(|e| e.keywords.contains(&key))
                {
                    all.insert(&entry.thread);
                    if !entry.seen && folder.role != Role::Sent {
                        unread.insert(&entry.thread);
                    }
                }
            }
            counts.insert(id.clone(), (unread.len() as u32, all.len() as u32));
        }
        counts
    }

    /// Renames the tag `key` to `name`: every message with it gets the new keyword and
    /// loses the old (`retag`). A new name with the same keyword in another case is only
    /// spelt so here: servers compare keywords in any case.
    fn rename_tag(&self, key: &str, name: &str) -> Result<()> {
        if !self.keeps_tags() {
            bail!("This mail server does not keep tags.");
        }
        let keyword = tag_keyword(name)?;
        let new_key = keyword_key(&keyword);
        if new_key != key {
            self.retag(key, Some(&keyword))?;
        }
        let mut state = self.state.lock().unwrap();
        state.tag_names.remove(key);
        state.tag_names.insert(new_key, name.trim().to_string());
        drop(state);
        self.save();
        Ok(())
    }

    /// Takes the tag `key` off every message of the account's own folders that has it, and
    /// gives each `to` instead where given (a rename): per folder a UID SEARCH KEYWORD and
    /// UID STOREs, side by side (`each_folder`). The index is changed to match, each thread
    /// changed goes in the feed, and the old tag is not listed again (`State::tags_gone`).
    fn retag(&self, key: &str, to: Option<&str>) -> Result<()> {
        if !self.keeps_tags() {
            bail!("This mail server does not keep tags.");
        }
        let old = self.keyword_spelling(key);
        if !is_tag_keyword(&old) || to.is_some_and(|to| !is_tag_keyword(to)) {
            bail!("unexpected tag id");
        }
        let changed = self.with(false, |connection| {
            let folders: Vec<Folder> = self
                .folders(connection)?
                .into_iter()
                .filter(|f| f.shared.is_none())
                .collect();
            let criteria = format!("KEYWORD {old}");
            self.each_folder(connection, &folders, |connection, folder| {
                let found = Self::search_uids(connection, folder, &criteria)?;
                let validity = connection.validity;
                let mut uids: Vec<u32> = found.into_iter().collect();
                uids.sort_unstable();
                for set in uid_sets(uids.clone()) {
                    if let Some(to) = to {
                        connection
                            .session
                            .uid_store(&set, format!("+FLAGS.SILENT ({to})"))
                            .map_err(server_said)?;
                    }
                    connection
                        .session
                        .uid_store(&set, format!("-FLAGS.SILENT ({old})"))
                        .map_err(server_said)?;
                }
                Ok((folder.name.clone(), validity, uids))
            })
        })?;
        self.writes.fetch_add(1, Ordering::Relaxed);
        let new_key = to.map(keyword_key);
        let mut threads = Vec::new();
        for (folder, validity, uids) in changed {
            // Held as a look at the folder holds it (`sync_folder_changed`), so one under way
            // on another connection never puts back the index as it was before this.
            let lock = self.folder_lock(&folder);
            let _indexing = lock.lock().unwrap();
            let mut state = self.state.lock().unwrap();
            let Some(known) = state
                .folders
                .get_mut(&folder)
                .filter(|known| known.uid_validity == validity)
            else {
                continue;
            };
            for (uid, entry) in known.messages.iter_mut() {
                let found = uids.binary_search(uid).is_ok();
                let had = entry.keywords.iter().any(|k| k == key);
                if !found && !had {
                    continue;
                }
                // What the server had it on gets the new one; the index's others had it
                // taken off elsewhere: as the server says.
                entry.keywords.retain(|k| k != key);
                if found
                    && let Some(new_key) = &new_key
                    && !entry.keywords.contains(new_key)
                {
                    entry.keywords.push(new_key.clone());
                    entry.keywords.sort_unstable();
                }
                threads.push(entry.thread.clone());
            }
        }
        {
            let mut state = self.state.lock().unwrap();
            state.tags.remove(key);
            state.tag_names.remove(key);
            state.tags_gone.insert(key.to_string());
            if let (Some(new_key), Some(to)) = (new_key, to) {
                state.tags_gone.remove(&new_key);
                state.tags.entry(new_key).or_insert_with(|| to.to_string());
            }
            threads.sort_unstable();
            threads.dedup();
            for thread in threads {
                state.note(&thread, Arrival::No);
            }
        }
        self.save();
        Ok(())
    }

    /// Whether messages' keywords are read into the index as tags (`Entry::keywords`):
    /// not on Gmail's servers, whose labels are folders, nor on Proton Mail Bridge, whose
    /// labels are folders too, nor on Zoho, which keeps each message in one folder
    /// (`folders_only`), nor in a shared mailbox read on its own.
    fn reads_keywords(&self) -> bool {
        !self.servers.is_gmail()
            && !self.servers.imap.is_zoho()
            && !self.is_bridge()
            && self.delegate.is_none()
    }

    /// Takes what a SELECT of one of the account's own folders said of keywords: the
    /// inbox's PERMANENTFLAGS say whether a client may make its own (`\*`,
    /// `State::keywords_ok`), and every folder's FLAGS the keywords it has, each a tag
    /// (`State::tags`) unless it was deleted here.
    fn take_mailbox_flags(&self, folder: &Folder, mailbox: &::imap::types::Mailbox) {
        let mut state = self.state.lock().unwrap();
        if folder.role == Role::Inbox {
            state.keywords_ok = Some(
                mailbox
                    .permanent_flags
                    .iter()
                    .any(|flag| matches!(flag, ::imap::types::Flag::MayCreate)),
            );
        }
        for flag in &mailbox.flags {
            let ::imap::types::Flag::Custom(keyword) = flag else {
                continue;
            };
            let key = keyword_key(keyword);
            if !is_tag_keyword(keyword)
                || state.tags_gone.contains(&key)
                || state.tags.contains_key(&key)
                || state.tags.len() >= TAGS_MOST
            {
                continue;
            }
            state.tags.insert(key, keyword.to_string());
        }
    }

    /// How a tag's keyword (by `keyword_key`) is spelt on the server: as it was seen
    /// (`State::tags`), else its key.
    fn keyword_spelling(&self, key: &str) -> String {
        self.state
            .lock()
            .unwrap()
            .tags
            .get(key)
            .cloned()
            .unwrap_or_else(|| key.to_string())
    }

    /// Whether the server's IMAP ID (RFC 2971) says it is Proton's: Bridge answers with
    /// its name, "Proton Mail Bridge". Asked once it answers; one that does not is not.
    fn says_proton(&self, connection: &mut Connection) -> bool {
        if let Some(said) = *self.said_proton.lock().unwrap() {
            return said;
        }
        // Refused or cut off: not Proton's this time, asked again at the next listing.
        let Ok(answer) = connection.session.run_command_and_read_response("ID NIL") else {
            return false;
        };
        let said = id_says_proton(&answer);
        *self.said_proton.lock().unwrap() = Some(said);
        said
    }

    /// Where the server keeps the account's own folders and other people's and shared
    /// ones (`Namespaces`), where it says (NAMESPACE): asked once a session. It is only for
    /// shared mailboxes, so a server that can't say, refuses or answers what can't be read
    /// is taken as saying what it said last (`State::namespaces`), or none, until the next
    /// session: a listing never fails for it. `Err` only when the connection went with it
    /// (`broken`), to be opened again as usual; the listing then doesn't ask again.
    fn namespaces<S: Read + Write>(
        &self,
        session: &mut ::imap::Session<S>,
        able: bool,
    ) -> Result<Namespaces> {
        if let Some(namespaces) = self.namespaces.lock().unwrap().clone() {
            return Ok(namespaces);
        }
        let asked = if able {
            session
                .run_command_and_read_response("NAMESPACE")
                .map(|answer| namespaces_said(&answer))
                .map_err(anyhow::Error::from)
        } else {
            Ok(Some(Namespaces::default()))
        };
        let namespaces = {
            let mut state = self.state.lock().unwrap();
            match &asked {
                Ok(Some(said)) => {
                    state.namespaces = Some(said.clone());
                    said.clone()
                }
                _ => state.namespaces.clone().unwrap_or_default(),
            }
        };
        *self.namespaces.lock().unwrap() = Some(namespaces.clone());
        match asked {
            Err(error) if broken(&error) => Err(error),
            _ => Ok(namespaces),
        }
    }

    /// The folders of the shared namespaces the listing (`listed`) left out, each listed on
    /// its own. Only for shared mailboxes, as NAMESPACE is (`namespaces`): a namespace the
    /// server lists nothing in, or refuses to list, is not asked again this session
    /// (`unlisted`). `Err` only when the connection went with it (`broken`).
    fn unlisted_names<S: Read + Write>(
        &self,
        session: &mut ::imap::Session<S>,
        listed: &::imap::types::Names,
        namespaces: &Namespaces,
    ) -> Result<Vec<::imap::types::Names>> {
        let mut more = Vec::new();
        for (prefix, _) in &namespaces.shared {
            if listed
                .iter()
                .any(|name| name.name().starts_with(prefix.as_str()))
                || self.unlisted.lock().unwrap().contains(prefix)
            {
                continue;
            }
            let pattern = quote(&format!("{prefix}*"))?;
            match session.list(Some(""), Some(&pattern)) {
                Ok(names) if !names.is_empty() => more.push(names),
                result => {
                    self.unlisted.lock().unwrap().insert(prefix.clone());
                    if let Err(error) = result.map_err(anyhow::Error::from)
                        && broken(&error)
                    {
                        return Err(error);
                    }
                }
            }
        }
        Ok(more)
    }

    /// The folders and what each is for. Special-use attributes first; names when the
    /// server has none (Sent, Sent Items, Deleted Messages…). Those in another user's or a
    /// shared namespace (`Namespaces`) are shared mailboxes' (`listed_folders`); such a
    /// namespace the listing left out is listed on its own.
    fn folders(&self, connection: &mut Connection) -> Result<Vec<Folder>> {
        if let Some(folders) = self.folders.lock().unwrap().clone() {
            return Ok(folders);
        }
        let names = connection.session.list(Some(""), Some("*"))?;
        let namespaces =
            self.namespaces(&mut connection.session, connection.abilities.namespace)?;
        let more = self.unlisted_names(&mut connection.session, &names, &namespaces)?;
        let names: Vec<&::imap::types::Name> = names
            .iter()
            .chain(more.iter().flat_map(|more| more.iter()))
            .collect();
        // Bridge's layout alone is not Bridge: Dovecot lists "Folders" and "Labels" the
        // same way when they are only parents (mail copied over from Proton, say), and
        // there a label's copy is the message itself. The server has to say it is Proton's.
        let layout = bridge_layout(names.iter().map(|name| {
            let selectable = !name.attributes().iter().any(|a| {
                matches!(a, imap_proto::NameAttribute::NoSelect)
                    || matches!(
                        a,
                        imap_proto::NameAttribute::Extension(e)
                            if e.eq_ignore_ascii_case("\\NonExistent")
                    )
            });
            (name.name(), selectable)
        }));
        let proton = layout && self.says_proton(connection);
        self.proton.store(proton, Ordering::Relaxed);
        let (folders, hierarchy) = listed_folders(
            &names,
            &namespaces,
            self.servers.is_gmail(),
            self.servers.imap.is_zoho(),
            matches!(self.credential, Credential::Microsoft(_)),
        );
        let folders = match &self.delegate {
            Some(place) => whole_mailbox(folders, place),
            None if self.servers.is_gmail() => folders,
            None => chosen_roles(folders, &self.mailboxes, proton),
        };
        self.state.lock().unwrap().rescope(&folders);
        *self.hierarchy.lock().unwrap() = hierarchy;
        *self.folders.lock().unwrap() = Some(folders.clone());
        *self.listed.lock().unwrap() = folders.clone();
        Ok(folders)
    }

    fn folder(&self, connection: &mut Connection, role: Role) -> Result<Option<Folder>> {
        Ok(self
            .folders(connection)?
            .into_iter()
            .find(|f| f.role == role))
    }

    /// Archive, made if the server has none: Done needs somewhere to put mail. On Gmail's
    /// servers All Mail, where mail with no other label is: no folder is made.
    fn archive(&self, connection: &mut Connection) -> Result<Folder> {
        if let Some(folder) = self.folder(connection, Role::Archive)? {
            return Ok(folder);
        }
        if self.servers.is_gmail()
            && let Some(folder) = self.folder(connection, Role::All)?
        {
            return Ok(folder);
        }
        let _ = connection.session.create("Archive");
        *self.folders.lock().unwrap() = None;
        self.folder(connection, Role::Archive)?
            .ok_or_else(|| anyhow!("There is no Archive folder, and one could not be made."))
    }

    fn select(connection: &mut Connection, folder: &str) -> Result<::imap::types::Mailbox> {
        connection.fetcher().select(folder)
    }

    // ---------------------------------------------------------------- index

    /// Brings one folder's index up to date with the server: new messages, flags that
    /// changed, messages that went. Each thread touched goes into the feed.
    ///
    /// With CONDSTORE: nothing is asked when nothing moved (`unchanged`); otherwise only
    /// the flags changed since the last look, and the UIDs there are (no flags) only when
    /// the count says some may have gone. Without it, every indexed message's flags.
    fn sync_folder(&self, connection: &mut Connection, folder: &Folder) -> Result<()> {
        self.sync_folder_changed(connection, folder, false)
            .map(|_| ())
    }

    /// Notes a look at `folder` that found nothing moved.
    fn looked_at(&self, name: &str) {
        if let Some(known) = self.state.lock().unwrap().folders.get_mut(name) {
            known.synced = Some(now_secs());
        }
    }

    /// Whether LIST-STATUS's `status` of `folder` (`list_statuses`) shows nothing moved since
    /// its last look, so the look needs no SELECT: only with CONDSTORE, as `unchanged`.
    fn stands_by_status(&self, folder: &Folder, status: &::imap::types::Mailbox) -> bool {
        let now = Seen {
            next: status.uid_next.unwrap_or(0),
            exists: status.exists,
            mod_seq: status.highest_mod_seq,
        };
        let validity = status.uid_validity.unwrap_or(0);
        let lock = self.folder_lock(&folder.name);
        let _indexing = lock.lock().unwrap();
        let still = self
            .state
            .lock()
            .unwrap()
            .folders
            .get(&folder.name)
            .is_some_and(|known| stands(known, validity, now));
        if still {
            self.looked_at(&folder.name);
        }
        still
    }

    /// `sweep`: the newest flags are read again too, though nothing moved (`sweep_due`).
    fn sync_folder_changed(
        &self,
        connection: &mut Connection,
        folder: &Folder,
        sweep: bool,
    ) -> Result<bool> {
        let lock = self.folder_lock(&folder.name);
        let _indexing = lock.lock().unwrap();
        loop {
            crate::quota::go_on()?;
            if let Some(changed) = self.sync_folder_once(connection, folder, sweep)? {
                return Ok(changed);
            }
        }
    }

    /// None when an Inbox change corrected Gmail's cached labels while this folder was
    /// being read. Read it again against the corrected index.
    fn sync_folder_once(
        &self,
        connection: &mut Connection,
        folder: &Folder,
        sweep: bool,
    ) -> Result<Option<bool>> {
        let started = std::time::Instant::now();
        let (mut known, generation) = {
            let state = self.state.lock().unwrap();
            (
                state.folders.get(&folder.name).cloned().unwrap_or_default(),
                state.gmail_inbox_generation,
            )
        };
        let mailbox = Self::select(connection, &folder.name)?;
        let keywords = self.reads_keywords();
        if keywords && folder.shared.is_none() {
            self.take_mailbox_flags(folder, &mailbox);
        }
        let validity = mailbox.uid_validity.unwrap_or(0);
        let next = mailbox.uid_next.unwrap_or(0);
        let now = Seen {
            next,
            exists: mailbox.exists,
            mod_seq: mailbox
                .highest_mod_seq
                .filter(|_| connection.abilities.condstore),
        };
        let sweep = sweep && now.mod_seq.is_some();
        if !sweep && stands(&known, validity, now) {
            self.looked_at(&folder.name);
            return Ok(Some(false));
        }
        let fresh = known.uid_validity != validity || known.uid_next == 0;
        let uncounted = known.messages.values().any(Entry::unlooked);
        let mut touched: Vec<(String, bool)> = Vec::new();
        let mut removed = Vec::new();
        // A folder looked at for the first time: its messages are no change to anything
        // listed, except to threads already indexed elsewhere (a label they have, a reply).
        // A large account would otherwise flood the feed with every message of every
        // folder, and expire it (`LOG_KEEP`), which lists every mailbox again.
        let first_look = known.uid_next == 0 && known.messages.is_empty();
        let mut max_found: Option<u32> = None;
        let mut came = 0;
        if fresh {
            // First look, or the server numbered the folder anew: index its newest.
            for entry in known.messages.values() {
                touched.push((entry.thread.clone(), false));
            }
            known = Indexed {
                uid_validity: validity,
                group: folder.group().map(str::to_string),
                keywords_read: true,
                ..Default::default()
            };
            let (uids, whole) = newest_uids(&mut connection.session, mailbox.exists, next, FIRST)?;
            max_found = uids.iter().copied().max();
            known.oldest = uids.first().copied().unwrap_or(next.max(1));
            known.complete = whole;
            for (uid, entry) in self.fetch_rows(connection, folder, &uids)? {
                touched.push((entry.thread.clone(), false));
                known.messages.insert(uid, entry);
            }
            if connection.validity != validity {
                return Ok(None);
            }
            // For the debug log: which kind of folder, never its name (a label's name is
            // the user's own).
            eprintln!(
                "nimbra: indexed {} ({} of {} messages) in {} ms",
                folder_kind(folder),
                known.messages.len(),
                mailbox.exists,
                started.elapsed().as_millis()
            );
            known.uid_next = next
                .max(max_found.map_or(1, |uid| uid.saturating_add(1)))
                .max(1);
            known.exists = Some(now.exists);
        } else {
            if next > known.uid_next || (next == 0 && now.exists > 0) {
                let uids: Vec<u32> = connection
                    .session
                    .uid_search(format!("UID {}:*", known.uid_next.max(1)))?
                    .into_iter()
                    .filter(|uid| *uid >= known.uid_next)
                    .collect();
                max_found = uids.iter().copied().max();
                came = uids.len();
                let filing = self.files_mail(folder);
                for (uid, entry) in self.fetch_rows(connection, folder, &uids)? {
                    let arrival = !entry.seen
                        && (folder.role == Role::Inbox || (filing && !in_gmail_inbox(&entry)));
                    touched.push((entry.thread.clone(), arrival));
                    known.messages.insert(uid, entry);
                }
                if connection.validity != validity {
                    return Ok(None);
                }
            }
            if known.oldest > 0 && !known.messages.is_empty() {
                let range = known.looked_at();
                // On Gmail's servers a label added or taken off is a change too.
                let flags = if self.servers.is_gmail() {
                    "(UID FLAGS X-GM-LABELS)"
                } else {
                    "(UID FLAGS)"
                };
                // Indexed before keywords were kept: every indexed message's flags once,
                // for its tags, as CONDSTORE would ask only for what changed since.
                if !known.keywords_read && keywords {
                    let fetched = connection.session.uid_fetch(&range, flags)?;
                    take_flags(&mut known, &fetched, &mut touched, keywords);
                }
                match (known.mod_seq, now.mod_seq) {
                    // QRESYNC, and known since when: what changed and what went, in one
                    // FETCH (an expunge raises HIGHESTMODSEQ there, so none went if it
                    // did not move).
                    (Some(since), Some(highest)) if connection.abilities.qresync => {
                        if highest != since {
                            let fetched = connection.session.uid_fetch(
                                &range,
                                format!("{flags} (CHANGEDSINCE {since} VANISHED)"),
                            )?;
                            take_flags(&mut known, &fetched, &mut touched, keywords);
                            let gone = vanished(connection.session.take_all_unsolicited());
                            removed.extend(drop_vanished(&mut known, &gone, &mut touched));
                        }
                    }
                    // CONDSTORE, and known since when: what changed, then what went.
                    (Some(since), Some(highest)) => {
                        if highest != since {
                            let fetched = connection
                                .session
                                .uid_fetch(&range, format!("{flags} (CHANGEDSINCE {since})"))?;
                            take_flags(&mut known, &fetched, &mut touched, keywords);
                            if falls_short(&fetched, highest) {
                                let fetched = connection.session.uid_fetch(&range, flags)?;
                                take_flags(&mut known, &fetched, &mut touched, keywords);
                            }
                        }
                        if may_have_gone(known.exists, came, now.exists) {
                            let present = connection.session.uid_search(format!("UID {range}"))?;
                            removed.extend(drop_gone(&mut known, &present, &mut touched));
                        }
                    }
                    // Flags and what went, for everything indexed.
                    _ => {
                        let fetched = connection.session.uid_fetch(&range, flags)?;
                        let present = take_flags(&mut known, &fetched, &mut touched, keywords);
                        removed.extend(drop_gone(&mut known, &present, &mut touched));
                    }
                }
                // What CONDSTORE may have left out: the newest flags, all of them, and which
                // of those messages went.
                if sweep {
                    let newest: Vec<u32> = known
                        .messages
                        .range(known.oldest..)
                        .rev()
                        .take(SWEEP_NEWEST)
                        .map(|(uid, _)| *uid)
                        .collect();
                    if let (Some(last), Some(first)) = (newest.first(), newest.last()) {
                        let fetched = connection
                            .session
                            .uid_fetch(format!("{first}:{last}"), flags)?;
                        let present = take_flags(&mut known, &fetched, &mut touched, keywords);
                        let gone: Vec<_> = newest
                            .iter()
                            .filter(|uid| !present.contains(uid))
                            .map(|uid| *uid..=*uid)
                            .collect();
                        removed.extend(drop_vanished(&mut known, &gone, &mut touched));
                    }
                }
            }
            if uncounted {
                recheck_attachments(self, connection, &folder.name, &mut known, &mut touched)?;
            }
            if connection.validity != validity {
                return Ok(None);
            }
            known.keywords_read = true;
            let (next_uid, next_exists) =
                next_uid_cursor(known.uid_next, known.exists, next, now.exists, max_found);
            known.uid_next = next_uid;
            known.exists = next_exists;
        }
        // Swept, or indexed afresh: an empty folder too, or it would be due every look.
        if fresh || sweep {
            known.swept = Some(now_secs());
        }
        known.mod_seq = now.mod_seq;
        known.synced = Some(now_secs());
        let changed = fresh || came > 0 || !touched.is_empty();
        if self.servers.is_gmail() && folder.role == Role::Inbox && !removed.is_empty() {
            // A failed search counts as a match (`confirmed_inbox_removals`), so it never
            // stops the Inbox's sync.
            removed = confirmed_inbox_removals(&known, removed, |criteria| {
                Ok(!Self::uid_search(connection, criteria)?.is_empty())
            })?;
        }
        let mut state = self.state.lock().unwrap();
        if first_look {
            let elsewhere: HashSet<&str> = state
                .folders
                .iter()
                .filter(|(name, _)| **name != folder.name)
                .flat_map(|(_, other)| other.messages.values().map(|e| e.thread.as_str()))
                .collect();
            touched.retain(|(thread, _)| elsewhere.contains(thread.as_str()));
        }
        if !state.keep_folder(folder, known, self.servers.is_gmail(), generation, &removed) {
            return Ok(None);
        }
        let mut noted = HashSet::new();
        for (thread, arrival) in touched {
            if noted.insert((thread.clone(), arrival)) {
                let kind = match (arrival, folder.role) {
                    (false, _) => Arrival::No,
                    (true, Role::Inbox) => Arrival::Inbox,
                    (true, _) => Arrival::Elsewhere,
                };
                state.note(&thread, kind);
            }
        }
        Ok(Some(changed))
    }

    /// Makes the previews of the rows whose own were short (`preview_due`) again, on the
    /// background connection: the server's own (PREVIEW), and where that is short too, from
    /// the start of the HTML version (`HTML_PREVIEW_BYTES`). The threads they made longer go
    /// in the feed. Each row is tried once: what fails or comes out no better is left.
    fn fill_previews(&self) {
        let folders: Vec<String> = {
            let state = self.state.lock().unwrap();
            state
                .folders
                .iter()
                .filter(|(_, known)| known.messages.values().any(|e| e.preview_due.is_some()))
                .map(|(name, _)| name.clone())
                .collect()
        };
        for folder in folders {
            // Read with the change feed, so a check waits for it: once the check was given
            // up, the rest is left due for the next time.
            if crate::quota::go_on().is_err() {
                return;
            }
            let lock = self.folder_lock(&folder);
            let (validity, due) = {
                let _indexing = lock.lock().unwrap();
                let mut state = self.state.lock().unwrap();
                let Some(known) = state.folders.get_mut(&folder) else {
                    continue;
                };
                let due: HashMap<u32, PreviewDue> = known
                    .messages
                    .iter_mut()
                    .filter_map(|(uid, entry)| Some((*uid, entry.preview_due.take()?)))
                    .collect();
                (known.uid_validity, due)
            };
            let mut uids: Vec<u32> = due.keys().copied().collect();
            uids.sort_unstable();
            let found = crate::quota::background(|| {
                let work = |connection: &mut Connection| {
                    let mailbox = Self::select(connection, &folder)?;
                    if mailbox.uid_validity.unwrap_or(0) != validity {
                        return Ok(Vec::new());
                    }
                    let mut found = Vec::new();
                    if connection.abilities.preview {
                        for batch in uids.chunks(100) {
                            let set = batch.iter().map(u32::to_string).collect::<Vec<_>>();
                            let command = format!("UID FETCH {} (UID PREVIEW)", set.join(","));
                            let (reply, done) = connection.session.run(command)?;
                            for (uid, text) in previews(reply.get(..done).unwrap_or_default()) {
                                let alternative = due.get(&uid).is_some_and(|d| d.alternative);
                                found.push((uid, crate::mime::plain_snippet(&text, alternative)));
                            }
                        }
                    }
                    // Still short: from the start of the HTML versions.
                    let made: HashSet<u32> = found
                        .iter()
                        .filter(|(_, preview)| preview.chars().count() >= SHORT_PREVIEW)
                        .map(|(uid, _)| *uid)
                        .collect();
                    let html: Vec<(u32, &HtmlPart)> = uids
                        .iter()
                        .filter(|uid| !made.contains(uid))
                        .filter_map(|uid| Some((*uid, due.get(uid)?.html.as_ref()?)))
                        .collect();
                    found.extend(self.html_previews(connection, &folder, &html)?);
                    Ok(found)
                };
                // A shared mailbox has its one connection alone (`shared_mailbox`).
                if self.delegate.is_some() {
                    return Some(self.with(true, work));
                }
                // Never waited for: the fill can hold the background connection a minute
                // at a time on a slow server, and a check would wait with it. (Taken only
                // after the folder's lock is let go: the fill takes them the other way.)
                let mut slot = self.background.try_lock().ok()?;
                Some(self.run_on(&mut slot, true, work))
            });
            let found = match found {
                Some(Ok(found)) => found,
                // Busy, or the check given up: due again, for the next time.
                None => {
                    self.previews_due_again(&folder, validity, due);
                    return;
                }
                Some(Err(error)) if error.is::<crate::quota::Held>() => {
                    self.previews_due_again(&folder, validity, due);
                    return;
                }
                Some(Err(_)) => continue,
            };
            let _indexing = lock.lock().unwrap();
            let mut state = self.state.lock().unwrap();
            let Some(known) = state.folders.get_mut(&folder) else {
                continue;
            };
            if known.uid_validity != validity {
                continue;
            }
            let mut touched = Vec::new();
            for (uid, preview) in found {
                let Some(entry) = known.messages.get_mut(&uid) else {
                    continue;
                };
                if preview.chars().count() > entry.snippet.chars().count() {
                    entry.snippet = preview;
                    touched.push(entry.thread.clone());
                }
            }
            for thread in touched {
                state.note(&thread, Arrival::No);
            }
        }
    }

    /// Puts back the previews `fill_previews` took for a folder and could not fill now, when
    /// the folder is still the one they were taken from.
    fn previews_due_again(&self, folder: &str, validity: u32, due: HashMap<u32, PreviewDue>) {
        let lock = self.folder_lock(folder);
        let _indexing = lock.lock().unwrap();
        let mut state = self.state.lock().unwrap();
        let Some(known) = state.folders.get_mut(folder) else {
            return;
        };
        if known.uid_validity != validity {
            return;
        }
        for (uid, preview) in due {
            if let Some(entry) = known.messages.get_mut(&uid)
                && entry.preview_due.is_none()
            {
                entry.preview_due = Some(preview);
            }
        }
    }

    /// Previews made from the start of these messages' HTML versions (`HTML_PREVIEW_BYTES`),
    /// by UID.
    fn html_previews(
        &self,
        connection: &mut Connection,
        folder: &str,
        parts: &[(u32, &HtmlPart)],
    ) -> Result<Vec<(u32, String)>> {
        let mut by_section: BTreeMap<&str, Vec<u32>> = BTreeMap::new();
        for (uid, part) in parts {
            by_section.entry(&part.section).or_default().push(*uid);
        }
        let heads: HashMap<u32, &str> = parts.iter().map(|(uid, p)| (*uid, &*p.head)).collect();
        let mut found = Vec::new();
        for (section, uids) in by_section {
            let query = format!("(UID BODY.PEEK[{section}]<0.{HTML_PREVIEW_BYTES}>)");
            let path = section_path(section);
            self.fetch_readable(
                connection,
                folder,
                &uids,
                &query,
                None,
                &[],
                &mut |_, fetched| {
                    for fetch in fetched.iter() {
                        let (Some(uid), Some(body)) = (fetch.uid, fetch.section(&path)) else {
                            continue;
                        };
                        let Some(head) = heads.get(&uid) else {
                            continue;
                        };
                        let part = [head.as_bytes(), b"\r\n", body].concat();
                        found.push((uid, crate::mime::snippet(&part)));
                    }
                },
            )?;
        }
        Ok(found)
    }

    /// Indexes up to `MORE` older messages of a folder. False when it has no more.
    fn extend_folder(&self, connection: &mut Connection, folder: &Folder) -> Result<bool> {
        let known = self
            .state
            .lock()
            .unwrap()
            .folders
            .get(&folder.name)
            .cloned();
        if known.is_none() {
            self.sync_folder(connection, folder)?;
            return Ok(true);
        }
        let lock = self.folder_lock(&folder.name);
        let _indexing = lock.lock().unwrap();
        loop {
            crate::quota::go_on()?;
            if let Some(extended) = self.extend_folder_once(connection, folder)? {
                return Ok(extended);
            }
        }
    }

    fn extend_folder_once(
        &self,
        connection: &mut Connection,
        folder: &Folder,
    ) -> Result<Option<bool>> {
        // As it is now the folder is this connection's: another may have extended it.
        let (known, generation) = {
            let state = self.state.lock().unwrap();
            (
                state.folders.get(&folder.name).cloned(),
                state.gmail_inbox_generation,
            )
        };
        let Some(mut known) = known else {
            return Ok(Some(true));
        };
        if known.complete || known.oldest <= 1 {
            return Ok(Some(false));
        }
        Self::select(connection, &folder.name)?;
        if connection.validity != known.uid_validity {
            // UID boundaries from the old validity cannot be used to extend this folder.
            return Ok(self
                .sync_folder_once(connection, folder, false)?
                .map(|_| true));
        }
        let (uids, whole) = uids_before(&mut connection.session, known.oldest, MORE)?;
        // What was indexed reached back to this date. A message found now that is newer
        // (moved or imported: an old UID's slot, a later date) sorts among rows already
        // listed, above where paging has got to: the feed says so, so the lists and the
        // apps' stores take it in rather than miss it; one of that very time too, which may
        // sort above a page's cursor (`settled`). So does one joining a thread already
        // indexed (your old reply to it in Sent): its row counts one more message.
        let reached = known.edge_ms();
        known.complete = whole;
        if let Some(first) = uids.first() {
            known.oldest = *first;
        }
        let rows = self.fetch_rows(connection, folder, &uids)?;
        if connection.validity != known.uid_validity {
            return Ok(None);
        }
        let mut state = self.state.lock().unwrap();
        let mut noted = joined(
            &rows,
            state
                .folders
                .values()
                .flat_map(|other| other.messages.values()),
        );
        for (uid, entry) in rows {
            if reached.is_some_and(|reached| entry.timestamp_ms >= reached) {
                noted.insert(entry.thread.clone());
            }
            known.messages.insert(uid, entry);
        }
        if !state.keep_folder(folder, known, self.servers.is_gmail(), generation, &[]) {
            return Ok(None);
        }
        for thread in &noted {
            state.note(thread, Arrival::No);
        }
        Ok(Some(!uids.is_empty()))
    }

    /// Fetches the list-row data of these messages, in batches. The folder is selected
    /// first unless it is already (its UIDVALIDITY is then the one its SELECT said).
    fn fetch_rows(
        &self,
        connection: &mut Connection,
        folder: &Folder,
        uids: &[u32],
    ) -> Result<Vec<(u32, Entry)>> {
        if uids.is_empty() {
            return Ok(Vec::new());
        }
        let (group, folder) = (folder.group(), folder.name.as_str());
        if connection.selected.as_deref() != Some(folder) {
            Self::select(connection, folder)?;
        }
        let mut rows = Vec::new();
        let receiver = self.receiver();
        let preview = connection.abilities.preview;
        let keywords = self.reads_keywords();
        let take = &mut |validity: u32, fetched: &::imap::types::Fetches| {
            for fetch in fetched.iter() {
                let Some(uid) = fetch.uid else { continue };
                let header = fetch.header().unwrap_or_default();
                let Some(headers) = crate::mime::headers(header) else {
                    continue;
                };
                let mut partial = header.to_vec();
                partial.extend_from_slice(fetch.text().unwrap_or_default());
                let (seen, flagged) = flags_of(fetch.flags());
                let snippet = crate::mime::snippet(&partial);
                let key = message_key(folder, validity, uid);
                let message_id = if crate::mail::is_message_id(&headers.message_id) {
                    headers.message_id.clone()
                } else {
                    format!("<{key}@{MADE_UP_DOMAIN}>")
                };
                let timestamp_ms = crate::mail::shown_time(
                    Some(headers.timestamp_ms),
                    fetch.internal_date().map_or(0, |d| d.timestamp_millis()),
                );
                let results = crate::mail::provider_results(&headers.authentication, &receiver);
                let dmarc_domain =
                    crate::mail::dmarc_domain(&results, &headers.from.address, &receiver);
                let authenticity =
                    crate::mail::authenticity(&results, &headers.from.address, &receiver);
                rows.push((
                    uid,
                    Entry {
                        thread: thread_in(
                            group,
                            thread_root_of(
                                &headers.references,
                                headers.in_reply_to.as_deref(),
                                &message_id,
                            ),
                        ),
                        message_id,
                        dmarc_domain,
                        authenticity,
                        has_attachments: fetch.bodystructure().map(has_attachment),
                        invite: fetch.bodystructure().map(has_invite),
                        labels: fetch.gmail_labels().map(gmail_labels),
                        preview_due: preview_due(
                            preview,
                            &snippet,
                            fetch.text(),
                            fetch.bodystructure(),
                        ),
                        from: headers.from,
                        to: headers.to,
                        cc: headers.cc,
                        subject: headers.subject,
                        timestamp_ms,
                        snippet,
                        seen,
                        flagged,
                        keywords: if keywords {
                            keywords_of(fetch.flags())
                        } else {
                            Vec::new()
                        },
                    },
                ));
            }
        };
        let (query, plain, alone) = if self.servers.is_gmail() {
            (
                GMAIL_ROW_FETCH,
                GMAIL_ROW_FETCH_PLAIN,
                GMAIL_ROW_FETCH_ALONE,
            )
        } else {
            (ROW_FETCH, ROW_FETCH_PLAIN, ROW_FETCH_ALONE)
        };
        self.fetch_readable(connection, folder, uids, query, Some(plain), alone, take)?;
        Ok(rows)
    }

    /// Fetches `query` for `uids` of `folder`, 100 at a time, handing each reply to `take`
    /// with the folder's UIDVALIDITY. The folder is selected first unless it is already.
    ///
    /// A reply the IMAP library cannot read (a message described in a way its parser does
    /// not know) fails its whole batch, and leaves the connection in the middle of it. The
    /// connection is then opened again and the batch asked with `simpler`, when given;
    /// failing that, it is halved down to the message at fault, which is asked alone with
    /// each of `alone` in turn and, when none reads, passed over. One message never stops a
    /// folder from loading.
    #[allow(clippy::too_many_arguments)]
    fn fetch_readable(
        &self,
        connection: &mut Connection,
        folder: &str,
        uids: &[u32],
        query: &str,
        simpler: Option<&str>,
        alone: &[(&str, &str)],
        take: &mut dyn FnMut(u32, &::imap::types::Fetches),
    ) -> Result<()> {
        if uids.is_empty() {
            return Ok(());
        }
        if connection.selected.as_deref() != Some(folder) {
            Self::select(connection, folder)?;
        }
        for batch in uids.chunks(100) {
            self.fetch_part(connection, folder, batch, query, simpler, alone, take)?;
        }
        Ok(())
    }

    /// One batch of `fetch_readable` (`readable` says what is asked in what order).
    #[allow(clippy::too_many_arguments)]
    fn fetch_part(
        &self,
        connection: &mut Connection,
        folder: &str,
        uids: &[u32],
        query: &str,
        simpler: Option<&str>,
        alone: &[(&str, &str)],
        take: &mut dyn FnMut(u32, &::imap::types::Fetches),
    ) -> Result<()> {
        let ask = &mut |uids: &[u32], query: &str| -> Result<Option<::imap::Error>> {
            let set = uid_set(uids);
            if set.is_empty() {
                return Ok(None);
            }
            match connection.session.uid_fetch(&set, query) {
                Ok(fetched) => {
                    take(connection.validity, &fetched);
                    Ok(None)
                }
                // Left in the middle of a reply: a new connection, on the same folder.
                Err(error) if unreadable(&error) => {
                    *connection = self.open()?;
                    Self::select(connection, folder)?;
                    Ok(Some(error))
                }
                Err(error) => Err(error.into()),
            }
        };
        let host = &self.servers.imap.host;
        readable(
            uids,
            query,
            simpler,
            alone,
            ask,
            &mut |uid, error, left_out| match left_out {
                Some(left_out) => eprintln!(
                    "nimbra: {host} sent UID {uid} of {folder} in a form that could not be \
                     read, so it was listed without {left_out} ({error})"
                ),
                None => eprintln!(
                    "nimbra: {host} sent UID {uid} of {folder} in a form that could not be \
                     read, so it was passed over ({error})"
                ),
            },
        )
    }

    /// Makes sure the folders are indexed (once each), and keeps the index. Whether it
    /// indexed any.
    fn ensure_indexed(&self, connection: &mut Connection, folders: &[Folder]) -> Result<bool> {
        let indexed = |name: &str| self.state.lock().unwrap().folders.contains_key(name);
        let mut any = false;
        for folder in folders {
            if indexed(&folder.name) {
                continue;
            }
            // Another connection may be indexing it (a thread fetched ahead, the feed): its
            // index is waited for rather than made again, a round trip or more each.
            drop(self.folder_lock(&folder.name).lock().unwrap());
            if !indexed(&folder.name) {
                crate::quota::go_on()?;
                self.sync_folder(connection, folder)?;
                any = true;
            }
        }
        Ok(any)
    }

    /// Every folder whose labels show on rows: all but Trash and Junk, up to a limit. On
    /// Gmail's servers the inbox, Sent, Drafts and All Mail: each message says its labels
    /// (`Entry::labels`), so the folder of every label is not looked at (each would hold
    /// its messages again).
    fn label_folders(&self, connection: &mut Connection) -> Result<Vec<Folder>> {
        let folders = self.folders(connection)?;
        Ok(self.gmail_way(&folders).unwrap_or_else(|| capped(&folders)))
    }

    /// The folders a row's labels are read from: every one but Trash and Junk (on Gmail's
    /// servers its own few, `gmail_way`), of those indexed so far; none is indexed for it.
    /// As many as the feed reads (`Provider::summaries`), so a row listed and kept never
    /// leaves out a folder past `label_folders`' limit, and takes the thread out of it.
    fn row_folders(&self, connection: &mut Connection) -> Result<Vec<Folder>> {
        let folders = self.folders(connection)?;
        Ok(self.gmail_way(&folders).unwrap_or_else(|| {
            folders
                .into_iter()
                .filter(|f| !matches!(f.role, Role::Trash | Role::Junk))
                .collect()
        }))
    }

    /// Gmail's own folders, where it has All Mail: the inbox, Sent, Drafts and All Mail.
    /// `None` elsewhere.
    fn gmail_way(&self, folders: &[Folder]) -> Option<Vec<Folder>> {
        if !self.servers.is_gmail() || !folders.iter().any(|f| f.role == Role::All) {
            return None;
        }
        Some(
            folders
                .iter()
                .filter(|f| matches!(f.role, Role::Inbox | Role::Sent | Role::Drafts | Role::All))
                .cloned()
                .collect(),
        )
    }

    /// The folder of the mailbox the user has open (`Provider::watch_open`), when it lists
    /// from one: not the inbox, which IDLE watches, nor a search or a mailbox of many.
    fn open_folder(&self, connection: &mut Connection) -> Result<Option<String>> {
        let Some((view, label)) = self.open.lock().unwrap().clone() else {
            return Ok(None);
        };
        if view.base() == View::Search {
            return Ok(None);
        }
        let mut folders = self.view_folders(connection, view, label.as_deref())?;
        Ok(match (folders.pop(), folders.is_empty()) {
            (Some(folder), true) if folder.role != Role::Inbox => Some(folder.name),
            _ => None,
        })
    }

    /// The folders a mailbox lists from.
    fn view_folders(
        &self,
        connection: &mut Connection,
        view: View,
        label_id: Option<&str>,
    ) -> Result<Vec<Folder>> {
        let folders = self.folders(connection)?;
        let of = |role: Role| folders.iter().filter(|f| f.role == role).cloned().collect();
        let all_mail = self.gmail_way(&folders).is_some();
        // Every account's mailbox is listed here as this account's own.
        Ok(match view.base() {
            // (A base is never every account's.)
            View::Inbox | View::Every(_) | View::Primary => of(Role::Inbox),
            View::Sent => of(Role::Sent),
            View::Drafts => of(Role::Drafts),
            View::Trash => of(Role::Trash),
            View::Spam => of(Role::Junk),
            // Gmail's servers: Done, All Mail, Starred and search read All Mail, which has
            // every message once.
            View::Done | View::Starred | View::AllMail | View::Search if all_mail => of(Role::All),
            View::Done => of(Role::Archive),
            // A tag: the folders Starred looks in, where its messages are wherever they are.
            View::Label(_) if tag_view(view, label_id).is_some() => tag_folders(&folders),
            View::Label(_) => folders
                .iter()
                .filter(|f| Some(f.label().as_str()) == label_id)
                .cloned()
                .collect(),
            // A search looks in every folder of the account's own, however many: one left
            // out would hide what it holds. Only those with a match are indexed
            // (`search_folder`).
            View::Search => folders.iter().filter(|f| all_mail_of(f)).cloned().collect(),
            // Every folder: the background fill keeps All Mail, so nothing is left out of
            // the mail kept on the device, however many folders there are.
            View::AllMail => folders.iter().filter(|f| all_mail_of(f)).cloned().collect(),
            View::Starred => capped(
                &folders
                    .iter()
                    .filter(|f| all_mail_of(f))
                    .cloned()
                    .collect::<Vec<_>>(),
            ),
            // Gmail's own, and the ones kept on this Mac: nothing here.
            View::Updates
            | View::Promotions
            | View::Social
            | View::Important
            | View::Snoozed
            | View::Reminders
            | View::Scheduled => Vec::new(),
        })
    }

    /// Threads from the index that `takes` takes, as list rows, newest first (`row_key`);
    /// with `messages`, each message a row of its own (`message_summaries`). Those after
    /// `after` (from the top without one), down to the `needed`th and the rest of its time,
    /// or all there are.
    ///
    /// Only what the list shows is made: the threads with a copy `takes` may take are
    /// found first, and only their copies gathered (a mailbox of a few rows in a large
    /// account would otherwise summarize the whole account); then each row is placed by
    /// the time it shows (`shown_at`) before it is made, and rows are made a time at a
    /// time until there are enough. Fails with `Held` once the listing was given up on.
    fn rows(
        &self,
        folders: &[Folder],
        recipient: bool,
        messages: bool,
        takes: &impl Takes,
        after: Option<(i64, &str)>,
        needed: usize,
    ) -> Result<Vec<Summary>> {
        let tags = self.keeps_tags();
        let state = self.state.lock().unwrap();
        let indexed: Vec<(&Folder, &Indexed)> = folders
            .iter()
            .filter_map(|folder| Some((folder, state.folders.get(&folder.name)?)))
            .collect();
        let mut wanted: HashSet<&str> = HashSet::new();
        for (folder, known) in &indexed {
            crate::quota::go_on()?;
            let every = takes.may_take_all(folder);
            wanted.extend(
                known
                    .messages
                    .values()
                    .filter(|entry| every || takes.may_take(entry))
                    .map(|entry| entry.thread.as_str()),
            );
        }
        // Every copy of those threads' messages, by thread.
        let mut threads: HashMap<&str, Vec<(&Folder, &Entry)>> = HashMap::new();
        for (folder, known) in &indexed {
            for entry in known.messages.values() {
                if wanted.contains(entry.thread.as_str()) {
                    threads
                        .entry(&entry.thread)
                        .or_default()
                        .push((folder, entry));
                }
            }
        }
        let mut unmade: Vec<Unmade> = Vec::new();
        for (thread, copies) in threads {
            if !messages {
                unmade.push(Unmade::new(thread, None, copies));
                continue;
            }
            for (message, copies) in by_message(&copies) {
                if copies
                    .iter()
                    .any(|(f, e)| takes.may_take_all(f) || takes.may_take(e))
                {
                    unmade.push(Unmade::new(thread, Some(message), copies));
                }
            }
        }
        unmade.sort_by_key(|row| std::cmp::Reverse(row.at));
        let mut rows = Vec::new();
        for same_time in unmade.chunk_by(|a, b| a.at == b.at) {
            if rows.len() >= needed {
                break;
            }
            crate::quota::go_on()?;
            if after.is_some_and(|(at, _)| same_time[0].at > at) {
                continue;
            }
            let mut made: Vec<Summary> = same_time
                .iter()
                .map(|row| tagged(row.summary(recipient), tags))
                .filter(|row| takes.takes(row) && after.is_none_or(|after| row_key(row) < after))
                .collect();
            made.sort_by(|a, b| row_key(b).cmp(&row_key(a)));
            rows.extend(made);
        }
        Ok(rows)
    }

    /// Whether `folder` has had mail since it was indexed: its UIDNEXT (STATUS, one line,
    /// no SELECT) is past the index's. Unknown (a failed STATUS) is no.
    /// `listed` is what LIST-STATUS said of every folder, where it did (`list_statuses`).
    fn mail_came(
        &self,
        connection: &mut Connection,
        folder: &Folder,
        listed: Option<&HashMap<String, ::imap::types::Mailbox>>,
    ) -> bool {
        let next = match listed.and_then(|listed| listed.get(&folder.name)) {
            Some(status) => status.uid_next,
            None => {
                if connection.selected.as_deref() == Some(folder.name.as_str()) {
                    // STATUS is not for the selected folder (RFC 3501).
                    connection.selected = None;
                    let _ = connection.session.close();
                }
                let Ok(status) = connection.session.status(&folder.name, "(UIDNEXT)") else {
                    return false;
                };
                status.uid_next
            }
        };
        let known = self
            .state
            .lock()
            .unwrap()
            .folders
            .get(&folder.name)
            .map_or(0, |k| k.uid_next);
        next.is_some_and(|next| next > known)
    }

    /// Whether an unread message arriving in `folder` is mail filed away
    /// (`Changes::new_unread_elsewhere`): the folder is one of the user's own, not Blocked.
    fn files_mail(&self, folder: &Folder) -> bool {
        folder.role == Role::Label
            && !crate::blocking::is_label(&self.hierarchy.lock().unwrap().path(&folder.name))
    }

    /// Finds the replies to an old thread that Sent and Drafts (`folders`) are not indexed
    /// back to, and indexes them: a folder is searched below its oldest UID indexed when the
    /// thread's oldest message we have (`copies`) is older than it is indexed back to
    /// (`Indexed::behind`), once while its index stays as it is (`RepliesSearched`). The
    /// server is asked for the messages naming the thread's root (References, In-Reply-To,
    /// Message-ID), at most `OLDER_REPLIES` a folder; those that are in the thread stay, and
    /// the thread goes in the feed, for its row to count them. Whether any was found.
    ///
    /// Only an extra: a search the server refuses is passed over (and not made again while
    /// the index stays), and the thread opens with what the index has. One cut short by the
    /// connection (a timeout) leaves it mid-reply: it is opened again, and the search is
    /// made at the next open. Only when it cannot be opened again is that the error.
    fn older_replies(
        &self,
        connection: &mut Connection,
        folders: &[Folder],
        thread: &str,
        copies: &[(Folder, u32, Entry)],
    ) -> Result<bool> {
        let Some(first) = copies.iter().map(|(_, _, e)| e.timestamp_ms).min() else {
            return Ok(false);
        };
        let behind: Vec<&Folder> = {
            let state = self.state.lock().unwrap();
            folders
                .iter()
                .filter(|folder| {
                    state
                        .folders
                        .get(&folder.name)
                        .is_some_and(|known| known.behind(first))
                })
                .collect()
        };
        if behind.is_empty() {
            return Ok(false);
        }
        let mut found = false;
        let mut root = None;
        for folder in behind {
            let Err(error) = self
                .replies_in(connection, folder, thread, copies, &mut root)
                .map(|any| found |= any)
            else {
                continue;
            };
            // Never the error itself: it may repeat the search, a Message-ID.
            eprintln!(
                "nimbra: a search of {} for an old conversation's replies failed, \
                 so it was passed over",
                folder_kind(folder)
            );
            if broken(&error) {
                self.replies_searched
                    .lock()
                    .unwrap()
                    .forget_in(thread, &folder.name);
                match self.open() {
                    Ok(fresh) => *connection = fresh,
                    Err(_) => return Err(error),
                }
            }
            break;
        }
        Ok(found)
    }

    /// `older_replies` in one folder. `root` is the thread's root, quoted, once read.
    fn replies_in(
        &self,
        connection: &mut Connection,
        folder: &Folder,
        thread: &str,
        copies: &[(Folder, u32, Entry)],
        root: &mut Option<Option<String>>,
    ) -> Result<bool> {
        let lock = self.folder_lock(&folder.name);
        let _indexing = lock.lock().unwrap();
        let (known, generation) = {
            let state = self.state.lock().unwrap();
            (
                state.folders.get(&folder.name).cloned(),
                state.gmail_inbox_generation,
            )
        };
        let Some(known) = known else {
            return Ok(false);
        };
        if known.whole() {
            return Ok(false);
        }
        let first = self.replies_searched.lock().unwrap().first(
            thread,
            &folder.name,
            known.uid_validity,
            known.oldest,
        );
        if !first {
            return Ok(false);
        }
        if root.is_none() {
            let read = self.thread_root(connection, thread, copies)?;
            *root = Some(read.map(|r| quote(&r)).transpose()?);
        }
        let Some(Some(root)) = root.as_ref() else {
            return Ok(false);
        };
        Self::select(connection, &folder.name)?;
        if connection.validity != known.uid_validity {
            return Ok(false);
        }
        let mut uids: Vec<u32> = connection
            .session
            .uid_search(format!(
                "UID 1:{} OR HEADER References {root} \
                 OR HEADER In-Reply-To {root} HEADER Message-ID {root}",
                known.oldest - 1
            ))?
            .into_iter()
            .filter(|uid| *uid < known.oldest && !known.messages.contains_key(uid))
            .collect();
        uids.sort_unstable();
        let uids = uids.split_off(uids.len().saturating_sub(OLDER_REPLIES));
        let rows: Vec<(u32, Entry)> = self
            .fetch_rows(connection, folder, &uids)?
            .into_iter()
            .filter(|(_, entry)| entry.thread == thread)
            .collect();
        if rows.is_empty() {
            return Ok(false);
        }
        let mut state = self.state.lock().unwrap();
        let Some(known) = state.folder_for_read(&folder.name, connection.validity, generation)
        else {
            // This extra search can wait until the conversation is opened again.
            drop(state);
            self.replies_searched
                .lock()
                .unwrap()
                .forget_in(thread, &folder.name);
            return Ok(false);
        };
        known.messages.extend(rows);
        // Other threads' replies found before go when there are too many to look at in one
        // command: those threads find them again when opened.
        let dropped = known.cap_below(UIDS_AT_ONCE, thread);
        self.replies_searched.lock().unwrap().forget(&dropped);
        for other in &dropped {
            state.note(other, Arrival::No);
        }
        state.note(thread, Arrival::No);
        Ok(true)
    }

    /// The Message-ID a thread is named after (`thread_id_for`): a copy's own, when it is
    /// the first message, else read from the References and In-Reply-To of its oldest copy.
    /// None when it cannot be had, or is not a Message-ID (it is searched for).
    fn thread_root(
        &self,
        connection: &mut Connection,
        thread: &str,
        copies: &[(Folder, u32, Entry)],
    ) -> Result<Option<String>> {
        let group = copies.first().and_then(|(folder, _, _)| folder.group());
        if let Some((_, _, entry)) = copies
            .iter()
            .find(|(_, _, entry)| thread_in(group, &entry.message_id) == thread)
        {
            let root = entry.message_id.trim();
            return Ok(crate::mail::is_message_id(root).then(|| root.to_string()));
        }
        let Some((folder, uid, _)) = copies.iter().min_by_key(|(_, _, entry)| entry.timestamp_ms)
        else {
            return Ok(None);
        };
        Self::select(connection, &folder.name)?;
        let fetched = connection.session.uid_fetch(
            uid.to_string(),
            "(UID BODY.PEEK[HEADER.FIELDS (MESSAGE-ID REFERENCES IN-REPLY-TO)])",
        )?;
        let Some(headers) = fetched
            .iter()
            .find(|fetch| fetch.uid == Some(*uid))
            .and_then(|fetch| crate::mime::headers(fetch.header()?))
        else {
            return Ok(None);
        };
        let root = headers
            .references
            .first()
            .map(String::as_str)
            .or(headers.in_reply_to.as_deref())
            .unwrap_or(&headers.message_id)
            .trim()
            .to_string();
        Ok(
            (thread_in(group, &root) == thread && crate::mail::is_message_id(&root))
                .then_some(root),
        )
    }

    /// The thread a message in the index is in.
    fn thread_of(&self, folder: &str, uid: u32) -> Option<String> {
        let state = self.state.lock().unwrap();
        state
            .folders
            .get(folder)?
            .messages
            .get(&uid)
            .map(|entry| entry.thread.clone())
    }

    /// All the copies of a thread's messages: folder, UID and entry.
    fn copies(
        &self,
        connection: &mut Connection,
        thread: &str,
    ) -> Result<Vec<(Folder, u32, Entry)>> {
        let folders = self.folders(connection)?;
        Ok(self.copies_in(&folders, thread))
    }

    /// `copies_in` for many threads, from one look at the index: each thread's copies in
    /// the same order `copies_in` gives them.
    fn copies_of<'a>(
        &self,
        folders: &[Folder],
        threads: impl IntoIterator<Item = &'a str>,
    ) -> HashMap<String, Vec<(Folder, u32, Entry)>> {
        let wanted: HashSet<&str> = threads.into_iter().collect();
        let state = self.state.lock().unwrap();
        let mut copies: HashMap<String, Vec<(Folder, u32, Entry)>> = HashMap::new();
        for folder in folders {
            if let Some(known) = state.folders.get(&folder.name) {
                for (uid, entry) in &known.messages {
                    if wanted.contains(entry.thread.as_str()) {
                        copies.entry(entry.thread.clone()).or_default().push((
                            folder.clone(),
                            *uid,
                            entry.clone(),
                        ));
                    }
                }
            }
        }
        copies
    }

    /// `copies`, in these folders.
    fn copies_in(&self, folders: &[Folder], thread: &str) -> Vec<(Folder, u32, Entry)> {
        let state = self.state.lock().unwrap();
        let mut copies = Vec::new();
        for folder in folders {
            if let Some(known) = state.folders.get(&folder.name) {
                for (uid, entry) in &known.messages {
                    if entry.thread == thread {
                        copies.push((folder.clone(), *uid, entry.clone()));
                    }
                }
            }
        }
        copies
    }

    /// The folders as last listed, without waiting for a connection; listed now (on the
    /// account's connection) when they are not known yet.
    fn known_folders(&self) -> Result<Vec<Folder>> {
        if let Some(folders) = self.folders.lock().unwrap().clone() {
            return Ok(folders);
        }
        self.with(true, |connection| self.folders(connection))
    }

    /// Saves the index, unless the store is not open yet. The index is only held while it is
    /// turned into JSON: pages and checks go on while it is encrypted and written.
    fn save(&self) {
        let known = self.watch.known();
        let (store, json, taken, at) = {
            let mut state = self.state.lock().unwrap();
            // Read with the index, so the place noted is the one this store is given
            // (`keep_rows_in` sets the store and moves the place together).
            let Some(store) = self.store.lock().unwrap().clone() else {
                return;
            };
            state.known = known;
            // Numbered while held, so of two saves the copy made later is the one kept.
            let taken = store.snapshot();
            (store, Json::of(&*state), taken, state.place())
        };
        match json.and_then(|json| store.save_newest_json(INDEX, json, taken)) {
            Ok(()) => *self.saved.lock().unwrap() = Some((at, Instant::now())),
            Err(_) => eprintln!("nimbra: could not save the mail index"),
        }
    }

    /// `save`, when the index moved in its feed or a folder in it changed (`State::place`)
    /// since it was last saved, what the server can do is new to it, or the last save is
    /// `SAVE_EVERY` old: a check that found nothing new does not write the whole index again
    /// each time.
    fn save_due(&self) {
        let place = self.state.lock().unwrap().place();
        let due = self
            .saved
            .lock()
            .unwrap()
            .is_none_or(|(saved, at)| saved != place || at.elapsed() >= SAVE_EVERY);
        self.save_changed(due);
    }

    /// `save`, when the index changed or what the server can do is new to it (`Known`):
    /// a page that found nothing new does not write the whole index again.
    fn save_changed(&self, changed: bool) {
        let known = self.watch.known();
        if changed || self.state.lock().unwrap().known != known {
            self.save();
        }
    }

    fn the_folders_for(
        &self,
        connection: &mut Connection,
        view: View,
        label_id: Option<&str>,
    ) -> Result<Vec<Folder>> {
        let mut wanted = self.view_folders(connection, view, label_id)?;
        // A thread's other messages (your replies in Sent, its labels) come from these.
        for folder in self.row_folders(connection)? {
            if !wanted.iter().any(|f| f.name == folder.name) {
                wanted.push(folder);
            }
        }
        Ok(wanted)
    }

    /// The rows of a mailbox after `after` (`row_key`; from the top without one), enough of
    /// them for `needed`: older messages are indexed until there are, or the folders have no
    /// more. None older than the folders shown are all indexed back to (`horizon`): a folder
    /// indexed further back (an archive) would otherwise page past what another (Sent) has,
    /// and list its rows without your replies, or before rows of the other's not found yet.
    /// `indexed` is set when the index changed (a folder indexed, or further back), for
    /// the page to keep it, even when it then fails.
    #[allow(clippy::too_many_arguments)]
    fn listed(
        &self,
        connection: &mut Connection,
        view: View,
        label_id: Option<&str>,
        after: Option<(i64, &str)>,
        needed: usize,
        messages: bool,
        indexed: &mut bool,
    ) -> Result<Vec<Summary>> {
        if view == View::Search {
            // A search indexes what it finds that the index has not (`search_folder`).
            *indexed = true;
            let rows = self.search(connection, label_id.unwrap_or_default(), messages)?;
            return Ok(rows
                .into_iter()
                .filter(|row| after.is_none_or(|after| row_key(row) < after))
                .collect());
        }
        let shown = self.view_folders(connection, view, label_id)?;
        if shown.is_empty() {
            return Ok(Vec::new());
        }
        let all = self.the_folders_for(connection, view, label_id)?;
        if tag_view(view, label_id).is_some() {
            // From the index alone: a first page searched every folder for the tag
            // (`tag_folder`), and the feed keeps what it found up to date. The limit: a
            // folder's matches older than its newest `SEARCH_MATCHES` are listed only when
            // indexed otherwise (that folder opened and scrolled, the background fill), as
            // a search's are; the count (`tag_counts`) is of the same rows.
            let takes = Shown::new(view, label_id, &shown);
            return self.rows(&all, false, messages, &takes, after, needed);
        }
        // The folders shown before the first page. Sent and Drafts (a thread's replies) come
        // with the first look for changes right after (`sync_watched`), or when a thread is
        // opened (`thread`), and the other folders' labels with the feed as they are indexed:
        // none holds up the page (each is a few round trips, a large account has dozens).
        *indexed |= self.ensure_indexed(connection, &shown)?;
        let recipient = matches!(view, View::Sent | View::Drafts);
        let takes = Shown::new(view, label_id, &shown);
        let edges_now = || -> Vec<(bool, Option<i64>)> {
            let state = self.state.lock().unwrap();
            shown
                .iter()
                .map(|folder| {
                    state
                        .folders
                        .get(&folder.name)
                        .map_or((false, None), |known| (known.whole(), known.edge_ms()))
                })
                .collect()
        };
        loop {
            let edges = edges_now();
            let rows = self.rows(&all, recipient, messages, &takes, after, needed)?;
            // The time of the row the page needs last, were every folder indexed that far.
            let target = rows
                .get(needed.saturating_sub(1))
                .map(|row| row.timestamp_ms);
            let rows = settled(rows, &edges);
            if rows.len() >= needed || horizon(&edges).is_none() {
                return Ok(rows);
            }
            // The folders the list waits for, each once in a pass, then the rows again: each
            // indexes further back, or is found to have no more (whole), so the horizon moves
            // on. Nothing moved: every one is whole, and the rows are all there are.
            let extend = to_extend(&edges, target);
            // None is whole: each is indexed further back, or found to have no more.
            *indexed |= !extend.is_empty();
            let mut more = false;
            for at in extend {
                crate::quota::go_on()?;
                more |= self.extend_folder(connection, &shown[at])?;
            }
            if !progressed(more, &edges, &edges_now()) {
                return Ok(rows);
            }
        }
    }

    /// `listed`, from where a page starts: the rows after it, `needed` of them when the
    /// folders shown have that many. A cursor (`PageFrom::After`) names the last row of the
    /// page before, so a page never repeats or skips one when the index grows meanwhile:
    /// it grows by UID, and mail moved or imported has new UIDs and old dates, so what it
    /// finds sorts anywhere in the list, not only past its end.
    #[allow(clippy::too_many_arguments)]
    fn listed_from(
        &self,
        connection: &mut Connection,
        view: View,
        label_id: Option<&str>,
        from: &PageFrom,
        needed: usize,
        messages: bool,
        indexed: &mut bool,
    ) -> Result<Vec<Summary>> {
        match from {
            PageFrom::Offset(offset) => Ok(self
                .listed(
                    connection,
                    view,
                    label_id,
                    None,
                    offset + needed,
                    messages,
                    indexed,
                )?
                .into_iter()
                .skip(*offset)
                .collect()),
            PageFrom::After((at, id)) => self.listed(
                connection,
                view,
                label_id,
                Some((*at, id.as_str())),
                needed,
                messages,
                indexed,
            ),
        }
    }

    /// A page of a mailbox (`threads_page`); with `messages`, each message a row
    /// (`messages_page`).
    fn page(
        &self,
        view: View,
        label_id: Option<&str>,
        limit: usize,
        page: Option<&str>,
        messages: bool,
    ) -> Result<(Vec<Summary>, Option<String>)> {
        let from = match page {
            Some(page) => PageFrom::parse(page)?,
            None => PageFrom::Offset(0),
        };
        let mut indexed = false;
        let rows = self.with(true, |connection| {
            if from == PageFrom::Offset(0)
                && let Some(key) = tag_view(view, label_id)
            {
                // A tag's first page: each folder searched for it (`tag_folder`).
                let folders = self.view_folders(connection, view, label_id)?;
                let keyword = self.keyword_spelling(&key);
                let found = self.each_folder(connection, &folders, |connection, folder| {
                    self.tag_folder(connection, folder, &key, &keyword)
                })?;
                indexed |= found.into_iter().any(|changed| changed);
            } else if from == PageFrom::Offset(0) && view != View::Search {
                // A first page is a fresh look: what is shown is synced now.
                for folder in self.view_folders(connection, view, label_id)? {
                    crate::quota::go_on()?;
                    indexed |= self.sync_folder_changed(connection, &folder, false)?;
                }
            }
            self.listed_from(
                connection,
                view,
                label_id,
                &from,
                limit + 1,
                messages,
                &mut indexed,
            )
        });
        // Kept when the page changed it, even one given up on part way.
        self.save_changed(indexed);
        let rows = rows?;
        let page: Vec<Summary> = rows.iter().take(limit).cloned().collect();
        let next = (rows.len() > limit)
            .then(|| page.last().map(PageFrom::after))
            .flatten();
        Ok((page, next))
    }

    /// The messages of these copies (a thread's, or one message's), oldest first: one for
    /// each Message-ID, read from a copy outside Trash when there is one. Blocking
    /// (network, for what is not kept in memory).
    fn read_copies(&self, copies: Vec<(Folder, u32, Entry)>) -> Result<Vec<Message>> {
        self.read_copies_from(copies, &mut HashMap::new())
    }

    /// `read_copies`, taking each message's raw content from `fetched` (by its key), where
    /// it is there, rather than from `raw`.
    fn read_copies_from(
        &self,
        copies: Vec<(Folder, u32, Entry)>,
        fetched: &mut HashMap<String, Arc<Vec<u8>>>,
    ) -> Result<Vec<Message>> {
        // The account's own copies: any copy of them is in Sent or Drafts (Gmail's
        // `[Gmail]/Sent Mail` too, as a message is in every mailbox it is labelled with).
        let own: HashSet<String> = copies
            .iter()
            .filter(|(folder, ..)| matches!(folder.role, Role::Sent | Role::Drafts))
            .map(|(_, _, entry)| entry.message_id.clone())
            .collect();
        // Whether each message that arrived (a copy outside Sent and Drafts, as mail to
        // oneself has) was read: any of those copies seen, as `summary` has it.
        let mut read: HashMap<String, bool> = HashMap::new();
        for (folder, _, entry) in &copies {
            if !matches!(folder.role, Role::Sent | Role::Drafts) {
                *read.entry(entry.message_id.clone()).or_default() |= entry.seen;
            }
        }
        // Where each message is set aside: Trash when every copy of it is there, Spam when
        // each is in Trash or Junk with Junk among them (`mail::Message::bin`).
        let mut bins: HashMap<String, Vec<Role>> = HashMap::new();
        for (folder, _, entry) in &copies {
            bins.entry(entry.message_id.clone())
                .or_default()
                .push(folder.role);
        }
        let bin_of = |message_id: &str| {
            let roles = bins.get(message_id)?;
            if roles.iter().any(|r| !matches!(r, Role::Trash | Role::Junk)) {
                None
            } else if roles.contains(&Role::Junk) {
                Some(crate::mail::Bin::Spam)
            } else {
                Some(crate::mail::Bin::Trash)
            }
        };
        let mut messages = Vec::new();
        for (folder, uid, entry) in one_copy_each(copies).into_values() {
            let validity = self
                .state
                .lock()
                .unwrap()
                .folders
                .get(&folder.name)
                .map_or(0, |k| k.uid_validity);
            let key = message_key(&folder.name, validity, uid);
            let raw = match fetched.remove(&key) {
                Some(raw) => raw,
                None => self.raw(&key)?,
            };
            if let Some(mut message) =
                crate::mime::message(&raw, &key, &self.receiver(), &self.keys())
            {
                if message.timestamp_ms == 0 {
                    message.timestamp_ms = entry.timestamp_ms;
                }
                message.own_copy = own.contains(&entry.message_id);
                message.unread = read.get(&entry.message_id) == Some(&false);
                message.bin = bin_of(&entry.message_id);
                messages.push(message);
            }
        }
        messages.sort_by_key(|m| m.timestamp_ms);
        Ok(messages)
    }

    /// Search with IMAP SEARCH (`imap_criteria`) in the folders its `in:` words name, or
    /// every folder but Trash, Spam and Drafts (`search_places`). Gmail's servers (an app
    /// password) are asked in Gmail's own words, all of its search with them.
    /// With `messages`, the messages found, each a row (`message_summaries`).
    fn search(
        &self,
        connection: &mut Connection,
        query: &str,
        messages: bool,
    ) -> Result<Vec<Summary>> {
        let query = Query::parse(query)?;
        // Listed first, for a folder's name to win over a tag's (`tag_named`).
        self.folders(connection)?;
        let Some(criteria) = self.criteria(&query)? else {
            return Ok(Vec::new());
        };
        let folders = self.search_places(connection, &query)?;
        // A row's labels (`row_folders`), and Trash and Spam too when the search looks
        // there. None is indexed for this: a large account's folders would take minutes the
        // first time.
        let mut all = self.row_folders(connection)?;
        for folder in &folders {
            if !all.iter().any(|f| f.name == folder.name) {
                all.push(folder.clone());
            }
        }
        let (found, matches) = self.search_folders(connection, &folders, &criteria)?;
        self.remember_total(query.to_string(), matches);
        let takes = Found {
            messages: &found,
            threads: found.iter().map(|(thread, _)| thread.as_str()).collect(),
        };
        self.rows(&all, false, messages, &takes, None, usize::MAX)
    }

    /// The SEARCH criteria for a search: Gmail's own servers take its search words
    /// (`Query::gmail`), others what IMAP has of them (`imap_criteria`). `None` when
    /// nothing IMAP can search for was typed.
    fn criteria(&self, query: &Query) -> Result<Option<String>> {
        if query.is_empty() {
            return Ok(None);
        }
        if self.servers.is_gmail() {
            let today = crate::query::today();
            Ok(Some(gmail_search(
                &query.gmail(today, crate::query::midnight),
            )?))
        } else {
            imap_criteria(query, crate::query::today(), &|name| self.tag_named(name))
        }
    }

    /// The folders a search looks in: those its `in:` words name (a word of several joined
    /// by OR: any of them; several words: those all name), less those `-in:` leaves out.
    /// Without any, every folder but Trash, Spam and Drafts, as Gmail searches (Gmail's
    /// servers: All Mail). A name is a folder's path ("Work/Clients"), any case.
    fn search_places(&self, connection: &mut Connection, query: &Query) -> Result<Vec<Folder>> {
        let folders = self.folders(connection)?;
        let gmail = self.gmail_way(&folders).is_some();
        let hierarchy = self.hierarchy.lock().unwrap().clone();
        // A tag's name: a keyword the criteria have (`imap_criteria`), in any folder.
        let tag =
            |place: &Place| matches!(place, Place::Named(name) if self.tag_named(name).is_some());
        let anywhere = self.view_folders(connection, View::Search, None)?;
        let of = |place: &Place| -> Vec<Folder> {
            if tag(place) {
                return anywhere.clone();
            }
            let role = match place {
                Place::Inbox => Role::Inbox,
                Place::Sent => Role::Sent,
                Place::Drafts => Role::Drafts,
                Place::Trash => Role::Trash,
                Place::Spam => Role::Junk,
                // Gmail's: All Mail, less the inbox (in its words).
                Place::Done if gmail => Role::All,
                Place::Done => Role::Archive,
                Place::Anywhere => {
                    return folders
                        .iter()
                        .filter(|f| {
                            f.role != Role::Shared
                                && (!gmail
                                    || matches!(f.role, Role::All | Role::Trash | Role::Junk))
                        })
                        .cloned()
                        .collect();
                }
                Place::Named(name) => {
                    return folders
                        .iter()
                        .filter(|f| {
                            f.role == Role::Label
                                && hierarchy.path(&f.name).eq_ignore_ascii_case(name)
                        })
                        .cloned()
                        .collect();
                }
            };
            folders.iter().filter(|f| f.role == role).cloned().collect()
        };
        let mut chosen: Option<Vec<Folder>> = None;
        let mut left_out = Vec::new();
        for group in &query.groups {
            match group.0.as_slice() {
                [
                    Term {
                        not: true,
                        what: What::In(place),
                    },
                ] if !tag(place) => left_out.extend(of(place)),
                terms
                    if terms
                        .iter()
                        .all(|t| !t.not && matches!(t.what, What::In(_))) =>
                {
                    let these: Vec<Folder> = terms
                        .iter()
                        .filter_map(|t| match &t.what {
                            What::In(place) => Some(of(place)),
                            _ => None,
                        })
                        .flatten()
                        .collect();
                    chosen = Some(match chosen {
                        None => these,
                        Some(before) => before
                            .into_iter()
                            .filter(|f| these.iter().any(|t| t.name == f.name))
                            .collect(),
                    });
                }
                _ => {}
            }
        }
        let mut found = match chosen {
            Some(chosen) => chosen,
            None => self.view_folders(connection, View::Search, None)?,
        };
        found.retain(|f| !left_out.iter().any(|out: &Folder| out.name == f.name));
        found.dedup_by(|a, b| a.name == b.name);
        Ok(found)
    }

    /// How many messages match `criteria` in the folders a search looks in, as `search`
    /// would find them: a SELECT and a UID SEARCH a folder, on the connections the search uses,
    /// and the number of UIDs found. Nothing is fetched or indexed. Not ESEARCH's
    /// `RETURN (COUNT)`: the IMAP library cannot read an ESEARCH answer and gives up
    /// before the command's end, which leaves the connection out of step.
    fn count(&self, connection: &mut Connection, query: &Query, criteria: &str) -> Result<usize> {
        let folders = self.search_places(connection, query)?;
        let counts = self.each_folder(connection, &folders, |connection, folder| {
            Ok(Self::search_uids(connection, folder, criteria)?.len())
        })?;
        let matches = counts.into_iter().sum();
        self.remember_total(query.to_string(), matches);
        Ok(matches)
    }

    /// Keeps a search's total for `search_count` (`SearchTotals`).
    fn remember_total(&self, criteria: String, matches: usize) {
        let mut totals = self.search_totals.lock().unwrap();
        totals.keep(criteria, matches, Instant::now());
    }

    /// The total a recent search found for these criteria, while it is fresh.
    fn kept_total(&self, criteria: &str) -> Option<usize> {
        let totals = self.search_totals.lock().unwrap();
        totals.total(criteria, Instant::now())
    }

    /// The UIDs of a folder's messages that match `criteria`: a SELECT and a UID SEARCH.
    /// An empty folder is not searched.
    fn search_uids(
        connection: &mut Connection,
        folder: &Folder,
        criteria: &str,
    ) -> Result<HashSet<u32>> {
        let mailbox = Self::select(connection, &folder.name)?;
        if mailbox.exists == 0 {
            return Ok(HashSet::new());
        }
        Self::uid_search(connection, criteria)
    }

    /// The UIDs a UID SEARCH finds, with `CHARSET UTF-8`, or without it where the server
    /// refused it (and then always without it on this connection).
    fn uid_search(connection: &mut Connection, criteria: &str) -> Result<HashSet<u32>> {
        if connection.no_charset {
            return Ok(connection.session.uid_search(criteria)?);
        }
        match connection
            .session
            .uid_search(format!("CHARSET UTF-8 {criteria}"))
        {
            Ok(found) => Ok(found),
            Err(_) => {
                let found = connection.session.uid_search(criteria)?;
                connection.no_charset = true;
                Ok(found)
            }
        }
    }

    /// The threads that match `criteria` in these folders (`each_folder`), and how many
    /// messages matched in all (every match, not only those taken).
    fn search_folders(
        &self,
        connection: &mut Connection,
        folders: &[Folder],
        criteria: &str,
    ) -> Result<(HashSet<(String, String)>, usize)> {
        let found = self.each_folder(connection, folders, |connection, folder| {
            self.search_folder(connection, folder, criteria)
        })?;
        let matches = found.iter().map(|(_, matches)| matches).sum();
        let messages = found
            .into_iter()
            .flat_map(|(messages, _)| messages)
            .collect();
        Ok((messages, matches))
    }

    /// `job` for each of these folders, side by side on up to `SEARCH_CONNECTIONS`
    /// connections: each takes the next folder not yet done. A folder a spare connection
    /// could not do is done again on `connection`, so what is found, and any error, is as
    /// if one connection had done them all. The answers come in no particular order. Once
    /// what it is for was given up on, no connection takes another folder, and it fails
    /// with `Held`.
    fn each_folder<T: Send>(
        &self,
        connection: &mut Connection,
        folders: &[Folder],
        job: impl Fn(&mut Connection, &Folder) -> Result<T> + Sync,
    ) -> Result<Vec<T>> {
        let helpers = match self.delegate {
            // A shared mailbox has its one connection alone (`shared_mailbox`).
            Some(_) => 0,
            None => folders.len().min(SEARCH_CONNECTIONS).saturating_sub(1),
        };
        let mut results = Vec::new();
        if helpers == 0 {
            for folder in folders {
                crate::quota::go_on()?;
                results.push(job(connection, folder)?);
            }
            return Ok(results);
        }
        let mut spares: Vec<Option<Connection>> = {
            let mut kept = self.spares.lock().unwrap();
            kept.retain(|(_, used)| used.elapsed() < SPARE_IDLE);
            let mut spares: Vec<Option<Connection>> = Vec::new();
            while spares.len() < helpers {
                spares.push(kept.pop().map(|(spare, _)| spare));
            }
            spares
        };
        let next = AtomicUsize::new(0);
        // The calling thread's, for the helpers to be given up on with it.
        let context = crate::quota::context();
        // Each connection's work: the folders it took, until none are left or it was given
        // up on. On an error the folder it was on is handed back (with the error, for
        // `connection`'s own).
        let work = |connection: &mut Connection, found: &mut Vec<T>| {
            loop {
                if crate::quota::go_on().is_err() {
                    return Ok(());
                }
                let at = next.fetch_add(1, Ordering::Relaxed);
                let Some(folder) = folders.get(at) else {
                    return Ok(());
                };
                match job(connection, folder) {
                    Ok(done) => found.push(done),
                    Err(error) => return Err((at, error)),
                }
            }
        };
        let mut again = Vec::new();
        let mine = std::thread::scope(|scope| {
            let helping: Vec<_> = spares
                .iter_mut()
                .map(|spare| {
                    scope.spawn(|| {
                        let _context = crate::quota::enter(&context);
                        let mut found = Vec::new();
                        if spare.is_none() {
                            // A spare that cannot be opened leaves the folders to the rest.
                            *spare = self.open().ok();
                        }
                        let Some(connection) = spare.as_mut() else {
                            return (found, None);
                        };
                        let failed = work(connection, &mut found).err().map(|(at, _)| at);
                        if failed.is_some() {
                            *spare = None;
                        }
                        (found, failed)
                    })
                })
                .collect();
            let mine = work(connection, &mut results);
            for helper in helping {
                let (found, failed) = helper.join().expect("a search thread panicked");
                results.extend(found);
                again.extend(failed);
            }
            mine
        });
        let now = Instant::now();
        self.spares
            .lock()
            .unwrap()
            .extend(spares.into_iter().flatten().map(|spare| (spare, now)));
        if let Err((_, error)) = mine {
            return Err(error);
        }
        crate::quota::go_on()?;
        again.sort_unstable();
        for at in again {
            results.push(job(connection, &folders[at])?);
        }
        Ok(results)
    }

    /// The threads of a folder's messages that match `criteria`: its newest 200 matches,
    /// fetched for the index when it does not have them yet; and how many matched in all.
    /// A SELECT and a SEARCH, and a FETCH only for matches the index has not seen; an
    /// empty folder is not searched.
    fn search_folder(
        &self,
        connection: &mut Connection,
        folder: &Folder,
        criteria: &str,
    ) -> Result<(Vec<(String, String)>, usize)> {
        loop {
            crate::quota::go_on()?;
            let generation = self.state.lock().unwrap().gmail_inbox_generation;
            let found = Self::search_uids(connection, folder, criteria)?;
            let validity = connection.validity;
            let matches = found.len();
            // Indexed first when something is found there (its index is all or nothing), and
            // left as it is when nothing is.
            if matches == 0 {
                return Ok((Vec::new(), 0));
            }
            self.ensure_indexed(connection, std::slice::from_ref(folder))?;
            if connection.validity != validity {
                continue;
            }
            let renumbered = self
                .state
                .lock()
                .unwrap()
                .folders
                .get(&folder.name)
                .is_some_and(|known| known.uid_validity != validity);
            if renumbered {
                self.sync_folder(connection, folder)?;
                continue;
            }
            let mut found: Vec<u32> = found.into_iter().collect();
            found.sort_unstable();
            let found = &found[found.len().saturating_sub(SEARCH_MATCHES)..];
            let missing: Vec<u32> = {
                let state = self.state.lock().unwrap();
                let known = state.folders.get(&folder.name);
                found
                    .iter()
                    .filter(|uid| known.is_none_or(|k| !k.messages.contains_key(uid)))
                    .copied()
                    .collect()
            };
            let rows = self.fetch_rows(connection, folder, &missing)?;
            if connection.validity != validity {
                continue;
            }
            let mut state = self.state.lock().unwrap();
            let Some(known) = state.folder_for_read(&folder.name, validity, generation) else {
                continue;
            };
            for (uid, entry) in rows {
                known.messages.insert(uid, entry);
            }
            // Each message found: its thread, and the hash of its Message-ID (`message_hash`).
            let messages = found
                .iter()
                .filter_map(|uid| known.messages.get(uid))
                .map(|entry| (entry.thread.clone(), message_hash(&entry.message_id)))
                .collect();
            return Ok((messages, matches));
        }
    }

    /// Searches a folder for a tag's keyword (`key`, spelt `keyword`) for its mailbox's
    /// first page (`page`): its newest `SEARCH_MATCHES` matches are fetched for the index
    /// when it does not have them, and what the index has of the tag there is set to what
    /// the search found (a tag taken off or put on elsewhere, which a look may not have
    /// seen yet), each thread changed going in the feed. A folder with no match and no
    /// index is left as it is. Whether the index changed.
    fn tag_folder(
        &self,
        connection: &mut Connection,
        folder: &Folder,
        key: &str,
        keyword: &str,
    ) -> Result<bool> {
        if !is_tag_keyword(keyword) {
            bail!("unexpected tag id");
        }
        let criteria = format!("KEYWORD {keyword}");
        loop {
            crate::quota::go_on()?;
            let generation = self.state.lock().unwrap().gmail_inbox_generation;
            let found = Self::search_uids(connection, folder, &criteria)?;
            let validity = connection.validity;
            let indexed = self
                .state
                .lock()
                .unwrap()
                .folders
                .get(&folder.name)
                .map(|known| known.uid_validity);
            if found.is_empty() && indexed.is_none() {
                return Ok(false);
            }
            let mut changed = self.ensure_indexed(connection, std::slice::from_ref(folder))?;
            if connection.validity != validity {
                continue;
            }
            let renumbered = self
                .state
                .lock()
                .unwrap()
                .folders
                .get(&folder.name)
                .is_some_and(|known| known.uid_validity != validity);
            if renumbered {
                self.sync_folder(connection, folder)?;
                continue;
            }
            let mut newest: Vec<u32> = found.iter().copied().collect();
            newest.sort_unstable();
            let newest = &newest[newest.len().saturating_sub(SEARCH_MATCHES)..];
            let missing: Vec<u32> = {
                let state = self.state.lock().unwrap();
                let known = state.folders.get(&folder.name);
                newest
                    .iter()
                    .filter(|uid| known.is_none_or(|k| !k.messages.contains_key(uid)))
                    .copied()
                    .collect()
            };
            let rows = self.fetch_rows(connection, folder, &missing)?;
            if connection.validity != validity {
                continue;
            }
            // Held as a look at the folder holds it (`sync_folder_changed`), so one under
            // way on another connection never puts back the index as it was before this.
            let lock = self.folder_lock(&folder.name);
            let _indexing = lock.lock().unwrap();
            let mut state = self.state.lock().unwrap();
            let Some(known) = state.folder_for_read(&folder.name, validity, generation) else {
                continue;
            };
            let mut threads = Vec::new();
            for (uid, entry) in rows {
                threads.push(entry.thread.clone());
                known.messages.insert(uid, entry);
            }
            for (uid, entry) in known.messages.iter_mut() {
                let has = entry.keywords.iter().any(|k| k == key);
                if has == found.contains(uid) {
                    continue;
                }
                if has {
                    entry.keywords.retain(|k| k != key);
                } else if entry.keywords.len() < KEYWORDS_A_MESSAGE {
                    entry.keywords.push(key.to_string());
                    entry.keywords.sort_unstable();
                } else {
                    continue;
                }
                threads.push(entry.thread.clone());
            }
            changed |= !threads.is_empty();
            threads.sort_unstable();
            threads.dedup();
            for thread in threads {
                state.note(&thread, Arrival::No);
            }
            return Ok(changed);
        }
    }

    // ---------------------------------------------------------------- changes

    /// Applies label changes to every message of a thread, as Gmail does: adding a folder
    /// label copies (or moves) the message there, taking one off removes that copy, and a
    /// message left in no folder goes to Archive. UNREAD and STARRED are flags.
    /// A message row's id (`mail::message_row_id`) relabels that message's copies alone.
    fn relabel_thread(&self, thread: &str, add: &[&str], remove: &[&str]) -> Result<()> {
        self.relabel_back(thread, add, remove, None)
    }

    /// `relabel_thread`, with where each message goes back to (Restore, Not spam): a
    /// message named in `back` (by Message-ID) goes to its own folders in place of `add`,
    /// and only a message leaving a folder of `remove` moves at all.
    fn relabel_back(
        &self,
        thread: &str,
        add: &[&str],
        remove: &[&str],
        back: Option<&BTreeMap<String, Vec<String>>>,
    ) -> Result<()> {
        let (thread, message) = match row_parts(thread) {
            Ok(parts) => parts,
            // Refused as it is (`plan_relabel`).
            Err(_) => (thread, None),
        };
        let item = Relabel {
            thread: thread.to_string(),
            message: message.map(str::to_string),
            add: add.iter().map(|l| l.to_string()).collect(),
            remove: remove.iter().map(|l| l.to_string()).collect(),
            back: back.cloned(),
        };
        self.relabel_all(std::slice::from_ref(&item))
            .pop()
            .expect("one result for one thread")
    }

    /// `relabel_back` for many threads at once, one result for each, in order: one hold of
    /// the connection, every thread's copies from one look at the index, the flag stores,
    /// moves and deletes sent grouped by folder as UID sets (`Held`), and each folder it
    /// touched looked at again once, with one save of the index. Each thread once.
    fn relabel_all(&self, items: &[Relabel]) -> Vec<Result<()>> {
        if items.is_empty() {
            return Vec::new();
        }
        let mut touched = HashSet::new();
        let mut planned: Vec<Result<()>> = Vec::new();
        let sent = self.with(false, |connection| {
            let folders = self.folders(connection)?;
            let mut copies = self.copies_of(&folders, items.iter().map(|i| i.thread.as_str()));
            self.reach_back(connection, &folders, items, &mut copies)?;
            let mut held = Held::default();
            for item in items {
                // A message row's copies alone (several of a thread may be in one batch).
                let copies = copies.get(&item.thread).map_or(&[][..], Vec::as_slice);
                let copies = of_message(copies, item.message.as_deref());
                // Within the thread's own mailbox: the account's, or a shared one's.
                let group = copies.first().and_then(|(folder, _, _)| folder.group());
                let place = in_place(&folders, group);
                let copies = copies_in_place(copies);
                let plan = same_place(item, &place, &folders).and_then(|()| {
                    self.plan_relabel(connection, &place, &mut held, &mut touched, item, copies)
                });
                match plan {
                    // The connection is gone: nothing held goes out.
                    Err(error) if broken(&error) => return Err(error),
                    result => planned.push(result),
                }
            }
            // A folder not indexed yet is looked at before anything goes into it: what
            // arrives after is then indexed as new mail, all of it, rather than its newest
            // window only (and an undo right away finds every thread).
            let unknown: Vec<&Folder> = {
                let state = self.state.lock().unwrap();
                folders
                    .iter()
                    .filter(|f| touched.contains(&f.name) && !state.folders.contains_key(&f.name))
                    .collect()
            };
            for folder in unknown {
                self.sync_folder(connection, folder)?;
            }
            held.send(connection)
        });
        self.writes.fetch_add(1, Ordering::Relaxed);
        let mut results = match sent {
            Ok(()) => planned,
            Err(error) => {
                let mut planned = planned.into_iter();
                let mut errors = Errors::new(error);
                items
                    .iter()
                    .map(|_| match planned.next() {
                        Some(Err(own)) => Err(own),
                        _ => Err(errors.next()),
                    })
                    .collect()
            }
        };
        let changed: Vec<&str> = items
            .iter()
            .zip(&results)
            .filter(|(_, result)| result.is_ok())
            .map(|(item, _)| item.thread.as_str())
            .collect();
        if changed.is_empty() {
            return results;
        }
        if let Err(error) = self.after_changes(&changed, &touched) {
            let mut errors = Errors::new(error);
            for result in results.iter_mut().filter(|r| r.is_ok()) {
                *result = Err(errors.next());
            }
        }
        results
    }

    /// Threads of `items` with no copy indexed may be older than the index reaches: a
    /// folder is indexed from its newest messages back (`WINDOW` of the inbox, more as a
    /// list is paged), while the app keeps older rows of its own. Each folder the change
    /// takes them out of is indexed further back, `MORE` at a time, until they are found,
    /// it is indexed whole, or `REACH_BACK` more were looked at: a thread already gone
    /// (archived on another device, a stale row) must not have a whole large folder
    /// indexed, holding the connection, only to be answered gone. A server that refuses a
    /// fetch on the way stops the reach in that folder; the threads not found are then
    /// gone, as before, and the others go ahead.
    fn reach_back(
        &self,
        connection: &mut Connection,
        folders: &[Folder],
        items: &[Relabel],
        copies: &mut HashMap<String, Vec<(Folder, u32, Entry)>>,
    ) -> Result<()> {
        // Found: a copy of the thread, or for a message row of that message.
        let found = |copies: &HashMap<String, Vec<(Folder, u32, Entry)>>, item: &Relabel| {
            copies
                .get(&item.thread)
                .is_some_and(|c| !of_message(c, item.message.as_deref()).is_empty())
        };
        // The folders each item not found is taken out of.
        let mut wanted: Vec<(Folder, Vec<&Relabel>)> = Vec::new();
        for item in items
            .iter()
            .filter(|i| is_thread_id(&i.thread) && !found(&*copies, i))
        {
            for folder in item.remove.iter().filter_map(|l| labelled(folders, l)) {
                match wanted.iter_mut().find(|(f, _)| f.name == folder.name) {
                    Some((_, wanting)) => wanting.push(item),
                    None => wanted.push((folder.clone(), vec![item])),
                }
            }
        }
        for (folder, wanting) in wanted {
            let mut looked = 0;
            while looked < REACH_BACK && wanting.iter().any(|i| !found(&*copies, i)) {
                match self.extend_folder(connection, &folder) {
                    Ok(true) => looked += MORE,
                    Ok(false) => break,
                    Err(error) if broken(&error) => return Err(error),
                    Err(_) => break,
                }
                let left: Vec<&str> = wanting
                    .iter()
                    .filter(|i| !found(&*copies, i))
                    .map(|i| i.thread.as_str())
                    .collect();
                // Every copy of each, indexed anywhere: replaces what was known of it.
                copies.extend(self.copies_of(folders, left));
            }
        }
        Ok(())
    }

    /// What `change` does to thread `id`, as a relabel; `copies` are its copies (used, and
    /// kept track of, for Trash and Spam). Where a thread was before going to a bin is kept
    /// here, before the change goes out, as it was.
    /// With `message` (`message_hash`), only that message's: `copies` are then its own.
    fn relabel_for(
        &self,
        id: &str,
        message: Option<&str>,
        change: Change,
        copies: &[(Folder, u32, Entry)],
    ) -> Relabel {
        let mut relabel = self.thread_relabel_for(id, message, change, copies);
        relabel.message = message.map(str::to_string);
        relabel
    }

    fn thread_relabel_for(
        &self,
        id: &str,
        message: Option<&str>,
        change: Change,
        copies: &[(Folder, u32, Entry)],
    ) -> Relabel {
        match change {
            Change::Archive => match self.gmail_archive() {
                Some(label) => {
                    let had = copies.iter().any(|(folder, _, entry)| {
                        folder.label() == label || entry.labels.iter().flatten().any(|l| l == label)
                    });
                    if !had {
                        self.done_labelled
                            .lock()
                            .unwrap()
                            .insert(done_key(id, message));
                    }
                    Relabel::of(id, &[label], &["INBOX"])
                }
                None => Relabel::of(id, &[], &["INBOX"]),
            },
            // The label Done added comes off; one the thread had before stays.
            Change::Unarchive => match self.gmail_archive() {
                Some(label)
                    if self
                        .done_labelled
                        .lock()
                        .unwrap()
                        .remove(&done_key(id, message)) =>
                {
                    Relabel::of(id, &["INBOX"], &["ARCHIVE", label])
                }
                _ => Relabel::of(id, &["INBOX"], &["ARCHIVE"]),
            },
            Change::Star => Relabel::of(id, &["STARRED"], &[]),
            Change::Unstar => Relabel::of(id, &[], &["STARRED"]),
            Change::MarkRead => Relabel::of(id, &[], &["UNREAD"]),
            Change::MarkUnread => Relabel::of(id, &["UNREAD"], &[]),
            Change::Trash | Change::Spam => {
                let (to, label) = if change == Change::Trash {
                    (Role::Trash, "TRASH")
                } else {
                    (Role::Junk, "SPAM")
                };
                // Every copy goes, the user's own in Sent and Drafts too, as on Gmail and
                // JMAP. Where each message was is kept, to put each back; never a bin (from
                // one to the other, it goes back to the inbox).
                let mut remove: Vec<String> = Vec::new();
                let mut from: BTreeMap<String, Vec<String>> = BTreeMap::new();
                for (folder, _, entry) in copies {
                    if folder.role == to {
                        continue;
                    }
                    // Gmail's All Mail is no label: what a message there had is its own
                    // labels (`Entry::labels`), the inbox and labels it goes back to.
                    let labels: Vec<String> = if folder.role == Role::All {
                        entry
                            .labels
                            .iter()
                            .flatten()
                            .filter(|l| !matches!(l.as_str(), "SENT" | "DRAFT"))
                            .cloned()
                            .collect()
                    } else {
                        vec![folder.label()]
                    };
                    if folder.role != Role::All && !remove.contains(&folder.label()) {
                        remove.push(folder.label());
                    }
                    if !matches!(folder.role, Role::Trash | Role::Junk) {
                        let was = from.entry(entry.message_id.clone()).or_default();
                        for label in labels {
                            if !was.contains(&label) {
                                was.push(label);
                            }
                        }
                    }
                }
                // One with no label anywhere goes back to All Mail itself, Done. Never
                // beside a label: out of the bin it is in All Mail anyway, and a copy there
                // took it out of Trash before its move to the inbox, which found nothing.
                if let Some((all, _, _)) = copies.iter().find(|c| c.0.role == Role::All) {
                    for was in from.values_mut().filter(|was| was.is_empty()) {
                        was.push(all.label());
                    }
                }
                {
                    let mut state = self.state.lock().unwrap();
                    // Where the thread was is the thread's: one message going leaves it.
                    if message.is_none() {
                        state.origins.remove(id);
                    }
                    // Messages trashed before, and still there, keep where they were.
                    state
                        .kept_from
                        .entry(id.to_string())
                        .or_default()
                        .extend(from);
                }
                Relabel {
                    thread: id.to_string(),
                    message: None,
                    add: vec![label.to_string()],
                    remove,
                    back: None,
                }
            }
            Change::Untrash | Change::NotSpam => {
                let label = if change == Change::Untrash {
                    "TRASH"
                } else {
                    "SPAM"
                };
                // Each message back where it was; one with nowhere kept goes where the
                // thread was (kept so before), or to the inbox.
                let (back, before) = {
                    let mut state = self.state.lock().unwrap();
                    match message {
                        None => (state.kept_from.remove(id), state.origins.remove(id)),
                        // Only the message's own way back; the thread's stays for the rest.
                        Some(message) => {
                            let back = state.kept_from.get_mut(id).map(|kept| {
                                let mine: Vec<String> = kept
                                    .keys()
                                    .filter(|m| message_hash(m) == message)
                                    .cloned()
                                    .collect();
                                mine.into_iter()
                                    .filter_map(|m| kept.remove_entry(&m))
                                    .collect::<BTreeMap<_, _>>()
                            });
                            if state.kept_from.get(id).is_some_and(BTreeMap::is_empty) {
                                state.kept_from.remove(id);
                            }
                            (back, state.origins.get(id).cloned())
                        }
                    }
                };
                let before = before
                    .filter(|o| !o.is_empty())
                    .unwrap_or_else(|| vec!["INBOX".to_string()]);
                Relabel {
                    thread: id.to_string(),
                    message: None,
                    add: before,
                    remove: vec![label.to_string()],
                    back: Some(back.unwrap_or_default()),
                }
            }
        }
    }

    /// One thread's part of `relabel_all`: what is copied now (a copy takes the flags
    /// stored before it), and what is stored, moved or deleted, held in `held`.
    fn plan_relabel(
        &self,
        connection: &mut Connection,
        folders: &[Folder],
        held: &mut Held,
        touched: &mut HashSet<String>,
        item: &Relabel,
        copies: Vec<(Folder, u32, Entry)>,
    ) -> Result<()> {
        let thread = item.thread.as_str();
        let add: Vec<&str> = item.add.iter().map(String::as_str).collect();
        let remove: Vec<&str> = item.remove.iter().map(String::as_str).collect();
        let (add, remove) = (add.as_slice(), remove.as_slice());
        let back = item.back.as_ref();
        if !is_thread_id(thread) {
            bail!("unexpected thread id");
        }
        {
            let by_label = |label: &str| labelled(folders, label).cloned();
            // A shared mailbox's thread: `folders` are that mailbox's (`in_place`).
            let shared = copies.iter().any(|(folder, _, _)| folder.shared.is_some());
            if copies.is_empty() {
                bail!(crate::mail::Answered::gone(
                    "That conversation is not here any more."
                ));
            }
            touched.extend(copies.iter().map(|c| c.0.name.clone()));
            touched.extend(
                add.iter()
                    .chain(remove)
                    .filter_map(|l| by_label(l))
                    .map(|f| f.name),
            );
            // Flags, on every copy.
            for (label, flag, on) in [("UNREAD", "\\Seen", false), ("STARRED", "\\Flagged", true)] {
                let set = if add.contains(&label) {
                    Some(on)
                } else if remove.contains(&label) {
                    Some(!on)
                } else {
                    None
                };
                if let Some(set) = set {
                    let sign = if set { '+' } else { '-' };
                    for (folder, uids) in group(&copies) {
                        held.store(&folder, &uids, format!("{sign}FLAGS.SILENT ({flag})"));
                    }
                }
            }
            // Tags: keywords, on every copy; nothing moves (`Label::is_tag`).
            let tags = |labels: &[&str]| -> Vec<String> {
                labels
                    .iter()
                    .filter_map(|l| tag_of_label(l).ok())
                    .map(|key| self.keyword_spelling(&key))
                    .filter(|keyword| is_tag_keyword(keyword))
                    .collect()
            };
            let (tagging, untagging) = (tags(add), tags(remove));
            if !tagging.is_empty() || !untagging.is_empty() {
                let refused = self.state.lock().unwrap().keywords_ok == Some(false);
                if !self.reads_keywords() || self.folders_only() || refused || shared {
                    bail!("This mail server does not keep tags.");
                }
                for (sign, keywords) in [('+', &tagging), ('-', &untagging)] {
                    if keywords.is_empty() {
                        continue;
                    }
                    for (folder, uids) in group(&copies) {
                        held.store(
                            &folder,
                            &uids,
                            format!("{sign}FLAGS.SILENT ({})", keywords.join(" ")),
                        );
                    }
                }
            }
            // Gmail's servers: the inbox and labels are the message's labels, set with
            // X-GM-LABELS on one copy of it. Nothing is copied or moved, and no folder is
            // made: mail with no label left is in All Mail, which is Done. (Trash and Spam
            // are folders there too, and go the way below.)
            let binned = add
                .iter()
                .chain(remove)
                .any(|l| matches!(*l, "TRASH" | "SPAM"));
            if self.servers.is_gmail() && back.is_none() && !binned {
                return self.gmail_relabel(held, folders, &copies, add, remove);
            }
            // Folders, message by message.
            let mut add_folders: Vec<Folder> = add.iter().filter_map(|l| by_label(l)).collect();
            let mut remove_folders: Vec<Folder> =
                remove.iter().filter_map(|l| by_label(l)).collect();
            // Proton Mail Bridge: its labels are copies beside the message's one folder, put
            // there and taken away on their own (`bridge_labels`); the rest is a change of
            // folder, as on any server that keeps each message in one.
            let proton = self.is_bridge();
            let tag = |f: &Folder| proton && is_bridge_label(f);
            // A message's own way back, where it has one (on Bridge, its folder).
            let way_back = |message_id: &str| -> Option<Vec<Folder>> {
                let folders: Vec<Folder> = back?
                    .get(message_id)?
                    .iter()
                    .filter_map(|l| by_label(l))
                    .collect();
                (!folders.is_empty()).then_some(folders)
            };
            let own_way = |message_id: &str| -> Option<Vec<Folder>> {
                let folders: Vec<Folder> = way_back(message_id)?
                    .into_iter()
                    .filter(|f| !tag(f))
                    .collect();
                (!folders.is_empty()).then_some(folders)
            };
            if let Some(back) = back {
                touched.extend(
                    back.values()
                        .flatten()
                        .filter_map(|l| by_label(l))
                        .map(|f| f.name),
                );
            }
            let copies: Vec<(Folder, u32, Entry)> = if proton {
                bridge_labels(
                    held,
                    &copies,
                    &add_folders,
                    &remove_folders,
                    back.is_some(),
                    way_back,
                    folders.iter().find(|f| f.role == Role::Archive),
                );
                add_folders.retain(|f| !tag(f));
                remove_folders.retain(|f| !tag(f));
                copies.into_iter().filter(|c| !tag(&c.0)).collect()
            } else {
                copies
            };
            // A server that keeps each message in one folder: a label is a move. Bridge
            // keeps each in one folder (its labels aside).
            let mut one_folder = proton || self.folders_only();
            let mut current: Vec<Folder> = Vec::new();
            for copy in &copies {
                if !current.iter().any(|f| f.name == copy.0.name) {
                    current.push(copy.0.clone());
                }
            }
            let inbox = folders.iter().find(|f| f.role == Role::Inbox);
            if one_folder {
                (add_folders, remove_folders) =
                    one_folder_change(add_folders, remove_folders, &current, inbox);
                touched.extend(
                    add_folders
                        .iter()
                        .chain(&remove_folders)
                        .map(|f| f.name.clone()),
                );
            }
            // Copies that the server moved instead: seen once, known from then on.
            let mut copy_moved = false;
            if !add_folders.is_empty() || !remove_folders.is_empty() || back.is_some() {
                // Made (or found) only when a message would otherwise be left nowhere.
                let mut archive: Option<Folder> = None;
                let mut by_message: BTreeMap<&str, Vec<&(Folder, u32, Entry)>> = BTreeMap::new();
                for copy in &copies {
                    by_message.entry(&copy.2.message_id).or_default().push(copy);
                }
                // Into the inbox (back from Done or from a snooze), as Gmail does: what was
                // archived moves back, and the user's own messages stay in Sent rather than
                // being copied in, unless they are all the thread has.
                let own = |copies: &[&(Folder, u32, Entry)]| {
                    copies
                        .iter()
                        .all(|c| matches!(c.0.role, Role::Sent | Role::Drafts))
                };
                let others = by_message.values().any(|copies| !own(copies));
                for (message_id, copies) in &by_message {
                    let in_folder = |f: &Folder| copies.iter().any(|c| c.0.name == f.name);
                    let leaves = |folders: &[Folder]| {
                        copies
                            .iter()
                            .any(|c| folders.iter().any(|f| f.name == c.0.name))
                    };
                    if back.is_some() && !leaves(&remove_folders) {
                        // Not in the bin it comes back from: it stays where it is.
                        continue;
                    }
                    // Where it was, or what the thread is given.
                    let kept = own_way(message_id);
                    let has_own_way = kept.is_some();
                    let (add_here, remove_here) = match kept {
                        Some(way) if one_folder => {
                            let (add, remove) =
                                one_folder_change(way, remove_folders.clone(), &current, inbox);
                            touched.extend(add.iter().chain(&remove).map(|f| f.name.clone()));
                            (add, remove)
                        }
                        Some(way) => (way, remove_folders.clone()),
                        None => (add_folders.clone(), remove_folders.clone()),
                    };
                    let to_inbox = add_here.iter().any(|f| f.role == Role::Inbox);
                    let mut targets: Vec<&Folder> = add_here
                        .iter()
                        .filter(|f| !in_folder(f))
                        .filter(|f| {
                            has_own_way || !(f.role == Role::Inbox && others && own(copies))
                        })
                        .collect();
                    let leaving: Vec<&(Folder, u32, Entry)> = copies
                        .iter()
                        .filter(|c| {
                            remove_here.iter().any(|f| f.name == c.0.name)
                                || (to_inbox
                                    && c.0.role == Role::Archive
                                    && targets.iter().any(|f| f.role == Role::Inbox))
                        })
                        .copied()
                        .collect();
                    // Where each message is in one folder, a copy elsewhere is a message of
                    // its own (the user's own in Sent, come back to the inbox): what leaves
                    // with nowhere to go still moves, or it would stay where it was.
                    let nowhere =
                        leaving.len() == copies.len() || (one_folder && add_here.is_empty());
                    if targets.is_empty() && !leaving.is_empty() && nowhere {
                        // Its last folder: it goes to Archive instead of nowhere.
                        if archive.is_none() {
                            let made = if shared {
                                folders
                                    .iter()
                                    .find(|f| f.role == Role::Archive)
                                    .cloned()
                                    .ok_or_else(|| {
                                        anyhow!("This shared mailbox has no Archive folder.")
                                    })?
                            } else {
                                self.archive(connection)?
                            };
                            touched.insert(made.name.clone());
                            archive = Some(made);
                        }
                        if let Some(archive) = &archive
                            && !leaving.iter().any(|c| c.0.name == archive.name)
                        {
                            targets.push(archive);
                        }
                    }
                    if one_folder {
                        // Nothing is copied there (a copy would move it, out of Sent too):
                        // each copy that leaves moves, to a target of its own while there
                        // are some, then where the first went (the same mail twice in a
                        // folder), or, with every target there already, into one of them.
                        let rest = targets.first().map(|f| f.name.clone()).or_else(|| {
                            add_here
                                .iter()
                                .find(|f| in_folder(f))
                                .map(|f| f.name.clone())
                        });
                        for (n, copy) in leaving.iter().enumerate() {
                            if let Some(to) =
                                targets.get(n).map(|f| f.name.clone()).or(rest.clone())
                            {
                                held.move_to(copy, &to);
                            }
                        }
                        continue;
                    }
                    // A move where there is one to make, copies for the rest: the copies
                    // first, while the copy they are made from is still where it was.
                    let moving = leaving.first().copied().zip(targets.first().copied());
                    let source = copies[0];
                    let mut source_moved = false;
                    for target in targets.iter().skip(usize::from(moving.is_some())) {
                        // Once the server is seen to keep a copy, the batch's other copies
                        // go out together (`Held::send`), before any move or delete.
                        if held.copies_kept || self.servers.is_gmail() {
                            held.copy(source, &target.name);
                            continue;
                        }
                        held.send_stores(connection)?;
                        Self::select(connection, &source.0.name)?;
                        copy_to(connection, &source.1.to_string(), &target.name)?;
                        if !copy_moved
                            && !connection
                                .session
                                .uid_search(format!("UID {}", source.1))?
                                .contains(&source.1)
                        {
                            // The server moved it: it keeps each message in one folder, and
                            // the rest of this change moves rather than copies.
                            copy_moved = true;
                            one_folder = true;
                            source_moved = true;
                            break;
                        }
                        held.copies_kept = true;
                    }
                    let gone =
                        |copy: &(Folder, u32, Entry)| source_moved && std::ptr::eq(copy, source);
                    if let Some((first, target)) = moving
                        && !gone(first)
                    {
                        held.move_to(first, &target.name);
                    }
                    for copy in leaving.into_iter().skip(usize::from(moving.is_some())) {
                        if !gone(copy) {
                            held.delete(copy);
                        }
                    }
                }
            }
            if copy_moved {
                self.state.lock().unwrap().one_folder = true;
            }
            Ok(())
        }
    }

    /// `relabel_back` on Gmail's servers, for the inbox and labels: `+X-GM-LABELS` and
    /// `-X-GM-LABELS` on one copy of each message (All Mail's where it is indexed), out of
    /// Trash and Spam. The index has the new labels at once; the folders the change touched
    /// are looked at after (`after_change`).
    fn gmail_relabel(
        &self,
        held: &mut Held,
        folders: &[Folder],
        copies: &[(Folder, u32, Entry)],
        add: &[&str],
        remove: &[&str],
    ) -> Result<()> {
        let named = |labels: &[&str]| -> Result<Vec<(String, String)>> {
            let mut named = Vec::new();
            for label in labels {
                if let Some(name) = gmail_label_name(label, folders)? {
                    named.push((label.to_string(), name));
                }
            }
            Ok(named)
        };
        let (adding, removing) = (named(add)?, named(remove)?);
        if adding.is_empty() && removing.is_empty() {
            return Ok(());
        }
        let mut one: BTreeMap<&str, &(Folder, u32, Entry)> = BTreeMap::new();
        for copy in copies
            .iter()
            .filter(|c| !matches!(c.0.role, Role::Trash | Role::Junk))
        {
            let kept = one.entry(&copy.2.message_id).or_insert(copy);
            if copy.0.role == Role::All {
                *kept = copy;
            }
        }
        let chosen: Vec<(Folder, u32, Entry)> = one.values().map(|c| (*c).clone()).collect();
        let list = |named: &[(String, String)]| {
            named
                .iter()
                .map(|(_, name)| name.as_str())
                .collect::<Vec<_>>()
                .join(" ")
        };
        for (folder, uids) in group(&chosen) {
            if !adding.is_empty() {
                held.store(&folder, &uids, format!("+X-GM-LABELS ({})", list(&adding)));
            }
            if !removing.is_empty() {
                held.store(
                    &folder,
                    &uids,
                    format!("-X-GM-LABELS ({})", list(&removing)),
                );
            }
        }
        // The messages' labels, in every copy indexed.
        let changed: HashSet<&str> = one.keys().copied().collect();
        let mut state = self.state.lock().unwrap();
        for (folder, uid, entry) in copies {
            if !changed.contains(entry.message_id.as_str()) {
                continue;
            }
            let Some(labels) = state
                .folders
                .get_mut(&folder.name)
                .and_then(|known| known.messages.get_mut(uid))
                .and_then(|entry| entry.labels.as_mut())
            else {
                continue;
            };
            labels.retain(|l| !removing.iter().any(|(id, _)| id == l));
            for (id, _) in &adding {
                if !labels.contains(id) {
                    labels.push(id.clone());
                }
            }
        }
        Ok(())
    }

    /// Removes one copy for good: \Deleted, then expunged (only it, where the server can).
    fn delete_copy(&self, connection: &mut Connection, copy: &(Folder, u32, Entry)) -> Result<()> {
        Self::select(connection, &copy.0.name)?;
        let uid = copy.1.to_string();
        connection
            .session
            .uid_store(&uid, "+FLAGS.SILENT (\\Deleted)")?;
        if connection.abilities.uidplus {
            connection.session.uid_expunge(&uid)?;
        } else {
            connection.session.expunge()?;
        }
        Ok(())
    }

    /// Drafts looked at again and the index kept, after a draft was saved or taken out: while
    /// IDLE listens, the feed looks at Drafts only every `SLOW_SYNC`, so a draft sent or
    /// discarded stayed in Nimbra's Drafts for up to five minutes after the server let it go.
    fn drafts_changed(&self) {
        let _ = self.with(true, |connection| {
            if let Some(drafts) = self.folder(connection, Role::Drafts)? {
                self.sync_folder(connection, &drafts)?;
            }
            Ok(())
        });
        self.save();
    }

    /// The Message-ID Nimbra gave the draft `id` as it saved it, while that save is among
    /// the last `SAVED_DRAFTS_KEPT`. Never the index's: a draft another client saved may
    /// keep its Message-ID from one save to the next, and that client's newer save is not
    /// this one to take out.
    fn draft_message_id(&self, id: &str) -> Option<String> {
        let saved = self.saved_drafts.lock().unwrap();
        saved
            .iter()
            .find(|(key, _)| key == id)
            .map(|(_, message_id)| message_id.clone())
    }

    /// Takes the draft `id` off the server, leaving the index to `drafts_changed`.
    ///
    /// Proton Mail Bridge gives a draft a new UID moments after it is saved, once Proton has
    /// it, and deleting a UID that is gone is no error: the draft of a sent message stayed
    /// in Drafts. One Nimbra saved that is not under its UID any more is found by the
    /// Message-ID it was saved with, which every save makes anew, so no other draft (nor a
    /// later save of this one) is taken.
    fn remove_draft(&self, id: &str) -> Result<()> {
        let (folder, validity, uid) = parse_key(id)?;
        let message_id = self.draft_message_id(id);
        self.with(false, |connection| {
            let mailbox = Self::select(connection, &folder)?;
            if mailbox.uid_validity.is_some_and(|v| v != validity) {
                bail!(crate::mail::Answered::gone(
                    "That draft is not here any more."
                ));
            }
            let Some(role) = self
                .folders(connection)?
                .into_iter()
                .find(|f| f.name == folder)
                .map(|f| f.role)
            else {
                bail!("unexpected draft id");
            };
            if role != Role::Drafts {
                bail!("unexpected draft id");
            }
            // Only a draft Nimbra saved is looked for under another UID; any other is taken
            // out by its own, as before.
            let uid = match &message_id {
                Some(message_id) => {
                    let here = connection.session.uid_search(format!("UID {uid}"))?;
                    if here.contains(&uid) {
                        uid
                    } else {
                        match find_by_message_id(&mut connection.session, message_id)? {
                            Some(uid) => uid,
                            None => return Ok(()),
                        }
                    }
                }
                None => uid,
            };
            let entry = Entry {
                message_id: String::new(),
                thread: String::new(),
                from: Person::default(),
                to: Vec::new(),
                cc: Vec::new(),
                subject: String::new(),
                timestamp_ms: 0,
                snippet: String::new(),
                seen: true,
                flagged: false,
                dmarc_domain: None,
                authenticity: Default::default(),
                has_attachments: None,
                invite: None,
                labels: None,
                preview_due: None,
                keywords: Vec::new(),
            };
            self.delete_copy(
                connection,
                &(
                    Folder {
                        name: folder.clone(),
                        role,
                        shared: None,
                    },
                    uid,
                    entry,
                ),
            )
        })?;
        self.writes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// After a change: the folders it touched are looked at again, so the feed and the
    /// rows have it, and the index is kept.
    fn after_change(&self, thread: &str, touched: &HashSet<String>) -> Result<()> {
        self.after_changes(&[thread], touched)
    }

    /// `after_change` for the threads of a batch: each folder looked at once, one save.
    fn after_changes(&self, threads: &[&str], touched: &HashSet<String>) -> Result<()> {
        self.with(true, |connection| {
            for folder in self.folders(connection)? {
                if touched.contains(&folder.name) {
                    self.sync_folder(connection, &folder)?;
                }
            }
            Ok(())
        })?;
        {
            let mut state = self.state.lock().unwrap();
            for thread in threads {
                state.note(thread, Arrival::No);
            }
        }
        self.save();
        Ok(())
    }

    // ---------------------------------------------------------------- messages

    /// A message's raw content, from memory or the server.
    fn raw(&self, key: &str) -> Result<Arc<Vec<u8>>> {
        if let Some((_, raw)) = self.raw.lock().unwrap().iter().find(|(k, _)| k == key) {
            return Ok(raw.clone());
        }
        let (folder, validity, uid) = parse_key(key)?;
        let raw = self.with_free(|connection| {
            connection
                .fetcher()
                .raw(&folder, validity, uid)?
                .ok_or_else(|| {
                    eprintln!(
                        "nimbra: imap: the server has no message with UID {uid} in its folder"
                    );
                    anyhow!(crate::mail::Answered::gone(
                        "That message is not here any more."
                    ))
                })
        })?;
        self.downloaded
            .fetch_add(raw.len() as u64, Ordering::Relaxed);
        let raw = Arc::new(raw);
        keep_raw(&mut self.raw.lock().unwrap(), key, raw.clone());
        Ok(raw)
    }

    /// A kept file's message (`kept_files`): at its key, or where it is now when it moved
    /// since the forward was written (archived, filed by Sieve or another app), found by its
    /// Message-ID (`found_again`).
    fn kept_raw(&self, attachment: &crate::mail::Attachment) -> Result<Arc<Vec<u8>>> {
        let key = attachment.message_id.as_str();
        let known = self.moved.lock().unwrap().get(key).cloned();
        if let Some(Some(now)) = &known {
            match self.raw(now) {
                Err(error) if crate::mail::is_gone(&error) => {}
                read => return read,
            }
        }
        let gone = match self.raw(key) {
            Err(error) if crate::mail::is_gone(&error) => error,
            read => return read,
        };
        // Looked for already, and not found: not looked for on every save again.
        if known == Some(None) {
            return Err(gone);
        }
        let found = self.found_again(key, attachment.rfc_message_id.as_deref())?;
        let now = found.as_ref().map(|(now, _)| now.clone());
        self.moved.lock().unwrap().insert(key.to_string(), now);
        let Some((now, raw)) = found else {
            return Err(gone);
        };
        eprintln!("nimbra: imap: a forwarded message was found again by its Message-ID");
        let raw = Arc::new(raw);
        keep_raw(&mut self.raw.lock().unwrap(), &now, raw.clone());
        Ok(raw)
    }

    /// The message that was at `key`, found again by its Message-ID (`message_id`, else
    /// the one the index has for that key): its key now and its raw content.
    fn found_again(
        &self,
        key: &str,
        message_id: Option<&str>,
    ) -> Result<Option<(String, Vec<u8>)>> {
        let (folder, validity, uid) = parse_key(key)?;
        let message_id = message_id
            .filter(|id| crate::mail::is_message_id(id))
            .map(str::to_string)
            .or_else(|| self.indexed_message_id(&folder, validity, uid));
        let Some(message_id) = message_id else {
            return Ok(None);
        };
        self.with_free(|connection| {
            let folders = self.folders(connection)?;
            self.find_again(&mut connection.fetcher(), &folders, key, &message_id)
        })
    }

    /// The Message-ID the index has for the message at this place.
    fn indexed_message_id(&self, folder: &str, validity: u32, uid: u32) -> Option<String> {
        let state = self.state.lock().unwrap();
        let known = state.folders.get(folder)?;
        let entry = known.messages.get(&uid)?;
        (known.uid_validity == validity && crate::mail::is_message_id(&entry.message_id))
            .then(|| entry.message_id.clone())
    }

    /// `found_again` on a session: the copies the index knows first, then a search of
    /// each folder of the message's own mailbox (`places_to_look`). Never past it: a shared
    /// mailbox's message is looked for in that mailbox alone, the account's in its own.
    fn find_again<S: Read + Write>(
        &self,
        fetcher: &mut Fetcher<S>,
        folders: &[Folder],
        key: &str,
        message_id: &str,
    ) -> Result<Option<(String, Vec<u8>)>> {
        let (folder, _, _) = parse_key(key)?;
        let Some(home) = folders.iter().find(|f| f.name == folder) else {
            return Ok(None);
        };
        let places = places_to_look(folders, home);
        let indexed: Vec<(String, u32, u32)> = {
            let state = self.state.lock().unwrap();
            places
                .iter()
                .filter_map(|place| Some((place, state.folders.get(&place.name)?)))
                .flat_map(|(place, known)| {
                    known
                        .messages
                        .iter()
                        .filter(|(_, entry)| entry.message_id == message_id)
                        .map(|(uid, _)| (place.name.clone(), known.uid_validity, *uid))
                })
                .collect()
        };
        for (name, validity, uid) in indexed {
            let at = message_key(&name, validity, uid);
            if at == key {
                continue;
            }
            match fetcher.raw(&name, validity, uid) {
                Ok(Some(raw)) => return Ok(Some((at, raw))),
                Ok(None) => {}
                Err(error) if crate::mail::is_gone(&error) => {}
                Err(error) => return Err(error),
            }
        }
        for place in &places {
            let Some(uid) = fetcher.find(&place.name, message_id)? else {
                continue;
            };
            let validity = *fetcher.validity;
            if let Some(raw) = fetcher.raw(&place.name, validity, uid)? {
                return Ok(Some((message_key(&place.name, validity, uid), raw)));
            }
        }
        Ok(None)
    }

    /// A file of a message (`attachment_id`), or the whole message as it arrived
    /// (`mail::ORIGINAL`).
    fn part(&self, raw: &[u8], attachment_id: &str) -> Result<Vec<u8>> {
        if attachment_id == crate::mail::ORIGINAL {
            return Ok(raw.to_vec());
        }
        crate::mime::attachment(raw, attachment_id, &self.keys())
            .ok_or_else(|| anyhow!("That attachment is not in the message any more."))
    }

    /// The files a draft already had, downloaded to be attached again.
    fn kept_files(&self, outgoing: &Outgoing) -> Result<Vec<OutgoingFile>> {
        outgoing
            .kept
            .iter()
            .map(|att| {
                Ok(OutgoingFile {
                    name: att.name.clone(),
                    mime: att.mime.clone(),
                    bytes: self
                        .kept_raw(att)
                        .and_then(|raw| self.part(&raw, &att.attachment_id))
                        .map_err(forwarded_gone)?,
                })
            })
            .collect()
    }

    /// Puts a message in a folder; its key there (when the server says, or it is found).
    fn append(
        &self,
        role: Role,
        raw: &[u8],
        message_id: &str,
        flags: &[::imap::types::Flag<'static>],
    ) -> Result<Option<String>> {
        self.with(false, |connection| {
            let Some(folder) = self.folder(connection, role)? else {
                bail!(
                    "This account has no {} folder.",
                    if role == Role::Drafts {
                        "Drafts"
                    } else {
                        "Sent"
                    }
                );
            };
            // The library puts the name in quotes without escaping what is in it.
            if folder.name.contains(['"', '\\']) {
                bail!("Nimbra cannot save into a folder whose name has quotes in it.");
            }
            let appended = connection
                .session
                .append(&folder.name, raw)
                .flags(flags.iter().cloned())
                .finish()?;
            // Tagged OK confirms APPEND even without UIDPLUS. Only Drafts needs a key.
            if role == Role::Sent {
                return Ok(None);
            }
            let mailbox = Self::select(connection, &folder.name)?;
            let validity = appended.uid_validity.or(mailbox.uid_validity).unwrap_or(0);
            let uid = appended.uids.and_then(|uids| match uids.first() {
                Some(imap_proto::UidSetMember::Uid(uid)) => Some(*uid),
                Some(imap_proto::UidSetMember::UidRange(range)) => Some(*range.start()),
                None => None,
            });
            let uid = match uid {
                Some(uid) => Some(uid),
                None => find_by_message_id(&mut connection.session, message_id)?,
            };
            Ok(uid.map(|uid| message_key(&folder.name, validity, uid)))
        })
    }

    /// Whether Sent already has a message (servers that file what they send themselves).
    fn in_sent(&self, message_id: &str) -> Result<bool> {
        self.with(true, |connection| {
            let Some(folder) = self.folder(connection, Role::Sent)? else {
                bail!("This account has no Sent folder.");
            };
            Self::select(connection, &folder.name)?;
            Ok(find_by_message_id(&mut connection.session, message_id)?.is_some())
        })
    }

    /// Who a message is from in its From header: the alias (or name) it was written from,
    /// else the account's own address. The SMTP envelope is always the account's own
    /// address (`deliver`): servers check that one against the sign-in.
    fn sender(&self, outgoing: &Outgoing) -> Person {
        outgoing.from.clone().unwrap_or_else(|| Person {
            name: String::new(),
            address: self.email.clone(),
        })
    }

    /// Hands a built message to the server, then files it in Sent unless the server did.
    /// `message` has its Bcc header: a Microsoft sign-in that allows it sends through
    /// Microsoft Graph, which takes the recipients from it and files it in Sent Items
    /// (`send_microsoft`); SMTP gets it without, and `recipients` has everyone. A saved
    /// draft sent as it is (`send_saved_draft`) keeps the From it was saved with.
    fn deliver(
        &self,
        message: &[u8],
        recipients: &[String],
        message_id: &str,
        draft: Option<&str>,
    ) -> Result<SentCopy> {
        let copy = match &self.credential {
            Credential::Microsoft(tokens) if !self.servers.smtp_has_own_login() => {
                let access = crate::graph::SendAccess(tokens);
                let mut copy = SentCopy::ProviderManaged;
                if send_microsoft(&access, tokens.deadline(), message, |raw| {
                    copy = self.submit_smtp(message_id, raw, recipients)?;
                    Ok(())
                })? {
                    crate::mail::delivered();
                    copy = self.file_sent(true, message_id, message);
                }
                copy
            }
            _ => self.submit_smtp(message_id, crate::mail::without_bcc(message), recipients)?,
        };
        self.writes.fetch_add(1, Ordering::Relaxed);
        if !self.servers.is_gmail() {
            self.index_sent();
        }
        if let Some(id) = draft
            && let Err(error) = self.delete_draft(id)
            && !crate::mail::is_gone(&error)
        {
            eprintln!("nimbra: a sent message's draft was left in Drafts");
        }
        Ok(copy)
    }

    fn index_sent(&self) {
        // Indexed now: while IDLE listens, the feed looks at Sent only every `SLOW_SYNC`.
        let indexed = self.with(true, |connection| {
            if let Some(sent) = self.folder(connection, Role::Sent)? {
                self.sync_folder(connection, &sent)?;
            }
            Ok(())
        });
        if indexed.is_err() {
            eprintln!("nimbra: could not refresh the Sent index after submission");
        }
        self.save();
    }

    /// Hands a built message (`raw`, without its Bcc header) to the SMTP server, for
    /// `recipients` (everyone).
    fn send_over_smtp(&self, raw: &[u8], recipients: &[String]) -> Result<()> {
        let send = |secret: &Secret| {
            crate::smtp::send(
                &self.servers.smtp,
                self.servers.smtp_username(),
                secret,
                &self.email,
                recipients,
                raw,
            )
        };
        // An outgoing server with its own login takes its own password, and nothing else.
        let sent = if self.servers.smtp_has_own_login() {
            let password =
                crate::servers::stored_smtp_password(&self.account)?.ok_or_else(|| SignedOut {
                    account: self.account.clone(),
                })?;
            send(&Secret::Password(password))
        } else {
            // A refused sign-in is before anything is sent, so a renewed token can be tried.
            let secret = self.credential.secret()?;
            match send(&secret) {
                Err(error)
                    if error.is::<crate::smtp::AuthFailed>()
                        && self.credential.refused(&secret) =>
                {
                    let secret = self.credential.secret()?;
                    send(&secret).map_err(|error| {
                        if error.is::<crate::smtp::AuthFailed>() {
                            self.credential.refused(&secret);
                            token_refused("SMTP", None)
                        } else {
                            error
                        }
                    })
                }
                sent => sent,
            }
        };
        sent.map_err(|error| {
            if error.is::<crate::smtp::AuthFailed>() {
                SignedOut {
                    account: self.account.clone(),
                }
                .into()
            } else {
                error
            }
        })
    }

    /// Whether a look for new mail goes on past `folder` after `error`: the server refused
    /// it (NO: gone since it was listed, renamed on the web, or a name it does not take),
    /// and it is not the inbox. One such folder would otherwise fail every look, and every
    /// mailbox with it, until the app quit. The folders are listed again next time.
    fn passed_over(&self, folder: &Folder, error: &anyhow::Error) -> bool {
        if folder.role == Role::Inbox || !refused(error) {
            return false;
        }
        *self.folders.lock().unwrap() = None;
        // Which kind of folder, never its name (a label's name is the user's own).
        eprintln!(
            "nimbra: {} was passed over in this look ({error:#})",
            folder_kind(folder)
        );
        true
    }

    fn sync_watched(&self, everything: bool) -> Result<()> {
        self.with(true, |connection| {
            let folders = self.folders(connection)?;
            // Taken before the inbox is looked at: a change announced during the look is
            // looked at next time.
            let heard = self.watch.heard();
            let prev_heard = *self.inbox_heard.lock().unwrap();
            let retrying = *self.inbox_retry.lock().unwrap();
            let quiet = heard.is_some() && prev_heard == heard && !retrying;
            let elsewhere = self.elsewhere.load(std::sync::atomic::Ordering::Relaxed);
            // With LIST-STATUS and CONDSTORE a look at a folder where nothing moved costs no
            // command of its own, so every folder but the inbox (which IDLE watches) is
            // looked at each time, not every `SLOW_SYNC`.
            let cheap = connection.abilities.list_status && connection.abilities.condstore;
            let open = self.open_folder(connection)?;
            // The folders whose newest flags this look reads again (`sweep_due`), the
            // inbox's first.
            let sweeping: HashSet<&str> = {
                let state = self.state.lock().unwrap();
                let mut due: Vec<&Folder> = folders
                    .iter()
                    .filter(|f| {
                        let known = state.folders.get(&f.name);
                        known.is_some_and(|known| sweep_due(known, now_secs()))
                    })
                    .collect();
                due.sort_by_key(|folder| folder.role != Role::Inbox);
                due.iter()
                    .take(SWEEPS_A_LOOK)
                    .map(|f| f.name.as_str())
                    .collect()
            };
            // Each folder: whether it is indexed, whether this look is for it, whether it
            // is watched for filed mail (looked at when its UIDNEXT moved), and whether it
            // is swept.
            let plan: Vec<(&Folder, bool, bool, bool, bool)> = folders
                .iter()
                .map(|folder| {
                    let sweep = sweeping.contains(folder.name.as_str());
                    let (indexed, due) = {
                        let state = self.state.lock().unwrap();
                        match state.folders.get(&folder.name) {
                            Some(known) => (
                                true,
                                (cheap && folder.role != Role::Inbox && known.mod_seq.is_some())
                                    || looked_long_ago(known.synced, now_secs())
                                    || sweep,
                            ),
                            None => (false, false),
                        }
                    };
                    let look = Look {
                        // A shared mailbox read as a whole has no IDLE: its Inbox is looked
                        // at each time, as an account's own is without one.
                        role: match self.delegate {
                            Some(_) if folder.role_in_place() == Role::Inbox => Role::Inbox,
                            _ => folder.role,
                        },
                        indexed,
                        due,
                        everything,
                        open: open.as_deref() == Some(folder.name.as_str()),
                        listening: heard.is_some(),
                        quiet,
                    };
                    let filed = indexed && elsewhere && self.files_mail(folder);
                    (folder, indexed, look.wanted(), filed, sweep)
                })
                .collect();
            // Two folders or more to ask (one, where looks are `cheap`): every folder's
            // numbers in one command where the server can, so a folder where nothing moved
            // needs no SELECT, and filed mail no STATUS of its own.
            let asks = plan
                .iter()
                .filter(|(_, _, look, filed, _)| *look || *filed)
                .count();
            let items = if connection.abilities.condstore {
                "(MESSAGES UIDNEXT UIDVALIDITY HIGHESTMODSEQ)"
            } else {
                "(UIDNEXT)"
            };
            let listed = list_statuses(
                &mut connection.session,
                connection.abilities.list_status && asks > usize::from(!cheap),
                connection.selected.as_deref(),
                items,
            );
            for (folder, indexed, look, filed, sweep) in plan {
                let wanted = look || (filed && self.mail_came(connection, folder, listed.as_ref()));
                if wanted {
                    let still = listed
                        .as_ref()
                        .and_then(|listed| listed.get(&folder.name))
                        .is_some_and(|status| {
                            indexed && !sweep && self.stands_by_status(folder, status)
                        });
                    let changed = match still {
                        true => false,
                        false => match self.sync_folder_changed(connection, folder, sweep) {
                            Ok(changed) => changed,
                            Err(error) if self.passed_over(folder, &error) => continue,
                            Err(error) => return Err(error),
                        },
                    };
                    if folder.role == Role::Inbox {
                        let (next_heard, next_retry) = after_inbox_look(prev_heard, heard, changed);
                        *self.inbox_heard.lock().unwrap() = next_heard;
                        *self.inbox_retry.lock().unwrap() = next_retry;
                    }
                }
            }
            // The inbox's first look took its newest `FIRST`: the rest up to `WINDOW`
            // come now, `MORE` a look, so a scroll down finds them here.
            if let Some(inbox) = folders.iter().find(|f| f.role == Role::Inbox) {
                let short = self
                    .state
                    .lock()
                    .unwrap()
                    .folders
                    .get(&inbox.name)
                    .is_some_and(|known| !known.complete && known.messages.len() < WINDOW);
                if short {
                    self.extend_folder(connection, inbox)?;
                }
            }
            // The folders a first page did not wait for: some each look, in the order the
            // server lists them, until all are. Gmail's All Mail last: it is only needed for
            // Done, Starred and search, which index it themselves when opened.
            let began = Instant::now();
            let mut waiting = self.label_folders(connection)?;
            waiting.sort_by_key(|folder| folder.role == Role::All);
            for folder in waiting {
                let indexed = self
                    .state
                    .lock()
                    .unwrap()
                    .folders
                    .contains_key(&folder.name);
                if indexed {
                    continue;
                }
                if began.elapsed() >= FILL_FOR {
                    break;
                }
                match self.sync_folder(connection, &folder) {
                    Err(error) if !self.passed_over(&folder, &error) => return Err(error),
                    _ => {}
                }
            }
            Ok(())
        })
    }
}

impl Provider for Client {
    fn profile(&self) -> Result<(String, String)> {
        self.with(true, |connection| {
            self.folders(connection)?;
            Ok(())
        })?;
        Ok((
            self.email.clone(),
            self.state.lock().unwrap().seq.to_string(),
        ))
    }

    /// A Microsoft account's own photo in Microsoft Graph (`graph::my_photo`); an account
    /// that signs in with a password has none Nimbra can see. Blocking (network).
    fn profile_photo(&self) -> Result<crate::mail::Photo> {
        match &self.credential {
            Credential::Microsoft(tokens) => crate::graph::my_photo(tokens.as_ref()),
            Credential::Password(_) => Ok(crate::mail::Photo::NoPhoto),
        }
    }

    fn writes(&self) -> u64 {
        self.writes.load(Ordering::Relaxed)
    }

    fn downloaded(&self) -> u64 {
        self.downloaded.load(Ordering::Relaxed)
    }

    fn forget_rows(&self) {
        {
            let mut state = self.state.lock().unwrap();
            // Moved on from the forgotten index's, so the emptied one is saved at the next
            // check, even after a save of the old one that finishes later.
            let reshaped = state.reshaped + 1;
            *state = State {
                reshaped,
                ..State::default()
            };
        }
        self.raw.lock().unwrap().clear();
    }

    fn keep_rows_in(&self, store: &Arc<Store>) {
        if let Some(mut saved) = store.load::<State>(INDEX) {
            // Gmail's servers, indexed before messages said their labels (X-GM-LABELS):
            // indexed afresh, so rows have their labels without every label's folder.
            let unlabelled = saved
                .folders
                .values()
                .flat_map(|known| known.messages.values())
                .all(|entry| entry.labels.is_none());
            if self.servers.is_gmail() && unlabelled && !saved.folders.is_empty() {
                saved.format = 0;
            }
            if self.watch.known().is_none() {
                self.watch.keep_known(saved.known.clone());
            }
            let mut state = self.state.lock().unwrap();
            if state.folders.is_empty() {
                let reshaped = state.reshaped;
                *state = State::taken_up(saved);
                state.reshaped = reshaped;
            }
        }
        // Another store, or the index taken up from it: saved to it at the next check. The
        // place moves with the store, under the index's lock as `save` reads them, so a save
        // to the store before never counts for this one.
        let mut state = self.state.lock().unwrap();
        *self.store.lock().unwrap() = Some(store.clone());
        state.reshaped += 1;
    }

    fn history(&self, start: &str) -> Result<Changes> {
        let start: u64 = start.parse().map_err(|_| anyhow!(HistoryExpired))?;
        {
            let state = self.state.lock().unwrap();
            if start < state.floor() || start > state.seq {
                return Err(HistoryExpired.into());
            }
        }
        self.sync_watched(false)?;
        self.fill_previews();
        self.save_due();
        let state = self.state.lock().unwrap();
        let mut changes = Changes {
            latest: state.seq.to_string(),
            ..Default::default()
        };
        for (seq, thread, arrival) in &state.log {
            if *seq <= start {
                continue;
            }
            if !changes.threads.contains(thread) {
                changes.threads.push(thread.clone());
            }
            let list = match arrival {
                Arrival::No => continue,
                Arrival::Inbox => &mut changes.new_unread_inbox,
                Arrival::Elsewhere => &mut changes.new_unread_elsewhere,
            };
            if !list.contains(thread) {
                list.push(thread.clone());
            }
        }
        // Once: new in the inbox too, it is the inbox's.
        let inbox = &changes.new_unread_inbox;
        changes.new_unread_elsewhere.retain(|t| !inbox.contains(t));
        Ok(changes)
    }

    /// Starts the IDLE thread the first time, where the server can IDLE (as the main
    /// connection found: before it is open, nothing is known and this returns at once).
    /// Each look asks the user's own folders for new mail too (STATUS UIDNEXT), while on.
    fn watch_elsewhere(&self, on: bool) {
        self.elsewhere
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }

    fn watch_open(&self, open: Option<(View, Option<&str>)>) {
        *self.open.lock().unwrap() = open.map(|(view, label)| (view, label.map(String::from)));
    }

    fn wait_for_change(&self, timeout: Duration) -> bool {
        let mut state = self.watch.state.lock().unwrap();
        if state.can_idle != Some(true) || state.off || state.stop {
            return false;
        }
        if !state.started {
            state.started = true;
            let watch = self.watch.clone();
            let servers = self.servers.clone();
            let credential = self.credential.clone();
            let spawned = std::thread::Builder::new()
                .name("nimbra-imap-idle".into())
                .spawn(move || idle_inbox(&watch, &servers, &credential));
            if spawned.is_err() {
                state.off = true;
                return false;
            }
        }
        let resets = state.resets;
        let (mut state, _) = self
            .watch
            .wake
            .wait_timeout_while(state, timeout, |s| {
                s.announced == s.seen && s.resets == resets && !s.off && !s.stop
            })
            .unwrap();
        let changed = state.announced != state.seen;
        let reset = state.resets != resets;
        state.seen = state.announced;
        changed || reset
    }

    fn reset_watch(&self) {
        self.watch.reset();
        *self.inbox_heard.lock().unwrap() = None;
        *self.inbox_retry.lock().unwrap() = false;
    }

    fn threads_page(
        &self,
        view: View,
        label_id: Option<&str>,
        limit: usize,
        page: Option<&str>,
    ) -> Result<(Vec<Summary>, Option<String>)> {
        self.page(view, label_id, limit, page, false)
    }

    fn lists_messages(&self) -> bool {
        true
    }

    /// A page is made from the index in a pass over every folder shown (All Mail's: all of
    /// them), about as long for 500 rows as for 50.
    fn fill_page(&self) -> usize {
        500
    }

    /// From the index, as `threads_page`: a row for each Message-ID (`message_summaries`),
    /// whichever folders its copies are in.
    fn messages_page(
        &self,
        view: View,
        label_id: Option<&str>,
        limit: usize,
        page: Option<&str>,
    ) -> Result<(Vec<Summary>, Option<String>)> {
        self.page(view, label_id, limit, page, true)
    }

    /// From the index in one pass over it, as `summaries`. No command, once the folders
    /// are known.
    fn message_rows(
        &self,
        threads: &[String],
        recipient: bool,
    ) -> Result<Vec<Option<Vec<Summary>>>> {
        let folders = self.known_folders()?;
        let wanted: HashSet<&str> = threads.iter().map(String::as_str).collect();
        let tags = self.keeps_tags();
        let state = self.state.lock().unwrap();
        let mut copies: HashMap<&str, Vec<(&Folder, &Entry)>> = HashMap::new();
        for folder in &folders {
            if let Some(known) = state.folders.get(&folder.name) {
                for entry in known.messages.values() {
                    if wanted.contains(entry.thread.as_str()) {
                        copies
                            .entry(&entry.thread)
                            .or_default()
                            .push((folder, entry));
                    }
                }
            }
        }
        Ok(threads
            .iter()
            .map(|id| {
                copies.get(id.as_str()).map(|copies| {
                    message_summaries(id, copies, recipient)
                        .into_iter()
                        .map(|row| tagged(row, tags))
                        .collect()
                })
            })
            .collect())
    }

    /// Its copies' one message, read as `thread` reads each (the copy outside Trash when
    /// there is one).
    fn message(&self, id: &str) -> Result<Message> {
        let (thread, Some(message)) = row_parts(id)? else {
            bail!("unexpected message id");
        };
        let folders = self.known_folders()?;
        let copies = of_message(&self.copies_in(&folders, thread), Some(message));
        self.read_copies(copies)?.pop().ok_or_else(|| {
            anyhow!(crate::mail::Answered::gone(
                "That message is not here any more."
            ))
        })
    }

    /// The index first (every listed message's Message-ID, no network), then a UID SEARCH
    /// HEADER Message-ID in the folders most likely to hold it, a group at a time, stopping
    /// at the first that does (`find_places`); what is found is indexed as a search's is.
    fn find_message(&self, message_id: &str) -> Result<Option<String>> {
        let Some(id) = crate::mail::normal_message_id(message_id) else {
            return Ok(None);
        };
        if let Some(thread) = self.indexed_thread(&id) {
            return Ok(Some(thread));
        }
        let criteria = format!("HEADER Message-ID {}", quote(&id)?);
        self.with(true, |connection| {
            let folders = self.folders(connection)?;
            let gmail = self.gmail_way(&folders).is_some();
            for group in find_places(&folders, gmail) {
                let (found, _) = self.search_folders(connection, &group, &criteria)?;
                if let Some((thread, _)) = found.into_iter().next() {
                    return Ok(Some(thread));
                }
            }
            Ok(None)
        })
    }

    /// The messages (not conversations) that match, so not exact as conversations. Right
    /// after the same search (within `SEARCH_TOTAL_FRESH`), the total it found, with no
    /// command sent; otherwise counted by SEARCH alone in the folders a search looks in.
    /// An empty query, or one with nothing IMAP can search for, finds nothing: exactly 0,
    /// with no command sent.
    fn search_count(&self, query: &str) -> Result<Option<SearchCount>> {
        if query.trim().is_empty() {
            return Ok(Some(SearchCount::NONE));
        }
        let query = Query::parse(query)?;
        let Some(criteria) = self.criteria(&query)? else {
            return Ok(Some(SearchCount::NONE));
        };
        let results = match self.kept_total(&query.to_string()) {
            Some(total) => total,
            None => self.with(true, |connection| self.count(connection, &query, &criteria))?,
        };
        Ok(Some(SearchCount {
            results,
            exact: false,
        }))
    }

    fn page_after(
        &self,
        view: View,
        label_id: Option<&str>,
        count: usize,
    ) -> Result<Option<String>> {
        let rows = self.with(true, |connection| {
            self.listed(
                connection,
                view,
                label_id,
                None,
                count + 1,
                false,
                &mut false,
            )
        })?;
        Ok((rows.len() > count).then(|| PageFrom::after(&rows[count - 1])))
    }

    /// The newest messages of Sent or the inbox, a page at a time, older than the UID in
    /// `page`. Only their From, To, Cc and Date, read without marking anything read.
    fn people_page(&self, sent: bool, page: Option<&str>) -> Result<(Vec<Met>, Option<String>)> {
        let below: u32 = match page {
            Some(page) => page.parse().context("unexpected page token")?,
            None => u32::MAX,
        };
        self.with(true, |connection| {
            let role = if sent { Role::Sent } else { Role::Inbox };
            let Some(folder) = self.folder(connection, role)? else {
                return Ok((Vec::new(), None));
            };
            let mailbox = Self::select(connection, &folder.name)?;
            // Newest first, a page at a time, by position (`newest_uids`).
            let (mut uids, whole) = if below == u32::MAX {
                newest_uids(&mut connection.session, mailbox.exists, 0, PEOPLE_PAGE)?
            } else {
                uids_before(&mut connection.session, below, PEOPLE_PAGE)?
            };
            uids.reverse();
            let more = !whole && !uids.is_empty();
            let mut people = Vec::new();
            let take = &mut |_, fetched: &::imap::types::Fetches| {
                for fetch in fetched.iter() {
                    let Some(headers) = fetch.header().and_then(crate::mime::headers) else {
                        continue;
                    };
                    let timestamp_ms = crate::mail::shown_time(
                        Some(headers.timestamp_ms),
                        fetch.internal_date().map_or(0, |d| d.timestamp_millis()),
                    );
                    people.push(Met {
                        from: headers.from,
                        to: headers.to,
                        cc: headers.cc,
                        timestamp_ms,
                        sent,
                    });
                }
            };
            self.fetch_readable(
                connection,
                &folder.name,
                &uids,
                PEOPLE_FETCH,
                None,
                &[],
                take,
            )?;
            let next = uids.last().filter(|_| more).map(u32::to_string);
            Ok((people, next))
        })
    }

    fn summary(&self, id: &str, recipient: bool) -> Result<Summary> {
        if !is_thread_id(id) {
            bail!("unexpected thread id");
        }
        let folders = self.known_folders()?;
        let copies = self.copies_in(&folders, id);
        if copies.is_empty() {
            bail!(crate::mail::Answered::gone(
                "That conversation is not here any more."
            ));
        }
        let copies: Vec<(&Folder, &Entry)> = copies.iter().map(|(f, _, e)| (f, e)).collect();
        Ok(tagged(summary(id, &copies, recipient), self.keeps_tags()))
    }

    /// From the index in one pass over it, rather than one pass a thread: the change feed
    /// asks for every thread it names at once. No command, once the folders are known.
    fn summaries(&self, ids: &[String], recipient: bool) -> Result<Vec<Option<Summary>>> {
        let folders = self.known_folders()?;
        let wanted: HashSet<&str> = ids.iter().map(String::as_str).collect();
        let tags = self.keeps_tags();
        let state = self.state.lock().unwrap();
        let mut copies: HashMap<&str, Vec<(&Folder, &Entry)>> = HashMap::new();
        for folder in &folders {
            if let Some(known) = state.folders.get(&folder.name) {
                for entry in known.messages.values() {
                    if wanted.contains(entry.thread.as_str()) {
                        copies
                            .entry(&entry.thread)
                            .or_default()
                            .push((folder, entry));
                    }
                }
            }
        }
        Ok(ids
            .iter()
            .map(|id| {
                copies
                    .get(id.as_str())
                    .map(|copies| tagged(summary(id, copies, recipient), tags))
            })
            .collect())
    }

    fn thread(&self, id: &str) -> Result<Vec<Message>> {
        if !is_thread_id(id) {
            bail!("unexpected thread id");
        }
        let (copies, found) = self.with_free(|connection| {
            // A thread's replies are in Sent and Drafts, which the first page did not wait
            // for: indexed now when the feed has not yet.
            let folders = self.folders(connection)?;
            // A shared mailbox's thread has its replies in that mailbox's Sent and Drafts.
            let place: Vec<Folder> = self
                .copies_in(&folders, id)
                .into_iter()
                .map(|(folder, _, _)| folder)
                .find(|folder| folder.shared.is_some())
                .into_iter()
                .collect();
            let replies: Vec<Folder> = first_folders(&place, &folders);
            self.ensure_indexed(connection, &replies)?;
            let copies = self.copies_in(&folders, id);
            // An old thread's replies may be older than Sent and Drafts are indexed back to.
            let searches =
                searches_replies(self.gmail_way(&folders).is_some(), crate::quota::current());
            if searches && self.older_replies(connection, &replies, id, &copies)? {
                return Ok((self.copies_in(&folders, id), true));
            }
            Ok((copies, false))
        })?;
        if found {
            self.save();
        }
        self.read_copies(copies)
    }

    /// In the background (the fill), each thread's copies as `thread` finds them, then
    /// their messages a few requests for each folder (`Fetcher::sizes`, `Fetcher::raws`)
    /// rather than one or two for each message. Only as many threads as come within
    /// `RAWS_A_STEP` bytes (the first always): the rest are for the next step. Otherwise
    /// one thread at a time, as `thread`.
    fn threads(&self, ids: &[String]) -> Vec<Result<Vec<Message>>> {
        if crate::quota::current() != crate::quota::Priority::Background {
            return ids.iter().map(|id| self.thread(id)).collect();
        }
        let all_fail = |error: anyhow::Error| {
            let mut errors = crate::mail::Errors::new(error);
            ids.iter().map(|_| Err(errors.next())).collect()
        };
        let looked = self.with_free(|connection| {
            let folders = self.folders(connection)?;
            let mut all = Vec::new();
            for id in ids {
                if !is_thread_id(id) {
                    all.push(None);
                    continue;
                }
                let place: Vec<Folder> = self
                    .copies_in(&folders, id)
                    .into_iter()
                    .map(|(folder, _, _)| folder)
                    .find(|folder| folder.shared.is_some())
                    .into_iter()
                    .collect();
                self.ensure_indexed(connection, &first_folders(&place, &folders))?;
                all.push(Some(self.copies_in(&folders, id)));
            }
            Ok(all)
        });
        let copies = match looked {
            Ok(copies) => copies,
            // Paused, offline, signed out, the rate limit: every thread waits. Any other
            // failure: one thread at a time, so only the one that fails is passed over.
            Err(error) => match fails_all(error) {
                Some(error) => return all_fail(error),
                None => return ids.iter().map(|id| self.thread(id)).collect(),
            },
        };
        let chosen: Vec<Vec<(Folder, u32)>> = copies
            .iter()
            .map(|copies| {
                let copies = copies.clone().unwrap_or_default();
                one_copy_each(copies)
                    .into_values()
                    .map(|(folder, uid, _)| (folder, uid))
                    .collect()
            })
            .collect();
        let validity = |folder: &Folder| {
            let state = self.state.lock().unwrap();
            state
                .folders
                .get(&folder.name)
                .map_or(0, |k| k.uid_validity)
        };
        let mut sizes: HashMap<(String, u32), usize> = HashMap::new();
        let mut slims: HashMap<(String, u32), Slim> = HashMap::new();
        for (folder, uids) in by_folder(&chosen) {
            let validity = validity(&folder);
            match self.with_free(|c| c.fetcher().sizes(&folder.name, validity, &uids)) {
                Ok(got) => sizes.extend(
                    got.into_iter()
                        .map(|(uid, size)| ((folder.name.clone(), uid), size)),
                ),
                Err(error) => {
                    if let Some(error) = fails_all(error) {
                        return all_fail(error);
                    }
                }
            }
            // The large ones: how to fetch each without its large files.
            let large: Vec<u32> = uids
                .iter()
                .copied()
                .filter(|uid| sizes.get(&(folder.name.clone(), *uid)) > Some(&SLIM_FROM))
                .collect();
            if large.is_empty() {
                continue;
            }
            let looked = self.with_free(|connection| {
                let take = &mut |at: u32, fetched: &::imap::types::Fetches| {
                    for fetch in fetched.iter().filter(|_| at == validity) {
                        if let (Some(uid), Some(structure)) = (fetch.uid, fetch.bodystructure())
                            && let Some(slim) = Slim::of(structure)
                        {
                            slims.insert((folder.name.clone(), uid), slim);
                        }
                    }
                };
                self.fetch_readable(
                    connection,
                    &folder.name,
                    &large,
                    "(UID BODYSTRUCTURE)",
                    None,
                    &[],
                    take,
                )
            });
            if let Err(error) = looked
                && let Some(error) = fails_all(error)
            {
                return all_fail(error);
            }
        }
        let size = |folder: &Folder, uid: u32| {
            let key = (folder.name.clone(), uid);
            slims
                .get(&key)
                .map(|slim| slim.bytes)
                .or(sizes.get(&key).copied())
        };
        let mut bytes = 0;
        let taken = chosen
            .iter()
            .position(|messages| {
                bytes += messages
                    .iter()
                    .filter_map(|(folder, uid)| size(folder, *uid))
                    .sum::<usize>();
                bytes > RAWS_A_STEP
            })
            .map_or(chosen.len(), |past| past.max(1));
        let mut fetched = HashMap::new();
        for (folder, uids) in by_folder(&chosen[..taken]) {
            let validity = validity(&folder);
            let (slim, whole): (Vec<u32>, Vec<u32>) = uids
                .into_iter()
                .partition(|uid| slims.contains_key(&(folder.name.clone(), *uid)));
            let sized: Vec<(u32, usize)> = whole
                .into_iter()
                .filter_map(|uid| Some((uid, size(&folder, uid)?)))
                .collect();
            let raws = self.with_free(|c| {
                let mut raws = c.fetcher().raws(&folder.name, validity, &sized)?;
                for uid in &slim {
                    crate::quota::go_on()?;
                    let plan = &slims[&(folder.name.clone(), *uid)];
                    if let Some(raw) = c.fetcher().slim(&folder.name, validity, *uid, plan)? {
                        raws.insert(*uid, raw);
                    }
                }
                Ok(raws)
            });
            match raws {
                Ok(raws) => fetched.extend(raws.into_iter().map(|(uid, raw)| {
                    self.downloaded
                        .fetch_add(raw.len() as u64, Ordering::Relaxed);
                    (message_key(&folder.name, validity, uid), Arc::new(raw))
                })),
                Err(error) => {
                    if let Some(error) = fails_all(error) {
                        return all_fail(error);
                    }
                }
            }
        }
        copies
            .into_iter()
            .take(taken)
            .map(|copies| match copies {
                Some(copies) => self.read_copies_from(copies, &mut fetched),
                None => Err(anyhow!("unexpected thread id")),
            })
            .collect()
    }

    fn fill_threads(&self) -> usize {
        50
    }

    fn download(&self, message_id: &str, attachment_id: &str) -> Result<Vec<u8>> {
        self.part(&self.raw(message_id)?, attachment_id)
    }

    fn change(&self, id: &str, change: Change) -> Result<()> {
        self.change_many(&[id.to_string()], change)
            .pop()
            .expect("one result for one thread")
    }

    /// A message row's id (`mail::message_row_id`) changes that message's copies alone.
    fn change_many(&self, ids: &[String], change: Change) -> Vec<Result<()>> {
        let parts: Vec<Result<(&str, Option<&str>)>> = ids.iter().map(|id| row_parts(id)).collect();
        let threads: Vec<&str> = parts.iter().flatten().map(|(thread, _)| *thread).collect();
        // Done with a label to add: whether each thread has it already (`gmail_archive`).
        let labelled = change == Change::Archive && self.gmail_archive().is_some();
        let copies = if matches!(change, Change::Trash | Change::Spam) || labelled {
            let looked = self.with(true, |connection| {
                let folders = self.folders(connection)?;
                Ok(self.copies_of(&folders, threads.iter().copied()))
            });
            match looked {
                Ok(copies) => copies,
                Err(error) => {
                    let mut errors = Errors::new(error);
                    return ids.iter().map(|_| Err(errors.next())).collect();
                }
            }
        } else {
            HashMap::new()
        };
        let items: Vec<Relabel> = ids
            .iter()
            .zip(&parts)
            .map(|(id, parts)| match parts {
                Ok((thread, message)) => {
                    let copies = copies.get(*thread).map_or(&[][..], Vec::as_slice);
                    let copies = copies_in_place(of_message(copies, *message));
                    self.relabel_for(thread, *message, change, &copies)
                }
                // Refused as it is (`plan_relabel`).
                Err(_) => Relabel::of(id, &[], &[]),
            })
            .collect();
        self.relabel_all(&items)
    }

    fn draft_for_thread(&self, thread_id: &str) -> Result<Draft> {
        if !is_thread_id(thread_id) {
            bail!("unexpected thread id");
        }
        let copies = self.with(true, |connection| {
            if let Some(drafts) = self.folder(connection, Role::Drafts)? {
                self.sync_folder(connection, &drafts)?;
            }
            self.copies(connection, thread_id)
        })?;
        let (folder, uid, _) = copies
            .into_iter()
            .filter(|c| c.0.role == Role::Drafts)
            .max_by_key(|c| c.2.timestamp_ms)
            .ok_or_else(|| {
                anyhow!(crate::mail::Answered::gone(
                    "That draft is not here any more."
                ))
            })?;
        let validity = self
            .state
            .lock()
            .unwrap()
            .folders
            .get(&folder.name)
            .map_or(0, |k| k.uid_validity);
        let key = message_key(&folder.name, validity, uid);
        let raw = self.raw(&key)?;
        crate::mime::draft(&raw, &key, &key, thread_id, &self.keys())
            .ok_or_else(|| anyhow!("That draft could not be read."))
    }

    fn draft(&self, id: &str) -> Result<Draft> {
        let (folder, _, uid) = parse_key(id)?;
        let thread = self.with(true, |connection| {
            let drafts = self.folder(connection, Role::Drafts)?;
            if drafts.as_ref().is_none_or(|d| d.name != folder) {
                bail!("unexpected draft id");
            }
            Ok(self.thread_of(&folder, uid))
        })?;
        let raw = self.raw(id).map_err(|error| {
            if crate::mail::is_gone(&error) {
                DraftGone.into()
            } else {
                error
            }
        })?;
        crate::mime::draft(
            &raw,
            id,
            id,
            thread.as_deref().unwrap_or_default(),
            &self.keys(),
        )
        .ok_or_else(|| anyhow!("That draft could not be read."))
    }

    fn save_draft(&self, id: Option<&str>, outgoing: &Outgoing) -> Result<SavedDraft> {
        let extra = self.kept_files(outgoing)?;
        let from = self.sender(outgoing);
        let message_id = crate::mail::new_message_id(&from.address)?;
        let raw = outgoing.to_rfc822_from(&from, &message_id, true, &extra, &self.keys())?;
        let key = self
            .append(
                Role::Drafts,
                &raw,
                &message_id,
                &[::imap::types::Flag::Draft, ::imap::types::Flag::Seen],
            )?
            .ok_or_else(|| anyhow!("The draft was saved, but the server did not say where."))?;
        {
            let mut saved = self.saved_drafts.lock().unwrap();
            saved.truncate(SAVED_DRAFTS_KEPT - 1);
            saved.push_front((key.clone(), message_id.clone()));
        }
        if let Some(old) = id {
            let _ = self.remove_draft(old);
        }
        self.writes.fetch_add(1, Ordering::Relaxed);
        self.drafts_changed();
        let thread_id = parse_key(&key)
            .ok()
            .and_then(|(folder, _, uid)| self.thread_of(&folder, uid))
            .unwrap_or_default();
        Ok(SavedDraft {
            id: key,
            message_id,
            thread_id,
        })
    }

    fn send_draft(&self, id: &str, outgoing: &Outgoing) -> Result<()> {
        self.send_with_copy(Some(id), outgoing).map(|_| ())
    }

    fn keep_as_draft(&self, id: Option<&str>, outgoing: &Outgoing) -> Result<SavedDraft> {
        self.save_draft(id, outgoing)
    }

    fn send_saved_draft(&self, id: &str) -> Result<()> {
        self.send_saved_with_copy(id).map(|_| ())
    }

    fn send_saved_with_copy(&self, id: &str) -> Result<SentCopy> {
        let raw = self.raw(id).map_err(crate::mail::before_sending)?;
        let draft = crate::mime::draft(&raw, id, id, "", &self.keys())
            .ok_or_else(|| anyhow!("That draft could not be read."))
            .map_err(crate::mail::before_sending)?;
        // A draft asking for S/MIME was saved for its writer alone (`smime::seal`): it is
        // sealed for its recipients now.
        if draft.protection.any() {
            return self.send_with_copy(Some(id), &Outgoing::from(&draft));
        }
        let mut recipients = Vec::new();
        for list in [&draft.to, &draft.cc, &draft.bcc] {
            recipients.extend(crate::mail::addresses(list).map_err(crate::mail::before_sending)?);
        }
        let (raw, message_id) = match header_message_id(&raw) {
            Some(id) => (raw, id),
            None => {
                // Use the very same id on the wire and for the subsequent Sent search.
                let id = crate::mail::new_message_id(&self.email)
                    .map_err(crate::mail::before_sending)?;
                let mut message = format!("Message-ID: {id}\r\n").into_bytes();
                message.extend_from_slice(&raw);
                (message.into(), id)
            }
        };
        self.deliver(&raw, &recipients, &message_id, Some(id))
    }

    fn delete_draft(&self, id: &str) -> Result<()> {
        self.remove_draft(id)?;
        self.drafts_changed();
        Ok(())
    }

    fn send_message(&self, outgoing: &Outgoing) -> Result<()> {
        self.send_with_copy(None, outgoing).map(|_| ())
    }

    fn retry_sent_copies(&self) -> Option<SentCopy> {
        self.retry_copies()
    }

    fn send_with_copy(&self, draft: Option<&str>, outgoing: &Outgoing) -> Result<SentCopy> {
        let (to, cc, bcc) = outgoing.recipients().map_err(crate::mail::before_sending)?;
        let extra = self
            .kept_files(outgoing)
            .map_err(crate::mail::before_sending)?;
        let from = self.sender(outgoing);
        let message_id = crate::mail::new_message_id(&from.address)?;
        let message = outgoing
            .to_rfc822_with_bcc_from(&from, &message_id, false, &extra, &self.keys())
            .map_err(crate::mail::before_sending)?;
        let recipients: Vec<String> = to.into_iter().chain(cc).chain(bcc).collect();
        self.deliver(&message, &recipients, &message_id, draft)
    }

    fn empty_bin(&self, bin: crate::mail::Bin) -> Result<usize> {
        let role = match bin {
            crate::mail::Bin::Trash => Role::Trash,
            crate::mail::Bin::Spam => Role::Junk,
        };
        let (deleted, emptied) = self.with(false, |connection| {
            let mut deleted = 0;
            let mut emptied = Vec::new();
            for folder in self
                .folders(connection)?
                .into_iter()
                .filter(|f| f.role == role)
            {
                let mailbox = Self::select(connection, &folder.name)?;
                if mailbox.exists > 0 {
                    connection
                        .session
                        .store("1:*", "+FLAGS.SILENT (\\Deleted)")?;
                    connection.session.expunge()?;
                    deleted += mailbox.exists as usize;
                }
                emptied.push(folder);
            }
            Ok((deleted, emptied))
        })?;
        self.writes.fetch_add(1, Ordering::Relaxed);
        // Read again, so the feed and the rows have it.
        self.with(true, |connection| {
            for folder in &emptied {
                self.sync_folder(connection, folder)?;
            }
            Ok(())
        })?;
        self.save();
        Ok(deleted)
    }

    /// A message row's id (`mail::message_row_id`) deletes that message's copies alone.
    fn delete_thread(&self, id: &str) -> Result<()> {
        let (id, message) = row_parts(id)?;
        let mut touched = HashSet::new();
        self.with(false, |connection| {
            let copies = of_message(&self.copies(connection, id)?, message);
            if copies.is_empty() && message.is_some() {
                bail!(crate::mail::Answered::gone(
                    "That message is not here any more."
                ));
            }
            for copy in copies {
                self.delete_copy(connection, &copy)?;
                touched.insert(copy.0.name.clone());
            }
            Ok(())
        })?;
        self.writes.fetch_add(1, Ordering::Relaxed);
        self.after_change(id, &touched)
    }

    fn labels(&self) -> Result<Vec<Label>> {
        let folders = self.with(true, |connection| {
            *self.folders.lock().unwrap() = None;
            self.folders(connection)
        })?;
        let hierarchy = self.hierarchy.lock().unwrap().clone();
        let namespaces = self.namespaces.lock().unwrap().clone().unwrap_or_default();
        let proton = self.is_bridge();
        let mut labels: Vec<Label> = folders
            .into_iter()
            .filter(|f| matches!(f.role, Role::Label | Role::Shared))
            .map(|f| folder_label(f, &hierarchy, &namespaces, proton, &self.servers.imap.host))
            .collect();
        if self.keeps_tags() {
            labels.extend(
                self.known_tags()
                    .into_iter()
                    .map(|(key, (_, name))| Label::tag(tag_id(&key), name)),
            );
        }
        crate::listing::sort_labels(&mut labels);
        Ok(labels)
    }

    /// Where the server lets a client make its own keywords (the inbox's PERMANENTFLAGS
    /// have `\*`), on a server that is not Gmail's or Proton Mail Bridge, and that keeps
    /// a message in more than one folder (`folders_only`).
    fn keeps_tags(&self) -> bool {
        self.reads_keywords()
            && !self.folders_only()
            && self.state.lock().unwrap().keywords_ok == Some(true)
    }

    /// Known here (`State::tags`) until a message gets it: nothing goes to the server.
    fn create_tag(&self, name: &str) -> Result<Label> {
        if !self.keeps_tags() {
            bail!("This mail server does not keep tags.");
        }
        let keyword = tag_keyword(name)?;
        let key = keyword_key(&keyword);
        let shown = {
            let mut state = self.state.lock().unwrap();
            if !state.tags.contains_key(&key) && state.tags.len() >= TAGS_MOST {
                bail!("There are too many tags to make another.");
            }
            state.tags_gone.remove(&key);
            // One the account has already (in another case) keeps its name.
            let new = !state.tags.contains_key(&key);
            let spelling = state.tags.entry(key.clone()).or_insert(keyword).clone();
            if new && tag_name(&spelling) != name.trim() {
                state.tag_names.insert(key.clone(), name.trim().to_string());
            }
            state.tag_shown(&key, &spelling)
        };
        self.save();
        Ok(Label::tag(tag_id(&key), shown))
    }

    fn role_folders(&self) -> Vec<(crate::mail::Role, Label)> {
        let folders = self.listed.lock().unwrap().clone();
        if self.servers.is_gmail() {
            return Vec::new();
        }
        let hierarchy = self.hierarchy.lock().unwrap().clone();
        let namespaces = self.namespaces.lock().unwrap().clone().unwrap_or_default();
        let proton = self.is_bridge();
        crate::settings::Mailboxes::ROLES
            .into_iter()
            .filter_map(|role| {
                let folder = folders
                    .iter()
                    .find(|f| f.shared.is_none() && f.role == Role::of(role))?;
                let as_label = Folder::own(folder.name.clone(), Role::Label);
                let label = folder_label(
                    as_label,
                    &hierarchy,
                    &namespaces,
                    proton,
                    &self.servers.imap.host,
                );
                Some((role, label))
            })
            .collect()
    }

    fn folders_only(&self) -> bool {
        // Gmail keeps a message in every folder of its labels, whatever a copy to its
        // Trash (which takes it out of every label) once seemed to say.
        self.servers.imap.is_zoho()
            || (!self.servers.is_gmail() && self.state.lock().unwrap().one_folder)
    }

    /// A new folder, by its path ("Parent/Child" makes it inside Parent, which the server
    /// makes too when it is not there). On Proton Mail Bridge, which makes the user's own
    /// only inside its Folders or Labels, one named outside them is made a folder.
    fn create_label(&self, name: &str) -> Result<Label> {
        let (encoded, name) = self.with(false, |connection| {
            self.folders(connection)?;
            let path = label_path(name)?.join("/");
            let name = if self.is_bridge() {
                bridge_name(&path, Proton::Folders)?
            } else {
                path
            };
            let encoded = self.hierarchy.lock().unwrap().folder(&name)?;
            connection.session.create(&encoded)?;
            *self.folders.lock().unwrap() = None;
            Ok((encoded, name))
        })?;
        Ok(Label {
            id: label_id(&encoded),
            proton: Proton::part(&name)
                .filter(|_| self.is_bridge())
                .map(|(place, _)| place),
            name,
            color: None,
            shared: None,
            fixed: false,
            kind: crate::mail::LabelKind::Folder,
        })
    }

    /// Renames a folder by its path: a new path moves it inside another folder, or back to
    /// the top. The server moves the folders inside it along (RFC 3501's RENAME), and what is
    /// known of each goes with it.
    fn rename_label(&self, id: &str, name: &str) -> Result<()> {
        if id.starts_with('k') {
            return self.rename_tag(&tag_of_label(id)?, name);
        }
        let from = folder_of_label(id)?;
        let (to, separator) = self.with(false, |connection| {
            if self
                .folders(connection)?
                .iter()
                .any(|f| f.name == from && f.shared.is_some())
            {
                bail!(SHARED_FOLDER);
            }
            let hierarchy = self.hierarchy.lock().unwrap().clone();
            if server_folder(&self.servers.imap.host, &hierarchy.path(&from)) {
                bail!(SERVER_FOLDER);
            }
            // On Proton Mail Bridge, a new path outside its Folders and Labels stays in the
            // one it was in: a folder stays a folder and a label a label.
            let place = Proton::part(&hierarchy.path(&from))
                .filter(|_| self.is_bridge())
                .map(|(place, _)| place);
            let name = match place {
                Some(place) => {
                    let name = bridge_name(name, place)?;
                    if Proton::part(&name).map(|(to, _)| to) != Some(place) {
                        bail!(
                            "On Proton Mail, a folder cannot become a label, or a label a folder."
                        );
                    }
                    name
                }
                None => name.to_string(),
            };
            let to = hierarchy.folder(&name)?;
            if to != from && to.starts_with(&format!("{from}{}", hierarchy.separator)) {
                bail!("A folder cannot go inside itself.");
            }
            connection.selected = None;
            connection.session.rename(&from, &to)?;
            *self.folders.lock().unwrap() = None;
            Ok((to, hierarchy.separator))
        })?;
        let mut state = self.state.lock().unwrap();
        let inside = format!("{from}{separator}");
        let moved: Vec<String> = state
            .folders
            .keys()
            .filter(|name| **name == from || name.starts_with(&inside))
            .cloned()
            .collect();
        for old in moved {
            if let Some(known) = state.folders.remove(&old) {
                state
                    .folders
                    .insert(format!("{to}{}", &old[from.len()..]), known);
            }
        }
        Ok(())
    }

    fn delete_label(&self, id: &str) -> Result<()> {
        if id.starts_with('k') {
            return self.retag(&tag_of_label(id)?, None);
        }
        let folder = folder_of_label(id)?;
        self.with(false, |connection| {
            let role = self
                .folders(connection)?
                .into_iter()
                .find(|f| f.name == folder)
                .map(|f| f.role);
            let path = self.hierarchy.lock().unwrap().path(&folder);
            match role {
                Some(Role::Label) if server_folder(&self.servers.imap.host, &path) => {
                    bail!(SERVER_FOLDER)
                }
                Some(Role::Label) => {}
                Some(Role::Shared) => bail!(SHARED_FOLDER),
                Some(_) => bail!(SERVER_FOLDER),
                None => bail!(crate::mail::Answered::gone(
                    "That folder is not here any more."
                )),
            }
            if connection.selected.as_deref() == Some(folder.as_str()) {
                let _ = connection.session.close();
                connection.selected = None;
            }
            connection.session.delete(&folder)?;
            *self.folders.lock().unwrap() = None;
            Ok(())
        })?;
        self.state.lock().unwrap().folders.remove(&folder);
        self.save();
        Ok(())
    }

    fn add_label(&self, id: &str, label_id: &str) -> Result<()> {
        self.relabel_thread(id, &[label_id], &[])
    }

    fn remove_label(&self, id: &str, label_id: &str) -> Result<()> {
        self.relabel_thread(id, &[], &[label_id])
    }

    fn relabel(&self, id: &str, add: &[&str], remove: &[&str]) -> Result<()> {
        self.relabel_thread(id, add, remove)
    }

    fn relabel_many(&self, ids: &[String], add: &[&str], remove: &[&str]) -> Vec<Result<()>> {
        let items: Vec<Relabel> = ids
            .iter()
            .map(|id| match row_parts(id) {
                Ok((thread, message)) => Relabel {
                    message: message.map(str::to_string),
                    ..Relabel::of(thread, add, remove)
                },
                // Refused as it is (`plan_relabel`).
                Err(_) => Relabel::of(id, add, remove),
            })
            .collect();
        self.relabel_all(&items)
    }

    /// Each folder's STATUS (MESSAGES UNSEEN) (`folder_by_folder`).
    fn counts(&self, label_ids: &[String]) -> HashMap<String, (u32, u32)> {
        let Ok(folders) = self.with(true, |connection| self.folders(connection)) else {
            return HashMap::new();
        };
        let mut counts = self.tag_counts(&folders, label_ids);
        let asked: Vec<(&String, &Folder)> = label_ids
            .iter()
            .filter_map(|id| Some((id, folders.iter().find(|f| &f.label() == id)?)))
            .collect();
        self.folder_by_folder(
            asked.iter().map(|(_, folder)| *folder),
            "(MESSAGES UNSEEN)",
            |folder, status| {
                let Some((id, _)) = asked.iter().find(|(_, f)| f.name == folder.name) else {
                    return;
                };
                let counted = match status.unseen.unwrap_or(0) {
                    _ if folder.role_in_place() == Role::Drafts => (0, status.exists),
                    0 => (0, 0),
                    unseen => (
                        unread_threads(
                            self.state.lock().unwrap().folders.get(&folder.name),
                            unseen,
                        ),
                        0,
                    ),
                };
                counts.insert((*id).clone(), counted);
            },
        );
        self.clock.counted(counts.keys());
        counts
    }

    fn count_clock(&self) -> Option<&crate::listing::CountClock> {
        Some(&self.clock)
    }

    /// The user's own folders' unread (STATUS UNSEEN, as threads where they are indexed):
    /// a message is in one folder, so none is counted twice. The inbox, Sent, Drafts, Trash,
    /// Junk and Archive are not the user's own, and Blocked's mail is put away. On Gmail's
    /// servers a message is in the folder of each of its labels, so there it is one search
    /// of All Mail instead; without All Mail (unticked in Gmail's "Show in IMAP"), the same
    /// search in each label's folder (`gmail_elsewhere_by_folder`). Elsewhere, each
    /// folder's STATUS UNSEEN (`folder_by_folder`).
    fn unread_elsewhere(&self) -> Result<u32> {
        let (folders, hierarchy) = self.with(true, |connection| {
            Ok((
                self.folders(connection)?,
                self.hierarchy.lock().unwrap().clone(),
            ))
        })?;
        let own = own_folders(&folders, &hierarchy);
        if self.servers.is_gmail() {
            let blocked: Vec<String> = folders
                .iter()
                .filter(|f| f.role == Role::Label)
                .map(|f| hierarchy.path(&f.name))
                .filter(|name| crate::blocking::is_label(name))
                .collect();
            let query = crate::gmail::elsewhere_query(blocked.iter().map(String::as_str));
            let criteria = gmail_search(&query)?;
            if let Some(all) = folders.iter().find(|f| f.role == Role::All) {
                return self.with(true, |connection| {
                    let uids = Self::search_uids(connection, all, &criteria)?;
                    Ok(threads_of(&uids, |uid| self.thread_of(&all.name, uid)))
                });
            }
            if !self
                .no_all_mail_said
                .swap(true, std::sync::atomic::Ordering::Relaxed)
            {
                eprintln!(
                    "nimbra: All Mail not shown in IMAP; counting each label's folder instead"
                );
            }
            // Every label's folder is selected and searched: only when due, else the last.
            let (now, seq) = (Instant::now(), self.state.lock().unwrap().seq);
            let kept =
                self.elsewhere_kept
                    .lock()
                    .unwrap()
                    .fresh(now, seq, crate::listing::COUNT_EVERY);
            if let Some(unread) = kept {
                return Ok(unread);
            }
            let unread = self.gmail_elsewhere_by_folder(&own, &criteria)?;
            self.elsewhere_kept.lock().unwrap().keep(now, seq, unread);
            return Ok(unread);
        }
        let mut unread = 0u32;
        self.folder_by_folder(own.iter().copied(), "(UNSEEN)", |folder, status| {
            let unseen = status.unseen.unwrap_or(0);
            if unseen > 0 {
                let threads =
                    unread_threads(self.state.lock().unwrap().folders.get(&folder.name), unseen);
                unread = unread.saturating_add(threads);
            }
        });
        Ok(unread)
    }
}

impl Client {
    /// STATUS `items` of each of `folders`, handed to `found` as it comes: all in one
    /// LIST-STATUS where the server has it, else each folder's on the connection on its own
    /// (`with`), so a request someone is waiting for (the next page, a change) goes between
    /// two folders rather than after all of them; opening a message does not wait at all
    /// (`with_free`). A folder whose STATUS fails is left out; a connection that fails
    /// stops it (what was found stays).
    fn folder_by_folder<'a>(
        &self,
        folders: impl IntoIterator<Item = &'a Folder>,
        items: &str,
        mut found: impl FnMut(&Folder, &::imap::types::Mailbox),
    ) {
        // Every folder at once where the server can (`list_statuses`); the rest on their own.
        let mut listed = self
            .with(true, |connection| {
                Ok(list_statuses(
                    &mut connection.session,
                    connection.abilities.list_status,
                    connection.selected.as_deref(),
                    items,
                ))
            })
            .ok()
            .flatten()
            .unwrap_or_default();
        for folder in folders {
            if let Some(status) = listed.remove(&folder.name) {
                found(folder, &status);
                continue;
            }
            let status = self.with(true, |connection| {
                if connection.selected.as_deref() == Some(folder.name.as_str()) {
                    // STATUS is not for the selected folder (RFC 3501).
                    connection.selected = None;
                    let _ = connection.session.close();
                }
                match connection.session.status(&folder.name, items) {
                    Ok(status) => Ok(Some(status)),
                    Err(error) => {
                        let error = anyhow::Error::new(error);
                        if broken(&error) { Err(error) } else { Ok(None) }
                    }
                }
            });
            match status {
                Ok(Some(status)) => found(folder, &status),
                Ok(None) => {}
                Err(_) => return,
            }
            // Lets a request waiting for the connection take it first.
            std::thread::yield_now();
        }
    }

    /// Gmail's unread outside the inbox without All Mail: `criteria` (`elsewhere_query`)
    /// searched in each of the user's label folders, one at a time (`folder_by_folder`'s
    /// way), the threads found counted once where they are indexed (a thread with two
    /// labels is in both folders). A message not indexed yet counts on its own, so one in
    /// two labels' folders, not indexed in either, is counted twice. A folder whose search
    /// fails is left out; a connection that fails stops the count.
    fn gmail_elsewhere_by_folder(&self, own: &[&Folder], criteria: &str) -> Result<u32> {
        let mut found: Vec<(&str, HashSet<u32>)> = Vec::new();
        for folder in own {
            let uids = self.with(true, |connection| {
                match Self::search_uids(connection, folder, criteria) {
                    Ok(uids) => Ok(Some(uids)),
                    Err(error) if broken(&error) => Err(error),
                    Err(_) => Ok(None),
                }
            })?;
            if let Some(uids) = uids {
                found.push((folder.name.as_str(), uids));
            }
            std::thread::yield_now();
        }
        Ok(threads_across(&found, |folder, uid| {
            self.thread_of(folder, uid)
        }))
    }
}

/// How many threads these messages are in: one each where the index knows its thread
/// (`thread`), and a thread of its own for each message not indexed yet.
/// The user's own folders, whose unread count outside the inbox (`unread_elsewhere`):
/// those of no role, but Blocked, whose mail is put away and never counted.
fn own_folders<'a>(folders: &'a [Folder], hierarchy: &Hierarchy) -> Vec<&'a Folder> {
    folders
        .iter()
        .filter(|f| f.role == Role::Label)
        .filter(|f| !crate::blocking::is_label(&hierarchy.path(&f.name)))
        .collect()
}

/// The threads of the UIDs found in several folders (`found`: each folder's name and
/// UIDs), each counted once however many folders hold it (`thread`: its thread where it
/// is indexed); a UID not indexed counts on its own.
fn threads_across(
    found: &[(&str, HashSet<u32>)],
    thread: impl Fn(&str, u32) -> Option<String>,
) -> u32 {
    let mut threads = HashSet::new();
    let mut unknown = 0u32;
    for (folder, uids) in found {
        for &uid in uids {
            match thread(folder, uid) {
                Some(id) => {
                    threads.insert(id);
                }
                None => unknown = unknown.saturating_add(1),
            }
        }
    }
    u32::try_from(threads.len())
        .unwrap_or(u32::MAX)
        .saturating_add(unknown)
}

fn threads_of(uids: &HashSet<u32>, thread: impl Fn(u32) -> Option<String>) -> u32 {
    let mut threads = HashSet::new();
    let mut unknown = 0u32;
    for &uid in uids {
        match thread(uid) {
            Some(id) => {
                threads.insert(id);
            }
            None => unknown += 1,
        }
    }
    (threads.len() as u32).saturating_add(unknown)
}

// ------------------------------------------------------------------ helpers

/// AUTHENTICATE PLAIN: the password goes as base64 over the TLS connection.
struct Plain<'a> {
    username: &'a str,
    password: &'a str,
}

impl ::imap::Authenticator for Plain<'_> {
    type Response = Vec<u8>;
    fn process(&self, _: &[u8]) -> Self::Response {
        let mut response = vec![0];
        response.extend_from_slice(self.username.as_bytes());
        response.push(0);
        response.extend_from_slice(self.password.as_bytes());
        response
    }
}

/// Runs `attempt`, and when it has not ended after `after`, a second one beside it: the
/// first to succeed is the answer (the other's, if it comes, is dropped), or the last error
/// when both fail. For signing in, which on a lost packet can hang until the connection's
/// limit while a new connection signs in in seconds.
fn hedged<T: Send + 'static>(
    after: Duration,
    attempt: impl Fn() -> Result<T> + Send + Sync + 'static,
) -> Result<T> {
    let attempt = Arc::new(attempt);
    let (sender, answers) = std::sync::mpsc::channel();
    let start = |sender: std::sync::mpsc::Sender<Result<T>>| {
        let attempt = attempt.clone();
        std::thread::spawn(move || {
            let _ = sender.send(attempt());
        });
    };
    start(sender.clone());
    match answers.recv_timeout(after) {
        Ok(answer) => return answer,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => bail!("the sign-in ended"),
    }
    eprintln!(
        "nimbra: signing in to the mail server took over {} s; trying a second connection",
        after.as_secs()
    );
    start(sender);
    match answers.recv() {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => answers.recv().unwrap_or(Err(error)),
        Err(_) => bail!("the sign-in ended"),
    }
}

/// A secure connection to the IMAP server: TLS from the start, or after STARTTLS.
fn secure_stream(servers: &Servers) -> Result<TlsStream> {
    let server = &servers.imap;
    match server.security {
        Security::Tls => {
            tls::connect_trusting(&server.host, server.port, server.certificate.as_deref())
        }
        Security::StartTls => starttls(server),
    }
}

/// AUTHENTICATE XOAUTH2. The library sends the command alone and hands each challenge
/// here: the first (empty) gets the sign-in string; a refusal comes as a second one (base64
/// JSON), answered with an empty line, after which the server says NO.
struct XOAuth2 {
    initial: String,
    sent: std::cell::Cell<bool>,
}

impl ::imap::Authenticator for XOAuth2 {
    type Response = Vec<u8>;
    fn process(&self, _: &[u8]) -> Self::Response {
        if self.sent.replace(true) {
            Vec::new()
        } else {
            self.initial.as_bytes().to_vec()
        }
    }
}

/// Signs in over a secure stream. A refused password or token is `SignedOut` (for
/// `account`).
#[cfg(test)]
fn sign_in<S: Read + Write>(
    servers: &Servers,
    secret: &Secret,
    account: &str,
    stream: S,
) -> Result<::imap::Session<S>> {
    sign_in_knowing(servers, secret, account, stream, None).map(|(session, _)| session)
}

/// `sign_in`, with what the server said it can do before signing in when known (`Known`),
/// so it is not asked: and those it said (or that were known), for the next time. Each
/// question saved is a round trip, a second or more on a slow link.
fn sign_in_knowing<S: Read + Write>(
    servers: &Servers,
    secret: &Secret,
    account: &str,
    stream: S,
    known: Option<&[String]>,
) -> Result<(::imap::Session<S>, Vec<String>)> {
    let mut client = ::imap::Client::new(stream);
    let mut told = None;
    if servers.imap.security == Security::Tls {
        let greeting = client
            .read_greeting()
            .map_err(|e| anyhow!(Offline).context(e))?;
        told = greeting_abilities(&greeting);
    }
    let before = match told.or_else(|| known.map(<[String]>::to_vec)) {
        Some(before) => before,
        None => client
            .capabilities()
            .map(|c| ability_names(&c))
            .unwrap_or_default(),
    };
    let mut session = sign_in_with(servers, secret, account, client, &before)?;
    identify(&servers.imap.host, &mut session);
    Ok((session, before))
}

/// NetEase's mail (163.com, 126.com, yeah.net, 188.com, and their VIP and business mail)
/// refuses every SELECT with "Unsafe Login" until the client says who it is with IMAP ID
/// (RFC 2971), on each connection. Only these hosts are told: elsewhere the app does not
/// say what it is.
const SAYS_WHO_TO: [&str; 5] = ["163.com", "126.com", "yeah.net", "188.com", "netease.com"];

/// Whether the server at `host` wants to be told who the client is (`SAYS_WHO_TO`).
fn wants_client_id(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    SAYS_WHO_TO
        .iter()
        .any(|domain| host == *domain || host.ends_with(&format!(".{domain}")))
}

/// Tells a server that wants it who the client is (`wants_client_id`), right after signing
/// in: its name and version, nothing of the device or the account. A refusal is let be:
/// the SELECT after it says what the server wants.
fn identify<S: Read + Write>(host: &str, session: &mut ::imap::Session<S>) {
    if wants_client_id(host) {
        let id = format!(
            "ID (\"name\" \"Nimbra\" \"version\" \"{}\")",
            env!("CARGO_PKG_VERSION")
        );
        let _ = session.run_command_and_read_response(id);
    }
}

/// Signs in on `client`, whose server can do `before` (`Known`).
fn sign_in_with<S: Read + Write>(
    servers: &Servers,
    secret: &Secret,
    account: &str,
    client: ::imap::Client<S>,
    before: &[String],
) -> Result<::imap::Session<S>> {
    let (plain, xoauth2) = (can(before, "AUTH=PLAIN"), can(before, "AUTH=XOAUTH2"));
    let password = match secret {
        Secret::Password(password) => password,
        Secret::Bearer(_) if !xoauth2 => {
            bail!("The mail server does not offer a way to sign in that Nimbra knows.")
        }
        Secret::Bearer(token) => {
            let initial = crate::servers::xoauth2(&servers.username, token)?;
            let signed_in = client.authenticate(
                "XOAUTH2",
                &XOAuth2 {
                    initial,
                    sent: std::cell::Cell::new(false),
                },
            );
            return signed_in_or_refused(signed_in, servers, account, false);
        }
    };
    let plain_answer = Plain {
        username: &servers.username,
        password,
    };
    let signed_in = if plain && can(before, "SASL-IR") {
        // The answer goes with the command (RFC 4959): one round trip, not two.
        use ::imap::Authenticator as _;
        use base64::Engine as _;
        let initial = base64::engine::general_purpose::STANDARD.encode(plain_answer.process(&[]));
        client.authenticate(format!("PLAIN {initial}"), &plain_answer)
    } else if plain {
        client.authenticate("PLAIN", &plain_answer)
    } else {
        client.login(&servers.username, password)
    };
    signed_in_or_refused(signed_in, servers, account, true)
}

/// A folder as the debug log names it: its role, or "a label" for the user's own, whose
/// names stay out of the log.
fn folder_kind(folder: &Folder) -> String {
    match folder.role {
        Role::Label => "a label".into(),
        Role::Shared => "a shared folder".into(),
        role => format!("{role:?}"),
    }
}

/// The session, or why there is none: NO or BAD is a refused sign-in. A refused password
/// (`by_password`, not a token) may be one where the provider wants an app password.
fn signed_in_or_refused<S: Read + Write>(
    signed_in: std::result::Result<::imap::Session<S>, (::imap::Error, ::imap::Client<S>)>,
    servers: &Servers,
    account: &str,
    by_password: bool,
) -> Result<::imap::Session<S>> {
    match signed_in {
        Ok(session) => Ok(session),
        // What the server said goes along (cleaned, short): "enable IMAP first" and the like
        // is what tells someone setting up an account what to do.
        // A server's limits at sign-in (too many connections, the day's bandwidth, a backend
        // down for the moment): busy, not refused, so a password that is right is not held
        // back (`watching::Refusals`).
        Err((error, _)) if limited_by(&error) => {
            Err(anyhow!(RateLimited).context(error.to_string()))
        }
        Err((::imap::Error::No(no), _)) => {
            let said = said(&no.information);
            let app_password = by_password
                .then(|| {
                    crate::mail::NeedsAppPassword::for_refusal(
                        servers.is_gmail(),
                        &servers.imap,
                        &said,
                    )
                })
                .flatten();
            let refused = anyhow!(SignedOut {
                account: account.to_string(),
            })
            .context(ServerSaid(said));
            Err(match app_password {
                Some(needs) => refused.context(needs),
                None => refused,
            })
        }
        Err((::imap::Error::Bad(_), _)) => Err(SignedOut {
            account: account.to_string(),
        }
        .into()),
        Err((error, _)) => Err(anyhow!(Offline).context(error.to_string())),
    }
}

/// A tag the server refused to store (Dovecot's maildir keeps 26 keywords a folder at
/// most): its words go along, cleaned (`said`), and the IMAP error stays under them
/// (`refused`). It is not tried again.
fn server_said(error: ::imap::Error) -> anyhow::Error {
    let words = match &error {
        ::imap::Error::No(no) => said(&no.information),
        _ => return error.into(),
    };
    anyhow::Error::from(error).context(format!(
        "The mail server did not take the tag. It said: \"{words}\""
    ))
}

/// What a server said when it refused a sign-in, for whoever is setting the account up.
#[derive(Debug)]
pub struct ServerSaid(pub String);

impl std::fmt::Display for ServerSaid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A server's words, made safe to show: no control characters, one line, 200 at most.
fn said(text: &str) -> String {
    let clean: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    clean.chars().take(200).collect()
}

/// The IDLE connection's stream: the library sets how long a read may wait while idling.
struct Idling(TlsStream);

impl Read for Idling {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for Idling {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

impl ::imap::extensions::idle::SetReadTimeout for Idling {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> ::imap::Result<()> {
        // None (after an IDLE) puts back the usual limit, not no limit at all.
        self.0
            .sock
            .set_read_timeout(Some(timeout.unwrap_or(IDLE_IO)))
            .map_err(::imap::Error::Io)
    }
}

/// How an IDLE connection ended, when it was not by failing.
enum Ended {
    /// The client is gone.
    Stopped,
    /// The server cannot IDLE.
    Unable,
}

/// The IDLE thread: waits on the inbox over a connection of its own, announcing each
/// change, and connects again (waiting longer each time) when the connection fails.
fn idle_inbox(watch: &Watch, servers: &Servers, credential: &Credential) {
    let mut retry = RETRY_FIRST;
    let mut watched_before = false;
    loop {
        let began = Instant::now();
        let start_resets = watch.resets();
        let mut watching = false;
        let ended = idle_session(watch, servers, credential, watched_before, &mut watching);
        watch.listening(false);
        watched_before |= watching;
        let reset_during_session = watch.resets() != start_resets;
        // A connection that lasted or was intentionally reset: start the waits over.
        if (watching && began.elapsed() >= IDLE_IO) || reset_during_session {
            retry = RETRY_FIRST;
        }
        match ended {
            Ok(Ended::Stopped) => return,
            Ok(Ended::Unable) => return watch.give_up(),
            // The password was refused, or Microsoft ended the sign-in: polling tells the
            // app. Never tried again from here, so a wrong one is not sent over and over.
            Err(error) if error.is::<SignedOut>() => return watch.give_up(),
            Err(_) => {}
        }
        if reset_during_session {
            continue;
        }
        let (keep_going, reset) = watch.pause_until_reset(crate::watching::jittered(retry));
        if !keep_going {
            return;
        }
        retry = if reset {
            RETRY_FIRST
        } else {
            next_retry(retry)
        };
    }
}

/// One IDLE connection, from connecting until it fails or the client goes. `again`: one
/// watched before, so changes may have come while there was none: announced at once.
/// `watching` is set once the inbox is open.
fn idle_session(
    watch: &Watch,
    servers: &Servers,
    credential: &Credential,
    again: bool,
    watching: &mut bool,
) -> Result<Ended> {
    let secret = credential.secret()?;
    let stream = secure_stream(servers)?;
    {
        let mut state = watch.state.lock().unwrap();
        let socket = stream.sock.try_clone()?;
        if state.stop {
            return Ok(Ended::Stopped);
        }
        state.socket = Some(socket);
    }
    let known = watch.known();
    let (mut session, before) = sign_in_knowing(
        servers,
        &secret,
        "",
        Idling(stream),
        known.as_ref().map(|k| k.before.as_slice()),
    )
    .map_err(|error| {
        // A refused token: a new one at the next try, after a wait.
        if error.is::<SignedOut>() && credential.refused(&secret) {
            token_refused("IMAP", Some(&error))
        } else {
            error
        }
    })?;
    // Asked each time here, off the way of anyone waiting: what the other connections
    // take as known (`Known`) stays as the server says.
    let after = session
        .capabilities()
        .map(|c| ability_names(&c))
        .unwrap_or_default();
    let able = can(&after, "IDLE");
    if !after.is_empty() {
        watch.keep_known(Some(Known { before, after }));
    }
    if !able {
        let _ = session.logout();
        return Ok(Ended::Unable);
    }
    // Read-only: this connection never changes anything.
    session.examine("INBOX")?;
    *watching = true;
    // Listening from here: before a change that came meanwhile is announced (`again`).
    watch.listening(true);
    if again {
        watch.announce();
    }
    loop {
        if watch.stopped() {
            return Ok(Ended::Stopped);
        }
        let waited = session
            .idle()
            .timeout(IDLE_RENEW)
            .keepalive(false)
            .wait_while(|response| !announces_change(&response));
        let outcome = match waited {
            Ok(outcome) => outcome,
            Err(_) if watch.stopped() => return Ok(Ended::Stopped),
            Err(error) => return Err(error.into()),
        };
        // What came while IDLE was being ended counts too.
        let more = session
            .take_all_unsolicited()
            .any(|response| announces_change(&response));
        if outcome == ::imap::extensions::idle::WaitOutcome::MailboxChanged || more {
            watch.announce();
        }
    }
}

/// IMAP on a plain connection made secure with STARTTLS before anything else. A server
/// that does not take it is refused.
fn starttls(server: &Server) -> Result<TlsStream> {
    let (host, port) = (server.host.as_str(), server.port);
    tls::secure_trusting(host, server.certificate.as_deref(), || {
        plain_starttls(host, port)
    })
}

/// A plain connection where the server just agreed to STARTTLS, ready for the handshake.
fn plain_starttls(host: &str, port: u16) -> Result<std::net::TcpStream> {
    let mut stream = tls::tcp(host, port)?;
    let greeting = read_line(&mut stream)?;
    if !greeting.starts_with("* OK") && !greeting.starts_with("* PREAUTH") {
        bail!("{host} did not greet as an IMAP server does.");
    }
    stream.write_all(b"a0 STARTTLS\r\n")?;
    loop {
        let line = read_line(&mut stream)?;
        if line.starts_with("a0 ") {
            if !line.starts_with("a0 OK") {
                bail!(
                    "{host} does not offer a secure connection (STARTTLS), so Nimbra did not sign in."
                );
            }
            break;
        }
    }
    Ok(stream)
}

/// One line from a plain connection, read byte by byte so nothing past it is taken (the
/// TLS handshake follows it).
fn read_line(stream: &mut TcpStream) -> Result<String> {
    let mut line = Vec::new();
    let mut byte = [0u8];
    while line.len() < 4096 {
        if stream.read(&mut byte).map_err(|_| anyhow!(Offline))? == 0 {
            bail!(Offline);
        }
        if byte[0] == b'\n' {
            return Ok(String::from_utf8_lossy(&line).trim_end().to_string());
        }
        line.push(byte[0]);
    }
    bail!("The server sent a line too long to be IMAP.")
}

/// UID COPY, with the folder name quoted (the library leaves it bare, so a name with a
/// space would be cut short, and one with quotes would change the command).
fn copy_to(connection: &mut Connection, uids: &str, folder: &str) -> Result<()> {
    if uids.is_empty()
        || !uids
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b':' || b == b',')
    {
        bail!("unexpected message list");
    }
    connection
        .session
        .run_command_and_check_ok(format!("UID COPY {uids} {}", quote(folder)?))?;
    Ok(())
}

/// Whether an error means the connection is gone (rather than a refusal).
/// Gmail's servers saying to slow down or come back later: `[THROTTLED]`, `[OVERQUOTA]`,
/// `[LIMIT]`, `[UNAVAILABLE]`, too many connections at once, or the day's bandwidth used up.
fn limited(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<::imap::Error>()
            .is_some_and(limited_by)
    })
}

/// `limited`, for one error of the IMAP library: what the server said, and its code.
fn limited_by(error: &::imap::Error) -> bool {
    let said = match error {
        ::imap::Error::No(no) => format!("{:?} {}", no.code, no.information),
        ::imap::Error::Bad(bad) => format!("{:?} {}", bad.code, bad.information),
        ::imap::Error::Bye(bye) => format!("{:?} {}", bye.code, bye.information),
        _ => return false,
    };
    limited_said(&said)
}

/// `limited_by`, from what the server said (its code and words).
fn limited_said(said: &str) -> bool {
    let said = said.to_ascii_lowercase();
    [
        "throttled",
        "overquota",
        "[limit]",
        "unavailable",
        "too many simultaneous connections",
        "too many connections",
        "bandwidth limits",
        "command or bandwidth",
    ]
    .iter()
    .any(|sign| said.contains(sign))
}

fn broken(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<::imap::Error>(),
            Some(
                ::imap::Error::Io(_)
                    | ::imap::Error::ConnectionLost
                    | ::imap::Error::Bye(_)
                    // A reply to an earlier command where this one's was due: the
                    // connection is a reply behind, and every command after would read the
                    // one before it. It goes, and a new one is opened.
                    | ::imap::Error::TagMismatch(_)
            )
        ) || cause.downcast_ref::<std::io::Error>().is_some()
    })
}

/// The connection's replies came out of step with its commands (`broken`).
fn out_of_step(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<::imap::Error>(),
            Some(::imap::Error::TagMismatch(_))
        )
    })
}

/// The server answered NO: it refused what was asked, and the connection is fine.
fn refused(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<::imap::Error>(),
            Some(::imap::Error::No(_))
        )
    })
}

/// Asks for COMPRESS=DEFLATE (RFC 4978): mail packs well, so a sync moves a fraction of
/// the bytes. The stream, armed by `ask`, turns it on once the server says OK (`Wire`). A
/// NO or BAD keeps the connection plain; any other error (cut off, timed out, an answer
/// that does not parse) leaves it in a state not known, so this sign-in fails and the next
/// one opens a new connection, which `host` is not asked on again (`imap_compress::failed`).
fn compress<S: Read + Write>(
    session: &mut ::imap::Session<S>,
    ask: &CompressAsk,
    host: &str,
) -> Result<()> {
    ask.arm();
    match session.run_command_and_check_ok("COMPRESS DEFLATE") {
        Ok(()) | Err(::imap::Error::No(_) | ::imap::Error::Bad(_)) => Ok(()),
        Err(error) => {
            crate::imap_compress::failed(host);
            Err(anyhow::Error::from(error).context("asking for COMPRESS DEFLATE"))
        }
    }
}

/// Selects `folder`. A server may first tell of a message's flags that changed (on
/// another connection, say: `* 5 FETCH (UID 1508 FLAGS (\\Seen))`), which the imap crate
/// does not take in a SELECT's reply. The folder was selected all the same and the news is
/// told now, so it is selected again, and that reply reads.
fn select_folder<S: Read + Write>(
    session: &mut ::imap::Session<S>,
    folder: &str,
) -> Result<::imap::types::Mailbox> {
    let mailbox = match session.select(folder) {
        Err(::imap::Error::Unexpected(imap_proto::Response::Fetch(..))) => {
            session.select(folder)?
        }
        selected => selected?,
    };
    // What the server said unasked (EXISTS, FETCH) about the folder before: SELECT has
    // the news, and the library would keep it all for as long as the connection lasts.
    session.take_all_unsolicited().for_each(drop);
    Ok(mailbox)
}

/// How the fill fetches a large message (`SLIM_FROM`) without its large files: every
/// part of it but those left out, which are put back empty with their size in a
/// `mime::LEFT_OUT` header. The parts stay in place, so a file's id is the same as in the
/// whole message, which opening it fetches.
#[derive(Debug)]
struct Slim {
    part: SlimPart,
    /// About what it takes to fetch it so.
    bytes: usize,
}

#[derive(Debug)]
enum SlimPart {
    One {
        path: Vec<u32>,
        /// Its size when it is left out.
        left_out: Option<usize>,
    },
    Many {
        path: Vec<u32>,
        boundary: String,
        parts: Vec<SlimPart>,
    },
}

impl Slim {
    /// `None` when the message is better fetched whole: signed or encrypted as a whole
    /// (what is signed must be as sent), a part the server describes oddly, or nothing
    /// large to leave out.
    fn of(structure: &::imap_proto::types::BodyStructure) -> Option<Slim> {
        use ::imap_proto::types::BodyStructure;
        let common = match structure {
            BodyStructure::Basic { common, .. }
            | BodyStructure::Text { common, .. }
            | BodyStructure::Message { common, .. }
            | BodyStructure::Multipart { common, .. } => common,
        };
        let kind = format!("{}/{}", common.ty.ty, common.ty.subtype).to_ascii_lowercase();
        if crate::mime::is_smime_type(&kind) || kind == "multipart/encrypted" {
            return None;
        }
        let mut bytes = 0;
        let mut pictures = crate::mail::INLINE_IMAGE_BUDGET;
        let part = SlimPart::of(structure, Vec::new(), &mut bytes, &mut pictures)?;
        part.leaves_out().then_some(Slim { part, bytes })
    }

    /// The message from what `Fetcher::slim` asked.
    fn put_together(&self, fetch: &::imap::types::Fetch) -> Option<Vec<u8>> {
        use ::imap_proto::types::{MessageSection, SectionPath};
        let header = fetch.section(&SectionPath::Full(MessageSection::Header))?;
        let mut raw = Vec::with_capacity(self.bytes);
        match &self.part {
            // A message of one part: its header is the message's.
            SlimPart::One { left_out, .. } => header_with(&mut raw, header, *left_out),
            SlimPart::Many { .. } => raw.extend_from_slice(header),
        }
        self.part.content(fetch, &mut raw)?;
        Some(raw)
    }
}

impl SlimPart {
    fn of(
        structure: &::imap_proto::types::BodyStructure,
        path: Vec<u32>,
        bytes: &mut usize,
        pictures: &mut usize,
    ) -> Option<SlimPart> {
        use ::imap_proto::types::BodyStructure;
        // A MIME header, about.
        *bytes += 512;
        let (common, other) = match structure {
            BodyStructure::Multipart { common, bodies, .. } => {
                let boundary = common
                    .ty
                    .params
                    .iter()
                    .flatten()
                    .find(|(name, _)| name.eq_ignore_ascii_case("boundary"))
                    .map(|(_, value)| value.to_string())
                    .filter(|b| !b.is_empty() && !b.contains(['\r', '\n']))?;
                let mut parts = Vec::new();
                for (at, body) in bodies.iter().enumerate() {
                    let mut place = path.clone();
                    place.push(at as u32 + 1);
                    parts.push(SlimPart::of(body, place, bytes, pictures)?);
                }
                return Some(SlimPart::Many {
                    path,
                    boundary,
                    parts,
                });
            }
            // Text (the message itself, an invite) and attached messages: always.
            BodyStructure::Text { other, .. } | BodyStructure::Message { other, .. } => {
                (None, other)
            }
            BodyStructure::Basic { common, other, .. } => (Some(common), other),
        };
        let path = if path.is_empty() { vec![1] } else { path };
        let size = other.octets as usize;
        let keep = match common {
            None => true,
            Some(common) => {
                let kind = format!("{}/{}", common.ty.ty, common.ty.subtype).to_ascii_lowercase();
                // A picture the message shows (`cid:`), while it fits what the reader
                // inlines.
                let picture = kind.starts_with("image/") && other.id.is_some() && size <= *pictures;
                if picture {
                    *pictures -= size;
                }
                size <= SLIM_KEEPS
                    || picture
                    || kind == "application/ics"
                    || kind.contains("pkcs7")
                    || kind.contains("pgp")
            }
        };
        if keep {
            *bytes += size;
        }
        let left_out = (!keep).then(|| decoded_size(size, &other.transfer_encoding));
        Some(SlimPart::One { path, left_out })
    }

    fn leaves_out(&self) -> bool {
        match self {
            SlimPart::One { left_out, .. } => left_out.is_some(),
            SlimPart::Many { parts, .. } => parts.iter().any(SlimPart::leaves_out),
        }
    }

    /// What to ask for this part's parts: their MIME headers, and the content of each kept.
    fn items(&self, items: &mut Vec<String>) {
        match self {
            SlimPart::One { path, left_out } => {
                if left_out.is_none() {
                    items.push(format!("BODY.PEEK[{}]", section(path)));
                }
            }
            SlimPart::Many { parts, .. } => {
                for part in parts {
                    let path = match part {
                        SlimPart::One { path, .. } | SlimPart::Many { path, .. } => path,
                    };
                    items.push(format!("BODY.PEEK[{}.MIME]", section(path)));
                    part.items(items);
                }
            }
        }
    }

    /// This part's content, put together as sent (but for what is left out).
    fn content(&self, fetch: &::imap::types::Fetch, raw: &mut Vec<u8>) -> Option<()> {
        use ::imap_proto::types::{MessageSection, SectionPath};
        match self {
            SlimPart::One { path, left_out } => {
                if left_out.is_none() {
                    // A part the server has as empty may come as NIL.
                    let content = fetch.section(&SectionPath::Part(path.clone(), None));
                    raw.extend_from_slice(content.unwrap_or_default());
                }
            }
            SlimPart::Many {
                boundary, parts, ..
            } => {
                for part in parts {
                    let (path, left_out) = match part {
                        SlimPart::One { path, left_out } => (path, *left_out),
                        SlimPart::Many { path, .. } => (path, None),
                    };
                    let mime = SectionPath::Part(path.clone(), Some(MessageSection::Mime));
                    raw.extend_from_slice(format!("\r\n--{boundary}\r\n").as_bytes());
                    header_with(raw, fetch.section(&mime)?, left_out);
                    part.content(fetch, raw)?;
                }
                raw.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
            }
        }
        Some(())
    }
}

/// A header block as the server gave it, with `mime::LEFT_OUT` when the part's content is
/// left out, ending in its blank line.
fn header_with(raw: &mut Vec<u8>, header: &[u8], left_out: Option<usize>) {
    let end = header
        .iter()
        .rposition(|b| !matches!(b, b'\r' | b'\n'))
        .map_or(0, |at| at + 1);
    if end > 0 {
        raw.extend_from_slice(&header[..end]);
        raw.extend_from_slice(b"\r\n");
    }
    if let Some(size) = left_out {
        raw.extend_from_slice(format!("{}: {size}\r\n", crate::mime::LEFT_OUT).as_bytes());
    }
    raw.extend_from_slice(b"\r\n");
}

/// A part's section number (`1.2`).
fn section(path: &[u32]) -> String {
    path.iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

/// About the size of a part's content once decoded, from what it takes as sent.
fn decoded_size(octets: usize, encoding: &::imap_proto::types::ContentEncoding) -> usize {
    match encoding {
        // Four characters for three bytes, and a line break each 76.
        ::imap_proto::types::ContentEncoding::Base64 => octets / 78 * 57 + octets % 78 * 3 / 4,
        _ => octets,
    }
}

/// The background fill's messages (`Provider::threads`), by folder.
fn by_folder(threads: &[Vec<(Folder, u32)>]) -> Vec<(Folder, Vec<u32>)> {
    let mut wanted: Vec<(Folder, Vec<u32>)> = Vec::new();
    for (folder, uid) in threads.iter().flatten() {
        match wanted.iter_mut().find(|(f, _)| f.name == folder.name) {
            Some((_, uids)) => uids.push(*uid),
            None => wanted.push((folder.clone(), vec![*uid])),
        }
    }
    wanted
}

/// What every thread of a background step fails with when fetching their messages
/// together fails: paused, offline, signed out, the rate limit, or the server's limit on
/// what an account downloads (Gmail's "command or bandwidth limits", answered without
/// ending the connection), so the fill waits rather than asks for each message alone.
/// `None` for a message the server could not give with the others: each one by one.
fn fails_all(error: anyhow::Error) -> Option<anyhow::Error> {
    if error.is::<crate::quota::Held>()
        || error.is::<Offline>()
        || error.is::<SignedOut>()
        || crate::mail::retry_later(&error)
    {
        Some(error)
    } else if limited(&error) {
        Some(error.context(RateLimited))
    } else {
        None
    }
}

/// One copy of each message of a thread, by Message-ID: not the one in Trash when there is
/// another.
fn one_copy_each(copies: Vec<(Folder, u32, Entry)>) -> BTreeMap<String, (Folder, u32, Entry)> {
    let mut chosen: BTreeMap<String, (Folder, u32, Entry)> = BTreeMap::new();
    for copy in copies {
        let better = chosen
            .get(&copy.2.message_id)
            .is_none_or(|kept| kept.0.role == Role::Trash && copy.0.role != Role::Trash);
        if better {
            chosen.insert(copy.2.message_id.clone(), copy);
        }
    }
    chosen
}

/// The body of message `uid` in `fetched`. The server may tell of the same message's
/// flags in a reply of its own first (`FETCH (UID … FLAGS …)`), with no body: the one with
/// the body is taken.
fn body_of(fetched: &::imap::types::Fetches, uid: u32) -> Option<Vec<u8>> {
    fetched
        .iter()
        .filter(|fetch| fetch.uid == Some(uid))
        .find_map(|fetch| fetch.body())
        .map(<[u8]>::to_vec)
}

/// Asks for some messages with a query, saying whether the reply could not be read
/// (`readable`).
type Ask<'a> = dyn FnMut(&[u32], &str) -> Result<Option<::imap::Error>> + 'a;

/// Asks for `uids` with `query` through `ask`, which says whether the reply could not be
/// read (a new connection is then ready): then with `simpler` for them all, when given,
/// and failing that by halves down to each message at fault. That one is asked with each
/// query of `alone` in turn, and `unread` is told of it: with what the query that read
/// left out, or none when none did (it is passed over). Errors other than an unreadable
/// reply end it.
fn readable(
    uids: &[u32],
    query: &str,
    simpler: Option<&str>,
    alone: &[(&str, &str)],
    ask: &mut Ask,
    unread: &mut dyn FnMut(u32, &::imap::Error, Option<&str>),
) -> Result<()> {
    let Some(error) = ask(uids, query)? else {
        return Ok(());
    };
    if let Some(simpler) = simpler {
        return readable(uids, simpler, None, alone, ask, unread);
    }
    if let [uid] = uids {
        for (query, left_out) in alone {
            if ask(uids, query)?.is_none() {
                unread(*uid, &error, Some(left_out));
                return Ok(());
            }
        }
        unread(*uid, &error, None);
        return Ok(());
    }
    let (first, rest) = uids.split_at(uids.len() / 2);
    readable(first, query, None, alone, ask, unread)?;
    readable(rest, query, None, alone, ask, unread)
}

/// A reply the imap crate could not read: its parser rejected a line (reported as a BYE
/// with no words of the server's), or a whole reply.
fn unreadable(error: &::imap::Error) -> bool {
    match error {
        ::imap::Error::Parse(_) => true,
        ::imap::Error::Bye(bye) => bye.code.is_none() && bye.information == "no explanation given",
        _ => false,
    }
}

/// The connection itself failed (an I/O error, or it was lost): the network, most likely.
/// A BYE is not: the server answered.
fn unreachable(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<::imap::Error>(),
            Some(::imap::Error::Io(_) | ::imap::Error::ConnectionLost)
        ) || cause.downcast_ref::<std::io::Error>().is_some()
    })
}

/// Gmail's X-GM-LABELS as the app knows them: `\Inbox`, `\Sent` and `\Draft` as INBOX, SENT
/// and DRAFT, a label by its folder's id (Gmail names it as it names the folder). Its other
/// system labels (`\Important`, `\Starred`, which the flags say) are left out. Gmail may
/// send any of them quoted (`"\\Inbox"`), which the parser hands over as written: `\\` and
/// `\"` are read as `\` and `"` here (an atom never holds either).
fn gmail_labels<'a>(raw: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut labels = Vec::new();
    for label in raw {
        let label = unquoted(label);
        let label = label.as_ref();
        let id = match label {
            l if l.eq_ignore_ascii_case("\\Inbox") => "INBOX".to_string(),
            l if l.eq_ignore_ascii_case("\\Sent") => "SENT".to_string(),
            l if l.eq_ignore_ascii_case("\\Draft") => "DRAFT".to_string(),
            l if l.starts_with('\\') || l.is_empty() => continue,
            l => label_id(l),
        };
        if !labels.contains(&id) {
            labels.push(id);
        }
    }
    labels
}

/// A quoted string's text as the server wrote it, with its escapes (`\\`, `\"`) undone.
fn unquoted(text: &str) -> std::borrow::Cow<'_, str> {
    if !text.contains('\\') {
        return std::borrow::Cow::Borrowed(text);
    }
    let mut plain = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match (c, chars.clone().next()) {
            ('\\', Some(next @ ('\\' | '"'))) => {
                plain.push(next);
                chars.next();
            }
            _ => plain.push(c),
        }
    }
    std::borrow::Cow::Owned(plain)
}

/// A label as X-GM-LABELS takes it in a STORE: `\Inbox` for INBOX, a label by its
/// folder's name, quoted. `None` for one Gmail keeps no label of (SENT, DRAFT, ARCHIVE).
fn gmail_label_name(label: &str, folders: &[Folder]) -> Result<Option<String>> {
    if label == "INBOX" {
        return Ok(Some("\\Inbox".into()));
    }
    match folders
        .iter()
        .find(|f| f.role == Role::Label && f.label() == label)
    {
        Some(folder) => Ok(Some(quote(&folder.name)?)),
        None => Ok(None),
    }
}

fn flags_of(flags: &[::imap::types::Flag<'_>]) -> (bool, bool) {
    use ::imap::types::Flag;
    (
        flags.iter().any(|f| matches!(f, Flag::Seen)),
        flags.iter().any(|f| matches!(f, Flag::Flagged)),
    )
}

/// Takes the flags fetched into the index, noting each thread whose flags changed. The
/// UIDs fetched.
/// With `keywords` (`Client::reads_keywords`), its tags too (`Entry::keywords`).
fn take_flags(
    known: &mut Indexed,
    fetched: &::imap::types::Fetches,
    touched: &mut Vec<(String, bool)>,
    keywords: bool,
) -> HashSet<u32> {
    let mut present = HashSet::new();
    for fetch in fetched.iter() {
        let Some(uid) = fetch.uid else { continue };
        present.insert(uid);
        let (seen, flagged) = flags_of(fetch.flags());
        let labels = fetch.gmail_labels().map(gmail_labels);
        let tags = if keywords {
            keywords_of(fetch.flags())
        } else {
            Vec::new()
        };
        if let Some(entry) = known.messages.get_mut(&uid) {
            let relabelled = labels.is_some() && entry.labels != labels;
            let retagged = entry.keywords != tags;
            if entry.seen != seen || entry.flagged != flagged || relabelled || retagged {
                entry.seen = seen;
                entry.flagged = flagged;
                if relabelled {
                    entry.labels = labels;
                }
                entry.keywords = tags;
                touched.push((entry.thread.clone(), false));
            }
        }
    }
    present
}

/// A CHANGEDSINCE answer that does not reach HIGHESTMODSEQ: the server moved it but left
/// the change out (some do, for one just made), so every flag is asked for instead.
fn falls_short(fetched: &::imap::types::Fetches, highest: u64) -> bool {
    fetched.iter().filter_map(|f| f.mod_seq()).max() < Some(highest)
}

/// Takes out of the index the messages the server no longer has, noting their threads and
/// returning their identities so Gmail's other indexed copies can lose the folder's label.
fn drop_gone(
    known: &mut Indexed,
    present: &HashSet<u32>,
    touched: &mut Vec<(String, bool)>,
) -> Vec<(String, String)> {
    let gone: Vec<u32> = known
        .messages
        .keys()
        .filter(|uid| !present.contains(uid))
        .copied()
        .collect();
    drop_uids(known, &gone, touched)
}

/// How many threads a folder's `unseen` (STATUS UNSEEN) unread messages make, as the other
/// providers count: those indexed once per thread, the rest (older than the index reaches)
/// each as a thread of its own.
fn unread_threads(known: Option<&Indexed>, unseen: u32) -> u32 {
    let mut threads = HashSet::new();
    let mut indexed = 0;
    for entry in known.into_iter().flat_map(|k| k.messages.values()) {
        if !entry.seen {
            threads.insert(entry.thread.as_str());
            indexed += 1;
        }
    }
    threads.len() as u32 + unseen.saturating_sub(indexed)
}

/// The UIDs the server said went (VANISHED), among what it said unasked.
fn vanished(
    responses: impl Iterator<Item = ::imap::types::UnsolicitedResponse>,
) -> Vec<std::ops::RangeInclusive<u32>> {
    responses
        .filter_map(|response| match response {
            ::imap::types::UnsolicitedResponse::Vanished { uids, .. } => Some(uids),
            _ => None,
        })
        .flatten()
        .collect()
}

/// Takes out of the index the messages the server said went, as `drop_gone`.
fn drop_vanished(
    known: &mut Indexed,
    gone: &[std::ops::RangeInclusive<u32>],
    touched: &mut Vec<(String, bool)>,
) -> Vec<(String, String)> {
    let uids: Vec<u32> = known
        .messages
        .keys()
        .filter(|uid| gone.iter().any(|range| range.contains(uid)))
        .copied()
        .collect();
    drop_uids(known, &uids, touched)
}

/// Takes these UIDs out of the index, noting their threads, and returns the (thread,
/// Message-ID) of each message taken out, for `drop_gone` and `drop_vanished`.
fn drop_uids(
    known: &mut Indexed,
    uids: &[u32],
    touched: &mut Vec<(String, bool)>,
) -> Vec<(String, String)> {
    let mut removed = Vec::new();
    for uid in uids {
        if let Some(entry) = known.messages.remove(uid) {
            touched.push((entry.thread.clone(), false));
            removed.push((entry.thread, entry.message_id));
        }
    }
    removed
}

/// Another copy of a removed message may be outside the Inbox index, among messages it
/// could not read, or one that arrived since its last read. Confirm absence by Message-ID
/// before changing that message's labels in other folders.
///
/// One search for a batch of removals; a match is checked individually to find which
/// message is still in Inbox. Known surviving copies need no search. A search that fails
/// counts as a match: the labels stay, and the rest of the sync goes on.
fn confirmed_inbox_removals(
    known: &Indexed,
    removed: Vec<(String, String)>,
    mut has_match: impl FnMut(&str) -> Result<bool>,
) -> Result<Vec<(String, String)>> {
    let present: HashSet<(&str, &str)> = known
        .messages
        .values()
        .map(|entry| (entry.thread.as_str(), entry.message_id.as_str()))
        .collect();
    let candidates: Vec<_> = removed
        .into_iter()
        .filter(|(thread, id)| !present.contains(&(thread.as_str(), id.as_str())))
        .filter_map(|identity| {
            let id = quote(&identity.1).ok()?;
            Some((identity, format!("HEADER Message-ID {id}")))
        })
        .collect();
    // A search the server refuses (or a connection that broke) keeps the labels.
    let mut matches = |criteria: &str| has_match(criteria).unwrap_or(true);
    let mut gone = Vec::new();
    for batch in candidates.chunks(32).flat_map(by_length) {
        crate::quota::go_on()?;
        let criteria = batch
            .iter()
            .map(|(_, criteria)| criteria.clone())
            .reduce(|right, left| format!("OR {left} {right}"))
            .expect("a chunk is nonempty");
        if !matches(&criteria) {
            gone.extend(batch.iter().map(|(identity, _)| identity.clone()));
        } else if batch.len() > 1 {
            for (identity, criteria) in batch {
                if !matches(criteria) {
                    gone.push(identity.clone());
                }
            }
        }
    }
    Ok(gone)
}

/// The most bytes of criteria one batched Message-ID search sends: a server may refuse a
/// long command, and a Message-ID can be up to 998 characters.
const REMOVAL_SEARCH_BYTES: usize = 4096;

/// A batch of searches split so each part's ORed criteria stay within
/// `REMOVAL_SEARCH_BYTES`. One criterion longer than that is searched on its own.
fn by_length<T>(batch: &[(T, String)]) -> Vec<&[(T, String)]> {
    let mut parts = Vec::new();
    let (mut start, mut length) = (0, 0);
    for (i, (_, criteria)) in batch.iter().enumerate() {
        // Each criterion after a part's first adds "OR " and a space.
        let added = if i > start {
            criteria.len() + 4
        } else {
            criteria.len()
        };
        if i > start && length + added > REMOVAL_SEARCH_BYTES {
            parts.push(&batch[start..i]);
            start = i;
            length = criteria.len();
        } else {
            length += added;
        }
    }
    if start < batch.len() {
        parts.push(&batch[start..]);
    }
    parts
}

/// The UIDs of the selected folder's newest `count` messages, oldest first, and whether
/// they are all it has. `exists` and `next` are what its SELECT said; a message that came
/// since is left for the next look (`UID next:*`).
///
/// Asked by position (FETCH by sequence number), so a folder of half a million messages
/// costs what one of a few hundred does: `UID SEARCH ALL` sends every UID the folder has,
/// which took Gmail half a minute for a large All Mail.
fn newest_uids<S: Read + Write>(
    session: &mut ::imap::Session<S>,
    exists: u32,
    next: u32,
    count: usize,
) -> Result<(Vec<u32>, bool)> {
    if exists == 0 || count == 0 {
        return Ok((Vec::new(), true));
    }
    let count = u32::try_from(count).unwrap_or(u32::MAX);
    let first = exists.saturating_sub(count - 1).max(1);
    let fetched = session.fetch(format!("{first}:*"), "UID")?;
    let mut uids: Vec<u32> = fetched
        .iter()
        .filter_map(|fetch| fetch.uid)
        .filter(|uid| next == 0 || *uid < next)
        .collect();
    uids.sort_unstable();
    uids.dedup();
    Ok((uids, first == 1))
}

/// The UIDs of the `count` messages of the selected folder just older than the one with
/// UID `uid`, oldest first, and whether they reach its first message. By position, as
/// `newest_uids`: where `uid` is, then the messages before it. When it is gone, or moved
/// between the two (a message before it went meanwhile), by UID SEARCH instead.
fn uids_before<S: Read + Write>(
    session: &mut ::imap::Session<S>,
    uid: u32,
    count: usize,
) -> Result<(Vec<u32>, bool)> {
    if uid <= 1 || count == 0 {
        return Ok((Vec::new(), uid <= 1));
    }
    let at = session
        .uid_fetch(uid.to_string(), "UID")?
        .iter()
        .find(|fetch| fetch.uid == Some(uid))
        .map(|fetch| fetch.message);
    if let Some(at) = at {
        if at <= 1 {
            return Ok((Vec::new(), true));
        }
        let first = at
            .saturating_sub(u32::try_from(count).unwrap_or(u32::MAX))
            .max(1);
        let fetched = session.fetch(format!("{first}:{at}"), "UID")?;
        // Still where it was: nothing before it went in between.
        if fetched
            .iter()
            .any(|fetch| fetch.message == at && fetch.uid == Some(uid))
        {
            let mut uids: Vec<u32> = fetched
                .iter()
                .filter_map(|fetch| fetch.uid)
                .filter(|older| *older < uid)
                .collect();
            uids.sort_unstable();
            uids.dedup();
            return Ok((uids, first == 1));
        }
    }
    let mut uids: Vec<u32> = session
        .uid_search(format!("UID 1:{}", uid - 1))?
        .into_iter()
        .filter(|older| *older < uid)
        .collect();
    uids.sort_unstable();
    let whole = uids.len() <= count;
    let start = uids.len().saturating_sub(count);
    Ok((uids.split_off(start), whole))
}

fn find_by_message_id<S: Read + Write>(
    session: &mut ::imap::Session<S>,
    message_id: &str,
) -> Result<Option<u32>> {
    if !crate::mail::is_message_id(message_id) {
        return Ok(None);
    }
    let found = session.uid_search(format!("HEADER Message-ID {}", quote(message_id)?))?;
    Ok(found.into_iter().max())
}

/// A list row's place in the list: newest first, then by thread id, so rows of the same
/// moment keep one order from one listing to the next.
fn row_key(row: &Summary) -> (i64, &str) {
    (row.timestamp_ms, row.id.as_str())
}

/// Where a page of a list starts (`threads_page`'s token).
#[derive(Debug, PartialEq)]
enum PageFrom {
    /// After this many rows: the tokens of earlier versions, kept by the apps' stores.
    Offset(usize),
    /// After the row at this place (`row_key`).
    After((i64, String)),
}

impl PageFrom {
    /// The token of the page after `row`.
    fn after(row: &Summary) -> String {
        format!("a{}:{}", row.timestamp_ms, row.id)
    }

    fn parse(token: &str) -> Result<Self> {
        if let Some(rest) = token.strip_prefix('a') {
            let (at, id) = rest.split_once(':').context("unexpected page token")?;
            if row_parts(id).is_err() {
                bail!("unexpected page token");
            }
            return Ok(Self::After((
                at.parse().context("unexpected page token")?,
                id.to_string(),
            )));
        }
        Ok(Self::Offset(
            token.parse().context("unexpected page token")?,
        ))
    }
}

/// One thread's relabel in a batch (`Client::relabel_all`): labels added and taken off,
/// and where each message goes back to (`relabel_back`).
struct Relabel {
    thread: String,
    /// Only this message's copies (`message_hash`), for a message row; else every one.
    message: Option<String>,
    add: Vec<String>,
    remove: Vec<String>,
    back: Option<BTreeMap<String, Vec<String>>>,
}

impl Relabel {
    fn of(thread: &str, add: &[&str], remove: &[&str]) -> Self {
        Self {
            thread: thread.to_string(),
            message: None,
            add: add.iter().map(|l| l.to_string()).collect(),
            remove: remove.iter().map(|l| l.to_string()).collect(),
            back: None,
        }
    }
}

/// A thread's or message row's key in `Client::done_labelled`.
fn done_key(thread: &str, message: Option<&str>) -> String {
    message.map_or_else(|| thread.to_string(), |m| format!("{thread}/{m}"))
}

/// UIDs in one command at most: a set of them stays far below the line length servers
/// take, even when none are next to each other.
const UIDS_AT_ONCE: usize = 250;

/// The flag stores, moves and deletes of a batch of changes, held while the batch is
/// planned and then sent grouped by folder as UID sets: a few commands for hundreds of
/// threads, where one thread at a time took a few each.
#[derive(Default)]
struct Held {
    /// (folder, what is stored) and the UIDs.
    stores: Vec<((String, String), Vec<u32>)>,
    /// (from folder, to folder) and the UIDs copied there, the message staying where it is.
    copies: Vec<((String, String), Vec<u32>)>,
    /// The server was seen to keep a message where it was when it was copied (one copy was
    /// made at once and looked at): the others are held.
    copies_kept: bool,
    /// (from folder, to folder) and the UIDs.
    moves: Vec<((String, String), Vec<u32>)>,
    /// Folder and the UIDs removed for good.
    deletes: Vec<(String, Vec<u32>)>,
}

impl Held {
    fn store(&mut self, folder: &str, uids: &[u32], what: String) {
        add_uids(&mut self.stores, (folder.to_string(), what), uids);
    }

    fn copy(&mut self, copy: &(Folder, u32, Entry), to: &str) {
        add_uids(
            &mut self.copies,
            (copy.0.name.clone(), to.to_string()),
            &[copy.1],
        );
    }

    fn move_to(&mut self, copy: &(Folder, u32, Entry), to: &str) {
        add_uids(
            &mut self.moves,
            (copy.0.name.clone(), to.to_string()),
            &[copy.1],
        );
    }

    fn delete(&mut self, copy: &(Folder, u32, Entry)) {
        add_uids(&mut self.deletes, copy.0.name.clone(), &[copy.1]);
    }

    /// The stores held, sent now: before a copy, which takes the message's flags with it.
    fn send_stores(&mut self, connection: &mut Connection) -> Result<()> {
        for ((folder, what), uids) in std::mem::take(&mut self.stores) {
            Client::select(connection, &folder)?;
            // Tags (keywords) alone, never with a system flag (`plan_relabel`).
            let tags = !what.contains('\\');
            for set in uid_sets(uids) {
                match connection.session.uid_store(&set, &what) {
                    Err(error) if tags => return Err(server_said(error)),
                    stored => {
                        stored?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Everything held, sent: the stores (a copy takes the flags), then the copies (made
    /// while what they are made from is still there), then the moves, then the deletes.
    fn send(&mut self, connection: &mut Connection) -> Result<()> {
        self.send_stores(connection)?;
        for ((from, to), uids) in std::mem::take(&mut self.copies) {
            Client::select(connection, &from)?;
            for set in uid_sets(uids) {
                copy_to(connection, &set, &to)?;
            }
        }
        for ((from, to), uids) in std::mem::take(&mut self.moves) {
            Client::select(connection, &from)?;
            for set in uid_sets(uids) {
                if connection.abilities.uid_move {
                    connection.session.uid_mv(&set, &to)?;
                } else {
                    copy_to(connection, &set, &to)?;
                    expunge_set(connection, &set)?;
                }
            }
        }
        for (folder, uids) in std::mem::take(&mut self.deletes) {
            Client::select(connection, &folder)?;
            for set in uid_sets(uids) {
                expunge_set(connection, &set)?;
            }
        }
        Ok(())
    }
}

/// `uids` added to the group under `key`, which is made when there is none.
fn add_uids<K: PartialEq>(groups: &mut Vec<(K, Vec<u32>)>, key: K, uids: &[u32]) {
    match groups.iter_mut().find(|(k, _)| *k == key) {
        Some((_, held)) => held.extend_from_slice(uids),
        None => groups.push((key, uids.to_vec())),
    }
}

/// UID sets for these UIDs, each of `UIDS_AT_ONCE` at most.
fn uid_sets(mut uids: Vec<u32>) -> Vec<String> {
    uids.sort_unstable();
    uids.dedup();
    uids.chunks(UIDS_AT_ONCE).map(uid_set).collect()
}

/// Removes these messages of the folder open for good: \Deleted, then expunged (only
/// them, where the server can).
fn expunge_set(connection: &mut Connection, set: &str) -> Result<()> {
    connection
        .session
        .uid_store(set, "+FLAGS.SILENT (\\Deleted)")?;
    if connection.abilities.uidplus {
        connection.session.uid_expunge(set)?;
    } else {
        connection.session.expunge()?;
    }
    Ok(())
}

/// "1,4:7,9" for a list of UIDs.
fn uid_set(uids: &[u32]) -> String {
    let mut sorted = uids.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut parts = Vec::new();
    let mut i = 0;
    while i < sorted.len() {
        let start = sorted[i];
        let mut end = start;
        while i + 1 < sorted.len() && sorted[i + 1] == end + 1 {
            i += 1;
            end = sorted[i];
        }
        parts.push(if start == end {
            start.to_string()
        } else {
            format!("{start}:{end}")
        });
        i += 1;
    }
    parts.join(",")
}

/// A thread's copies grouped by folder name.
fn group(copies: &[(Folder, u32, Entry)]) -> Vec<(String, Vec<u32>)> {
    let mut groups: Vec<(String, Vec<u32>)> = Vec::new();
    for (folder, uid, _) in copies {
        match groups.iter_mut().find(|(name, _)| *name == folder.name) {
            Some((_, uids)) => uids.push(*uid),
            None => groups.push((folder.name.clone(), vec![*uid])),
        }
    }
    groups
}

/// A row as the account shows it: with its tags' ids (`summary`) only where it keeps tags
/// (`Client::keeps_tags`), so no row carries a tag `labels` does not list (a server
/// without `\*`, or one found to keep each message in one folder).
fn tagged(mut row: Summary, tags: bool) -> Summary {
    if !tags {
        let untag = |labels: &mut Vec<String>| labels.retain(|l| tag_of_label(l).is_err());
        untag(&mut row.labels);
        row.message_labels.iter_mut().for_each(untag);
    }
    row
}

/// A list row from a thread's copies.
fn summary(id: &str, copies: &[(&Folder, &Entry)], recipient: bool) -> Summary {
    let mut messages: Vec<&Entry> = Vec::new();
    let mut labels_of: HashMap<&str, Vec<String>> = HashMap::new();
    for (folder, entry) in copies {
        let labels = labels_of.entry(&entry.message_id).or_default();
        // Its folder's label, and on Gmail's servers every label it has (All Mail is none);
        // a shared mailbox's, `SHARED` too.
        let own = (folder.role != Role::All).then(|| folder.label());
        let shared = folder
            .shared
            .is_some()
            .then(|| crate::mail::SHARED.to_string());
        // Its tags (`Entry::keywords`), in the account's own folders alone.
        let tags = entry
            .keywords
            .iter()
            .filter(|_| folder.shared.is_none())
            .map(|key| tag_id(key));
        for label in own
            .into_iter()
            .chain(shared)
            .chain(entry.labels.iter().flatten().cloned())
            .chain(tags)
        {
            if !labels.contains(&label) {
                labels.push(label);
            }
        }
        if !messages.iter().any(|m| m.message_id == entry.message_id) {
            messages.push(entry);
        }
    }
    // Flags: a message is read or starred if any of its copies is. The account's own copy
    // in Sent or Drafts is read by nature, so it says nothing of the others: a message sent
    // to oneself is unread while its Inbox copy is, and one only in Sent never is.
    for message in &messages {
        let copies_of = copies
            .iter()
            .filter(|(_, e)| e.message_id == message.message_id);
        let (mut received, mut seen, mut flagged) = (false, false, false);
        for (folder, entry) in copies_of {
            // In All Mail, a message that is only the account's own (Sent, Drafts).
            let own_in_all = folder.role == Role::All
                && entry.labels.as_ref().is_some_and(|l| {
                    l.iter().any(|l| l == "SENT" || l == "DRAFT") && !l.iter().any(|l| l == "INBOX")
                });
            if !matches!(folder.role_in_place(), Role::Sent | Role::Drafts) && !own_in_all {
                received = true;
                seen |= entry.seen;
            }
            flagged |= entry.flagged;
        }
        let labels = labels_of.entry(&message.message_id).or_default();
        if received && !seen {
            labels.push("UNREAD".into());
        }
        if flagged {
            labels.push("STARRED".into());
        }
    }
    messages.sort_by_key(|m| m.timestamp_ms);
    let latest = messages.last().copied();
    let message_labels: Vec<Vec<String>> = messages
        .iter()
        .map(|m| {
            labels_of
                .get(m.message_id.as_str())
                .cloned()
                .unwrap_or_default()
        })
        .collect();
    let mut labels: Vec<String> = Vec::new();
    for label in message_labels.iter().flatten() {
        if !labels.contains(label) {
            labels.push(label.clone());
        }
    }
    let people = messages
        .iter()
        .zip(&message_labels)
        .map(|(m, labels)| Met {
            from: m.from.clone(),
            to: m.to.clone(),
            cc: m.cc.clone(),
            timestamp_ms: m.timestamp_ms,
            sent: labels.iter().any(|l| l == "SENT"),
        })
        .collect();
    let sender_address = latest
        .and_then(|m| {
            if recipient {
                m.to.first().map(|p| p.address.trim().to_string())
            } else {
                Some(m.from.address.trim().to_string())
            }
        })
        .unwrap_or_default();
    let sender = latest.map_or_else(String::new, |m| {
        if recipient {
            m.to.iter()
                .map(|p| p.label().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        } else {
            crate::mail::sender_name(&if m.from.name.is_empty() {
                m.from.address.clone()
            } else {
                format!("{} <{}>", m.from.name, m.from.address)
            })
        }
    });
    let brand_domain = latest
        .filter(|_| !recipient)
        .and_then(|m| m.dmarc_domain.clone());
    let authenticity = latest
        .filter(|_| !recipient)
        .map_or_else(Default::default, Entry::authenticity);
    // Each message from whichever copy has been looked at: any with files is enough; none
    // only once every message has been looked at.
    let looked = |of: fn(&Entry) -> Option<bool>| {
        crate::mail::any_of(messages.iter().map(|message| {
            copies
                .iter()
                .filter(|(_, e)| e.message_id == message.message_id)
                .find_map(|(_, e)| of(e))
        }))
    };
    let has_attachments = looked(|e| e.has_attachments);
    let has_invite = looked(|e| e.invite);
    Summary {
        id: id.to_string(),
        sender,
        sender_address,
        brand_domain,
        authenticity,
        subject: messages
            .first()
            .map(|m| m.subject.clone())
            .unwrap_or_default(),
        snippet: latest.map(|m| m.snippet.clone()).unwrap_or_default(),
        timestamp_ms: latest.map_or(0, |m| m.timestamp_ms),
        message_count: messages.len(),
        unread: labels.iter().any(|l| l == "UNREAD"),
        starred: labels.iter().any(|l| l == "STARRED"),
        labels,
        message_labels,
        senders: messages
            .iter()
            .map(|m| m.from.address.trim().to_lowercase())
            .collect(),
        message_ids: messages
            .iter()
            .filter_map(|m| real_message_id(&m.message_id))
            .collect(),
        has_attachments,
        has_invite,
        people,
    }
}

/// Where to look for an email by its Message-ID (`Provider::find_message`), a group at a
/// time, most likely first: on Gmail's servers All Mail (every message but Spam and
/// Trash), then those two; elsewhere the Inbox, Sent and the Archive, then every other
/// folder of the account's own (never a shared mailbox's).
fn find_places(folders: &[Folder], gmail: bool) -> Vec<Vec<Folder>> {
    let of = |roles: &[Role]| -> Vec<Folder> {
        folders
            .iter()
            .filter(|f| roles.contains(&f.role))
            .cloned()
            .collect()
    };
    let first: &[Role] = if gmail {
        &[Role::All]
    } else {
        &[Role::Inbox, Role::Sent, Role::Archive]
    };
    let then = folders
        .iter()
        .filter(|f| f.role != Role::Shared && !first.contains(&f.role))
        .filter(|f| !gmail || matches!(f.role, Role::Trash | Role::Junk))
        .cloned()
        .collect();
    [of(first), then]
        .into_iter()
        .filter(|group: &Vec<Folder>| !group.is_empty())
        .collect()
}

/// The domain of the Message-ID made up for a message that came without one
/// (`<key@nimbra.invalid>`, `.invalid` being reserved for names that are never real).
const MADE_UP_DOMAIN: &str = "nimbra.invalid";

/// A message's Message-ID for links to it (`Summary::message_ids`): its own, never one made
/// up for a message that came without (`MADE_UP_DOMAIN`), which no other app or device
/// would know.
fn real_message_id(message_id: &str) -> Option<String> {
    crate::mail::normal_message_id(message_id)
        .filter(|id| !id.ends_with(&format!("@{MADE_UP_DOMAIN}>")))
}

/// The id of the thread a message is in, as the listing names it: its first References,
/// else its In-Reply-To, else its own Message-ID (each as `mime::headers` reads them) is the
/// thread's root (`thread_id`). For a message read elsewhere than over IMAP (Microsoft
/// Graph, for push) to name the same thread. Memory only.
pub fn thread_id_for(references: &[String], in_reply_to: Option<&str>, message_id: &str) -> String {
    thread_id(thread_root_of(references, in_reply_to, message_id))
}

/// A message's thread's root (`thread_id_for`).
fn thread_root_of<'a>(
    references: &'a [String],
    in_reply_to: Option<&'a str>,
    message_id: &'a str,
) -> &'a str {
    references
        .first()
        .map(String::as_str)
        .or(in_reply_to)
        .unwrap_or(message_id)
}

/// A thread's id: a hash of its first message's Message-ID (hex, so it is a safe id).
fn thread_id(root: &str) -> String {
    thread_in(None, root)
}

/// The id of the thread with this root in the account's own mail (`group` `None`,
/// `thread_id`) or in a shared mailbox's: there a hash of the mailbox's group and the
/// root, the same shape, so a message in both is two threads, each kept in its own.
fn thread_in(group: Option<&str>, root: &str) -> String {
    let mut hash = Sha256::new();
    if let Some(group) = group {
        hash.update(group.as_bytes());
        hash.update([0]);
    }
    hash.update(root.trim().as_bytes());
    hash.finalize()
        .iter()
        .take(12)
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn is_thread_id(id: &str) -> bool {
    id.len() == 24 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A message's id in a message row (`mail::message_row_id`): a hash of its Message-ID, as
/// a thread's id is of its root's, so every copy of it (one in each of its folders) is one
/// row, which keeps its id when the message moves.
fn message_hash(message_id: &str) -> String {
    thread_id(message_id)
}

/// A message row's thread and the hash of its Message-ID (`message_hash`), or the thread
/// alone for a thread's row. Fails for an id that is neither.
fn row_parts(id: &str) -> Result<(&str, Option<&str>)> {
    let (thread, message) = match crate::mail::message_row(id) {
        Some((thread, message)) => (thread, Some(message)),
        None => (id, None),
    };
    if !is_thread_id(thread) || message.is_some_and(|m| !is_thread_id(m)) {
        bail!("unexpected thread id");
    }
    Ok((thread, message))
}

/// A thread's copies with their folders as they are within its own mailbox
/// (`Folder::in_place`).
fn copies_in_place(copies: Vec<(Folder, u32, Entry)>) -> Vec<(Folder, u32, Entry)> {
    copies
        .into_iter()
        .map(|(folder, uid, entry)| (folder.in_place(), uid, entry))
        .collect()
}

/// The folder of a label id: its own (`Folder::label`), or the id of its name, which a
/// shared mailbox's Inbox, Trash and the like keep within it (`Folder::in_place`).
fn labelled<'a>(folders: &'a [Folder], label: &str) -> Option<&'a Folder> {
    folders
        .iter()
        .find(|f| f.label() == label || label_id(&f.name) == label)
}

/// Refuses a change that would put a thread somewhere outside its own mailbox (`place`,
/// its folders as `in_place` has them): a folder of another one (`OtherMailbox`), or a
/// built-in place (Trash, Spam) a shared mailbox has no folder for.
fn same_place(item: &Relabel, place: &[Folder], all: &[Folder]) -> Result<()> {
    let shared = place.iter().any(|f| f.shared.is_some());
    for label in &item.add {
        if matches!(label.as_str(), "UNREAD" | "STARRED") || labelled(place, label).is_some() {
            continue;
        }
        if shared && folder_of_label(label).is_err() {
            bail!("This shared mailbox has no folder for that.");
        }
        if labelled(all, label).is_some() {
            bail!(OtherMailbox);
        }
    }
    Ok(())
}

/// Of a thread's copies, those of the message `message` (`message_hash`), or all of them.
fn of_message<T: Clone>(copies: &[(T, u32, Entry)], message: Option<&str>) -> Vec<(T, u32, Entry)> {
    copies
        .iter()
        .filter(|(_, _, entry)| message.is_none_or(|m| message_hash(&entry.message_id) == m))
        .cloned()
        .collect()
}

/// Each message's list row (`Provider::messages_page`), from the copies of a thread's
/// messages: a row for each Message-ID, its copies' labels and flags together, as a
/// thread's (`summary`).
fn message_summaries(thread: &str, copies: &[(&Folder, &Entry)], recipient: bool) -> Vec<Summary> {
    let mut rows: Vec<Summary> = by_message(copies)
        .into_iter()
        .map(|(message_id, copies)| {
            Unmade::new(thread, Some(message_id), copies).summary(recipient)
        })
        .collect();
    rows.sort_by_key(|row| row.timestamp_ms);
    rows
}

/// A thread's copies by Message-ID, each message's in the order they came.
fn by_message<'a>(
    copies: &[(&'a Folder, &'a Entry)],
) -> BTreeMap<&'a str, Vec<(&'a Folder, &'a Entry)>> {
    let mut by_message: BTreeMap<&str, Vec<(&Folder, &Entry)>> = BTreeMap::new();
    for &(folder, entry) in copies {
        by_message
            .entry(entry.message_id.as_str())
            .or_default()
            .push((folder, entry));
    }
    by_message
}

/// A list row not made yet (`Client::rows`): a thread's, or with `message` (a Message-ID)
/// one message's, from its copies, and the time it will show (`shown_at`), to place it
/// among the others before it is made.
struct Unmade<'a> {
    at: i64,
    thread: &'a str,
    message: Option<&'a str>,
    copies: Vec<(&'a Folder, &'a Entry)>,
}

impl<'a> Unmade<'a> {
    fn new(
        thread: &'a str,
        message: Option<&'a str>,
        copies: Vec<(&'a Folder, &'a Entry)>,
    ) -> Self {
        Self {
            at: shown_at(&copies),
            thread,
            message,
            copies,
        }
    }

    /// The row (`summary`): a message row's id is its thread's and its Message-ID's hash.
    fn summary(&self, recipient: bool) -> Summary {
        match self.message {
            Some(message) => {
                let id = crate::mail::message_row_id(self.thread, &message_hash(message));
                summary(&id, &self.copies, recipient)
            }
            None => summary(self.thread, &self.copies, recipient),
        }
    }
}

/// The time a row of these copies shows (`summary`'s): its latest message's, each
/// message's from its first copy.
fn shown_at(copies: &[(&Folder, &Entry)]) -> i64 {
    let mut messages = HashSet::new();
    copies
        .iter()
        .filter(|(_, entry)| messages.insert(entry.message_id.as_str()))
        .map(|(_, entry)| entry.timestamp_ms)
        .max()
        .unwrap_or(0)
}

/// How a server writes a folder inside another: the separator its LIST gives (often "/",
/// "." on many), and the personal prefix every folder but the inbox sits under, if any
/// ("INBOX." on servers that keep folders inside the inbox). Labels are named by path with
/// "/" whatever the server's own separator, as Gmail's and JMAP's are.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Hierarchy {
    separator: char,
    /// Written before a top-level folder's name (encoded): "" or "INBOX" and the separator.
    prefix: String,
}

impl Default for Hierarchy {
    fn default() -> Self {
        Self {
            separator: '/',
            prefix: String::new(),
        }
    }
}

impl Hierarchy {
    /// From LIST's answers: each folder's name (encoded) and separator. The inbox's
    /// separator, else the first one given; the "INBOX." prefix when the separator is not
    /// "/" and every other folder is under the inbox.
    fn of<'a>(names: impl Iterator<Item = (&'a str, Option<&'a str>)>) -> Self {
        let names: Vec<(&str, Option<char>)> = names
            .map(|(name, delimiter)| (name, delimiter.and_then(|d| d.chars().next())))
            .collect();
        let separator = names
            .iter()
            .find(|(name, d)| name.eq_ignore_ascii_case("INBOX") && d.is_some())
            .or_else(|| names.iter().find(|(_, d)| d.is_some()))
            .and_then(|(_, d)| *d)
            .unwrap_or('/');
        let under = format!("INBOX{separator}");
        let others: Vec<&str> = names
            .iter()
            .map(|(name, _)| *name)
            .filter(|name| !name.eq_ignore_ascii_case("INBOX"))
            .collect();
        let prefixed = separator != '/'
            && !others.is_empty()
            && others.iter().all(|name| {
                name.len() > under.len() && name[..under.len()].eq_ignore_ascii_case(&under)
            });
        let prefix = if prefixed {
            others[0][..under.len()].to_string()
        } else {
            String::new()
        };
        Self { separator, prefix }
    }

    /// A folder's name (encoded, as LIST gives it) as a label's path: "Parent/Child".
    fn path(&self, folder: &str) -> String {
        let own = folder.strip_prefix(self.prefix.as_str()).unwrap_or(folder);
        let decoded = decode_utf7(own);
        if self.separator == '/' {
            decoded
        } else {
            decoded.replace(self.separator, "/")
        }
    }

    /// A label's path as the folder's name on the server (encoded). Refuses an empty part,
    /// and one holding the server's own separator, which would make a folder inside.
    fn folder(&self, path: &str) -> Result<String> {
        let parts = label_path(path)?;
        if self.separator != '/' && parts.iter().any(|part| part.contains(self.separator)) {
            bail!(
                "A folder's name cannot have “{}” on this server.",
                self.separator
            );
        }
        let joined = parts.join(&self.separator.to_string());
        Ok(format!("{}{}", self.prefix, encode_utf7(&joined)))
    }
}

/// A label's path in its parts: "Finance / Taxes" is ["Finance", "Taxes"]. Each part is
/// trimmed and none may be empty; the whole is at most 200 characters.
fn label_path(path: &str) -> Result<Vec<String>> {
    let path = path.trim();
    if path.is_empty() || path.chars().count() > 200 || path.chars().any(char::is_control) {
        bail!("That name cannot be a folder.");
    }
    let parts: Vec<String> = path
        .split('/')
        .map(|part| part.trim().to_string())
        .collect();
    if parts.iter().any(String::is_empty) {
        bail!("Each folder in the path needs a name.");
    }
    Ok(parts)
}

/// A user label's id: "f" and its folder's name in hex.
fn label_id(folder: &str) -> String {
    let hex: String = folder.bytes().map(|b| format!("{b:02x}")).collect();
    format!("f{hex}")
}

fn folder_of_label(id: &str) -> Result<String> {
    let hex = id.strip_prefix('f').context("unexpected label id")?;
    let name = from_hex(hex).context("unexpected label id")?;
    if !folder_name_ok(&name) {
        bail!("unexpected label id");
    }
    Ok(name)
}

/// The most bytes a tag's keyword has, written for the wire (`tag_keyword`): longer ones a
/// server or another client set are passed over.
const KEYWORD_MOST: usize = 100;
/// The most tags kept of one message (`keywords_of`) and listed for an account (`labels`):
/// keywords come from the server and other clients, so what is kept of them is bounded.
const KEYWORDS_A_MESSAGE: usize = 32;
const TAGS_MOST: usize = 500;
/// Keywords that are not tags: what mail programs and servers set for their own ends
/// (junk filters, forwarding, receipts), as well as any `$` one (`$Junk`, `$Forwarded`,
/// `$MDNSent`, Thunderbird's `$label1`) and any system flag (`\Seen`).
const NOT_TAGS: &[&str] = &[
    "junk",
    "nonjunk",
    "notjunk",
    "forwarded",
    "redirected",
    "mdnsent",
    "old",
];

/// Whether `keyword` (as a server or another client wrote it) is one a tag can be: a valid
/// IMAP atom (RFC 3501's `flag-keyword`), safe to put in a command as it is, no longer than
/// `KEYWORD_MOST`, and not one of those `NOT_TAGS` says are not tags.
fn is_tag_keyword(keyword: &str) -> bool {
    let atom = !keyword.is_empty()
        && keyword.len() <= KEYWORD_MOST
        && keyword
            .bytes()
            .all(|b| (0x21..0x7f).contains(&b) && !b"(){%*\"]\\".contains(&b));
    atom && !keyword.starts_with('$')
        && !NOT_TAGS.iter().any(|not| keyword.eq_ignore_ascii_case(not))
}

/// The longest keyword made from a tag's name (`tag_keyword`) before it is hashed instead,
/// as Thunderbird does: Dovecot's default limit on a keyword's length.
const MADE_KEYWORD_MOST: usize = 50;
/// What a hashed keyword starts with (Thunderbird's, which its encoding never makes: `&`
/// is always written `=26`).
const HASHED_KEYWORD: &str = "&x-moz-";
/// The longest name a tag made here may have, in characters.
const TAG_NAME_MOST: usize = 100;
/// Printable ASCII a keyword made from a name writes as `=xx` all the same: what IMAP's
/// atoms cannot hold, and what Thunderbird escapes too.
const ESCAPED: &[u8] = b"=()[]{}%*\"\\<>;&";

/// The keyword a tag named `name` is kept as, written as Thunderbird writes its tags' keys
/// (`nsMsgTagService::AddTag`), so a tag made here is the same tag there: printable ASCII
/// as it is but for `ESCAPED`, every other byte (a space, each byte of a letter outside
/// ASCII) as `=` and its hex, and the whole in lower case (`Work stuff` is `work=20stuff`,
/// `Größe` is `gr=c3=b6=c3=9fe`). Longer than `MADE_KEYWORD_MOST` once written, it is
/// `&x-moz-` and the first 16 bytes of the SHA-256 of the name in hex, as there. Refused:
/// an empty name, one that starts with `$` or `\` (the server's own), one with a `/` (a
/// folder's path) or a control character, one over `TAG_NAME_MOST` characters, and one
/// whose keyword mail programs keep for themselves (`NOT_TAGS`: Junk, Old...).
fn tag_keyword(name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() {
        bail!("A tag needs a name.");
    }
    if name.starts_with(['$', '\\']) || name.chars().any(char::is_control) {
        bail!("That name cannot be a tag.");
    }
    if name.contains('/') {
        bail!("A tag's name cannot have a /.");
    }
    if name.chars().count() > TAG_NAME_MOST {
        bail!("That name is too long for a tag.");
    }
    let mut keyword = String::new();
    for byte in name.bytes() {
        if (0x21..0x7f).contains(&byte) && !ESCAPED.contains(&byte) {
            keyword.push(byte.to_ascii_lowercase() as char);
        } else {
            keyword.push_str(&format!("={byte:02x}"));
        }
    }
    if keyword.len() > MADE_KEYWORD_MOST {
        let hash = Sha256::digest(name.as_bytes());
        let hex: String = hash[..16].iter().map(|b| format!("{b:02x}")).collect();
        keyword = format!("{HASHED_KEYWORD}{hex}");
    }
    if NOT_TAGS.iter().any(|not| keyword.eq_ignore_ascii_case(not)) {
        bail!("Mail programs keep that name for their own use: give the tag another.");
    }
    if !is_tag_keyword(&keyword) {
        bail!("That name cannot be a tag.");
    }
    Ok(keyword)
}

/// A tag's name from its keyword (`tag_keyword` the other way): `=xx` the byte, in either
/// case of hex. Made in lower case, its name is too; `Client::tag_names` keeps the names
/// tags were given here. A keyword not written that way (another client's, with an `=`
/// not before two hex digits, or bytes that are not UTF-8), or a hashed one, is its own
/// name.
fn tag_name(keyword: &str) -> String {
    let bytes = keyword.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'=' => {
                let Some(byte) = keyword
                    .get(at + 1..at + 3)
                    .filter(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
                    .and_then(|hex| u8::from_str_radix(hex, 16).ok())
                else {
                    return keyword.to_string();
                };
                out.push(byte);
                at += 2;
            }
            byte => out.push(byte),
        }
        at += 1;
    }
    match String::from_utf8(out) {
        Ok(name) if !name.trim().is_empty() && !name.chars().any(char::is_control) => name,
        _ => keyword.to_string(),
    }
}

/// How a keyword is known in the index and in a tag's id: in lower case, as servers compare
/// keywords in any case.
fn keyword_key(keyword: &str) -> String {
    keyword.to_ascii_lowercase()
}

/// A tag's id: "k" and its keyword's key (`keyword_key`) in hex.
fn tag_id(key: &str) -> String {
    let hex: String = key.bytes().map(|b| format!("{b:02x}")).collect();
    format!("k{hex}")
}

/// The id of the tag called `name` (`tag_keyword`, `tag_id`), as an IMAP account gives it:
/// for the test `Fake`, so its tags have the ids a real account's have.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn tag_label_id(name: &str) -> Result<String> {
    Ok(tag_id(&keyword_key(&tag_keyword(name)?)))
}

/// The key of the keyword a tag id names (`tag_id`), parsed strictly: an id of any other
/// form, or one naming a keyword no tag can be (`is_tag_keyword`), is refused.
fn tag_of_label(id: &str) -> Result<String> {
    let hex = id.strip_prefix('k').context("unexpected tag id")?;
    if hex.bytes().any(|b| b.is_ascii_uppercase()) {
        bail!("unexpected tag id");
    }
    let key = from_hex(hex).context("unexpected tag id")?;
    if !is_tag_keyword(&key) || keyword_key(&key) != key {
        bail!("unexpected tag id");
    }
    Ok(key)
}

/// The tags among a message's flags (`Flag::Custom`), by key (`keyword_key`): those a tag
/// can be (`is_tag_keyword`), at most `KEYWORDS_A_MESSAGE`, sorted.
fn keywords_of(flags: &[::imap::types::Flag<'_>]) -> Vec<String> {
    let mut keys: Vec<String> = flags
        .iter()
        .filter_map(|flag| match flag {
            ::imap::types::Flag::Custom(keyword) if is_tag_keyword(keyword) => {
                Some(keyword_key(keyword))
            }
            _ => None,
        })
        .collect();
    keys.sort_unstable();
    keys.dedup();
    keys.truncate(KEYWORDS_A_MESSAGE);
    keys
}

/// A forwarded message's file that could not be read: [`ForwardedGone`] when the message is
/// gone, so it is never taken for the draft being gone (which the apps show as "sent or
/// deleted from another device"). Anything else as it was.
fn forwarded_gone(error: anyhow::Error) -> anyhow::Error {
    if crate::mail::is_gone(&error) {
        crate::mail::ForwardedGone.into()
    } else {
        error
    }
}

/// A message's key: folder (hex), the folder's UIDVALIDITY and the UID. Attachment and
/// draft ids are these.
fn message_key(folder: &str, validity: u32, uid: u32) -> String {
    let hex: String = folder.bytes().map(|b| format!("{b:02x}")).collect();
    format!("{hex}.{validity}.{uid}")
}

fn parse_key(key: &str) -> Result<(String, u32, u32)> {
    let mut parts = key.split('.');
    let (Some(hex), Some(validity), Some(uid), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        bail!("unexpected message id");
    };
    let folder = from_hex(hex).context("unexpected message id")?;
    if !folder_name_ok(&folder) {
        bail!("unexpected message id");
    }
    Ok((
        folder,
        validity.parse().context("unexpected message id")?,
        uid.parse().context("unexpected message id")?,
    ))
}

fn from_hex(hex: &str) -> Option<String> {
    if hex.is_empty() || !hex.len().is_multiple_of(2) || hex.len() > 1000 {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok())
        .collect();
    String::from_utf8(bytes?).ok()
}

/// A folder name the server gave (or one built here) that is safe to put in a command:
/// no line breaks or other control characters.
fn folder_name_ok(name: &str) -> bool {
    !name.is_empty() && name.len() <= 1000 && !name.chars().any(char::is_control)
}

/// What a listed folder is for, from its special-use attributes first, then its name.
/// `None` for one that is not a folder of its own: not selectable, or one that shows
/// messages kept elsewhere again (Gmail's Starred and Important; All Mail elsewhere than
/// on Gmail, where it is `Role::All`). On Gmail an "Archive" folder is a label like any
/// other: Done is what is in no other mailbox, as Gmail has it.
/// A folder's role, or None for one that is not a folder of mail (`folder_role`), without
/// a hierarchy: a name is taken whole.
#[cfg(test)]
fn role_of(name: &str, attributes: &[imap_proto::NameAttribute<'_>], gmail: bool) -> Option<Role> {
    folder_role(name, None, attributes, gmail).map(|(role, _)| role)
}

/// A folder's role, and whether the server flagged it for that role (SPECIAL-USE) rather
/// than its name saying so (`role_by_name`); None for one that is not a folder of mail.
/// `delimiter` is the server's hierarchy separator, None when it has none.
fn folder_role(
    name: &str,
    delimiter: Option<&str>,
    attributes: &[imap_proto::NameAttribute<'_>],
    gmail: bool,
) -> Option<(Role, bool)> {
    use imap_proto::NameAttribute as A;
    let extension = |wanted: &str| {
        attributes
            .iter()
            .any(|a| matches!(a, A::Extension(e) if e.eq_ignore_ascii_case(wanted)))
    };
    if attributes.iter().any(|a| matches!(a, A::NoSelect)) || extension("\\NonExistent") {
        return None;
    }
    if name.eq_ignore_ascii_case("INBOX") {
        return Some((Role::Inbox, true));
    }
    // Gmail's Important (RFC 8457's \Important) only shows mail kept elsewhere; on other
    // servers it can be a real folder.
    if gmail && extension("\\Important") {
        return None;
    }
    let special = attributes.iter().find_map(|a| match a {
        // Gmail's All Mail: where Done, All Mail and search read from (`Role::All`).
        A::All if gmail => Some(Some(Role::All)),
        A::Sent => Some(Some(Role::Sent)),
        A::Drafts => Some(Some(Role::Drafts)),
        A::Trash => Some(Some(Role::Trash)),
        A::Junk => Some(Some(Role::Junk)),
        A::Archive => Some(Some(Role::Archive)),
        A::All | A::Flagged => Some(None),
        _ => None,
    });
    match special {
        Some(role) => role.map(|role| (role, true)),
        None => Some(match role_by_name(name, delimiter) {
            Role::Archive if gmail => (Role::Label, false),
            role => (role, false),
        }),
    }
}

/// The account's own folders with those chosen in Settings (`settings::Mailboxes`) doing
/// their roles: a chosen folder takes its role from the one the server marked, which is a
/// label from then on. One that is not listed (renamed or deleted on the server since), or
/// that the server gave a job (the inbox, Sent, Trash...), leaves the server's own, even
/// once a chosen folder took that job from it: Empty Trash would wipe the inbox or the
/// archive chosen as Trash or Spam. On Proton Mail Bridge (`proton`) only one of its
/// folders can: its labels are copies beside a message's one folder (`is_bridge_label`),
/// never a place to move mail to.
fn chosen_roles(
    mut folders: Vec<Folder>,
    chosen: &crate::settings::Mailboxes,
    proton: bool,
) -> Vec<Folder> {
    let free: Vec<bool> = folders.iter().map(|f| f.role == Role::Label).collect();
    for wanted in crate::settings::Mailboxes::ROLES {
        let Some(label) = chosen.get(wanted) else {
            continue;
        };
        let role = Role::of(wanted);
        let Some(at) = folders.iter().position(|f| {
            f.shared.is_none()
                && f.role == Role::Label
                && label_id(&f.name) == label
                && !(proton && is_bridge_label(f))
        }) else {
            continue;
        };
        if !free[at] {
            continue;
        }
        for folder in folders
            .iter_mut()
            .filter(|f| f.shared.is_none() && f.role == role)
        {
            folder.role = Role::Label;
        }
        folders[at].role = role;
    }
    folders
}

/// One folder per role, the rest labels: the first the server flags for it (SPECIAL-USE),
/// else the first whose name says so. A folder the server flags is never passed over for
/// one that is only named like it.
fn one_per_role(found: Vec<(Folder, bool)>) -> Vec<Folder> {
    let mut taken: HashMap<Role, usize> = HashMap::new();
    for want_flagged in [true, false] {
        for (at, (folder, flagged)) in found.iter().enumerate() {
            if *flagged == want_flagged && folder.role != Role::Label {
                taken.entry(folder.role).or_insert(at);
            }
        }
    }
    found
        .into_iter()
        .enumerate()
        .map(|(at, (mut folder, _))| {
            if folder.role != Role::Label && taken.get(&folder.role) != Some(&at) {
                folder.role = Role::Label;
            }
            folder
        })
        .collect()
}

/// A user label's or shared mailbox's folder as a label: named by its path, a shared
/// mailbox's by its path inside the mailbox (`SharedPath::label_path`).
fn folder_label(
    folder: Folder,
    hierarchy: &Hierarchy,
    namespaces: &Namespaces,
    proton: bool,
    host: &str,
) -> Label {
    let name = match namespaces
        .place(&folder.name)
        .filter(|_| folder.shared.is_some())
    {
        Some(path) => path.label_path(),
        None => hierarchy.path(&folder.name),
    };
    Label {
        id: label_id(&folder.name),
        proton: Proton::part(&name)
            .filter(|_| proton && folder.shared.is_none())
            .map(|(place, _)| place),
        fixed: folder.shared.is_none() && server_folder(host, &name),
        kind: crate::mail::LabelKind::Folder,
        name,
        color: None,
        shared: folder.shared,
    }
}

/// The folders NetEase's mail (`wants_client_id`) makes for every account: its Drafts,
/// Sent, Trash and Junk, and its Virus, Ads and Subscriptions folders, which IMAP has no
/// flag for. Its server refuses to rename or delete them ("can't delete system mailbox").
const NETEASE_FOLDERS: [&str; 7] = [
    "草稿箱",
    "已发送",
    "已删除",
    "垃圾邮件",
    "病毒文件夹",
    "广告邮件",
    "订阅邮件",
];

/// Whether the folder at `path` on the server at `host` is one of the server's own
/// (`NETEASE_FOLDERS`), listed as a label but never renamed or deleted (`Label::fixed`).
fn server_folder(host: &str, path: &str) -> bool {
    wants_client_id(host) && NETEASE_FOLDERS.contains(&path)
}

/// A path for a new or renamed mailbox on Proton Mail Bridge: inside `place` unless it
/// names Folders or Labels itself ("Labels/Todo"). Proton's labels do not nest.
fn bridge_name(path: &str, place: Proton) -> Result<String> {
    let name = place.inside(path);
    if let Some((Proton::Labels, rest)) = Proton::part(&name)
        && rest.contains('/')
    {
        bail!("On Proton Mail, a label cannot go inside another label.");
    }
    Ok(name)
}

/// Whether an answer to IMAP ID (`* ID ("name" "Proton Mail Bridge" …)`) is Proton's.
fn id_says_proton(answer: &[u8]) -> bool {
    String::from_utf8_lossy(answer).lines().any(|line| {
        let line = line.to_ascii_lowercase();
        line.starts_with("* id ") && line.contains("proton")
    })
}

/// Where a server keeps folders, as its NAMESPACE says (RFC 2342): the account's own
/// namespace's prefix and separator, and those of other users' and shared folders, where
/// each folder at the top is a shared mailbox (Dovecot's "shared/bob", Cyrus's
/// "Other Users.bob", Stalwart's "Shared Folders/team@example.com"). An empty prefix is
/// not one of them: every folder of the account's own would be in it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Namespaces {
    personal: Option<(String, Option<char>)>,
    shared: Vec<(String, Option<char>)>,
}

/// A folder's place among the shared namespaces (`Namespaces::place`).
#[derive(Debug, PartialEq, Eq)]
struct SharedPath<'a> {
    /// The shared mailbox's id: the folder's name up to and including the first part after
    /// the namespace's prefix.
    group: &'a str,
    /// That part (encoded): the mailbox's name. Empty for the namespace itself, which is
    /// no mailbox.
    name: &'a str,
    /// The folder's path inside the mailbox (encoded); empty for its top folder.
    inside: &'a str,
    separator: Option<char>,
}

impl Namespaces {
    /// Where `name` (as LIST gives it) is among the shared namespaces; `None` for a folder
    /// of the account's own.
    fn place<'a>(&self, name: &'a str) -> Option<SharedPath<'a>> {
        self.shared.iter().find_map(|(prefix, separator)| {
            let rest = match separator {
                Some(separator) => {
                    let root = prefix.strip_suffix(*separator).unwrap_or(prefix);
                    let rest = name.strip_prefix(root)?;
                    if rest.is_empty() {
                        rest
                    } else {
                        rest.strip_prefix(*separator)?
                    }
                }
                None => name.strip_prefix(prefix.as_str())?,
            };
            let (mailbox, inside) = match separator {
                Some(separator) => rest.split_once(*separator).unwrap_or((rest, "")),
                None => (rest, ""),
            };
            Some(SharedPath {
                group: &name[..name.len() - rest.len() + mailbox.len()],
                name: mailbox,
                inside,
                separator: *separator,
            })
        })
    }
}

impl SharedPath<'_> {
    /// The folder's path inside its mailbox as a label's ("Projects/2026"), "INBOX" for the
    /// mailbox's top folder.
    fn label_path(&self) -> String {
        if self.inside.is_empty() {
            return "INBOX".into();
        }
        let decoded = decode_utf7(self.inside);
        match self.separator {
            Some(separator) if separator != '/' => decoded.replace(separator, "/"),
            _ => decoded,
        }
    }
}

/// What a NAMESPACE answer says (`* NAMESPACE (("" "/")) (("shared/" "/")) NIL`, as
/// `imap_proto` reads it); `None` for one without a NAMESPACE response.
fn namespaces_said(answer: &[u8]) -> Option<Namespaces> {
    let mut rest = answer;
    while let Ok((next, response)) = imap_proto::parser::parse_response(rest) {
        rest = next;
        let imap_proto::Response::Namespace {
            personal,
            other,
            shared,
        } = response
        else {
            continue;
        };
        let pair = |namespace: imap_proto::types::Namespace<'_>| {
            let separator = namespace.delimiter.and_then(|d| d.chars().next());
            (namespace.prefix.into_owned(), separator)
        };
        return Some(Namespaces {
            personal: personal.into_iter().next().map(pair),
            shared: other
                .into_iter()
                .chain(shared)
                .map(pair)
                .filter(|(prefix, _)| folder_name_ok(prefix))
                .collect(),
        });
    }
    None
}

/// The folders LIST gave (`names`), and how the server writes a folder inside another
/// (`Hierarchy`). The account's own, one per role (`one_per_role`), with the inbox even
/// when it was not listed; then each shared mailbox's (`Namespaces::place`), with its role
/// there by special-use, else by its name inside the mailbox, one per role in each, and
/// never a role of the account's own (`Role::Shared`). With shared namespaces, the account's
/// own namespace says the hierarchy, else what the listing shows. On a Microsoft account's
/// Exchange (`exchange`), its folders that hold no mail are left out (`exchange_not_mail`),
/// by their names in the mailbox's language (`exchange_language`), in a shared mailbox read
/// whole (`Client::shared_mailbox`) too, from its own listing.
fn listed_folders(
    names: &[&::imap::types::Name],
    namespaces: &Namespaces,
    gmail: bool,
    zoho: bool,
    exchange: bool,
) -> (Vec<Folder>, Hierarchy) {
    let (shared, own): (Vec<&::imap::types::Name>, Vec<&::imap::types::Name>) = names
        .iter()
        .copied()
        .filter(|name| folder_name_ok(name.name()))
        .partition(|name| namespaces.place(name.name()).is_some());
    let mut hierarchy = Hierarchy::of(own.iter().map(|name| (name.name(), name.delimiter())));
    if let Some((prefix, separator)) = namespaces.personal.as_ref()
        && !namespaces.shared.is_empty()
    {
        hierarchy = Hierarchy {
            separator: separator.unwrap_or(hierarchy.separator),
            prefix: prefix.clone(),
        };
    }
    // Each mailbox in its own language: a shared one read whole lists its own.
    let not_mail = exchange.then(|| exchange_language(&own)).flatten();
    let found: Vec<(Folder, bool)> = own
        .iter()
        .filter(|name| !(zoho && zoho_own_folder(name.name())))
        .filter(|name| {
            !not_mail.is_some_and(|language| {
                exchange_not_mail(name.name(), name.delimiter(), name.attributes(), language)
            })
        })
        .filter_map(|name| {
            let (role, flagged) =
                folder_role(name.name(), name.delimiter(), name.attributes(), gmail)?;
            Some((Folder::own(name.name(), role), flagged))
        })
        .collect();
    let mut folders = one_per_role(found);
    if !folders.iter().any(|f| f.role == Role::Inbox) {
        folders.insert(0, Folder::own("INBOX", Role::Inbox));
    }
    let mut groups: Vec<(SharedPath, Vec<(Folder, bool)>)> = Vec::new();
    for name in shared {
        let Some(path) = namespaces.place(name.name()).filter(|p| !p.name.is_empty()) else {
            continue;
        };
        let inside = if path.inside.is_empty() {
            "INBOX"
        } else {
            path.inside
        };
        let delimiter = path.separator.map(String::from);
        let Some((role, flagged)) =
            folder_role(inside, delimiter.as_deref(), name.attributes(), false)
        else {
            continue;
        };
        let found = (Folder::own(name.name(), role), flagged);
        match groups.iter_mut().find(|(at, _)| at.group == path.group) {
            Some((_, folders)) => folders.push(found),
            None => groups.push((path, vec![found])),
        }
    }
    for (path, found) in groups {
        folders.extend(one_per_role(found).into_iter().map(|folder| Folder {
            role: Role::Shared,
            shared: Some(Shared {
                group: path.group.to_string(),
                name: decode_utf7(path.name),
                role: folder.role.shared(),
            }),
            name: folder.name,
        }));
    }
    (folders, hierarchy)
}

/// A whole mailbox's folders as a shared mailbox's (`Client::shared_mailbox`): each a
/// folder of `place` (`Role::Shared`), with its role there (`Shared::role`), so its rows
/// carry `mail::SHARED` and its Inbox, Trash, Spam and Archive act inside it. Gmail's All
/// Mail is left out: no Microsoft mailbox has one.
fn whole_mailbox(folders: Vec<Folder>, place: &Shared) -> Vec<Folder> {
    folders
        .into_iter()
        .filter(|folder| folder.role != Role::All)
        .map(|folder| Folder {
            role: Role::Shared,
            shared: Some(Shared {
                role: folder.role_in_place().shared(),
                ..place.clone()
            }),
            name: folder.name,
        })
        .collect()
}

/// A shared mailbox's sign-in (`Client::shared_mailbox`), as it came: one the server
/// refused is `delegated::Unavailable` and waits before the next (`refusals`). Exchange
/// says only "AUTHENTICATE failed", whether the user lacks Full Access or IMAP is off for
/// the mailbox. It is never `SignedOut`, which would sign the account out, and the token
/// is not dropped: the account's own connection signs in with it still.
fn delegate_refused<T>(
    signed_in: Result<T>,
    address: &str,
    refusals: &crate::watching::Refusals,
) -> Result<T> {
    match signed_in {
        Err(error) if error.is::<SignedOut>() => {
            refusals.refused();
            Err(crate::delegated::Unavailable::of(address))
        }
        result => result,
    }
}

/// Whether a folder is one of Proton Mail Bridge's labels ("Labels/Todo", `mail::Proton`),
/// on a server that is Bridge.
fn is_bridge_label(folder: &Folder) -> bool {
    folder.role == Role::Label && matches!(Proton::part(&folder.name), Some((Proton::Labels, _)))
}

/// A change's part in Proton Mail Bridge's labels (`is_bridge_label`), held in `held`: each
/// message is copied into the labels it is given, from its copy in its folder (which it
/// keeps, as Bridge keeps a message where it is when it is copied into a label), and its
/// copy in each label it loses is expunged, which Bridge takes as that label taken off it.
/// The message stays in its folder either way. With `back` (out of Trash or Spam), a
/// message leaving the bin gets its own labels back (`way_back`), where it has them.
///
/// A copy is never expunged when it is the last one known of its message (its folder's
/// copy not here): it moves to `archive` instead, or stays where it is without one, so
/// no change of labels can take mail away.
fn bridge_labels(
    held: &mut Held,
    copies: &[(Folder, u32, Entry)],
    add: &[Folder],
    remove: &[Folder],
    back: bool,
    way_back: impl Fn(&str) -> Option<Vec<Folder>>,
    archive: Option<&Folder>,
) {
    let mut by_message: BTreeMap<&str, Vec<&(Folder, u32, Entry)>> = BTreeMap::new();
    for copy in copies {
        by_message.entry(&copy.2.message_id).or_default().push(copy);
    }
    let removed = |name: &str| remove.iter().any(|f| f.name == name);
    for (message_id, copies) in by_message {
        let leaves_bin = copies.iter().any(|c| removed(&c.0.name));
        if back && !leaves_bin {
            continue;
        }
        let wanted = match way_back(message_id) {
            Some(way) => way,
            None => add.to_vec(),
        };
        let source = copies
            .iter()
            .find(|c| !is_bridge_label(&c.0))
            .unwrap_or(&copies[0]);
        for target in wanted.iter().filter(|f| is_bridge_label(f)) {
            let there = copies.iter().any(|c| c.0.name == target.name);
            if !there && !removed(&target.name) {
                held.copy(source, &target.name);
            }
        }
        let (leaving, staying): (Vec<_>, Vec<_>) = copies
            .iter()
            .partition(|c| is_bridge_label(&c.0) && removed(&c.0.name));
        let mut leaving = leaving.into_iter();
        if staying.is_empty() {
            // Its last copies: one goes to Archive, so the message is still somewhere.
            match (leaving.next(), archive) {
                (Some(last), Some(archive)) => held.move_to(last, &archive.name),
                _ => continue,
            }
        }
        for copy in leaving {
            held.delete(copy);
        }
    }
}

/// Whether the folders listed (each name with whether it can be selected) are laid out as
/// Proton Mail Bridge lists them (`mail::Proton`): "Folders" and "Labels" at the top, neither
/// of them selectable. Elsewhere folders named so are folders like any.
fn bridge_layout<'a>(listed: impl IntoIterator<Item = (&'a str, bool)>) -> bool {
    let mut found = [false; 2];
    for (name, selectable) in listed {
        if let Some(place) = Proton::named(name) {
            if selectable {
                return false;
            }
            found[place as usize] = true;
        }
    }
    found == [true, true]
}

/// Zoho's own folders that are not mail of the user's to sort: message templates, and the
/// snoozed mail Zoho brings back by itself (Nimbra snoozes its own way).
fn zoho_own_folder(name: &str) -> bool {
    name.eq_ignore_ascii_case("Templates") || name.eq_ignore_ascii_case("Snoozed")
}

/// Exchange's default folders that hold no mail, which its IMAP lists at the top with no
/// special-use attribute, in each language a mailbox can have (the language it was first
/// used in names them): Calendar, Contacts, Notes, Tasks, Journal, Outbox, Sync Issues
/// and Conversation History, in English and in the default names Outlook and Exchange
/// give them in the desktop app's languages (English's also with Exchange Online's RSS
/// Feeds, RSS Subscriptions, Social Activity Notifications and Quick Step Settings). Only
/// names known to be Microsoft's own are here: one left out is listed as a plain folder.
/// A mailbox's language is told from its listing (`exchange_language`), so a user's own
/// folder named as another language's ("Agenda" in an English mailbox) is kept.
const EXCHANGE_NOT_MAIL: &[(&str, &[&str])] = &[
    (
        "en",
        &[
            "Calendar",
            "Contacts",
            "Notes",
            "Tasks",
            "Journal",
            "Outbox",
            "Sync Issues",
            "Conversation History",
            "RSS Feeds",
            "RSS Subscriptions",
            "Social Activity Notifications",
            "Quick Step Settings",
        ],
    ),
    (
        "de",
        &[
            "Kalender",
            "Kontakte",
            "Notizen",
            "Aufgaben",
            "Journal",
            "Postausgang",
            "Synchronisierungsprobleme",
            "Unterhaltungsverlauf",
        ],
    ),
    (
        "fr",
        &[
            "Calendrier",
            "Contacts",
            "Notes",
            "Tâches",
            "Journal",
            "Boîte d'envoi",
            "Problèmes de synchronisation",
            "Historique des conversations",
        ],
    ),
    (
        "es",
        &[
            "Calendario",
            "Contactos",
            "Notas",
            "Tareas",
            "Diario",
            "Bandeja de salida",
            "Problemas de sincronización",
            "Historial de conversaciones",
        ],
    ),
    (
        "it",
        &[
            "Calendario",
            "Contatti",
            "Note",
            "Attività",
            "Diario",
            "Posta in uscita",
            "Problemi di sincronizzazione",
            "Cronologia conversazioni",
        ],
    ),
    (
        "nl",
        &[
            "Agenda",
            "Contactpersonen",
            "Notities",
            "Taken",
            "Journaal",
            "Postvak UIT",
            "Synchronisatieproblemen",
            "Gespreksgeschiedenis",
        ],
    ),
    (
        "pt-BR",
        &[
            "Calendário",
            "Contatos",
            "Anotações",
            "Tarefas",
            "Diário",
            "Caixa de Saída",
            "Problemas de Sincronização",
        ],
    ),
    (
        "pt-PT",
        &[
            "Calendário",
            "Contactos",
            "Notas",
            "Tarefas",
            "Diário",
            "A Enviar",
        ],
    ),
    (
        "sv",
        &[
            "Kalender",
            "Kontakter",
            "Anteckningar",
            "Uppgifter",
            "Journal",
            "Utkorgen",
            "Synkroniseringsproblem",
            "Konversationshistorik",
        ],
    ),
    (
        "da",
        &[
            "Kalender",
            "Kontaktpersoner",
            "Noter",
            "Opgaver",
            "Journal",
            "Udbakke",
            "Synkroniseringsproblemer",
        ],
    ),
    (
        "nb",
        &["Kalender", "Kontakter", "Notater", "Oppgaver", "Utboks"],
    ),
    (
        "fi",
        &[
            "Kalenteri",
            "Yhteystiedot",
            "Muistilaput",
            "Tehtävät",
            "Päiväkirja",
            "Lähtevät",
            "Synkronointiongelmat",
        ],
    ),
    (
        "pl",
        &[
            "Kalendarz",
            "Kontakty",
            "Notatki",
            "Zadania",
            "Dziennik",
            "Skrzynka nadawcza",
            "Problemy z synchronizacją",
            "Historia konwersacji",
        ],
    ),
    (
        "cs",
        &[
            "Kalendář",
            "Kontakty",
            "Poznámky",
            "Úkoly",
            "Deník",
            "Pošta k odeslání",
            "Problémy se synchronizací",
        ],
    ),
    (
        "hu",
        &[
            "Naptár",
            "Névjegyalbum",
            "Jegyzetek",
            "Feladatok",
            "Napló",
            "Postázandó üzenetek",
        ],
    ),
    (
        "ro",
        &["Calendar", "Persoane de contact", "Note", "Activități"],
    ),
    (
        "tr",
        &[
            "Takvim",
            "Kişiler",
            "Notlar",
            "Görevler",
            "Günlük",
            "Giden Kutusu",
        ],
    ),
    (
        "el",
        &[
            "Ημερολόγιο",
            "Επαφές",
            "Σημειώσεις",
            "Εργασίες",
            "Εξερχόμενα",
        ],
    ),
    (
        "ru",
        &[
            "Календарь",
            "Контакты",
            "Заметки",
            "Задачи",
            "Дневник",
            "Исходящие",
            "Проблемы синхронизации",
            "Журнал бесед",
        ],
    ),
    (
        "uk",
        &["Календар", "Контакти", "Нотатки", "Завдання", "Вихідні"],
    ),
    (
        "ja",
        &[
            "予定表",
            "連絡先",
            "メモ",
            "タスク",
            "履歴",
            "送信トレイ",
            "同期の失敗",
            "会話の履歴",
        ],
    ),
    (
        "ko",
        &[
            "일정",
            "연락처",
            "메모",
            "작업",
            "업무 일지",
            "보낼 편지함",
            "동기화 문제",
            "대화 기록",
        ],
    ),
    (
        "zh-Hans",
        &[
            "日历",
            "联系人",
            "便笺",
            "任务",
            "日记",
            "发件箱",
            "同步问题",
            "对话历史记录",
        ],
    ),
    (
        "zh-Hant",
        &[
            "行事曆",
            "連絡人",
            "記事",
            "工作",
            "日誌",
            "寄件匣",
            "同步處理問題",
        ],
    ),
];

/// Exchange Online's hidden system folders, named so in every mailbox's language: left
/// out with the language's own (`exchange_language`).
const EXCHANGE_SYSTEM_FOLDERS: [&str; 3] = ["Yammer Root", "ExternalContacts", "PersonMetadata"];

/// How many of a language's names (`EXCHANGE_NOT_MAIL`) a listing must have to be in that
/// language: a real Exchange mailbox has all its Calendar, Contacts, Notes, Tasks and Outbox.
const EXCHANGE_LANGUAGE_AT_LEAST: usize = 3;

/// A folder's top folder (as LIST gives it, by `delimiter`), decoded and in lower case,
/// when it could be one of Exchange's that hold no mail: not the inbox, and with no
/// special-use attribute.
fn exchange_top(
    name: &str,
    delimiter: Option<&str>,
    attributes: &[imap_proto::NameAttribute<'_>],
) -> Option<String> {
    use imap_proto::NameAttribute as A;
    let special = attributes.iter().any(|a| {
        matches!(
            a,
            A::Sent | A::Drafts | A::Trash | A::Junk | A::Archive | A::All | A::Flagged
        )
    });
    let top = match delimiter.filter(|d| !d.is_empty()) {
        Some(delimiter) => name.split(delimiter).next().unwrap_or(name),
        None => name,
    };
    if special || top.eq_ignore_ascii_case("INBOX") {
        return None;
    }
    Some(decode_utf7(top).to_lowercase())
}

/// The names of Exchange's folders that hold no mail in the language of the mailbox
/// listed (`names`): the language (`EXCHANGE_NOT_MAIL`) with the most of its names among
/// the top folders that could be such (`exchange_top`), at least
/// `EXCHANGE_LANGUAGE_AT_LEAST`. A tie is English when English is in it, else none. `None`
/// when no language is the mailbox's: nothing is left out.
fn exchange_language(names: &[&::imap::types::Name]) -> Option<&'static [&'static str]> {
    let tops: HashSet<String> = names
        .iter()
        .filter(|name| {
            let delimiter = name.delimiter().filter(|d| !d.is_empty());
            !delimiter.is_some_and(|d| name.name().contains(d))
        })
        .filter_map(|name| exchange_top(name.name(), name.delimiter(), name.attributes()))
        .collect();
    let matched = |set: &[&str]| {
        set.iter()
            .filter(|known| tops.contains(&known.to_lowercase()))
            .count()
    };
    let counts: Vec<(&str, &'static [&'static str], usize)> = EXCHANGE_NOT_MAIL
        .iter()
        .map(|(language, set)| (*language, *set, matched(set)))
        .collect();
    let most = counts.iter().map(|(_, _, n)| *n).max().unwrap_or(0);
    if most < EXCHANGE_LANGUAGE_AT_LEAST {
        return None;
    }
    let best: Vec<_> = counts.iter().filter(|(_, _, n)| *n == most).collect();
    match best.as_slice() {
        [(_, set, _)] => Some(*set),
        tied => tied
            .iter()
            .find(|(language, _, _)| *language == "en")
            .map(|(_, set, _)| *set),
    }
}

/// Whether a folder (`name` and `delimiter` as LIST gives them) on a Microsoft account's
/// Exchange is one of its folders that hold no mail or inside one: its top folder named,
/// in any case, as one of `language`'s (`exchange_language`) or Exchange Online's system
/// folders (`EXCHANGE_SYSTEM_FOLDERS`). Never the inbox, nor a folder with a special-use
/// attribute, whatever its name.
fn exchange_not_mail(
    name: &str,
    delimiter: Option<&str>,
    attributes: &[imap_proto::NameAttribute<'_>],
    language: &[&str],
) -> bool {
    let Some(top) = exchange_top(name, delimiter, attributes) else {
        return false;
    };
    language
        .iter()
        .chain(EXCHANGE_SYSTEM_FOLDERS.iter())
        .any(|known| known.to_lowercase() == top)
}

/// On a server that keeps each message in one folder (`Client::folders_only`), what a
/// label change is: into a label is out of the inbox, Archive and any other label the
/// thread is in (a move, to one label at most), and out of a label with nowhere else
/// asked for is back into the inbox. `current` is the folders the thread's messages are
/// in now.
fn one_folder_change(
    mut add: Vec<Folder>,
    mut remove: Vec<Folder>,
    current: &[Folder],
    inbox: Option<&Folder>,
) -> (Vec<Folder>, Vec<Folder>) {
    if let Some(target) = add.iter().find(|f| f.role == Role::Label).cloned() {
        add.retain(|f| f.role != Role::Label || f.name == target.name);
        for folder in current {
            let from = matches!(folder.role, Role::Inbox | Role::Archive | Role::Label);
            if from && folder.name != target.name && !remove.iter().any(|f| f.name == folder.name) {
                remove.push(folder.clone());
            }
        }
    } else if add.is_empty()
        && !remove.is_empty()
        && remove.iter().all(|f| f.role == Role::Label)
        && let Some(inbox) = inbox
    {
        add.push(inbox.clone());
    }
    (add, remove)
}

/// A folder's role by its name, for a server that flags none (no SPECIAL-USE): only a
/// folder at the top, or right inside INBOX (`INBOX.Trash`, as some servers keep them). One
/// of the user's own folders deeper down is theirs, whatever its name: an "Archive" kept
/// inside "My Folders" (as an account moved from Outlook brings) is not the account's
/// Archive, and Done showed it.
fn role_by_name(name: &str, delimiter: Option<&str>) -> Role {
    let parts: Vec<&str> = match delimiter.filter(|d| !d.is_empty()) {
        Some(delimiter) => name.split(delimiter).collect(),
        None => vec![name],
    };
    let top = match parts.as_slice() {
        [_] => true,
        [first, _] => first.eq_ignore_ascii_case("INBOX"),
        _ => false,
    };
    if !top {
        return Role::Label;
    }
    let last = parts.last().copied().unwrap_or(name).to_ascii_lowercase();
    match last.as_str() {
        "sent" | "sent items" | "sent messages" | "sent mail" => Role::Sent,
        "drafts" | "draft" => Role::Drafts,
        "trash" | "deleted items" | "deleted messages" | "bin" => Role::Trash,
        "junk" | "spam" | "junk e-mail" | "junk email" | "junk mail" | "bulk mail" => Role::Junk,
        "archive" | "archives" | "archived" => Role::Archive,
        _ => Role::Label,
    }
}

/// An IMAP quoted string, refusing what cannot be in one.
fn quote(text: &str) -> Result<String> {
    if text.chars().any(|c| c == '\r' || c == '\n' || c == '\0') {
        bail!("That cannot be searched for.");
    }
    Ok(format!(
        "\"{}\"",
        text.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

/// IMAP SEARCH criteria for a search (`query`): from:, to:, cc:, bcc:, with: (From, To or
/// Cc), subject:, is:unread, is:read, is:starred, has:attachment, filename: (a message with
/// files that has the name in it), dates (the day it arrived), words and phrases (in the
/// text), each of them left out with NOT, either of two with OR. `in:` is where it looks
/// (`search_places`). A group with a word IMAP has nothing for (Gmail's own) is left out,
/// so more is found, never less; `None` when nothing is left and no folder was named
/// (`ALL` when one was: everything there). An `in:` or `label:` naming a tag rather than a
/// folder is that tag's keyword (`tag`, `Client::tag_named`): KEYWORD.
fn imap_criteria(
    query: &Query,
    today: chrono::NaiveDate,
    tag: &dyn Fn(&str) -> Option<String>,
) -> Result<Option<String>> {
    let key = |what: &What| -> Result<Option<String>> {
        let date = |key: &str, when: &crate::query::When| {
            when.day(today)
                .map(|day| format!("{key} {}", day.format("%-d-%b-%Y")))
        };
        Ok(Some(match what {
            What::Text(text) => format!("TEXT {}", quote(text)?),
            What::From(v) => format!("FROM {}", quote(v)?),
            What::To(v) => format!("TO {}", quote(v)?),
            What::Cc(v) => format!("CC {}", quote(v)?),
            What::Bcc(v) => format!("BCC {}", quote(v)?),
            What::Subject(v) => format!("SUBJECT {}", quote(v)?),
            // From, To or Cc: IMAP's OR takes two keys, so two of them nest.
            What::With(address) => {
                let address = quote(address)?;
                format!("OR OR FROM {address} TO {address} CC {address}")
            }
            What::Is(Flag::Unread) => "UNSEEN".to_string(),
            What::Is(Flag::Read) => "SEEN".to_string(),
            What::Is(Flag::Starred) => "FLAGGED".to_string(),
            // IMAP has no criterion for it: a message with files is multipart/mixed.
            What::Attachment => ATTACHED.to_string(),
            What::Filename(name) => format!("({ATTACHED} TEXT {})", quote(name)?),
            // As IMAP writes dates (1-Feb-2026).
            What::Since(when) => return Ok(date("SINCE", when)),
            What::Before(when) => return Ok(date("BEFORE", when)),
            What::In(Place::Named(name)) => match tag(name).filter(|k| is_tag_keyword(k)) {
                Some(keyword) => format!("KEYWORD {keyword}"),
                None => return Ok(None),
            },
            What::In(_) | What::Gmail(_) => return Ok(None),
        }))
    };
    let mut parts = Vec::new();
    'groups: for group in &query.groups {
        let mut keys = Vec::new();
        for term in &group.0 {
            let Some(found) = key(&term.what)? else {
                continue 'groups;
            };
            keys.push(if term.not {
                format!("NOT {found}")
            } else {
                found
            });
        }
        // Either of several: OR takes two, so they nest.
        if let Some(either) = keys
            .into_iter()
            .rev()
            .reduce(|right, left| format!("OR {left} {right}"))
        {
            parts.push(either);
        }
    }
    Ok(if !parts.is_empty() {
        Some(parts.join(" "))
    } else {
        query.has_place().then(|| "ALL".to_string())
    })
}

/// What tells a message with files attached (`imap_criteria`).
const ATTACHED: &str = "HEADER Content-Type \"multipart/mixed\"";

/// A search on Gmail's own IMAP servers: Gmail's search words (`Query::gmail`, or the
/// app's own), through its X-GM-RAW criterion. Each run of spaces or line breaks is one
/// space, so no line break reaches the command.
fn gmail_search(query: &str) -> Result<String> {
    let query = query.split_whitespace().collect::<Vec<_>>().join(" ");
    if query.is_empty() || query.len() > 2 * crate::query::MAX_LEN {
        bail!("Type something to search for.");
    }
    Ok(format!("X-GM-RAW {}", quote(&query)?))
}

/// The Message-ID header of a raw message.
/// Adds a message to those kept in memory, dropping the oldest past the count or the size.
fn keep_raw(kept: &mut VecDeque<(String, Arc<Vec<u8>>)>, key: &str, raw: Arc<Vec<u8>>) {
    kept.push_back((key.to_string(), raw));
    let mut size: usize = kept.iter().map(|(_, raw)| raw.len()).sum();
    while kept.len() > RAW_KEPT || (kept.len() > 1 && size > RAW_KEPT_BYTES) {
        if let Some((_, oldest)) = kept.pop_front() {
            size -= oldest.len();
        }
    }
}

fn header_message_id(raw: &[u8]) -> Option<String> {
    crate::mime::headers(raw)
        .map(|h| h.message_id)
        .filter(|id| crate::mail::is_message_id(id))
}

/// Modified UTF-7 (RFC 3501 5.1.3), the form folder names take on the wire.
fn encode_utf7(text: &str) -> String {
    use base64::Engine as _;
    let engine = base64::engine::general_purpose::STANDARD_NO_PAD;
    let mut out = String::new();
    let mut pending: Vec<u16> = Vec::new();
    let flush = |pending: &mut Vec<u16>, out: &mut String| {
        if pending.is_empty() {
            return;
        }
        let bytes: Vec<u8> = pending.iter().flat_map(|u| u.to_be_bytes()).collect();
        out.push('&');
        out.push_str(&engine.encode(bytes).replace('/', ","));
        out.push('-');
        pending.clear();
    };
    for c in text.chars() {
        if (' '..='~').contains(&c) {
            flush(&mut pending, &mut out);
            if c == '&' {
                out.push_str("&-");
            } else {
                out.push(c);
            }
        } else {
            let mut units = [0u16; 2];
            pending.extend_from_slice(c.encode_utf16(&mut units));
        }
    }
    flush(&mut pending, &mut out);
    out
}

fn decode_utf7(text: &str) -> String {
    use base64::Engine as _;
    let engine = base64::engine::general_purpose::STANDARD_NO_PAD;
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        let Some(end) = after.find('-') else {
            out.push_str(&rest[at..]);
            return out;
        };
        let encoded = &after[..end];
        if encoded.is_empty() {
            out.push('&');
        } else {
            match engine.decode(encoded.replace(',', "/")) {
                Ok(bytes) if bytes.len().is_multiple_of(2) => {
                    let units: Vec<u16> = bytes
                        .chunks(2)
                        .map(|p| u16::from_be_bytes([p[0], p[1]]))
                        .collect();
                    out.push_str(&String::from_utf16_lossy(&units));
                }
                _ => out.push_str(&rest[at..at + 1 + end + 1]),
            }
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

/// The threads an index kept in `store` holds (`Provider::keep_rows_in`), each once: what a
/// shared mailbox no longer read leaves behind (`delegated`). None when it keeps none.
/// Blocking (disk).
pub(crate) fn indexed_threads(store: &Store) -> Vec<String> {
    let Some(state) = store.load::<State>(INDEX) else {
        return Vec::new();
    };
    let mut threads: Vec<String> = state
        .folders
        .values()
        .flat_map(|known| known.messages.values().map(|entry| entry.thread.clone()))
        .collect();
    threads.sort();
    threads.dedup();
    threads
}

/// Keeps an index in `store` with a message in each of these threads, as a client would
/// (`indexed_threads`), for tests elsewhere.
#[cfg(test)]
pub(crate) fn keep_index_of(store: &Store, threads: &[&str]) {
    let mut state = State::default();
    let mut inbox = Indexed::default();
    for (uid, thread) in (1..).zip(threads) {
        let message = format!("<{thread}@x>");
        inbox
            .messages
            .insert(uid, tests::entry(&message, thread, i64::from(uid), true));
    }
    state.folders.insert("INBOX".into(), inbox);
    store.save(INDEX, &state).unwrap();
}

/// Checks that Microsoft lets the account's user into the shared mailbox at `address`
/// (`Client::shared_mailbox`), with the account's servers and sign-in, without reading any
/// mail: `delegated::Unavailable` when it does not. Blocking (network).
pub fn check_shared_mailbox(
    servers: &Servers,
    credential: Credential,
    address: &str,
) -> Result<()> {
    let client = Client::shared_mailbox(String::new(), address.to_string(), servers, credential);
    let mut connection = client.open()?;
    let _ = connection.session.logout();
    Ok(())
}

/// Checks that an account's IMAP server takes its password (or token), for setting it up. The mail
/// is not looked at.
pub fn check_login(servers: &Servers, credential: Credential) -> Result<()> {
    let client = Client::new(String::new(), String::new(), servers.clone(), credential);
    let mut connection = client.open()?;
    let _ = connection.session.logout();
    Ok(())
}

impl From<SignedOut> for MayHaveArrived {
    fn from(_: SignedOut) -> Self {
        MayHaveArrived
    }
}

#[cfg(test)]
mod exchange_tests;

#[cfg(test)]
mod keyword_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_email_is_looked_for_where_it_most_likely_is() {
        let names = |groups: Vec<Vec<Folder>>| -> Vec<Vec<String>> {
            groups
                .into_iter()
                .map(|g| g.into_iter().map(|f| f.name).collect())
                .collect()
        };
        let folders = vec![
            Folder::own("INBOX", Role::Inbox),
            Folder::own("Sent", Role::Sent),
            Folder::own("Drafts", Role::Drafts),
            Folder::own("Archive", Role::Archive),
            Folder::own("Trash", Role::Trash),
            Folder::own("Projects", Role::Label),
            Folder::own("Others/Team", Role::Shared),
        ];
        assert_eq!(
            names(find_places(&folders, false)),
            vec![
                vec!["INBOX", "Sent", "Archive"],
                vec!["Drafts", "Trash", "Projects"],
            ]
        );
        // Gmail's servers: All Mail holds all but Spam and Trash.
        let gmail = vec![
            Folder::own("INBOX", Role::Inbox),
            Folder::own("[Gmail]/All Mail", Role::All),
            Folder::own("[Gmail]/Spam", Role::Junk),
            Folder::own("[Gmail]/Trash", Role::Trash),
            Folder::own("Work", Role::Label),
        ];
        assert_eq!(
            names(find_places(&gmail, true)),
            vec![
                vec!["[Gmail]/All Mail"],
                vec!["[Gmail]/Spam", "[Gmail]/Trash"]
            ]
        );
        // A message made up an id for is never linked to.
        assert_eq!(real_message_id("<k1@nimbra.invalid>"), None);
        assert_eq!(real_message_id(" <a@x> ").as_deref(), Some("<a@x>"));
    }

    #[test]
    fn a_refused_microsoft_token_says_what_the_server_said() {
        let refusal = anyhow!(SignedOut {
            account: "a1".into(),
        })
        .context(ServerSaid("AUTHENTICATE failed.".into()));
        let shown = token_refused("IMAP", Some(&refusal)).to_string();
        assert!(
            shown.contains("It said: \"AUTHENTICATE failed.\"."),
            "{shown}"
        );
        assert!(shown.contains("IMAP turned off"), "{shown}");
        // Nothing said (SMTP, or a server that gave no words): as before.
        let quiet = token_refused("SMTP", None).to_string();
        assert!(!quiet.contains("It said"), "{quiet}");
        let blank = anyhow!(SignedOut {
            account: "a1".into(),
        })
        .context(ServerSaid("  ".into()));
        assert!(
            !token_refused("IMAP", Some(&blank))
                .to_string()
                .contains("It said")
        );
    }

    #[test]
    fn a_page_token_is_a_cursor_or_an_earlier_versions_offset() {
        assert_eq!(PageFrom::parse("150").unwrap(), PageFrom::Offset(150));
        let id = "0123456789abcdef01234567";
        let token = format!("a1700000000000:{id}");
        assert_eq!(
            PageFrom::parse(&token).unwrap(),
            PageFrom::After((1_700_000_000_000, id.to_string()))
        );
        for bad in [
            "a",
            "a12",
            "a12:not-a-thread",
            "ax:0123456789abcdef01234567",
            "-1",
        ] {
            assert!(PageFrom::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_search_anywhere_keeps_its_own_total() {
        // Totals are kept under the search as `Query` writes it, `in:anywhere` with it.
        let key = |text: &str| Query::parse(text).unwrap().to_string();
        assert_ne!(key("x11 in:anywhere"), key("x11"));
        assert_eq!(
            search_criteria("x11 in:anywhere").unwrap(),
            search_criteria("x11").unwrap()
        );
    }

    /// An attempt that answers `value` after `ms`, or fails.
    fn after(ms: u64, value: Result<u32, &'static str>) -> impl Fn() -> Result<u32> + Send + Sync {
        move || {
            std::thread::sleep(Duration::from_millis(ms));
            value.map_err(|e| anyhow!(e))
        }
    }

    #[test]
    fn a_quick_sign_in_is_not_hedged() {
        let tries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = tries.clone();
        let answer = hedged(Duration::from_millis(200), move || {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(7)
        });
        assert_eq!(answer.unwrap(), 7);
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(tries.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn a_hung_sign_in_loses_to_a_second() {
        let tries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = tries.clone();
        let started = Instant::now();
        let answer = hedged(Duration::from_millis(50), move || {
            // The first hangs, the second answers at once.
            let n = counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(if n == 0 { 2000 } else { 0 }));
            Ok(n as u32)
        });
        assert_eq!(answer.unwrap(), 1);
        assert!(started.elapsed() < Duration::from_millis(1000));
    }

    #[test]
    fn a_failed_first_sign_in_comes_back_at_once() {
        let started = Instant::now();
        let answer = hedged(Duration::from_millis(500), after(0, Err("refused")));
        assert_eq!(answer.unwrap_err().to_string(), "refused");
        assert!(started.elapsed() < Duration::from_millis(400));
    }

    #[test]
    fn a_hedge_that_fails_waits_for_the_other() {
        let tries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = tries.clone();
        let answer = hedged(Duration::from_millis(50), move || {
            // The first is slow but signs in; the second fails at once.
            let n = counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n == 0 {
                std::thread::sleep(Duration::from_millis(200));
                Ok(1)
            } else {
                Err(anyhow!("refused"))
            }
        });
        assert_eq!(answer.unwrap(), 1);
    }

    #[test]
    fn sent_search_distinguishes_absence_from_a_refused_or_interrupted_command() {
        let id = "<unique@example.org>";
        for (answers, expected) in [
            ("* SEARCH 43\r\na3 OK found\r\n", Some(Some(43))),
            ("* SEARCH\r\na3 OK empty\r\n", Some(None)),
            ("a3 NO unavailable\r\n", None),
            ("* SEARCH\r\n", None),
        ] {
            let (mut session, sent) = scripted(answers);
            assert_eq!(find_by_message_id(&mut session, id).ok(), expected);
            let wire = sent_after_sign_in(&sent);
            assert!(wire.contains("UID SEARCH HEADER Message-ID"), "{wire}");
        }
    }

    #[test]
    fn sent_append_requires_a_tagged_ok_but_not_uidplus() {
        for (reply, accepted) in [
            ("a3 OK stored\r\n", true),
            ("a3 OK [APPENDUID 7 11] stored\r\n", true),
            ("a3 NO over quota\r\n", false),
            ("", false),
        ] {
            let (mut session, sent) = scripted(&format!("+ Ready\r\n{reply}"));
            let result = session
                .append("Sent", b"body")
                .flag(::imap::types::Flag::Seen)
                .finish();
            assert_eq!(result.is_ok(), accepted);
            let wire = sent_after_sign_in(&sent);
            assert_eq!(wire.matches("APPEND ").count(), 1);
            assert!(wire.contains("\\Seen"));
        }
    }

    /// A session signed in over `Scripted`, answering with `after` from then on.
    fn scripted_session(after: &str) -> ::imap::Session<Scripted> {
        scripted(after).0
    }

    /// `scripted_session`, and what it is sent.
    fn scripted(after: &str) -> (::imap::Session<Scripted>, Arc<Mutex<Vec<u8>>>) {
        let servers = Servers {
            username: "ana@icloud.com".into(),
            imap: crate::servers::Server::new("imap.mail.me.com", 143, Security::StartTls),
            smtp: crate::servers::Server::new("smtp.mail.me.com", 587, Security::StartTls),
        };
        let answers = format!(
            "* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\na1 OK done\r\n+ \r\na2 OK done\r\n{after}"
        );
        let sent = Arc::<Mutex<Vec<u8>>>::default();
        let stream = Scripted {
            answers: std::io::Cursor::new(answers.into_bytes()),
            sent: sent.clone(),
        };
        let session = sign_in(&servers, &Secret::Password("pw".into()), "acct", stream).unwrap();
        (session, sent)
    }

    /// A server that answers one command at a time: each answer arrives whole, once the
    /// one before was read.
    struct Turns {
        answers: VecDeque<Vec<u8>>,
        sent: Arc<Mutex<Vec<u8>>>,
    }

    impl Read for Turns {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let Some(answer) = self.answers.front_mut() else {
                return Ok(0);
            };
            let n = answer.len().min(buf.len());
            buf[..n].copy_from_slice(&answer[..n]);
            answer.drain(..n);
            if answer.is_empty() {
                self.answers.pop_front();
            }
            Ok(n)
        }
    }

    impl Write for Turns {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.sent.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A fake session over a compressing stream, what arms it, and what it was sent.
    type Compressing = (
        ::imap::Session<Wire<Turns>>,
        CompressAsk,
        Arc<Mutex<Vec<u8>>>,
    );

    /// A session signed in over a `Wire` to a server offering COMPRESS=DEFLATE, answering
    /// with `after` from then on, one answer a command; with what arms its stream, and what
    /// it is sent.
    fn compressing(after: &[&[u8]]) -> Compressing {
        let servers = Servers {
            username: "ana@example.com".into(),
            imap: crate::servers::Server::new("imap.example.com", 143, Security::StartTls),
            smtp: crate::servers::Server::new("smtp.example.com", 587, Security::StartTls),
        };
        let mut answers: VecDeque<Vec<u8>> = [
            &b"* CAPABILITY IMAP4rev1 AUTH=PLAIN COMPRESS=DEFLATE\r\na1 OK done\r\n"[..],
            b"+ \r\n",
            b"a2 OK done\r\n",
        ]
        .iter()
        .map(|a| a.to_vec())
        .collect();
        answers.extend(after.iter().map(|a| a.to_vec()));
        let sent = Arc::<Mutex<Vec<u8>>>::default();
        let stream = Wire::new(Turns {
            answers,
            sent: sent.clone(),
        });
        let ask = stream.ask();
        let session = sign_in(&servers, &Secret::Password("pw".into()), "acct", stream).unwrap();
        (session, ask, sent)
    }

    /// What was sent after `COMPRESS DEFLATE`.
    fn sent_after_compress(sent: &Arc<Mutex<Vec<u8>>>) -> Vec<u8> {
        let sent = sent.lock().unwrap();
        let command = b"a3 COMPRESS DEFLATE\r\n";
        let at = sent
            .windows(command.len())
            .position(|w| w == command)
            .unwrap()
            + command.len();
        sent[at..].to_vec()
    }

    #[test]
    fn after_compress_the_session_reads_and_writes_deflate() {
        // The compressed answer comes in the same piece as the OK, as a server may send
        // it: it must not be read as plain text.
        let mut compressed = b"a3 OK DEFLATE active\r\n".to_vec();
        compressed.extend(crate::imap_compress::deflated(
            b"* 4 EXISTS\r\na4 OK done\r\n",
        ));
        let (mut session, ask, sent) = compressing(&[&compressed[..]]);
        compress(&mut session, &ask, "imap.example.com").unwrap();
        session.noop().unwrap();

        let sent = sent_after_compress(&sent);
        let mut noop = vec![0; 64];
        let mut inflate = flate2::Decompress::new(false);
        inflate
            .decompress(&sent, &mut noop, flate2::FlushDecompress::Sync)
            .unwrap();
        noop.truncate(inflate.total_out() as usize);
        assert_eq!(noop, b"a4 NOOP\r\n");
    }

    #[test]
    fn a_refused_compress_keeps_the_session_plain() {
        for refusal in [&b"a3 NO not now\r\n"[..], b"a3 BAD unknown command\r\n"] {
            let (mut session, ask, sent) = compressing(&[refusal, b"a4 OK done\r\n"]);
            compress(&mut session, &ask, "imap.example.com").unwrap();
            session.noop().unwrap();
            assert_eq!(sent_after_compress(&sent), b"a4 NOOP\r\n");
        }
    }

    #[test]
    fn a_compress_cut_off_fails_the_sign_in() {
        // No answer: the connection's state is not known, so it is not used, and the next
        // one to that host is not asked.
        let (mut session, ask, _) = compressing(&[]);
        let host = "compress-cut-off.example.com";
        assert!(compress(&mut session, &ask, host).is_err());
        assert!(!crate::imap_compress::wanted(host));
    }

    #[test]
    fn a_select_answered_after_news_of_a_messages_flags_still_selects() {
        // Marked read on another connection: the server tells of it before the SELECT's
        // own reply, which the imap crate does not read, so the folder is selected again.
        let selected =
            "* 7 EXISTS\r\n* OK [UIDVALIDITY 42] UIDs valid\r\n* OK [UIDNEXT 1510] next\r\n";
        let (mut session, sent) = scripted(&format!(
            "* 5 FETCH (UID 1508 MODSEQ (409231937005155) FLAGS (\\Seen))\r\n{selected}a3 OK [READ-WRITE] done\r\n\
             {selected}a4 OK [READ-WRITE] done\r\n"
        ));
        let mailbox = select_folder(&mut session, "Junk").unwrap();
        assert_eq!(mailbox.exists, 7);
        assert_eq!(mailbox.uid_validity, Some(42));
        assert_eq!(
            sent_after_sign_in(&sent),
            "a3 SELECT \"Junk\"\na4 SELECT \"Junk\""
        );

        // A folder the server refuses is an error, as before, and asked once.
        let (mut session, sent) = scripted("a3 NO [NONEXISTENT] no such folder\r\n");
        assert!(select_folder(&mut session, "Junk").is_err());
        assert_eq!(sent_after_sign_in(&sent), "a3 SELECT \"Junk\"");
    }

    #[test]
    fn what_is_gone_from_an_imap_server_does_not_say_gmail() {
        let error = anyhow!(crate::mail::Answered::gone(
            "That message is not here any more."
        ));
        assert_eq!(error.to_string(), "That message is not here any more.");
        assert!(crate::mail::is_gone(&error));
    }

    #[test]
    fn a_messages_body_is_found_past_news_of_its_flags() {
        // The flags it was just given come first, in a reply with no body.
        let mut session = scripted_session(
            "* 5 FETCH (UID 1508 MODSEQ (409231937005155) FLAGS (\\Seen))\r\n\
             * 5 FETCH (UID 1508 BODY[] {5}\r\nHello)\r\na3 OK done\r\n",
        );
        let fetched = session.uid_fetch("1508", "(UID BODY.PEEK[])").unwrap();
        assert_eq!(body_of(&fetched, 1508).as_deref(), Some(&b"Hello"[..]));
        assert_eq!(body_of(&fetched, 1507), None);
    }

    #[test]
    fn icloud_parts_without_a_transfer_encoding_are_read() {
        // iCloud sends NIL for the encoding of a part with no Content-Transfer-Encoding
        // header; the patched imap-proto reads it as 7bit instead of failing the FETCH.
        let mut session = scripted_session(
            "* 14 FETCH (UID 439 BODYSTRUCTURE (\"text\" \"html\" (\"CHARSET\" \"iso-8859-1\") NIL NIL NIL 7139 85 NIL NIL NIL NIL))\r\na3 OK done\r\n",
        );
        let fetched = session.uid_fetch("439", "BODYSTRUCTURE").unwrap();
        assert_eq!(fetched.len(), 1);
        assert!(fetched.iter().next().unwrap().bodystructure().is_some());
    }

    /// What a scripted session was sent after signing in.
    fn sent_after_sign_in(sent: &Arc<Mutex<Vec<u8>>>) -> String {
        let sent = String::from_utf8(sent.lock().unwrap().clone()).unwrap();
        sent.lines().skip(3).collect::<Vec<_>>().join("\n")
    }

    /// A FETCH answer: `(sequence number, UID)` each.
    fn uid_answers(tag: &str, pairs: impl IntoIterator<Item = (u32, u32)>) -> String {
        let mut answer: String = pairs
            .into_iter()
            .map(|(seq, uid)| format!("* {seq} FETCH (UID {uid})\r\n"))
            .collect();
        answer.push_str(&format!("{tag} OK done\r\n"));
        answer
    }

    #[test]
    fn a_large_folders_newest_are_asked_by_position_not_by_listing_every_uid() {
        // 431,892 messages: only the last 300 positions are asked for, never SEARCH ALL.
        let exists = 431_892;
        let answer = uid_answers("a3", (exists - 299..=exists).map(|seq| (seq, seq + 1000)));
        let (mut session, sent) = scripted(&answer);
        let (uids, whole) = newest_uids(&mut session, exists, exists + 1001, 300).unwrap();
        assert_eq!(uids.len(), 300);
        assert_eq!(uids.first(), Some(&(exists - 299 + 1000)));
        assert!(uids.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(!whole);
        let sent = sent_after_sign_in(&sent);
        assert!(sent.contains("FETCH 431593:* UID"), "{sent}");
        assert!(!sent.contains("SEARCH"), "{sent}");

        // A message that came after the SELECT is left for the next look.
        let mut session = scripted_session(&uid_answers("a3", [(1, 10), (2, 11), (3, 12)]));
        let (uids, whole) = newest_uids(&mut session, 2, 12, 300).unwrap();
        assert_eq!(uids, [10, 11]);
        assert!(whole);

        // An empty folder asks nothing.
        let (mut session, sent) = scripted("");
        assert_eq!(
            newest_uids(&mut session, 0, 1, 300).unwrap(),
            (vec![], true)
        );
        assert_eq!(sent_after_sign_in(&sent), "");
    }

    #[test]
    fn older_messages_are_asked_by_the_position_of_the_oldest_known() {
        // UID 5000 is at 2000: the 100 before it, by position.
        let mut answers = uid_answers("a3", [(2000, 5000)]);
        answers.push_str(&uid_answers(
            "a4",
            (1900..=2000).map(|seq| (seq, seq + 3000)),
        ));
        let (mut session, sent) = scripted(&answers);
        let (uids, whole) = uids_before(&mut session, 5000, 100).unwrap();
        assert_eq!(uids.len(), 100);
        assert_eq!(uids.first(), Some(&4900));
        assert_eq!(uids.last(), Some(&4999));
        assert!(!whole);
        let sent = sent_after_sign_in(&sent);
        assert!(sent.contains("UID FETCH 5000 UID"), "{sent}");
        assert!(sent.contains("FETCH 1900:2000 UID"), "{sent}");
        assert!(!sent.contains("SEARCH"), "{sent}");

        // Near the start: what is left, and that it is all.
        let mut answers = uid_answers("a3", [(3, 30)]);
        answers.push_str(&uid_answers("a4", [(1, 10), (2, 20), (3, 30)]));
        let mut session = scripted_session(&answers);
        assert_eq!(
            uids_before(&mut session, 30, 100).unwrap(),
            (vec![10, 20], true)
        );

        // The first message: nothing older, one command.
        let mut session = scripted_session(&uid_answers("a3", [(1, 30)]));
        assert_eq!(uids_before(&mut session, 30, 100).unwrap(), (vec![], true));
    }

    #[test]
    fn older_messages_are_searched_by_uid_when_the_oldest_known_went() {
        // UID 50 went: SEARCH for what is below it.
        let mut answers = uid_answers("a3", []);
        answers.push_str("* SEARCH 10 20 30 40\r\na4 OK done\r\n");
        let (mut session, sent) = scripted(&answers);
        assert_eq!(
            uids_before(&mut session, 50, 3).unwrap(),
            (vec![20, 30, 40], false)
        );
        assert!(sent_after_sign_in(&sent).contains("UID SEARCH UID 1:49"));

        // It moved between the two asks (one before it went): searched, not trusted.
        let mut answers = uid_answers("a3", [(5, 50)]);
        answers.push_str(&uid_answers("a4", [(3, 30), (4, 50), (5, 60)]));
        answers.push_str("* SEARCH 10 30\r\na5 OK done\r\n");
        let mut session = scripted_session(&answers);
        assert_eq!(
            uids_before(&mut session, 50, 3).unwrap(),
            (vec![10, 30], true)
        );
    }

    #[test]
    fn a_changedsince_answer_short_of_highestmodseq_is_not_trusted() {
        let answer = |reply: &str| {
            scripted_session(&format!("{reply}a3 OK done\r\n"))
                .uid_fetch("1:*", "(UID FLAGS) (CHANGEDSINCE 10)")
                .unwrap()
        };
        let reaching = answer("* 1 FETCH (UID 5 FLAGS (\\Seen) MODSEQ (12))\r\n");
        assert!(!falls_short(&reaching, 12));
        assert!(falls_short(&reaching, 13), "a change left out");
        assert!(falls_short(&answer(""), 12), "nothing, though it moved");
    }

    #[test]
    fn a_reply_that_cannot_be_read_breaks_the_connection_but_is_not_being_offline() {
        // The imap crate reports a reply it cannot parse as a BYE.
        let mut session = scripted_session("* 14 FETCH (UID 1 BODY (((\r\na3 OK done\r\n");
        let Err(error) = session.uid_fetch("1", "BODY") else {
            panic!("an unreadable reply was read");
        };
        let error = anyhow::Error::new(error);
        assert!(matches!(
            error.downcast_ref::<::imap::Error>(),
            Some(::imap::Error::Bye(_))
        ));
        assert!(broken(&error));
        assert!(!unreachable(&error));
        for gone in [
            anyhow::Error::new(::imap::Error::ConnectionLost),
            anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::TimedOut)),
        ] {
            assert!(broken(&gone) && unreachable(&gone));
        }
    }

    #[test]
    fn a_message_that_cannot_be_read_is_passed_over_and_the_rest_load() {
        // A server whose parts outline of 7 cannot be read, and whose 9 cannot be read at
        // all: every reply naming either fails whole, as the imap crate's does.
        let unreadable_with = |query: &str, uid: u32| uid == 9 || (uid == 7 && query == "FULL");
        let mut asked: Vec<(Vec<u32>, String)> = Vec::new();
        let mut read: Vec<(u32, String)> = Vec::new();
        let mut passed: Vec<u32> = Vec::new();
        let uids: Vec<u32> = (1..=10).collect();
        readable(
            &uids,
            "FULL",
            Some("PLAIN"),
            &[],
            &mut |uids, query| {
                asked.push((uids.to_vec(), query.to_string()));
                if uids.iter().any(|&uid| unreadable_with(query, uid)) {
                    return Ok(Some(::imap::Error::ConnectionLost));
                }
                read.extend(uids.iter().map(|&uid| (uid, query.to_string())));
                Ok(None)
            },
            &mut |uid, _, left_out| {
                assert_eq!(left_out, None);
                passed.push(uid);
            },
        )
        .unwrap();
        // All of them plain after the whole batch failed, 9 alone passed over.
        assert_eq!(passed, [9]);
        let mut loaded: Vec<u32> = read.iter().map(|(uid, _)| *uid).collect();
        loaded.sort_unstable();
        assert_eq!(loaded, [1, 2, 3, 4, 5, 6, 7, 8, 10]);
        assert!(read.iter().all(|(_, query)| query == "PLAIN"));
        // Asked: the batch, the batch plain, then halves down to 9 (a few, not one by one).
        assert_eq!(asked[0], (uids.clone(), "FULL".to_string()));
        assert_eq!(asked[1], (uids, "PLAIN".to_string()));
        assert!(asked.len() <= 2 + 2 * 4, "asked {} times", asked.len());

        // Any other error ends it at once.
        let mut calls = 0;
        let failed = readable(
            &[1, 2, 3],
            "FULL",
            Some("PLAIN"),
            &[],
            &mut |_, _| {
                calls += 1;
                Err(anyhow!("timed out"))
            },
            &mut |_, _, _| {},
        );
        assert!(failed.is_err());
        assert_eq!(calls, 1);
    }

    #[test]
    fn a_message_that_cannot_be_read_whole_is_listed_with_what_reads() {
        // 4's date cannot be read, 6's text cannot either, 8 cannot be read at all.
        let unreadable_with = |query: &str, uid: u32| match uid {
            4 => query.contains("DATE"),
            6 => query.contains("DATE") || query.contains("TEXT"),
            8 => true,
            _ => false,
        };
        let alone = [
            ("HEADER TEXT", "its date"),
            ("HEADER", "its date and preview"),
        ];
        let mut read: Vec<(u32, String)> = Vec::new();
        let mut told: Vec<(u32, Option<String>)> = Vec::new();
        readable(
            &(1..=9).collect::<Vec<u32>>(),
            "DATE HEADER TEXT",
            None,
            &alone,
            &mut |uids, query| {
                if uids.iter().any(|&uid| unreadable_with(query, uid)) {
                    return Ok(Some(::imap::Error::ConnectionLost));
                }
                read.extend(uids.iter().map(|&uid| (uid, query.to_string())));
                Ok(None)
            },
            &mut |uid, _, left_out| told.push((uid, left_out.map(str::to_string))),
        )
        .unwrap();
        assert_eq!(
            told,
            [
                (4, Some("its date".to_string())),
                (6, Some("its date and preview".to_string())),
                (8, None),
            ]
        );
        assert!(read.contains(&(4, "HEADER TEXT".to_string())));
        assert!(read.contains(&(6, "HEADER".to_string())));
        assert!(read.iter().all(|(uid, _)| *uid != 8));
        assert_eq!(read.len(), 8);
        // Every query asked alone keeps the flags, so no message shows new for want of them.
        for (query, _) in ROW_FETCH_ALONE.iter().chain(GMAIL_ROW_FETCH_ALONE) {
            assert!(query.contains("FLAGS") && query.contains("BODY.PEEK[HEADER]"));
        }
    }

    #[test]
    fn a_gmail_row_with_a_label_sent_as_a_literal_reads() {
        let reply = "* 1 FETCH (UID 229761 FLAGS (\\Seen) X-GM-LABELS (\\Inbox {6}\r\nab\"c d) \
                     BODY[HEADER] {15}\r\nSubject: hi\r\n\r\n)\r\n\
                     a3 OK done\r\n";
        let mut session = scripted_session(reply);
        let fetched = session
            .uid_fetch("229761", GMAIL_ROW_FETCH_ALONE[1].0)
            .unwrap();
        let fetch = fetched.iter().next().unwrap();
        assert_eq!(fetch.uid, Some(229761));
        assert_eq!(
            fetch.gmail_labels().unwrap().collect::<Vec<_>>(),
            ["\\Inbox", "ab\"c d"]
        );
        // And when a label still cannot be read, the last try does without them.
        let (last, _) = GMAIL_ROW_FETCH_ALONE.last().unwrap();
        assert!(!last.contains("X-GM-LABELS"));
    }

    #[test]
    fn a_row_sent_in_raw_eight_bit_text_reads() {
        // QQ Mail: a header and text quoted, in raw UTF-8, the range echoed whole, no date.
        let reply = "* 1 FETCH (UID 23309 FLAGS (\\Seen) INTERNALDATE NIL \
                     BODY[HEADER] \"Subject: 你好\" BODY[TEXT]<0.2048> \"早上好\")\r\n\
                     a3 OK done\r\n";
        let mut session = scripted_session(reply);
        let fetched = session.uid_fetch("23309", ROW_FETCH_PLAIN).unwrap();
        let fetch = fetched.iter().next().unwrap();
        assert_eq!(fetch.uid, Some(23309));
        assert_eq!(fetch.header(), Some("Subject: 你好".as_bytes()));
        assert_eq!(fetch.text(), Some("早上好".as_bytes()));
        assert_eq!(fetch.internal_date(), None);
    }

    #[test]
    fn a_reply_that_cannot_be_read_is_told_from_a_server_hanging_up() {
        let mut session = scripted_session("* 14 FETCH (UID 1 BODY (((\r\na3 OK done\r\n");
        let Err(error) = session.uid_fetch("1", "BODY") else {
            panic!("the reply was read");
        };
        assert!(unreadable(&error));
        let mut session = scripted_session("a3 BYE [UNAVAILABLE] Server shutting down\r\n");
        let Err(error) = session.uid_fetch("1", "BODY") else {
            panic!("the reply was read");
        };
        assert!(matches!(error, ::imap::Error::Bye(_)));
        assert!(!unreadable(&error));
    }

    #[test]
    fn a_connection_a_reply_behind_is_broken_not_used_again() {
        // A reply left unread (a3's) comes where the next command's (a4) was due.
        let mut session = scripted_session("a3 OK done\r\na3 OK late\r\na4 OK done\r\n");
        session.noop().expect("in step");
        let error = anyhow::Error::new(session.noop().unwrap_err());
        assert!(matches!(
            error.downcast_ref::<::imap::Error>(),
            Some(::imap::Error::TagMismatch(_))
        ));
        assert!(broken(&error), "dropped and opened again");
        assert!(out_of_step(&error));
        assert!(!unreachable(&error), "not offline");
        assert!(!refused(&error));
    }

    #[test]
    fn a_folder_the_server_refuses_is_not_a_broken_connection() {
        let mut session = scripted_session("a3 NO no such mailbox\r\n");
        let error = anyhow::Error::new(session.select("Labels/Gone").unwrap_err());
        assert!(refused(&error));
        assert!(!broken(&error));
        let mut session = scripted_session("a3 BYE [UNAVAILABLE] Server shutting down\r\n");
        let error = anyhow::Error::new(session.select("INBOX").unwrap_err());
        assert!(!refused(&error));
    }

    #[test]
    fn a_quoted_folder_name_is_listed_as_the_server_has_it() {
        // Proton Mail Bridge (gluon) lists a label named `Say "hi"` quoted, and SELECT quotes
        // the name again: it must come without the escapes.
        let mut session = scripted_session(
            "* LIST (\\HasNoChildren) \"/\" \"Labels/Say \\\"hi\\\"\"\r\na3 OK LIST\r\n",
        );
        let names = session.list(Some(""), Some("*")).unwrap();
        let names: Vec<&str> = names.iter().map(|n| n.name()).collect();
        assert_eq!(names, ["Labels/Say \"hi\""]);
    }

    #[test]
    fn a_search_total_stands_for_the_same_search_while_fresh() {
        let at = Instant::now();
        let mut totals = SearchTotals::default();
        totals.keep("TEXT \"budget\"".into(), 5, at);
        assert_eq!(totals.total("TEXT \"budget\"", at), Some(5));
        assert_eq!(
            totals.total("TEXT \"budget\"", at + SEARCH_TOTAL_FRESH),
            Some(5)
        );
        // Another search, or the same one too late: counted again.
        assert_eq!(totals.total("TEXT \"budgets\"", at), None);
        assert_eq!(
            totals.total(
                "TEXT \"budget\"",
                at + SEARCH_TOTAL_FRESH + Duration::from_secs(1)
            ),
            None
        );
    }

    #[test]
    fn an_older_search_ending_later_keeps_the_newer_searchs_total() {
        let at = Instant::now();
        let mut totals = SearchTotals::default();
        // "plan" is typed after "pla", but "pla"'s search ends last.
        totals.keep("TEXT \"plan\"".into(), 3, at);
        totals.keep("TEXT \"pla\"".into(), 9, at + Duration::from_millis(50));
        assert_eq!(totals.total("TEXT \"plan\"", at), Some(3));
        assert_eq!(totals.total("TEXT \"pla\"", at), Some(9));
        // The same search again: the freshest total replaces the one kept.
        totals.keep("TEXT \"plan\"".into(), 4, at + Duration::from_secs(1));
        assert_eq!(totals.total("TEXT \"plan\"", at), Some(4));
        assert_eq!(totals.kept.len(), 2);
        // Past `SEARCH_TOTALS_KEPT`, the oldest goes ("pla"), the rest stay.
        for (n, words) in ["a", "b", "c"].into_iter().enumerate() {
            totals.keep(words.into(), n, at + Duration::from_secs(2));
        }
        assert_eq!(totals.kept.len(), SEARCH_TOTALS_KEPT);
        assert_eq!(totals.total("TEXT \"pla\"", at), None);
        assert_eq!(totals.total("TEXT \"plan\"", at), Some(4));
        assert_eq!(totals.total("c", at), Some(2));
    }

    #[test]
    fn an_empty_search_counts_nothing_without_a_command() {
        // The client cannot connect: any command would fail.
        let c = offline_client();
        for query in ["", "   ", "from:", "category:social"] {
            assert_eq!(c.search_count(query).unwrap(), Some(SearchCount::NONE));
        }
    }

    #[test]
    fn kept_raw_messages_stay_under_the_size_budget() {
        let mut kept = VecDeque::new();
        for n in 0..4 {
            keep_raw(
                &mut kept,
                &n.to_string(),
                Arc::new(vec![0; RAW_KEPT_BYTES / 3]),
            );
        }
        let size: usize = kept.iter().map(|(_, raw)| raw.len()).sum();
        assert!(size <= RAW_KEPT_BYTES, "{size}");
    }

    #[test]
    fn the_newest_raw_message_is_kept_even_when_larger_than_the_budget() {
        let mut kept = VecDeque::new();
        keep_raw(&mut kept, "old", Arc::new(vec![0; 10]));
        keep_raw(&mut kept, "big", Arc::new(vec![0; RAW_KEPT_BYTES + 1]));
        let keys: Vec<_> = kept.iter().map(|(key, _)| key.as_str()).collect();
        assert_eq!(keys, ["big"]);
    }

    /// A server that answers with what it was given, keeping what it is sent where the test
    /// can see it after the stream is gone.
    struct Scripted {
        answers: std::io::Cursor<Vec<u8>>,
        sent: Arc<Mutex<Vec<u8>>>,
    }

    impl Read for Scripted {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.answers.read(buf)
        }
    }

    impl Write for Scripted {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.sent.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn scripted_sign_in(answers: &str, secret: &Secret) -> (Result<()>, String) {
        // STARTTLS servers: no greeting is read here (`starttls` read it).
        let servers = Servers {
            username: "ana@outlook.com".into(),
            imap: crate::servers::Server::new("imap.example.com", 143, Security::StartTls),
            smtp: crate::servers::Server::new("smtp.example.com", 587, Security::StartTls),
        };
        scripted_sign_in_to(&servers, answers, secret)
    }

    fn scripted_sign_in_to(
        servers: &Servers,
        answers: &str,
        secret: &Secret,
    ) -> (Result<()>, String) {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let stream = Scripted {
            answers: std::io::Cursor::new(answers.as_bytes().to_vec()),
            sent: sent.clone(),
        };
        let result = sign_in(servers, secret, "acct", stream).map(|_| ());
        let sent = String::from_utf8(sent.lock().unwrap().clone()).unwrap();
        (result, sent)
    }

    #[test]
    fn a_token_signs_in_with_authenticate_xoauth2() {
        use base64::Engine as _;
        let b64 = |text: &str| base64::engine::general_purpose::STANDARD.encode(text);
        const CAPS: &str = "* CAPABILITY IMAP4rev1 AUTH=PLAIN AUTH=XOAUTH2\r\na1 OK done\r\n";
        let token = Secret::Bearer("EwBtoken".into());
        let initial = b64("user=ana@outlook.com\x01auth=Bearer EwBtoken\x01\x01");

        // Both forms of the empty challenge, "+ " and "+".
        for go_ahead in ["+ \r\n", "+\r\n"] {
            let (result, sent) = scripted_sign_in(
                &format!("{CAPS}{go_ahead}a2 OK AUTHENTICATE completed.\r\n"),
                &token,
            );
            assert!(result.is_ok(), "{result:?}");
            assert_eq!(
                sent,
                format!("a1 CAPABILITY\r\na2 AUTHENTICATE XOAUTH2\r\n{initial}\r\n")
            );
        }

        // Refused: the JSON challenge is answered with an empty line, then NO is SignedOut.
        let challenge = b64(r#"{"status":"401","schemes":"Bearer","scope":"x"}"#);
        let (result, sent) = scripted_sign_in(
            &format!("{CAPS}+ \r\n+ {challenge}\r\na2 NO AUTHENTICATE failed.\r\n"),
            &token,
        );
        let error = result.unwrap_err();
        assert!(
            error
                .downcast_ref::<SignedOut>()
                .is_some_and(|e| e.account == "acct")
        );
        assert!(sent.ends_with(&format!("{initial}\r\n\r\n")), "{sent:?}");
        assert!(!format!("{error:#}").contains("EwBtoken"));

        // Not offered: nothing is sent but the question.
        let (result, sent) = scripted_sign_in(
            "* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\na1 OK done\r\n",
            &token,
        );
        assert!(result.is_err_and(|e| !e.is::<SignedOut>()));
        assert_eq!(sent, "a1 CAPABILITY\r\n");

        // A password still goes with PLAIN.
        let (result, sent) = scripted_sign_in(
            &format!("{CAPS}+ \r\na2 OK done\r\n"),
            &Secret::Password("pw".into()),
        );
        assert!(result.is_ok());
        assert!(
            sent.contains("AUTHENTICATE PLAIN") && sent.contains(&b64("\0ana@outlook.com\0pw"))
        );
    }

    #[test]
    fn a_greeting_that_says_its_capabilities_is_not_asked_again() {
        assert_eq!(
            greeting_abilities(
                b"* OK [CAPABILITY IMAP4rev1 SASL-IR auth=PLAIN] Dovecot ready.\r\n"
            ),
            Some(vec![
                "IMAP4REV1".into(),
                "SASL-IR".into(),
                "AUTH=PLAIN".into()
            ])
        );
        assert_eq!(
            greeting_abilities(b"* OK Gimap ready for requests\r\n"),
            None
        );
        assert_eq!(greeting_abilities(b"* OK [CAPABILITY ] odd\r\n"), None);

        // Over TLS the greeting is read here: with its capabilities, none is asked, and
        // with SASL-IR the password goes with the command, one round trip.
        use base64::Engine as _;
        let plain = base64::engine::general_purpose::STANDARD.encode("\0ana@example.com\0pw");
        let servers = Servers {
            username: "ana@example.com".into(),
            imap: crate::servers::Server::new("imap.example.com", 993, Security::Tls),
            smtp: crate::servers::Server::new("smtp.example.com", 587, Security::StartTls),
        };
        let (result, sent) = scripted_sign_in_to(
            &servers,
            "* OK [CAPABILITY IMAP4rev1 SASL-IR AUTH=PLAIN] ready\r\na1 OK [CAPABILITY IMAP4rev1 IDLE] in\r\n",
            &Secret::Password("pw".into()),
        );
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(sent, format!("a1 AUTHENTICATE PLAIN {plain}\r\n"));
    }

    #[test]
    fn capabilities_known_from_before_are_not_asked_again() {
        let servers = crate::servers::gmail("jo@gmail.com");
        let known = vec![
            "IMAP4REV1".to_string(),
            "AUTH=PLAIN".into(),
            "SASL-IR".into(),
        ];
        let sent = Arc::new(Mutex::new(Vec::new()));
        let stream = Scripted {
            answers: std::io::Cursor::new(
                b"* OK Gimap ready\r\na1 OK jo@gmail.com authenticated (Success)\r\n".to_vec(),
            ),
            sent: sent.clone(),
        };
        let (signed_in, before) = sign_in_knowing(
            &servers,
            &Secret::Password("pw".into()),
            "acct",
            stream,
            Some(&known),
        )
        .unwrap();
        drop(signed_in);
        assert_eq!(before, known);
        let sent = String::from_utf8(sent.lock().unwrap().clone()).unwrap();
        assert!(sent.starts_with("a1 AUTHENTICATE PLAIN "), "{sent:?}");
        assert!(!sent.contains("CAPABILITY"), "{sent:?}");

        // Without SASL-IR, the command and the answer go apart, as before.
        let (result, sent) = scripted_sign_in(
            "* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\na1 OK done\r\n+ \r\na2 OK done\r\n",
            &Secret::Password("pw".into()),
        );
        assert!(result.is_ok());
        assert!(sent.contains("a2 AUTHENTICATE PLAIN\r\n"), "{sent:?}");
    }

    #[test]
    fn netease_built_in_folders_are_labels_that_stay() {
        let hierarchy = Hierarchy::default();
        let namespaces = Namespaces::default();
        let label = |name: &str, host: &str| {
            let folder = Folder::own(hierarchy.folder(name).unwrap(), Role::Label);
            folder_label(folder, &hierarchy, &namespaces, false, host)
        };
        // Listed, under its own name, but never renamed or deleted.
        let subscriptions = label("订阅邮件", "imap.163.com");
        assert_eq!(subscriptions.name, "订阅邮件");
        assert!(subscriptions.fixed);
        assert!(label("广告邮件", "imap.126.com").fixed);
        assert!(label("病毒文件夹", "imaphz.qiye.163.com").fixed);
        // The user's own folders there, and the same names elsewhere, are the user's.
        assert!(!label("Work", "imap.163.com").fixed);
        assert!(!label("订阅邮件/Newsletters", "imap.163.com").fixed);
        assert!(!label("订阅邮件", "imap.example.com").fixed);
    }

    #[test]
    fn netease_servers_are_told_who_the_client_is() {
        for host in [
            "imap.163.com",
            "imap.126.com",
            "imap.yeah.net",
            "imap.188.com",
            "imap.vip.163.com",
            "imaphz.qiye.163.com",
            "IMAP.163.COM.",
        ] {
            assert!(wants_client_id(host), "{host}");
        }
        for host in [
            "imap.gmail.com",
            "imap.qq.com",
            "imap.not163.com",
            "163.com.example.org",
        ] {
            assert!(!wants_client_id(host), "{host}");
        }

        let servers = Servers {
            username: "ana@163.com".into(),
            imap: crate::servers::Server::new("imap.163.com", 993, Security::Tls),
            smtp: crate::servers::Server::new("smtp.163.com", 465, Security::Tls),
        };
        let sign_in_to = |servers: &Servers| {
            let sent = Arc::<Mutex<Vec<u8>>>::default();
            let stream = Scripted {
                answers: std::io::Cursor::new(
                    b"* OK ready\r\na1 OK done\r\n* ID (\"name\" \"Coremail\")\r\na2 OK ID completed\r\n"
                        .to_vec(),
                ),
                sent: sent.clone(),
            };
            let known = vec!["IMAP4REV1".to_string(), "ID".into()];
            let result = sign_in_knowing(
                servers,
                &Secret::Password("pw".into()),
                "acct",
                stream,
                Some(&known),
            );
            assert!(result.is_ok(), "{:?}", result.err());
            String::from_utf8(sent.lock().unwrap().clone()).unwrap()
        };
        let sent = sign_in_to(&servers);
        assert!(sent.starts_with("a1 LOGIN "), "{sent:?}");
        assert!(
            sent.ends_with(&format!(
                "a2 ID (\"name\" \"Nimbra\" \"version\" \"{}\")\r\n",
                env!("CARGO_PKG_VERSION")
            )),
            "{sent:?}"
        );

        // Any other server is not told.
        let other = Servers {
            username: "ana@example.org".into(),
            imap: crate::servers::Server::new("imap.example.org", 993, Security::Tls),
            smtp: crate::servers::Server::new("smtp.example.org", 465, Security::Tls),
        };
        assert!(!sign_in_to(&other).contains(" ID "));
    }

    #[test]
    fn capability_names_are_kept_in_upper_case() {
        let (mut session, _) =
            scripted("* CAPABILITY IMAP4rev1 auth=plain Move IDLE\r\na3 OK done\r\n");
        let mut names = ability_names(&session.capabilities().unwrap());
        names.sort();
        assert_eq!(names, ["AUTH=PLAIN", "IDLE", "IMAP4REV1", "MOVE"]);
        assert!(can(&names, "move") && !can(&names, "QRESYNC"));
    }

    const ASP_REQUIRED: &str = "+ \r\na2 NO [ALERT] Application-specific password required: https://support.google.com/accounts/answer/185833 (Failure)\r\n";

    #[test]
    fn another_server_asking_for_an_app_password_is_only_signed_out() {
        let caps = "* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\na1 OK done\r\n";
        let (result, _) = scripted_sign_in(
            &format!("{caps}{ASP_REQUIRED}"),
            &Secret::Password("pw".into()),
        );
        let error = result.unwrap_err();
        assert!(error.is::<SignedOut>());
        assert!(!error.is::<crate::mail::NeedsAppPassword>());
    }

    #[test]
    fn gmails_own_password_with_two_step_verification_asks_for_an_app_password() {
        let caps =
            "* OK Gimap ready\r\n* CAPABILITY IMAP4rev1 AUTH=PLAIN AUTH=XOAUTH2\r\na1 OK done\r\n";
        let (result, _) = scripted_sign_in_to(
            &crate::servers::gmail("jo@gmail.com"),
            &format!("{caps}{ASP_REQUIRED}"),
            &Secret::Password("typed-secret".into()),
        );
        let error = result.unwrap_err();
        assert_eq!(
            error.downcast_ref::<crate::mail::NeedsAppPassword>(),
            Some(&crate::mail::NeedsAppPassword(
                crate::mail::AppPasswordProvider::Google
            )),
            "{error:#}"
        );
        assert!(
            error
                .downcast_ref::<SignedOut>()
                .is_some_and(|e| e.account == "acct")
        );
        assert!(!format!("{error:#}").contains("typed-secret"));
    }

    #[test]
    fn a_refused_password_to_yahoo_aol_or_icloud_asks_for_an_app_password() {
        use crate::mail::{AppPasswordProvider, NeedsAppPassword};
        let caps = "* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\na1 OK done\r\n";
        for (host, provider) in [
            ("imap.mail.yahoo.com", AppPasswordProvider::Yahoo),
            ("imap.aol.com", AppPasswordProvider::Aol),
            ("imap.mail.me.com", AppPasswordProvider::Apple),
        ] {
            let servers = Servers {
                username: "jo@example.com".into(),
                imap: crate::servers::Server::new(host, 143, Security::StartTls),
                smtp: crate::servers::Server::new("smtp.example.com", 587, Security::StartTls),
            };
            // Yahoo says no more than this.
            let (result, _) = scripted_sign_in_to(
                &servers,
                &format!(
                    "{caps}+ \r\na2 NO [AUTHENTICATIONFAILED] AUTHENTICATE Invalid credentials\r\n"
                ),
                &Secret::Password("typed-secret".into()),
            );
            let error = result.unwrap_err();
            assert_eq!(
                error.downcast_ref::<NeedsAppPassword>(),
                Some(&NeedsAppPassword(provider)),
                "{host}"
            );
            assert!(
                error
                    .downcast_ref::<SignedOut>()
                    .is_some_and(|e| e.account == "acct")
            );
            assert!(!format!("{error:#}").contains("typed-secret"));
        }
    }

    #[test]
    fn a_refused_password_elsewhere_is_only_signed_out() {
        let caps = "* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\na1 OK done\r\n";
        for host in ["imap.fastmail.com", "imap.zoho.com", "imap.example.com"] {
            let servers = Servers {
                username: "jo@example.com".into(),
                imap: crate::servers::Server::new(host, 143, Security::StartTls),
                smtp: crate::servers::Server::new("smtp.example.com", 587, Security::StartTls),
            };
            let (result, _) = scripted_sign_in_to(
                &servers,
                &format!("{caps}+ \r\na2 NO [AUTHENTICATIONFAILED] Invalid credentials\r\n"),
                &Secret::Password("pw".into()),
            );
            let error = result.unwrap_err();
            assert!(error.is::<SignedOut>(), "{host}");
            assert!(!error.is::<crate::mail::NeedsAppPassword>(), "{host}");
        }
    }

    #[test]
    fn a_wrong_app_password_is_only_signed_out() {
        let caps = "* CAPABILITY IMAP4rev1 AUTH=PLAIN AUTH=XOAUTH2\r\na1 OK done\r\n";
        let (result, _) = scripted_sign_in(
            &format!("{caps}+ \r\na2 NO [AUTHENTICATIONFAILED] Invalid credentials (Failure)\r\n"),
            &Secret::Password("wrongwrongwrongw".into()),
        );
        let error = result.unwrap_err();
        assert!(error.is::<SignedOut>());
        assert!(!error.is::<crate::mail::NeedsAppPassword>());
    }

    #[test]
    fn unread_messages_count_as_their_threads() {
        let entry = |thread: &str| Entry {
            message_id: format!("<{thread}@x>"),
            thread: thread.into(),
            from: Person::default(),
            to: Vec::new(),
            cc: Vec::new(),
            subject: String::new(),
            timestamp_ms: 0,
            snippet: String::new(),
            seen: false,
            flagged: false,
            dmarc_domain: None,
            authenticity: Default::default(),
            has_attachments: None,
            invite: None,
            labels: None,
            preview_due: None,
            keywords: Vec::new(),
        };
        let mut known = Indexed::default();
        for (uid, thread) in [(3, "a"), (4, "a"), (5, "a"), (7, "b"), (9, "c")] {
            known.messages.insert(uid, entry(thread));
        }
        known.messages.get_mut(&9).unwrap().seen = true;
        // Indexed: three unread of thread a, one of b (c is read). Two more older than the
        // index reaches: four threads.
        assert_eq!(unread_threads(Some(&known), 6), 4);
        assert_eq!(unread_threads(None, 6), 6);
    }

    #[test]
    fn messages_found_count_once_per_thread_and_unindexed_ones_each() {
        let uids: HashSet<u32> = [1, 2, 3, 4, 5].into();
        // 1 and 2 are thread a, 3 is b; 4 and 5 are not indexed yet.
        let thread = |uid: u32| match uid {
            1 | 2 => Some("a".to_string()),
            3 => Some("b".to_string()),
            _ => None,
        };
        assert_eq!(threads_of(&uids, thread), 4);
        assert_eq!(threads_of(&HashSet::new(), thread), 0);
    }

    #[test]
    fn without_all_mail_the_folders_are_searched_again_only_when_due() {
        let every = crate::listing::COUNT_EVERY;
        let start = Instant::now();
        let mut kept = ElsewhereKept::default();
        // Never counted on this connection.
        assert_eq!(kept.fresh(start, 7, every), None);
        kept.keep(start, 7, 3);
        // Soon after, the feed quiet: the last count, nothing searched.
        assert_eq!(
            kept.fresh(start + Duration::from_secs(60), 7, every),
            Some(3)
        );
        // The feed brought changes: due.
        assert_eq!(kept.fresh(start + Duration::from_secs(60), 8, every), None);
        // Older than the window: due.
        assert_eq!(kept.fresh(start + every, 7, every), None);
    }

    #[test]
    fn without_all_mail_each_labels_folder_is_counted_and_a_thread_in_two_once() {
        let folder = |name: &str, role: Role| Folder {
            name: name.into(),
            role,
            shared: None,
        };
        let folders = [
            folder("INBOX", Role::Inbox),
            folder("[Gmail]/Sent Mail", Role::Sent),
            folder("Work", Role::Label),
            folder("Travel", Role::Label),
            folder("Blocked", Role::Label),
        ];
        // The user's own folders, Blocked left out: what the fallback searches, in turn.
        let own: Vec<&str> = own_folders(&folders, &Hierarchy::default())
            .iter()
            .map(|f| f.name.as_str())
            .collect();
        assert_eq!(own, ["Work", "Travel"]);
        // The unread outside the inbox each search found: thread a is in both labels, so in
        // both folders (by their own UIDs); b only in Work; UID 9 in Travel is not indexed.
        let found = [
            ("Work", HashSet::from([1, 2])),
            ("Travel", HashSet::from([5, 9])),
        ];
        let thread = |folder: &str, uid: u32| match (folder, uid) {
            ("Work", 1) | ("Travel", 5) => Some("a".to_string()),
            ("Work", 2) => Some("b".to_string()),
            _ => None,
        };
        assert_eq!(threads_across(&found, thread), 3);
        assert_eq!(threads_across(&[], thread), 0);
    }

    #[test]
    fn gmails_servers_search_the_unread_elsewhere_in_gmails_own_words() {
        assert_eq!(
            gmail_search(&crate::gmail::elsewhere_query(["Blocked"])).unwrap(),
            "X-GM-RAW \"is:unread has:userlabels -in:inbox -in:sent -in:drafts -label:blocked\""
        );
    }

    #[test]
    fn what_vanished_leaves_the_index_and_is_in_the_feed() {
        use ::imap::types::UnsolicitedResponse as U;
        let entry = |thread: &str| Entry {
            message_id: format!("<{thread}@x>"),
            thread: thread.into(),
            from: Person::default(),
            to: Vec::new(),
            cc: Vec::new(),
            subject: String::new(),
            timestamp_ms: 0,
            snippet: String::new(),
            seen: true,
            flagged: false,
            dmarc_domain: None,
            authenticity: Default::default(),
            has_attachments: None,
            invite: None,
            labels: None,
            preview_due: None,
            keywords: Vec::new(),
        };
        let mut known = Indexed::default();
        for (uid, thread) in [(3, "a"), (7, "b"), (12, "c"), (40, "d")] {
            known.messages.insert(uid, entry(thread));
        }
        let said = vec![
            U::Exists(9),
            U::Vanished {
                earlier: true,
                uids: vec![5..=8, 12..=12, 100..=u32::MAX],
            },
        ];
        let gone = vanished(said.into_iter());
        let mut touched = Vec::new();
        drop_vanished(&mut known, &gone, &mut touched);
        assert_eq!(known.messages.keys().copied().collect::<Vec<_>>(), [3, 40]);
        let mut threads: Vec<String> = touched.into_iter().map(|(t, _)| t).collect();
        threads.sort();
        assert_eq!(threads, ["b", "c"]);
    }

    #[test]
    fn an_important_folder_elsewhere_is_a_label() {
        use imap_proto::NameAttribute as A;
        let important = [A::Extension("\\Important".into())];
        assert_eq!(role_of("Important", &important, false), Some(Role::Label));
    }

    #[test]
    fn gmails_virtual_folders_are_not_labels() {
        use imap_proto::NameAttribute as A;
        let important = [A::NoInferiors, A::Extension("\\Important".into())];
        for (name, attributes) in [
            ("[Gmail]/Starred", &[A::Flagged][..]),
            ("[Gmail]/Important", &important[..]),
            ("[Gmail]", &[A::NoSelect][..]),
        ] {
            assert_eq!(role_of(name, attributes, true), None, "{name}");
        }
        assert_eq!(
            role_of("[Gmail]/Sent Mail", &[A::Sent], true),
            Some(Role::Sent)
        );
        assert_eq!(role_of("[Gmail]/Spam", &[A::Junk], true), Some(Role::Junk));
        assert_eq!(role_of("INBOX", &[], true), Some(Role::Inbox));
        assert_eq!(role_of("Receipts", &[], true), Some(Role::Label));
        // All Mail is where Done, All Mail and search read on Gmail; elsewhere it is not
        // a folder of its own.
        assert_eq!(
            role_of("[Gmail]/All Mail", &[A::All], true),
            Some(Role::All)
        );
        assert_eq!(role_of("All Mail", &[A::All], false), None);
        // An "Archive" folder on Gmail is a label: Done is what is in no other mailbox.
        assert_eq!(role_of("Archive", &[], true), Some(Role::Label));
        assert_eq!(role_of("Archive", &[], false), Some(Role::Archive));
    }

    #[test]
    fn folder_names_go_to_and_from_modified_utf7() {
        for name in [
            "INBOX",
            "Archive/2026",
            "Rechnungen & Belege",
            "Входящие",
            "日本語",
            "a&b",
        ] {
            let wire = encode_utf7(name);
            assert!(wire.is_ascii(), "{wire}");
            assert_eq!(decode_utf7(&wire), name);
        }
        assert_eq!(encode_utf7("&"), "&-");
        assert_eq!(decode_utf7("&ZeVnLIqe-"), "日本語");
        // Not valid: kept as it is rather than lost.
        assert_eq!(decode_utf7("odd&"), "odd&");
    }

    #[test]
    fn a_forwarded_message_that_is_gone_is_not_the_draft_gone() {
        let gone = anyhow!(crate::mail::Answered::gone(
            "That message is not here any more."
        ));
        let error = forwarded_gone(gone);
        assert!(error.is::<crate::mail::ForwardedGone>());
        assert!(!crate::mail::is_gone(&error));
        // Anything else is left as it was.
        let other = forwarded_gone(anyhow!("timed out"));
        assert_eq!(other.to_string(), "timed out");
    }

    /// A SELECT's answer: how many messages the folder has, and its UIDVALIDITY.
    fn selected(tag: &str, exists: u32, validity: u32) -> String {
        format!(
            "* {exists} EXISTS\r\n* OK [UIDVALIDITY {validity}] UIDs valid\r\n\
             {tag} OK [READ-WRITE] done\r\n"
        )
    }

    /// A UID FETCH's answer with the body `raw` at `uid`.
    fn fetched(tag: &str, uid: u32, raw: &str) -> String {
        format!(
            "* 1 FETCH (UID {uid} BODY[] {{{}}}\r\n{raw})\r\n{tag} OK done\r\n",
            raw.len()
        )
    }

    #[test]
    fn a_message_the_open_folder_does_not_show_is_fetched_again_after_a_select() {
        // Dovecot: a session that had INBOX open does not see a message that came after its
        // last look there, and answers the FETCH with nothing. Opened again, it does.
        let (mut session, sent) = scripted(&format!(
            "a3 OK done\r\n{}{}",
            selected("a4", 3, 7),
            fetched("a5", 145041, "Hello")
        ));
        let (mut open, mut validity) = (Some("INBOX".to_string()), 7);
        let mut fetcher = Fetcher {
            session: &mut session,
            selected: &mut open,
            validity: &mut validity,
        };
        let raw = fetcher.raw("INBOX", 7, 145041).unwrap();
        assert_eq!(raw.as_deref(), Some(&b"Hello"[..]));
        assert_eq!(
            sent_after_sign_in(&sent),
            "a3 UID FETCH 145041 (UID BODY.PEEK[])\na4 SELECT \"INBOX\"\n\
             a5 UID FETCH 145041 (UID BODY.PEEK[])"
        );

        // Just opened, the answer is the server's: not asked twice.
        let (mut session, sent) = scripted(&format!("{}a4 OK done\r\n", selected("a3", 3, 7)));
        let (mut open, mut validity) = (None, 0);
        let mut fetcher = Fetcher {
            session: &mut session,
            selected: &mut open,
            validity: &mut validity,
        };
        assert_eq!(fetcher.raw("INBOX", 7, 145041).unwrap(), None);
        assert_eq!(
            sent_after_sign_in(&sent),
            "a3 SELECT \"INBOX\"\na4 UID FETCH 145041 (UID BODY.PEEK[])"
        );
    }

    /// The account's own Inbox, Archive and Trash, and a shared mailbox's Inbox.
    fn moved_folders() -> Vec<Folder> {
        let shared = Folder {
            shared: Some(Shared {
                group: "team".into(),
                name: "Team".into(),
                role: Some(crate::mail::Role::Inbox),
            }),
            ..Folder::own("shared/team/INBOX", Role::Shared)
        };
        vec![
            Folder::own("INBOX", Role::Inbox),
            Folder::own("Trash", Role::Trash),
            shared,
            Folder::own("Archive", Role::Archive),
        ]
    }

    #[test]
    fn a_forwarded_message_that_moved_is_found_by_its_message_id() {
        let client = offline_client();
        let key = message_key("INBOX", 7, 145041);
        // Not in the Inbox any more, nor at another UID there; in Archive, which is looked
        // in before Trash, and the shared mailbox is never looked in.
        let (mut session, sent) = scripted(&format!(
            "{}* SEARCH\r\na4 OK done\r\n{}* SEARCH 12\r\na6 OK done\r\n{}",
            selected("a3", 3, 7),
            selected("a5", 20, 9),
            fetched("a7", 12, "Hello")
        ));
        let (mut open, mut validity) = (None, 0);
        let mut fetcher = Fetcher {
            session: &mut session,
            selected: &mut open,
            validity: &mut validity,
        };
        let found = client
            .find_again(&mut fetcher, &moved_folders(), &key, "<plan@example.com>")
            .unwrap();
        assert_eq!(
            found,
            Some((message_key("Archive", 9, 12), b"Hello".to_vec()))
        );
        assert_eq!(
            sent_after_sign_in(&sent),
            "a3 SELECT \"INBOX\"\na4 UID SEARCH HEADER Message-ID \"<plan@example.com>\"\n\
             a5 SELECT \"Archive\"\na6 UID SEARCH HEADER Message-ID \"<plan@example.com>\"\n\
             a7 UID FETCH 12 (UID BODY.PEEK[])"
        );

        // Where the index has it already: fetched there, nothing searched.
        let client = offline_client();
        client.state.lock().unwrap().folders.insert(
            "Archive".into(),
            Indexed {
                uid_validity: 9,
                messages: BTreeMap::from([(12, entry("<plan@example.com>", "t", 1, true))]),
                ..Indexed::default()
            },
        );
        let (mut session, sent) = scripted(&format!(
            "{}{}",
            selected("a3", 20, 9),
            fetched("a4", 12, "Hello")
        ));
        let (mut open, mut validity) = (None, 0);
        let mut fetcher = Fetcher {
            session: &mut session,
            selected: &mut open,
            validity: &mut validity,
        };
        let found = client
            .find_again(&mut fetcher, &moved_folders(), &key, "<plan@example.com>")
            .unwrap();
        assert_eq!(found.unwrap().0, message_key("Archive", 9, 12));
        assert_eq!(
            sent_after_sign_in(&sent),
            "a3 SELECT \"Archive\"\na4 UID FETCH 12 (UID BODY.PEEK[])"
        );
    }

    #[test]
    fn a_forwarded_message_found_nowhere_is_still_gone() {
        let client = offline_client();
        let key = message_key("INBOX", 7, 145041);
        let (mut session, sent) = scripted(&format!(
            "{}* SEARCH\r\na4 OK done\r\n{}* SEARCH\r\na6 OK done\r\n{}",
            selected("a3", 3, 7),
            selected("a5", 20, 9),
            // An empty Trash is not searched.
            selected("a7", 0, 4),
        ));
        let (mut open, mut validity) = (None, 0);
        let mut fetcher = Fetcher {
            session: &mut session,
            selected: &mut open,
            validity: &mut validity,
        };
        let found = client
            .find_again(&mut fetcher, &moved_folders(), &key, "<plan@example.com>")
            .unwrap();
        assert_eq!(found, None);
        assert_eq!(
            sent_after_sign_in(&sent),
            "a3 SELECT \"INBOX\"\na4 UID SEARCH HEADER Message-ID \"<plan@example.com>\"\n\
             a5 SELECT \"Archive\"\na6 UID SEARCH HEADER Message-ID \"<plan@example.com>\"\n\
             a7 SELECT \"Trash\""
        );
        // A folder no longer listed: not looked for anywhere.
        let (mut session, sent) = scripted("");
        let (mut open, mut validity) = (None, 0);
        let mut fetcher = Fetcher {
            session: &mut session,
            selected: &mut open,
            validity: &mut validity,
        };
        let gone = message_key("Old", 7, 145041);
        let found = client.find_again(&mut fetcher, &moved_folders(), &gone, "<plan@example.com>");
        assert_eq!(found.unwrap(), None);
        assert_eq!(sent_after_sign_in(&sent), "");
        // Kept files whose message is gone stay `ForwardedGone` (`forwarded_gone`).
    }

    #[test]
    fn a_shared_mailboxs_message_is_looked_for_in_that_mailbox_alone() {
        let folders = moved_folders();
        let names = |home: &Folder| -> Vec<String> {
            places_to_look(&folders, home)
                .into_iter()
                .map(|folder| folder.name)
                .collect()
        };
        assert_eq!(names(&folders[0]), ["INBOX", "Archive", "Trash"]);
        assert_eq!(names(&folders[2]), ["shared/team/INBOX"]);
    }

    #[test]
    fn the_index_says_a_kept_files_message_id_while_it_has_the_message() {
        let client = offline_client();
        client.state.lock().unwrap().folders.insert(
            "INBOX".into(),
            Indexed {
                uid_validity: 7,
                messages: BTreeMap::from([(5, entry("<plan@example.com>", "t", 1, true))]),
                ..Indexed::default()
            },
        );
        assert_eq!(
            client.indexed_message_id("INBOX", 7, 5).as_deref(),
            Some("<plan@example.com>")
        );
        // Another UIDVALIDITY, another message.
        assert_eq!(client.indexed_message_id("INBOX", 8, 5), None);
        assert_eq!(client.indexed_message_id("INBOX", 7, 6), None);
    }

    #[test]
    fn ids_handed_back_are_parsed_strictly() {
        let key = message_key("INBOX", 7, 42);
        assert_eq!(parse_key(&key).unwrap(), ("INBOX".to_string(), 7, 42));
        for bad in [
            "",
            "zz.1.2",
            "494e424f58.1",
            "494e424f58.x.2",
            "494e424f580a.1.2",
            "494e424f58.1.2.3",
        ] {
            assert!(parse_key(bad).is_err(), "{bad}");
        }
        let label = label_id("Work/Clients");
        assert_eq!(folder_of_label(&label).unwrap(), "Work/Clients");
        assert!(folder_of_label("f0a0d").is_err());
        assert!(folder_of_label("INBOX").is_err());
        assert!(is_thread_id(&thread_id("<a@b.co>")));
        assert!(!is_thread_id("../../etc"));
    }

    /// The criteria for what was typed (`imap_criteria`).
    fn search_criteria_on(text: &str, today: chrono::NaiveDate) -> Result<Option<String>> {
        imap_criteria(&Query::parse(text)?, today, &|_| None)
    }

    fn search_criteria(text: &str) -> Result<Option<String>> {
        search_criteria_on(text, crate::query::today())
    }

    /// X-GM-RAW for what was typed.
    fn gmail_typed(text: &str) -> Result<String> {
        let query = Query::parse(text)?;
        gmail_search(&query.gmail(crate::query::today(), crate::query::midnight))
    }

    #[test]
    fn search_words_cannot_carry_a_command() {
        assert_eq!(
            search_criteria("from:ana invoice \"due\"")
                .unwrap()
                .unwrap(),
            "FROM \"ana\" TEXT \"invoice\" TEXT \"due\""
        );
        assert_eq!(search_criteria("is:unread").unwrap().unwrap(), "UNSEEN");
        // Gmail's search words, as IMAP has them.
        let today = chrono::NaiveDate::from_ymd_opt(2026, 11, 27).unwrap();
        assert_eq!(
            search_criteria_on("bcc:ana cc:ben", today)
                .unwrap()
                .unwrap(),
            "BCC \"ana\" CC \"ben\""
        );
        assert_eq!(
            search_criteria_on("has:attachment", today)
                .unwrap()
                .unwrap(),
            "HEADER Content-Type \"multipart/mixed\""
        );
        assert_eq!(
            search_criteria_on("newer_than:7d", today).unwrap().unwrap(),
            "SINCE 20-Nov-2026"
        );
        assert_eq!(
            search_criteria_on("older_than:2w newer_than:1y", today)
                .unwrap()
                .unwrap(),
            "BEFORE 13-Nov-2026 SINCE 27-Nov-2025"
        );
        assert_eq!(
            search_criteria_on("newer_than:3m", today).unwrap().unwrap(),
            "SINCE 27-Aug-2026"
        );
        // Not a date: searched as the words typed.
        assert_eq!(
            search_criteria_on("newer_than:soon", today)
                .unwrap()
                .unwrap(),
            "TEXT \"newer_than:soon\""
        );
        // Line breaks only ever separate words: none reaches the command.
        let typed = search_criteria("x\r\nA1 DELETE INBOX").unwrap().unwrap();
        assert!(!typed.contains(['\r', '\n']));
        assert_eq!(
            typed,
            "TEXT \"x\" TEXT \"A1\" TEXT \"DELETE\" TEXT \"INBOX\""
        );
        assert!(quote("a\r\nb").is_err());
        assert_eq!(quote("a\"b\\c").unwrap(), "\"a\\\"b\\\\c\"");
        assert!(search_criteria("   ").is_err());
    }

    #[test]
    fn gmail_is_searched_as_typed() {
        assert_eq!(
            gmail_typed("label:work  category:promotions \"big sale\"").unwrap(),
            "X-GM-RAW \"label:work category:promotions \\\"big sale\\\"\""
        );
        let typed = gmail_typed("x\r\nA1 DELETE INBOX").unwrap();
        assert!(!typed.contains(['\r', '\n']));
        assert!(gmail_typed(" \n ").is_err());
    }

    #[test]
    fn with_is_from_to_or_cc_on_imap() {
        assert_eq!(
            search_criteria("with:ana@example.com").unwrap().as_deref(),
            Some("OR OR FROM \"ana@example.com\" TO \"ana@example.com\" CC \"ana@example.com\"")
        );
    }

    #[test]
    fn with_joins_the_other_words_on_imap() {
        let today = chrono::NaiveDate::from_ymd_opt(2026, 11, 27).unwrap();
        assert_eq!(
            search_criteria_on(
                "invoice With:ana@example.com is:unread newer_than:7d",
                today
            )
            .unwrap()
            .as_deref(),
            Some(
                "TEXT \"invoice\" \
                 OR OR FROM \"ana@example.com\" TO \"ana@example.com\" CC \"ana@example.com\" \
                 UNSEEN SINCE 20-Nov-2026"
            )
        );
    }

    #[test]
    fn with_refuses_what_is_not_an_address_on_imap() {
        for hostile in [
            "with:ana",
            "with:ana@example.com\")",
            "with:\"ana@example.com\\\" OR ALL\"",
            "with:a\"@example.com",
        ] {
            assert!(search_criteria(hostile).is_err(), "{hostile:?}");
        }
    }

    #[test]
    fn with_cannot_carry_a_command_on_imap() {
        let typed = search_criteria("with:ana@example.com\r\nA1 DELETE INBOX")
            .unwrap()
            .unwrap();
        assert!(
            typed.ends_with("CC \"ana@example.com\" TEXT \"A1\" TEXT \"DELETE\" TEXT \"INBOX\"")
        );
    }

    #[test]
    fn gmail_over_imap_turns_with_into_gmail_words() {
        assert_eq!(
            gmail_typed("with:ana@example.com label:work").unwrap(),
            "X-GM-RAW \"{from:ana@example.com to:ana@example.com cc:ana@example.com} label:work\""
        );
        assert!(gmail_typed("with:a}OR{@example.com").is_err());
    }

    #[test]
    fn gmail_only_words_are_left_out() {
        let today = chrono::NaiveDate::from_ymd_opt(2026, 11, 28).unwrap();
        let criteria = |q| search_criteria_on(q, today).unwrap();
        assert_eq!(
            criteria("label:work from:ana").as_deref(),
            Some("FROM \"ana\"")
        );
        assert_eq!(
            criteria("in:inbox Category:Promotions sale").as_deref(),
            Some("TEXT \"sale\"")
        );
        assert_eq!(
            criteria("is:important is:unread").as_deref(),
            Some("UNSEEN")
        );
        assert_eq!(
            criteria("has:userlabels has:attachment").as_deref(),
            Some("HEADER Content-Type \"multipart/mixed\"")
        );
        // Nothing IMAP can search for: no criteria at all, rather than every message.
        assert_eq!(criteria("category:promotions"), None);
        // A folder named: everything in it (`search_places`).
        assert_eq!(criteria("label:a larger:5M").as_deref(), Some("ALL"));
        // Other words with a colon are still words.
        assert_eq!(criteria("re:").as_deref(), Some("TEXT \"re:\""));
        assert_eq!(
            criteria("https://example.com").as_deref(),
            Some("TEXT \"https://example.com\"")
        );
    }

    #[test]
    fn uid_sets_are_ranges() {
        assert_eq!(uid_set(&[5, 1, 2, 3, 9, 10]), "1:3,5,9:10");
        assert_eq!(uid_set(&[]), "");
    }

    #[test]
    fn folders_without_special_use_are_known_by_name() {
        assert_eq!(role_by_name("Sent Items", Some("/")), Role::Sent);
        assert_eq!(role_by_name("INBOX.Trash", Some(".")), Role::Trash);
        assert_eq!(role_by_name("INBOX/Sent", Some("/")), Role::Sent);
        assert_eq!(role_by_name("Deleted Messages", Some("/")), Role::Trash);
        assert_eq!(role_by_name("Spam", None), Role::Junk);
        assert_eq!(role_by_name("Clients", Some("/")), Role::Label);
        // Infomaniak's archive.
        assert_eq!(role_by_name("Archived", Some("/")), Role::Archive);
    }

    #[test]
    fn a_folder_inside_the_users_own_is_theirs_whatever_its_name() {
        // An account moved from Outlook: its folders under "My Folders", one "Archive".
        assert_eq!(role_by_name("My Folders/Archive", Some("/")), Role::Label);
        assert_eq!(role_by_name("My Folders.Archive", Some(".")), Role::Label);
        assert_eq!(role_by_name("Work/Projects/Sent", Some("/")), Role::Label);
        assert_eq!(role_by_name("INBOX.Clients.Trash", Some(".")), Role::Label);
        // A "." in a name is not a level where the separator is "/".
        assert_eq!(role_by_name("Mr. Archive", Some("/")), Role::Label);
    }

    #[test]
    fn a_folder_the_server_flags_wins_over_one_named_like_it() {
        let found = |name: &str, role, flagged| (folder(name, role), flagged);
        let picked = one_per_role(vec![
            found("Archive", Role::Archive, false),
            found("Archived", Role::Archive, true),
            found("Sent", Role::Sent, false),
            found("Sent Items", Role::Sent, false),
        ]);
        let roles: Vec<(&str, Role)> = picked.iter().map(|f| (f.name.as_str(), f.role)).collect();
        assert_eq!(
            roles,
            [
                ("Archive", Role::Label),
                ("Archived", Role::Archive),
                ("Sent", Role::Sent),
                ("Sent Items", Role::Label),
            ]
        );
    }

    #[test]
    fn a_folder_chosen_in_settings_takes_its_job_from_the_servers() {
        let mut chosen = crate::settings::Mailboxes::default();
        chosen.set(crate::mail::Role::Archive, Some(&label_id("Old mail")));
        chosen.set(crate::mail::Role::Trash, Some(&label_id("Gone")));
        // Already the inbox: it keeps that job.
        chosen.set(crate::mail::Role::Spam, Some(&label_id("INBOX")));
        let folders = chosen_roles(
            vec![
                folder("INBOX", Role::Inbox),
                folder("Archive", Role::Archive),
                folder("Trash", Role::Trash),
                folder("Junk", Role::Junk),
                folder("Old mail", Role::Label),
            ],
            &chosen,
            false,
        );
        let roles: Vec<(&str, Role)> = folders.iter().map(|f| (f.name.as_str(), f.role)).collect();
        assert_eq!(
            roles,
            [
                ("INBOX", Role::Inbox),
                ("Archive", Role::Label),
                // "Gone" is not there (renamed or deleted): the server's stays.
                ("Trash", Role::Trash),
                ("Junk", Role::Junk),
                ("Old mail", Role::Archive),
            ]
        );
        // On Proton Mail Bridge a label is no place to move mail to; a folder is.
        let mut chosen = crate::settings::Mailboxes::default();
        chosen.set(crate::mail::Role::Archive, Some(&label_id("Labels/Todo")));
        chosen.set(crate::mail::Role::Trash, Some(&label_id("Folders/Bin")));
        let folders = chosen_roles(
            vec![
                folder("Archive", Role::Archive),
                folder("Trash", Role::Trash),
                folder("Labels/Todo", Role::Label),
                folder("Folders/Bin", Role::Label),
            ],
            &chosen,
            true,
        );
        let roles: Vec<Role> = folders.iter().map(|f| f.role).collect();
        assert_eq!(
            roles,
            [Role::Archive, Role::Label, Role::Label, Role::Trash]
        );
    }

    /// A folder the server gave a job never takes another, not even once a folder chosen
    /// in Settings took its job: Empty Trash would wipe the archive chosen as Trash.
    #[test]
    fn a_folder_with_a_job_of_the_servers_is_never_chosen_as_trash_or_spam() {
        let mut chosen = crate::settings::Mailboxes::default();
        chosen.set(crate::mail::Role::Archive, Some(&label_id("Old mail")));
        chosen.set(crate::mail::Role::Trash, Some(&label_id("Archive")));
        chosen.set(crate::mail::Role::Spam, Some(&label_id("INBOX")));
        let folders = chosen_roles(
            vec![
                folder("INBOX", Role::Inbox),
                folder("Archive", Role::Archive),
                folder("Trash", Role::Trash),
                folder("Junk", Role::Junk),
                folder("Old mail", Role::Label),
            ],
            &chosen,
            false,
        );
        let role = |name: &str| folders.iter().find(|f| f.name == name).unwrap().role;
        assert_eq!(role("Old mail"), Role::Archive);
        // The server's Archive is a label now, never Trash; the inbox is never Spam.
        assert_eq!(role("Archive"), Role::Label);
        assert_eq!(role("Trash"), Role::Trash);
        assert_eq!(role("INBOX"), Role::Inbox);
        assert_eq!(role("Junk"), Role::Junk);
    }

    fn folder(name: &str, role: Role) -> Folder {
        Folder {
            name: name.into(),
            role,
            shared: None,
        }
    }

    fn names(folders: &[Folder]) -> Vec<&str> {
        folders.iter().map(|f| f.name.as_str()).collect()
    }

    #[test]
    fn on_a_one_folder_server_a_label_is_a_move() {
        let inbox = folder("INBOX", Role::Inbox);
        let sent = folder("Sent", Role::Sent);
        let clients = folder("Clients", Role::Label);
        let travel = folder("Travel", Role::Label);

        // Into a label: out of the inbox (and the other label), never out of Sent.
        let current = [inbox.clone(), sent.clone(), travel.clone()];
        let (add, remove) =
            one_folder_change(vec![clients.clone()], vec![], &current, Some(&inbox));
        assert_eq!(names(&add), ["Clients"]);
        assert_eq!(names(&remove), ["INBOX", "Travel"]);

        // Two labels at once: the first is where it goes.
        let (add, remove) = one_folder_change(
            vec![clients.clone(), travel.clone()],
            vec![],
            std::slice::from_ref(&inbox),
            Some(&inbox),
        );
        assert_eq!(names(&add), ["Clients"]);
        assert_eq!(names(&remove), ["INBOX"]);

        // Out of its label: back into the inbox, not into an Archive made for it.
        let (add, remove) = one_folder_change(
            vec![],
            vec![clients.clone()],
            std::slice::from_ref(&clients),
            Some(&inbox),
        );
        assert_eq!(names(&add), ["INBOX"]);
        assert_eq!(names(&remove), ["Clients"]);

        // Already a move (Move to Inbox): as asked.
        let (add, remove) = one_folder_change(
            vec![inbox.clone()],
            vec![clients.clone()],
            std::slice::from_ref(&clients),
            Some(&inbox),
        );
        assert_eq!(names(&add), ["INBOX"]);
        assert_eq!(names(&remove), ["Clients"]);

        // Flags only (no folders): nothing to move.
        let (add, remove) =
            one_folder_change(vec![], vec![], std::slice::from_ref(&inbox), Some(&inbox));
        assert!(add.is_empty() && remove.is_empty());
    }

    #[test]
    fn proton_bridge_is_known_by_its_folders_and_labels_that_cannot_be_opened() {
        let listed = |names: &[(&'static str, bool)]| bridge_layout(names.iter().copied());
        assert!(listed(&[
            ("INBOX", true),
            ("Folders", false),
            ("Folders/Work", true),
            ("Labels", false),
            ("Archive", true),
        ]));
        // Bridge with none of the user's own yet.
        assert!(listed(&[
            ("INBOX", true),
            ("Folders", false),
            ("Labels", false)
        ]));
        // Elsewhere: one of them alone, or ones that can be opened, are folders like any.
        assert!(!listed(&[("INBOX", true), ("Folders", false)]));
        assert!(!listed(&[("Folders", true), ("Labels", false)]));
        assert!(!listed(&[("INBOX", true), ("Work", true)]));
        assert!(is_bridge_label(&folder("Labels/Todo", Role::Label)));
        assert!(!is_bridge_label(&folder("Folders/Work", Role::Label)));
        assert!(!is_bridge_label(&folder("Labels", Role::Label)));
        assert!(!is_bridge_label(&folder("INBOX", Role::Inbox)));
    }

    #[test]
    fn on_proton_bridge_a_label_is_a_copy_and_its_folder_stays() {
        let inbox = folder("INBOX", Role::Inbox);
        let work = folder("Folders/Work", Role::Label);
        let todo = folder("Labels/Todo", Role::Label);
        let waiting = folder("Labels/Waiting", Role::Label);
        let copy = |f: &Folder, uid: u32, id: &str| (f.clone(), uid, entry(id, "t", 0, true));
        let copies = [
            copy(&inbox, 7, "<a@x>"),
            copy(&waiting, 3, "<a@x>"),
            copy(&inbox, 8, "<b@x>"),
        ];
        let none = |_: &str| None;

        // Given Todo, taken off Waiting: copied from the inbox, Waiting's copy expunged;
        // nothing moves, and the folders (Work) are not this part's.
        let mut held = Held::default();
        bridge_labels(
            &mut held,
            &copies,
            &[todo.clone(), work.clone()],
            std::slice::from_ref(&waiting),
            false,
            none,
            None,
        );
        assert_eq!(
            held.copies,
            [(("INBOX".to_string(), "Labels/Todo".to_string()), vec![7, 8])]
        );
        assert_eq!(held.deletes, [("Labels/Waiting".to_string(), vec![3])]);
        assert!(held.moves.is_empty());

        // A message with the label already is not copied there again.
        let mut held = Held::default();
        bridge_labels(
            &mut held,
            &copies,
            std::slice::from_ref(&waiting),
            &[],
            false,
            none,
            None,
        );
        assert_eq!(
            held.copies,
            [(("INBOX".to_string(), "Labels/Waiting".to_string()), vec![8])]
        );

        // Out of Trash: a message leaving it gets its own labels back; one not in it is
        // left as it is.
        let trash = folder("Trash", Role::Trash);
        let copies = [copy(&trash, 4, "<a@x>"), copy(&inbox, 9, "<b@x>")];
        let mut held = Held::default();
        let way = |id: &str| (id == "<a@x>").then(|| vec![inbox.clone(), todo.clone()]);
        bridge_labels(
            &mut held,
            &copies,
            &[],
            std::slice::from_ref(&trash),
            true,
            way,
            None,
        );
        assert_eq!(
            held.copies,
            [(("Trash".to_string(), "Labels/Todo".to_string()), vec![4])]
        );
        assert!(held.deletes.is_empty());

        // A label's copy that is all there is of its message (its folder's not here) is
        // never expunged: it goes to Archive, or stays without one.
        let archive = folder("Archive", Role::Archive);
        let copies = [copy(&waiting, 5, "<c@x>"), copy(&todo, 6, "<c@x>")];
        let mut held = Held::default();
        bridge_labels(
            &mut held,
            &copies,
            &[],
            &[waiting.clone(), todo.clone()],
            false,
            none,
            Some(&archive),
        );
        assert_eq!(
            held.moves,
            [(
                ("Labels/Waiting".to_string(), "Archive".to_string()),
                vec![5]
            )]
        );
        assert_eq!(held.deletes, [("Labels/Todo".to_string(), vec![6])]);
        let mut held = Held::default();
        bridge_labels(
            &mut held,
            &copies[..1],
            &[],
            std::slice::from_ref(&waiting),
            false,
            none,
            None,
        );
        assert!(held.moves.is_empty() && held.deletes.is_empty());
    }

    #[test]
    fn proton_is_known_by_what_its_imap_id_says() {
        assert!(id_says_proton(
            b"* ID (\"name\" \"Proton Mail Bridge\" \"version\" \"3.27.2\" \"vendor\" \"Proton AG\")\r\n"
        ));
        assert!(!id_says_proton(
            b"* ID (\"name\" \"Dovecot\")\r\n* OK Labels/Proton\r\n"
        ));
        assert!(!id_says_proton(b"* ID NIL\r\n"));
        assert!(!id_says_proton(b""));
    }

    /// Dovecot's lab answers (`.swarm/shared-lab/fixtures/dovecot-imap-alice.txt`): bob's
    /// folders shared with alice under "shared/", a team's under "Public/".
    const DOVECOT_NAMESPACE: &[u8] =
        b"* NAMESPACE ((\"\" \"/\")) ((\"shared/\" \"/\")) ((\"Public/\" \"/\"))\r\n";
    const DOVECOT_LIST: &str = "* LIST (\\HasNoChildren \\Sent) \"/\" Sent\r\n\
        * LIST (\\HasNoChildren \\Drafts) \"/\" Drafts\r\n\
        * LIST (\\HasNoChildren \\Junk) \"/\" Junk\r\n\
        * LIST (\\HasNoChildren \\Trash) \"/\" Trash\r\n\
        * LIST (\\HasNoChildren \\Archive) \"/\" Archive\r\n\
        * LIST (\\Noselect \\HasChildren) \"/\" shared\r\n\
        * LIST (\\Noselect \\HasChildren) \"/\" Public\r\n\
        * LIST (\\Noselect \\HasChildren) \"/\" Public/team\r\n\
        * LIST (\\HasNoChildren) \"/\" Public/team/Clients\r\n\
        * LIST (\\HasNoChildren \\Junk) \"/\" Public/team/Junk\r\n\
        * LIST (\\HasNoChildren \\Trash) \"/\" Public/team/Trash\r\n\
        * LIST (\\HasNoChildren \\Drafts) \"/\" Public/team/Drafts\r\n\
        * LIST (\\HasNoChildren \\Sent) \"/\" Public/team/Sent\r\n\
        * LIST (\\HasNoChildren) \"/\" Public/team/INBOX\r\n\
        * LIST (\\HasChildren) \"/\" shared/bob\r\n\
        * LIST (\\HasNoChildren) \"/\" shared/bob/Sent\r\n\
        * LIST (\\HasNoChildren) \"/\" shared/bob/Projects\r\n\
        * LIST (\\HasNoChildren) \"/\" INBOX\r\n";

    /// What `listed_folders` makes of a LIST answer with these namespaces.
    fn listing(list: &str, namespaces: &Namespaces) -> (Vec<Folder>, Hierarchy) {
        let mut session = scripted_session(&format!("{list}a3 OK done\r\n"));
        let names = session.list(Some(""), Some("*")).unwrap();
        let names: Vec<&::imap::types::Name> = names.iter().collect();
        listed_folders(&names, namespaces, false, false, false)
    }

    /// Each folder: its name, its role, and its shared mailbox's group, name and role there.
    #[allow(clippy::type_complexity)]
    fn placed(
        folders: &[Folder],
    ) -> Vec<(&str, Role, Option<(&str, &str, Option<crate::mail::Role>)>)> {
        folders
            .iter()
            .map(|f| {
                let shared = f
                    .shared
                    .as_ref()
                    .map(|s| (s.group.as_str(), s.name.as_str(), s.role));
                (f.name.as_str(), f.role, shared)
            })
            .collect()
    }

    /// What `Client::namespaces` makes of NAMESPACE answered so (`answer`, with its tag
    /// `a3`), on a client whose server last said `saved`; then asked again; and what was
    /// sent.
    fn namespaces_asked(
        answer: &str,
        saved: Option<Namespaces>,
    ) -> (Result<Namespaces>, Result<Namespaces>, String) {
        let client = offline_client();
        client.state.lock().unwrap().namespaces = saved;
        let (mut session, sent) = scripted(answer);
        let first = client.namespaces(&mut session, true);
        let again = client.namespaces(&mut session, true);
        (first, again, sent_after_sign_in(&sent))
    }

    #[test]
    fn a_namespace_the_server_cannot_say_is_what_it_said_last_or_none() {
        let dovecot = namespaces_said(DOVECOT_NAMESPACE).unwrap();
        // Refused (NO or BAD): none, for the session, the connection fine.
        for refused in ["a3 NO not now\r\n", "a3 BAD unknown command\r\n"] {
            let (first, again, sent) = namespaces_asked(refused, None);
            assert_eq!(first.unwrap(), Namespaces::default());
            assert_eq!(again.unwrap(), Namespaces::default());
            assert_eq!(sent, "a3 NAMESPACE");
            // What it said last is kept: its shared folders stay shared.
            let (first, again, _) = namespaces_asked(refused, Some(dovecot.clone()));
            assert_eq!(first.unwrap(), dovecot);
            assert_eq!(again.unwrap(), dovecot);
        }
        // The connection lost with it: opened again as usual, and not asked again.
        let (first, again, sent) = namespaces_asked("", Some(dovecot.clone()));
        assert!(broken(&first.unwrap_err()));
        assert_eq!(again.unwrap(), dovecot);
        assert_eq!(sent, "a3 NAMESPACE");
        // An answer that can't be read leaves the connection out of step: the same.
        let (first, again, _) = namespaces_asked("* NAMESPACE ((\"\"\r\na3 OK\r\n", None);
        assert!(broken(&first.unwrap_err()));
        assert_eq!(again.unwrap(), Namespaces::default());
        // Answered: kept, for the next session to fall back on.
        let client = offline_client();
        let (mut session, _) = scripted(&format!(
            "{}a3 OK done\r\n",
            String::from_utf8_lossy(DOVECOT_NAMESPACE)
        ));
        assert_eq!(client.namespaces(&mut session, true).unwrap(), dovecot);
        assert_eq!(client.state.lock().unwrap().namespaces, Some(dovecot));
        // Not offered: never asked.
        let client = offline_client();
        let (mut session, sent) = scripted("");
        assert_eq!(
            client.namespaces(&mut session, false).unwrap(),
            Namespaces::default()
        );
        assert_eq!(sent_after_sign_in(&sent), "");
    }

    #[test]
    fn a_shared_namespace_the_server_wont_list_is_left_out_and_not_asked_again() {
        let cyrus = namespaces_said(
            b"* NAMESPACE ((\"INBOX.\" \".\")) ((\"Other Users.\" \".\")) ((\"Shared Folders.\" \".\"))\r\n",
        )
        .unwrap();
        let client = offline_client();
        // The listing has neither; one is refused, the other has a folder.
        let (mut session, sent) = scripted(
            "* LIST () \".\" INBOX\r\na3 OK done\r\n\
             a4 NO [NOPERM] no\r\n\
             * LIST () \".\" \"Shared Folders.team.Sent\"\r\na5 OK done\r\n\
             * LIST () \".\" INBOX\r\na6 OK done\r\n\
             * LIST () \".\" \"Shared Folders.team.Sent\"\r\na7 OK done\r\n",
        );
        let listed = session.list(Some(""), Some("*")).unwrap();
        let more = client
            .unlisted_names(&mut session, &listed, &cyrus)
            .unwrap();
        let names: Vec<&str> = more
            .iter()
            .flat_map(|m| m.iter())
            .map(|n| n.name())
            .collect();
        assert_eq!(names, ["Shared Folders.team.Sent"]);
        // The next listing asks only of the one that answered.
        let listed = session.list(Some(""), Some("*")).unwrap();
        let more = client
            .unlisted_names(&mut session, &listed, &cyrus)
            .unwrap();
        assert_eq!(more.len(), 1);
        assert_eq!(
            sent_after_sign_in(&sent),
            "a3 LIST \"\" *\n\
             a4 LIST \"\" \"Other Users.*\"\n\
             a5 LIST \"\" \"Shared Folders.*\"\n\
             a6 LIST \"\" *\n\
             a7 LIST \"\" \"Shared Folders.*\""
        );
        // Lost with it: opened again, and not asked again either.
        let client = offline_client();
        let (mut session, _) = scripted("* LIST () \".\" INBOX\r\na3 OK done\r\n");
        let listed = session.list(Some(""), Some("*")).unwrap();
        let error = client
            .unlisted_names(&mut session, &listed, &cyrus)
            .err()
            .unwrap();
        assert!(broken(&error));
        assert_eq!(client.unlisted.lock().unwrap().len(), 1);
    }

    #[test]
    fn namespace_says_where_the_shared_mailboxes_are() {
        let ns = |prefix: &str, separator: Option<char>| (prefix.to_string(), separator);
        assert_eq!(
            namespaces_said(DOVECOT_NAMESPACE),
            Some(Namespaces {
                personal: Some(ns("", Some('/'))),
                shared: vec![ns("shared/", Some('/')), ns("Public/", Some('/'))],
            })
        );
        // Stalwart: other users' without a separator at the end, no shared ones.
        let stalwart = b"* NAMESPACE ((\"\" \"/\")) ((\"Shared Folders\" \"/\")) NIL\r\na4 OK\r\n";
        assert_eq!(
            namespaces_said(stalwart).unwrap().shared,
            [ns("Shared Folders", Some('/'))]
        );
        // Cyrus: everything under the inbox, "." between parts.
        let cyrus = b"* NAMESPACE ((\"INBOX.\" \".\")) ((\"Other Users.\" \".\")) ((\"Shared Folders.\" \".\"))\r\n";
        assert_eq!(
            namespaces_said(cyrus),
            Some(Namespaces {
                personal: Some(ns("INBOX.", Some('.'))),
                shared: vec![
                    ns("Other Users.", Some('.')),
                    ns("Shared Folders.", Some('.'))
                ],
            })
        );
        // Nobody else's: none shared.
        let own = namespaces_said(b"* NAMESPACE ((\"\" \"/\")) NIL NIL\r\n").unwrap();
        assert!(own.shared.is_empty());
        // Extensions are passed over; a NIL separator is none; quotes are unescaped; an
        // empty prefix would hold every folder of the account's own and is no shared one.
        let odd = b"* namespace ((\"\" NIL \"X-PARAM\" (\"A\" \"(B\"))) ((\"we\\\"ird/\" \"/\")) ((\"\" \"/\"))\r\n";
        assert_eq!(
            namespaces_said(odd),
            Some(Namespaces {
                personal: Some(ns("", None)),
                shared: vec![ns("we\"ird/", Some('/'))],
            })
        );
        // What cannot be read is no namespaces (the folders are listed as before).
        // Read through the imap crate, the connection goes on in step.
        let (mut session, sent) = scripted(&format!(
            "{}a3 OK done\r\n* LIST () \"/\" INBOX\r\na4 OK done\r\n",
            String::from_utf8_lossy(DOVECOT_NAMESPACE)
        ));
        let answer = session.run_command_and_read_response("NAMESPACE").unwrap();
        assert_eq!(namespaces_said(&answer).unwrap().shared.len(), 2);
        assert_eq!(session.list(Some(""), Some("*")).unwrap().len(), 1);
        assert_eq!(sent_after_sign_in(&sent), "a3 NAMESPACE\na4 LIST \"\" *");
        for unreadable in [
            &b"* NAMESPACE ((\"\" \"/\")) ({7}\r\n"[..],
            b"* NAMESPACE ((\"\" \"/\")",
            b"* NAMESPACE garbage",
            b"a4 OK no namespaces\r\n",
            b"",
        ] {
            assert_eq!(namespaces_said(unreadable), None);
        }
    }

    #[test]
    fn dovecots_shared_and_public_mailboxes_are_each_a_group_of_folders() {
        use crate::mail::Role as R;
        let namespaces = namespaces_said(DOVECOT_NAMESPACE).unwrap();
        let (folders, hierarchy) = listing(DOVECOT_LIST, &namespaces);
        let team = |role| Some(("Public/team", "team", role));
        let bob = |role| Some(("shared/bob", "bob", role));
        assert_eq!(
            placed(&folders),
            [
                ("Sent", Role::Sent, None),
                ("Drafts", Role::Drafts, None),
                ("Junk", Role::Junk, None),
                ("Trash", Role::Trash, None),
                ("Archive", Role::Archive, None),
                ("INBOX", Role::Inbox, None),
                // The namespaces themselves and the team's top folder are no folders.
                ("Public/team/Clients", Role::Shared, team(None)),
                ("Public/team/Junk", Role::Shared, team(Some(R::Spam))),
                ("Public/team/Trash", Role::Shared, team(Some(R::Trash))),
                ("Public/team/Drafts", Role::Shared, team(Some(R::Drafts))),
                ("Public/team/Sent", Role::Shared, team(Some(R::Sent))),
                ("Public/team/INBOX", Role::Shared, team(Some(R::Inbox))),
                // Bob's inbox is his mailbox's top folder; his Sent is known by its name.
                ("shared/bob", Role::Shared, bob(Some(R::Inbox))),
                ("shared/bob/Sent", Role::Shared, bob(Some(R::Sent))),
                ("shared/bob/Projects", Role::Shared, bob(None)),
            ]
        );
        assert_eq!(hierarchy, Hierarchy::default());
        // As labels: named inside their mailbox, never among the account's own.
        let labels: Vec<Label> = folders
            .iter()
            .filter(|f| f.role == Role::Shared)
            .map(|f| {
                folder_label(
                    f.clone(),
                    &hierarchy,
                    &namespaces,
                    false,
                    "imap.example.com",
                )
            })
            .collect();
        let names: Vec<&str> = labels.iter().map(|l| l.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "Clients", "Junk", "Trash", "Drafts", "Sent", "INBOX", "INBOX", "Sent", "Projects"
            ]
        );
        assert!(
            labels
                .iter()
                .all(|l| l.shared.is_some() && l.id.starts_with('f'))
        );
        // Its Drafts count every thread, as the account's own do (`Provider::counts`).
        let drafts = &labels[3];
        assert!(drafts.counts_total());
        assert_eq!(folders[9].role_in_place(), Role::Drafts);
    }

    #[test]
    fn stalwarts_shared_folders_are_known_by_their_names_inside_each_mailbox() {
        use crate::mail::Role as R;
        let namespaces =
            namespaces_said(b"* NAMESPACE ((\"\" \"/\")) ((\"Shared Folders\" \"/\")) NIL\r\n")
                .unwrap();
        // `.swarm/shared-lab/fixtures/stalwart-imap-alice.txt`: no special-use on them.
        let list = "* LIST (\\Trash) \"/\" \"Deleted Items\"\r\n\
            * LIST (\\Drafts) \"/\" \"Drafts\"\r\n\
            * LIST () \"/\" \"INBOX\"\r\n\
            * LIST (\\Junk) \"/\" \"Junk Mail\"\r\n\
            * LIST (\\Sent) \"/\" \"Sent Items\"\r\n\
            * LIST (\\NoSelect) \"/\" \"Shared Folders\"\r\n\
            * LIST (\\NoSelect) \"/\" \"Shared Folders/team@lab.test\"\r\n\
            * LIST () \"/\" \"Shared Folders/team@lab.test/Archive\"\r\n\
            * LIST () \"/\" \"Shared Folders/team@lab.test/Clients\"\r\n\
            * LIST () \"/\" \"Shared Folders/team@lab.test/Deleted Items\"\r\n\
            * LIST () \"/\" \"Shared Folders/team@lab.test/Drafts\"\r\n\
            * LIST () \"/\" \"Shared Folders/team@lab.test/INBOX\"\r\n\
            * LIST () \"/\" \"Shared Folders/team@lab.test/Junk Mail\"\r\n\
            * LIST () \"/\" \"Shared Folders/team@lab.test/Sent Items\"\r\n\
            * LIST (\\NoSelect) \"/\" \"Shared Folders/bob@lab.test\"\r\n\
            * LIST () \"/\" \"Shared Folders/bob@lab.test/INBOX\"\r\n\
            * LIST () \"/\" \"Shared Folders/bob@lab.test/Projects\"\r\n";
        let (folders, _) = listing(list, &namespaces);
        let team = |role| Some(("Shared Folders/team@lab.test", "team@lab.test", role));
        let bob = |role| Some(("Shared Folders/bob@lab.test", "bob@lab.test", role));
        let t = |name: &str| format!("Shared Folders/team@lab.test/{name}");
        let (archive, clients, deleted, drafts, inbox, junk, sent) = (
            t("Archive"),
            t("Clients"),
            t("Deleted Items"),
            t("Drafts"),
            t("INBOX"),
            t("Junk Mail"),
            t("Sent Items"),
        );
        assert_eq!(
            placed(&folders),
            [
                ("Deleted Items", Role::Trash, None),
                ("Drafts", Role::Drafts, None),
                ("INBOX", Role::Inbox, None),
                ("Junk Mail", Role::Junk, None),
                ("Sent Items", Role::Sent, None),
                (archive.as_str(), Role::Shared, team(Some(R::Archive))),
                (clients.as_str(), Role::Shared, team(None)),
                (deleted.as_str(), Role::Shared, team(Some(R::Trash))),
                (drafts.as_str(), Role::Shared, team(Some(R::Drafts))),
                (inbox.as_str(), Role::Shared, team(Some(R::Inbox))),
                (junk.as_str(), Role::Shared, team(Some(R::Spam))),
                (sent.as_str(), Role::Shared, team(Some(R::Sent))),
                (
                    "Shared Folders/bob@lab.test/INBOX",
                    Role::Shared,
                    bob(Some(R::Inbox))
                ),
                (
                    "Shared Folders/bob@lab.test/Projects",
                    Role::Shared,
                    bob(None)
                ),
            ]
        );
        // A folder of the account's own named like the namespace is still its own.
        assert_eq!(namespaces.place("Shared Folders Old"), None);
    }

    #[test]
    fn cyrus_other_users_mailboxes_are_groups_and_the_inbox_prefix_is_the_accounts() {
        use crate::mail::Role as R;
        let namespaces = namespaces_said(
            b"* NAMESPACE ((\"INBOX.\" \".\")) ((\"Other Users.\" \".\")) ((\"Shared Folders.\" \".\"))\r\n",
        )
        .unwrap();
        let list = "* LIST (\\HasChildren) \".\" INBOX\r\n\
            * LIST (\\HasNoChildren) \".\" INBOX.Sent\r\n\
            * LIST (\\HasNoChildren) \".\" INBOX.Clients\r\n\
            * LIST (\\HasChildren) \".\" \"Other Users.bob\"\r\n\
            * LIST (\\HasNoChildren) \".\" \"Other Users.bob.Sent\"\r\n\
            * LIST (\\HasNoChildren) \".\" \"Other Users.bob.Trash\"\r\n\
            * LIST (\\HasNoChildren) \".\" \"Other Users.bob.Clients.Acme\"\r\n";
        let (folders, hierarchy) = listing(list, &namespaces);
        let bob = |role| Some(("Other Users.bob", "bob", role));
        assert_eq!(
            placed(&folders),
            [
                ("INBOX", Role::Inbox, None),
                ("INBOX.Sent", Role::Sent, None),
                ("INBOX.Clients", Role::Label, None),
                ("Other Users.bob", Role::Shared, bob(Some(R::Inbox))),
                ("Other Users.bob.Sent", Role::Shared, bob(Some(R::Sent))),
                ("Other Users.bob.Trash", Role::Shared, bob(Some(R::Trash))),
                ("Other Users.bob.Clients.Acme", Role::Shared, bob(None)),
            ]
        );
        // The account's own namespace says the hierarchy, though its folders are not the
        // only ones listed.
        assert_eq!(hierarchy.prefix, "INBOX.");
        assert_eq!(hierarchy.separator, '.');
        assert_eq!(hierarchy.path("INBOX.Clients"), "Clients");
        let acme = folder_label(
            folders[6].clone(),
            &hierarchy,
            &namespaces,
            false,
            "imap.example.com",
        );
        assert_eq!(acme.name, "Clients/Acme");
    }

    #[test]
    fn a_shared_sent_listed_first_never_becomes_the_accounts_own() {
        let namespaces = namespaces_said(DOVECOT_NAMESPACE).unwrap();
        // The team's flagged Sent and Trash come before the account's, whose Sent is only
        // named so and which has no Trash.
        let list = "* LIST (\\HasNoChildren \\Sent) \"/\" Public/team/Sent\r\n\
            * LIST (\\HasNoChildren \\Trash) \"/\" Public/team/Trash\r\n\
            * LIST (\\HasNoChildren) \"/\" shared/bob/Sent\r\n\
            * LIST (\\HasNoChildren) \"/\" \"Sent Items\"\r\n\
            * LIST (\\HasNoChildren) \"/\" INBOX\r\n";
        let (folders, _) = listing(list, &namespaces);
        let own = |role| -> Vec<&str> {
            folders
                .iter()
                .filter(|f| f.role == role)
                .map(|f| f.name.as_str())
                .collect()
        };
        assert_eq!(own(Role::Sent), ["Sent Items"]);
        assert!(own(Role::Trash).is_empty());
        assert_eq!(
            own(Role::Shared),
            ["Public/team/Sent", "Public/team/Trash", "shared/bob/Sent"]
        );
        assert!(folders.iter().all(|f| f.label() != "TRASH"));
    }

    #[test]
    fn without_shared_namespaces_folders_are_listed_as_before() {
        let mut session = scripted_session(&format!("{DOVECOT_LIST}a3 OK done\r\n"));
        let names = session.list(Some(""), Some("*")).unwrap();
        let names: Vec<&::imap::types::Name> = names.iter().collect();
        // As it was before NAMESPACE was read: every folder the account's own.
        let mut before = one_per_role(
            names
                .iter()
                .filter_map(|name| {
                    let (role, flagged) =
                        folder_role(name.name(), name.delimiter(), name.attributes(), false)?;
                    Some((folder(name.name(), role), flagged))
                })
                .collect(),
        );
        if !before.iter().any(|f| f.role == Role::Inbox) {
            before.insert(0, folder("INBOX", Role::Inbox));
        }
        let hierarchy = Hierarchy::of(names.iter().map(|n| (n.name(), n.delimiter())));
        // No NAMESPACE, or one with nobody else's: the same.
        let own_only = namespaces_said(b"* NAMESPACE ((\"\" \"/\")) NIL NIL\r\n").unwrap();
        for namespaces in [Namespaces::default(), own_only] {
            let (folders, now) = listed_folders(&names, &namespaces, false, false, false);
            assert_eq!(placed(&folders), placed(&before));
            assert_eq!(now, hierarchy);
        }
        assert!(before.iter().all(|f| f.shared.is_none()));
    }

    /// The Dovecot lab's folders, with a label of the account's own.
    fn shared_folders() -> Vec<Folder> {
        let namespaces = namespaces_said(DOVECOT_NAMESPACE).unwrap();
        let (mut folders, _) = listing(DOVECOT_LIST, &namespaces);
        folders.push(folder("Receipts", Role::Label));
        folders
    }

    #[test]
    fn shared_folders_stay_out_of_all_mail_starred_search_and_the_unread_elsewhere() {
        let folders = shared_folders();
        let names = |folders: Vec<&Folder>| -> Vec<String> {
            folders.into_iter().map(|f| f.name.clone()).collect()
        };
        let own: Vec<String> = ["Sent", "Archive", "INBOX", "Receipts"]
            .map(String::from)
            .into();
        // All Mail, search and Starred (`view_folders`), and the folders indexed for labels.
        assert_eq!(
            names(folders.iter().filter(|f| all_mail_of(f)).collect()),
            own
        );
        let capped = capped(&folders);
        assert!(capped.iter().all(|f| f.shared.is_none()));
        // The unread outside the inbox (`unread_elsewhere`), and mail filed (notifications).
        let client = offline_client();
        assert_eq!(
            names(own_folders(&folders, &Hierarchy::default())),
            ["Receipts"]
        );
        assert!(
            folders
                .iter()
                .filter(|f| f.shared.is_some())
                .all(|f| !client.files_mail(f))
        );
        // A thread's replies: the account's own Sent and Drafts, or the shared mailbox's.
        assert_eq!(
            names(first_folders(&[], &folders).iter().collect()),
            ["Sent", "Drafts"]
        );
        let bobs = folders.iter().find(|f| f.name == "shared/bob").unwrap();
        assert_eq!(
            names(
                first_folders(std::slice::from_ref(bobs), &folders)
                    .iter()
                    .collect()
            ),
            ["shared/bob", "shared/bob/Sent"]
        );
    }

    /// A folder indexed whole, its one message in `thread`, as part of `group`.
    fn indexed_in(group: Option<&str>, thread: &str) -> Indexed {
        Indexed {
            uid_validity: 7,
            uid_next: 10,
            oldest: 1,
            complete: true,
            messages: [(1, entry("<a@lab.test>", thread, 1_000, false))]
                .into_iter()
                .collect(),
            group: group.map(str::to_string),
            ..Default::default()
        }
    }

    #[test]
    fn an_accounts_own_folders_keep_their_index_as_it_is() {
        let thread = thread_id("<a@lab.test>");
        let mut state = State::default();
        for name in ["INBOX", "Sent", "Archive"] {
            state.folders.insert(name.into(), indexed_in(None, &thread));
        }
        let before = format!("{:?}", {
            let mut folders: Vec<_> = state.folders.iter().collect();
            folders.sort_by_key(|(name, _)| name.as_str());
            folders
        });
        let namespaces = namespaces_said(DOVECOT_NAMESPACE).unwrap();
        for namespaces in [Namespaces::default(), namespaces] {
            let (folders, _) = listing(DOVECOT_LIST, &namespaces);
            state.rescope(&folders);
        }
        let after = format!("{:?}", {
            let mut folders: Vec<_> = state.folders.iter().collect();
            folders.sort_by_key(|(name, _)| name.as_str());
            folders
        });
        assert_eq!(after, before);
        assert_eq!(state.seq, 0);
        assert!(state.log.is_empty());
    }

    #[test]
    fn a_folder_indexed_before_it_was_shared_is_indexed_again_apart() {
        let namespaces = namespaces_said(DOVECOT_NAMESPACE).unwrap();
        let (shared, _) = listing(DOVECOT_LIST, &namespaces);
        let (own, _) = listing(DOVECOT_LIST, &Namespaces::default());
        let unscoped = thread_id("<a@lab.test>");
        let mut state = State::default();
        state
            .folders
            .insert("INBOX".into(), indexed_in(None, &unscoped));
        state
            .folders
            .insert("shared/bob".into(), indexed_in(None, &unscoped));
        // Now a shared mailbox's: forgotten, its thread told as changed, to be indexed
        // again with its threads apart.
        state.rescope(&shared);
        assert!(!state.folders.contains_key("shared/bob"));
        assert!(state.folders.contains_key("INBOX"));
        let told: Vec<&str> = state.log.iter().map(|(_, t, _)| t.as_str()).collect();
        assert_eq!(told, [unscoped.as_str()]);
        // Indexed again as bob's, it is kept.
        let scoped = thread_in(Some("shared/bob"), "<a@lab.test>");
        state
            .folders
            .insert("shared/bob".into(), indexed_in(Some("shared/bob"), &scoped));
        state.rescope(&shared);
        assert!(state.folders.contains_key("shared/bob"));
        assert_eq!(state.log.len(), 1);
        // And forgotten again once the server stops saying it is shared.
        state.rescope(&own);
        assert!(!state.folders.contains_key("shared/bob"));
        assert!(state.folders.contains_key("INBOX"));
    }

    #[test]
    fn the_same_message_personal_and_shared_is_a_thread_in_each() {
        let client = offline_client();
        let folders = shared_folders();
        let root = "<same-in-both@lab.test>";
        let own = thread_id(root);
        let bobs = thread_in(Some("shared/bob"), root);
        let teams = thread_in(Some("Public/team"), root);
        assert_eq!(own, thread_id_for(&[], None, root));
        assert!(is_thread_id(&bobs) && is_thread_id(&teams));
        assert!(own != bobs && own != teams && bobs != teams);
        let indexed = |entry: Entry| Indexed {
            uid_validity: 7,
            uid_next: 10,
            oldest: 1,
            complete: true,
            messages: [(1, entry)].into_iter().collect(),
            ..Default::default()
        };
        {
            let mut state = client.state.lock().unwrap();
            for (name, thread) in [
                ("INBOX", &own),
                ("shared/bob", &bobs),
                ("Public/team/INBOX", &teams),
            ] {
                state
                    .folders
                    .insert(name.into(), indexed(entry(root, thread, 1_000, false)));
            }
            // Every copy starred.
            for known in state.folders.values_mut() {
                for entry in known.messages.values_mut() {
                    entry.flagged = true;
                }
            }
        }
        // All Mail and Starred are the account's own: the row of its copy alone, though
        // every folder's copies are looked at for its labels.
        let listed = |view: View, label: Option<&str>| {
            let shown: Vec<Folder> = match label {
                Some(label) => folders
                    .iter()
                    .filter(|f| f.label() == label)
                    .cloned()
                    .collect(),
                None => folders.iter().filter(|f| all_mail_of(f)).cloned().collect(),
            };
            client
                .rows(
                    &folders,
                    false,
                    false,
                    &Shown::new(view, label, &shown),
                    None,
                    50,
                )
                .unwrap()
        };
        for view in [View::AllMail, View::Starred] {
            let ids: Vec<String> = listed(view, None).into_iter().map(|r| r.id).collect();
            assert_eq!(ids, std::slice::from_ref(&own), "{view:?}");
        }
        // Each shared mailbox lists its own.
        let mut rows = every_row(&client, &folders, false);
        for label in [label_id("shared/bob"), label_id("Public/team/INBOX")] {
            rows.extend(listed(View::Label(0), Some(&label)));
        }
        let row = |id: &str| rows.iter().find(|r| r.id == id).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(row(&own).labels, ["INBOX", "UNREAD", "STARRED"]);
        let bobs_inbox = label_id("shared/bob");
        assert_eq!(
            row(&bobs).labels,
            [
                bobs_inbox.as_str(),
                crate::mail::SHARED,
                "UNREAD",
                "STARRED"
            ]
        );
        // The inbox lists the account's own; bob's inbox, his.
        assert!(View::Inbox.takes(row(&own), None));
        assert!(!View::Inbox.takes(row(&bobs), None));
        assert!(View::Label(0).takes(row(&bobs), Some(&bobs_inbox)));
        assert!(!View::Label(0).takes(row(&teams), Some(&bobs_inbox)));
    }

    #[test]
    fn a_change_to_a_shared_thread_stays_in_its_own_mailbox() {
        let client = offline_client();
        let folders = shared_folders();
        let thread = thread_in(Some("Public/team"), "<a@x>");
        let copies = vec![(
            folders
                .iter()
                .find(|f| f.name == "Public/team/INBOX")
                .unwrap()
                .clone(),
            1,
            entry("<a@x>", &thread, 1_000, false),
        )];
        let place = in_place(&folders, Some("Public/team"));
        let at = |label: &str| labelled(&place, label).map(|f| f.name.as_str());
        // Its Inbox, Trash, Spam and Archive are its own.
        assert_eq!(at("INBOX"), Some("Public/team/INBOX"));
        assert_eq!(at("TRASH"), Some("Public/team/Trash"));
        assert_eq!(at("SPAM"), Some("Public/team/Junk"));
        assert_eq!(at("ARCHIVE"), None);
        assert_eq!(
            at(&label_id("Public/team/Trash")),
            Some("Public/team/Trash")
        );
        assert_eq!(at(&label_id("Trash")), None);
        // Trash: out of its inbox into its Trash, and back.
        let trash = client.relabel_for(&thread, None, Change::Trash, &copies_in_place(copies));
        assert_eq!(
            (trash.add.as_slice(), trash.remove.as_slice()),
            (&["TRASH".to_string()][..], &["INBOX".to_string()][..])
        );
        assert!(same_place(&trash, &place, &folders).is_ok());
        let back = client.relabel_for(&thread, None, Change::Untrash, &[]);
        assert_eq!(back.add, ["INBOX"]);
        assert_eq!(
            back.back.unwrap().get("<a@x>").map(Vec::as_slice),
            Some(&["INBOX".to_string()][..])
        );
        // Into one of its own folders: yes; into the account's own, or another shared
        // mailbox's: refused, nothing done.
        let to = |label: &str| Relabel::of(&thread, &[label], &["INBOX"]);
        assert!(same_place(&to(&label_id("Public/team/Clients")), &place, &folders).is_ok());
        for elsewhere in [label_id("Receipts"), label_id("shared/bob/Projects")] {
            let refused = same_place(&to(&elsewhere), &place, &folders).unwrap_err();
            assert!(refused.is::<OtherMailbox>(), "{refused}");
        }
        // Nor the account's own threads into a shared mailbox.
        let own = in_place(&folders, None);
        assert!(own.iter().all(|f| f.shared.is_none()));
        let refused =
            same_place(&to(&label_id("Public/team/Clients")), &own, &folders).unwrap_err();
        assert!(refused.is::<OtherMailbox>());
        assert!(same_place(&Relabel::of(&thread, &["TRASH"], &[]), &own, &folders).is_ok());
        // Bob's mailbox has no Trash: trashing there is refused, never the account's.
        let bobs = in_place(&folders, Some("shared/bob"));
        let refused = same_place(&Relabel::of(&thread, &["TRASH"], &[]), &bobs, &folders);
        assert!(refused.is_err() && !refused.unwrap_err().is::<OtherMailbox>());
    }

    #[test]
    fn on_proton_bridge_new_names_go_inside_folders_and_labels_do_not_nest() {
        let name = |path: &str, place| bridge_name(path, place).ok();
        assert_eq!(
            name("Work/Clients", Proton::Folders).as_deref(),
            Some("Folders/Work/Clients")
        );
        assert_eq!(name("Todo", Proton::Labels).as_deref(), Some("Labels/Todo"));
        assert_eq!(
            name("Labels/Todo", Proton::Folders).as_deref(),
            Some("Labels/Todo")
        );
        assert_eq!(name("Todo/Soon", Proton::Labels), None);
        assert_eq!(name("Labels/Todo/Soon", Proton::Folders), None);
    }

    #[test]
    fn zohos_own_templates_and_snoozed_are_not_labels() {
        assert!(zoho_own_folder("Templates"));
        assert!(zoho_own_folder("snoozed"));
        assert!(!zoho_own_folder("Newsletter"));
        assert!(!zoho_own_folder("Clients/Templates"));
    }

    /// The folders `listed_folders` keeps of a LIST answer (`* LIST (…) "/" name` lines,
    /// "a3 OK" added), on a Microsoft account's Exchange (`exchange`) or not.
    fn exchange_listing(list: &str, exchange: bool) -> Vec<String> {
        let mut session = scripted_session(&format!("{list}a3 OK done\r\n"));
        let names = session.list(Some(""), Some("*")).unwrap();
        let names: Vec<&::imap::types::Name> = names.iter().collect();
        let (folders, _) = listed_folders(&names, &Namespaces::default(), false, false, exchange);
        folders.into_iter().map(|f| f.name).collect()
    }

    /// A LIST answer of these folders (`"/"` between levels), each with its attributes.
    fn list_of(folders: &[(&str, &str)]) -> String {
        folders
            .iter()
            .map(|(attributes, name)| format!("* LIST ({attributes}) \"/\" \"{name}\"\r\n"))
            .collect()
    }

    #[test]
    fn exchanges_folders_that_hold_no_mail_are_known_by_their_names_in_its_language() {
        use imap_proto::NameAttribute as A;
        let german = EXCHANGE_NOT_MAIL
            .iter()
            .find(|(language, _)| *language == "de")
            .unwrap()
            .1;
        let french = EXCHANGE_NOT_MAIL
            .iter()
            .find(|(language, _)| *language == "fr")
            .unwrap()
            .1;
        let plain =
            |name: &str, language: &[&str]| exchange_not_mail(name, Some("/"), &[], language);
        // In the language's names, any case, encoded as IMAP has them; inside one too.
        for name in ["Kalender", "UNTERHALTUNGSVERLAUF", "Kalender/Feiertage"] {
            assert!(plain(name, german), "{name}");
        }
        for name in [
            "T&AOI-ches",
            "Bo&AO4-te d'envoi",
            "Calendrier/Anniversaires",
        ] {
            assert!(plain(name, french), "{name}");
        }
        assert!(exchange_not_mail(
            "Kalender.Feiertage",
            Some("."),
            &[],
            german
        ));
        assert!(!exchange_not_mail(
            "Kalender.Feiertage",
            Some("/"),
            &[],
            german
        ));
        // Exchange Online's system folders in any language; another language's names not.
        assert!(plain("Yammer Root", german));
        assert!(!plain("Calendar", german));
        assert!(!plain("Calendrier", german));
        // The user's own, the inbox and what is in it, and special-use folders are kept.
        for name in [
            "Projekte",
            "Projekte/Kalender",
            "&ZeVnLIqe-",
            "INBOX",
            "INBOX/Kalender",
        ] {
            assert!(!plain(name, german), "{name}");
        }
        assert!(!exchange_not_mail(
            "Kalender",
            Some("/"),
            &[A::Archive],
            german
        ));
        assert!(!exchange_not_mail(
            "Postausgang",
            Some("/"),
            &[A::Sent],
            german
        ));
    }

    #[test]
    fn an_exchange_mailbox_leaves_out_only_its_own_languages_folders_that_hold_no_mail() {
        let mail = [
            ("\\HasNoChildren", "INBOX"),
            ("\\HasNoChildren \\Sent", "Sent"),
            ("\\HasNoChildren \\Trash", "Trash"),
        ];
        let with = |more: &[(&str, &str)]| list_of(&[&mail[..], more].concat());
        let leaves = |list: &str| exchange_listing(list, true);

        // English, with folders of the user's named as Dutch's and Italian's are: kept.
        let english = with(&[
            ("\\HasChildren", "Calendar"),
            ("\\HasNoChildren", "Calendar/Birthdays"),
            ("\\HasNoChildren", "Contacts"),
            ("\\HasNoChildren", "Notes"),
            ("\\HasNoChildren", "Tasks"),
            ("\\HasNoChildren", "Outbox"),
            ("\\HasNoChildren", "Yammer Root"),
            ("\\HasNoChildren", "Agenda"),
            ("\\HasNoChildren", "Note"),
            ("\\HasNoChildren \\Archive", "Notizen"),
        ]);
        assert_eq!(
            leaves(&english),
            ["INBOX", "Sent", "Trash", "Agenda", "Note", "Notizen"]
        );
        // Dutch: its Agenda is its Calendar.
        let dutch = with(&[
            ("\\HasNoChildren", "Agenda"),
            ("\\HasNoChildren", "Contactpersonen"),
            ("\\HasNoChildren", "Notities"),
            ("\\HasNoChildren", "Taken"),
            ("\\HasNoChildren", "Postvak UIT"),
            ("\\HasNoChildren", "Notes"),
        ]);
        assert_eq!(leaves(&dutch), ["INBOX", "Sent", "Trash", "Notes"]);
        // Simplified Chinese, with the user's 工作 ("work"), Traditional Chinese's Tasks.
        let chinese = with(&[
            ("\\HasNoChildren", "&ZeVThg-"),
            ("\\HasNoChildren", "&gFR8+066-"),
            ("\\HasNoChildren", "&TvtSoQ-"),
            ("\\HasNoChildren", "&U9FO9nux-"),
            ("\\HasNoChildren", "&XeVPXA-"),
        ]);
        assert_eq!(leaves(&chinese), ["INBOX", "Sent", "Trash", "&XeVPXA-"]);
        // Two of a language's names are no language: nothing is left out.
        let few = with(&[
            ("\\HasNoChildren", "Calendar"),
            ("\\HasNoChildren", "Notes"),
            ("\\HasNoChildren", "Agenda"),
        ]);
        assert_eq!(
            leaves(&few),
            ["INBOX", "Sent", "Trash", "Calendar", "Notes", "Agenda"]
        );
        // A tie between other languages leaves nothing out; one with English is English.
        let tied = with(&[
            ("\\HasNoChildren", "Kalender"),
            ("\\HasNoChildren", "Kontakte"),
            ("\\HasNoChildren", "Notizen"),
            ("\\HasNoChildren", "Calendrier"),
            ("\\HasNoChildren", "T&AOI-ches"),
            ("\\HasNoChildren", "Bo&AO4-te d'envoi"),
        ]);
        assert_eq!(leaves(&tied).len(), 9);
        let tied_with_english = with(&[
            ("\\HasNoChildren", "Kalender"),
            ("\\HasNoChildren", "Kontakte"),
            ("\\HasNoChildren", "Notizen"),
            ("\\HasNoChildren", "Calendar"),
            ("\\HasNoChildren", "Tasks"),
            ("\\HasNoChildren", "Outbox"),
        ]);
        assert_eq!(
            leaves(&tied_with_english),
            ["INBOX", "Sent", "Trash", "Kalender", "Kontakte", "Notizen"]
        );
        // On any other IMAP server the same names are folders as any other.
        assert_eq!(exchange_listing(&english, false).len(), 13);
        assert_eq!(exchange_listing(&dutch, false).len(), 9);
    }

    #[test]
    fn a_server_seen_to_move_copies_is_remembered_over_a_new_index_format() {
        let saved = State {
            format: INDEX_FORMAT.wrapping_sub(1),
            one_folder: true,
            ..State::default()
        };
        assert!(State::taken_up(saved).one_folder);
        let old: State =
            serde_json::from_str(r#"{"folders":{},"seq":3,"log":[],"origins":{}}"#).unwrap();
        assert!(
            !old.one_folder,
            "indexes kept before it was known load as before"
        );
    }

    #[test]
    fn a_folder_where_nothing_moved_is_skipped_only_with_condstore() {
        let known = Indexed {
            uid_next: 50,
            exists: Some(20),
            mod_seq: Some(900),
            ..Default::default()
        };
        let now = Seen {
            next: 50,
            exists: 20,
            mod_seq: Some(900),
        };
        assert!(unchanged(&known, now));
        // A flag changed, a message came, one went.
        for moved in [
            Seen {
                mod_seq: Some(901),
                ..now
            },
            Seen { next: 51, ..now },
            Seen { exists: 19, ..now },
        ] {
            assert!(!unchanged(&known, moved), "{moved:?}");
        }
        // Without CONDSTORE (or before the first look with it) a flag change shows nowhere.
        let plain = Seen {
            mod_seq: None,
            ..now
        };
        let unknown = Indexed {
            mod_seq: None,
            ..known.clone()
        };
        assert!(!unchanged(&known, plain));
        assert!(!unchanged(&unknown, plain));
        assert!(!unchanged(&unknown, now));
    }

    #[test]
    fn a_folder_stands_only_as_indexed_with_every_attachment_looked_at() {
        let mut counted = entry("<a@x>", "t1", 1, true);
        counted.has_attachments = Some(false);
        counted.invite = Some(false);
        let known = Indexed {
            uid_validity: 7,
            uid_next: 50,
            exists: Some(1),
            mod_seq: Some(900),
            messages: BTreeMap::from([(49, counted.clone())]),
            keywords_read: true,
            ..Default::default()
        };
        let now = Seen {
            next: 50,
            exists: 1,
            mod_seq: Some(900),
        };
        assert!(stands(&known, 7, now));
        // Kept before keywords were read: looked at once, for them.
        let unread_keywords = Indexed {
            keywords_read: false,
            ..known.clone()
        };
        assert!(!stands(&unread_keywords, 7, now));
        // Numbered anew, never looked at, a message's files not looked at, or a change.
        assert!(!stands(&known, 8, now));
        let unlooked = Indexed {
            uid_next: 0,
            ..known.clone()
        };
        assert!(!stands(&unlooked, 7, now));
        let mut uncounted = known.clone();
        uncounted.messages.get_mut(&49).unwrap().has_attachments = None;
        assert!(!stands(&uncounted, 7, now));
        assert!(!stands(&known, 7, Seen { next: 51, ..now }));
    }

    #[test]
    fn every_folder_status_comes_in_one_list_status_where_the_server_has_it() {
        let (mut session, sent) = scripted(
            "* LIST () \"/\" INBOX\r\n* STATUS INBOX (MESSAGES 3 UIDNEXT 10 HIGHESTMODSEQ 5)\r\n\
             * LIST () \"/\" Work\r\n* STATUS Work (MESSAGES 1 UIDNEXT 4 HIGHESTMODSEQ 2)\r\n\
             * LIST (\\Noselect) \"/\" Old\r\na3 OK done\r\n",
        );
        let items = "(MESSAGES UIDNEXT HIGHESTMODSEQ)";
        let listed = list_statuses(&mut session, true, Some("INBOX"), items).unwrap();
        assert_eq!(
            sent_after_sign_in(&sent),
            "a3 LIST \"\" * RETURN (STATUS (MESSAGES UIDNEXT HIGHESTMODSEQ))"
        );
        // The selected folder goes on its own (STATUS is not for it); one with no STATUS too.
        assert_eq!(listed.len(), 1);
        let work = &listed["Work"];
        assert_eq!(
            (work.exists, work.uid_next, work.highest_mod_seq),
            (1, Some(4), Some(2))
        );

        // Without LIST-STATUS nothing is sent; a refusal is none, for the folder-by-folder way.
        let (mut session, sent) = scripted("");
        assert!(list_statuses(&mut session, false, None, items).is_none());
        assert_eq!(sent_after_sign_in(&sent), "");
        let (mut session, _) = scripted("a3 BAD unknown\r\n");
        assert!(list_statuses(&mut session, true, None, items).is_none());
    }

    #[test]
    fn the_count_says_when_messages_may_have_gone() {
        // 20, then 2 came: 22 means none went, 21 that one did.
        assert!(!may_have_gone(Some(20), 2, 22));
        assert!(may_have_gone(Some(20), 2, 21));
        assert!(may_have_gone(Some(20), 0, 19));
        // More than counted (one came after the count): nothing to look for.
        assert!(!may_have_gone(Some(20), 0, 21));
        // Not known (an index saved before counts were): look.
        assert!(may_have_gone(None, 0, 20));
        // No overflow at the top.
        assert!(may_have_gone(Some(u32::MAX), 1, u32::MAX));
    }

    #[test]
    fn newest_flags_are_swept_every_ten_minutes_with_condstore_only() {
        let now = 1_000_000;
        let known = |mod_seq, swept| Indexed {
            mod_seq,
            swept,
            ..Default::default()
        };
        assert!(sweep_due(&known(Some(9), None), now));
        assert!(!sweep_due(&known(Some(9), Some(now - 10)), now));
        assert!(sweep_due(
            &known(Some(9), Some(now - SWEEP_EVERY.as_secs())),
            now
        ));
        assert!(
            sweep_due(&known(Some(9), Some(now + 60)), now),
            "clock went back"
        );
        // Without CONDSTORE every look reads every flag.
        assert!(!sweep_due(&known(None, None), now));
    }

    #[test]
    fn a_first_page_waits_for_the_folders_shown_sent_and_drafts_only() {
        let f = |name: &str, role: Role| Folder {
            name: name.into(),
            role,
            shared: None,
        };
        let all = [
            f("INBOX", Role::Inbox),
            f("Sent", Role::Sent),
            f("Drafts", Role::Drafts),
            f("Archive", Role::Archive),
            f("Work", Role::Label),
            f("[Airmail]/Later", Role::Label),
        ];
        let names =
            |folders: Vec<Folder>| -> Vec<String> { folders.into_iter().map(|f| f.name).collect() };
        assert_eq!(
            names(first_folders(&all[..1], &all)),
            ["INBOX", "Sent", "Drafts"]
        );
        // A label shown: it, then Sent and Drafts.
        assert_eq!(
            names(first_folders(&all[4..5], &all)),
            ["Work", "Sent", "Drafts"]
        );
        // Sent shown: not twice.
        assert_eq!(names(first_folders(&all[1..2], &all)), ["Sent", "Drafts"]);
    }

    #[test]
    fn a_folder_is_due_a_look_after_slow_sync_or_never_looked_at() {
        let now = 1_800_000_000;
        assert!(looked_long_ago(None, now));
        assert!(!looked_long_ago(Some(now - 10), now));
        assert!(looked_long_ago(Some(now - SLOW_SYNC.as_secs()), now));
        // A clock set back since: looked at again rather than never.
        assert!(looked_long_ago(Some(now + 60), now));
    }

    #[test]
    fn a_look_for_changes_leaves_the_inbox_alone_while_idle_has_heard_nothing() {
        let look = |role, listening, quiet| Look {
            role,
            indexed: true,
            due: false,
            everything: false,
            open: false,
            listening,
            quiet,
        };
        // Without IDLE: the inbox, Sent and Drafts every time, the rest when due.
        assert!(look(Role::Inbox, false, false).wanted());
        assert!(look(Role::Sent, false, false).wanted());
        assert!(look(Role::Drafts, false, false).wanted());
        assert!(!look(Role::Archive, false, false).wanted());
        // Listening, nothing heard: none of them.
        assert!(!look(Role::Inbox, true, true).wanted());
        assert!(!look(Role::Sent, true, true).wanted());
        assert!(!look(Role::Drafts, true, true).wanted());
        // Listening, a change heard: the inbox.
        assert!(look(Role::Inbox, true, false).wanted());
        assert!(!look(Role::Sent, true, false).wanted());
        // Due, or a reload: all, listening or not.
        for role in [Role::Inbox, Role::Sent, Role::Archive] {
            assert!(
                Look {
                    due: true,
                    ..look(role, true, true)
                }
                .wanted()
            );
            assert!(
                Look {
                    everything: true,
                    ..look(role, true, true)
                }
                .wanted()
            );
        }
        // Open: each time, not only when due.
        for role in [Role::Archive, Role::Sent] {
            assert!(
                Look {
                    open: true,
                    ..look(role, true, true)
                }
                .wanted()
            );
        }
        // Never indexed: the inbox, Sent and Drafts at once, the rest by the fill.
        for role in [Role::Inbox, Role::Sent, Role::Drafts] {
            assert!(
                Look {
                    indexed: false,
                    ..look(role, true, true)
                }
                .wanted()
            );
        }
        assert!(
            !Look {
                indexed: false,
                ..look(Role::Archive, true, true)
            }
            .wanted()
        );
    }

    #[test]
    fn idle_tells_what_it_heard_only_while_it_listens() {
        let watch = Watch::default();
        assert_eq!(watch.heard(), None);
        watch.listening(true);
        assert_eq!(watch.heard(), Some(0));
        watch.announce();
        assert_eq!(watch.heard(), Some(1));
        watch.listening(false);
        assert_eq!(watch.heard(), None, "a lost connection hears nothing");
        watch.listening(true);
        watch.give_up();
        assert_eq!(watch.heard(), None);
    }

    #[test]
    fn a_folders_last_look_is_kept_across_launches() {
        let known = Indexed {
            synced: Some(1_800_000_000),
            ..Default::default()
        };
        let kept: Indexed = serde_json::from_str(&serde_json::to_string(&known).unwrap()).unwrap();
        assert_eq!(kept.synced, Some(1_800_000_000));
    }

    #[test]
    fn an_index_saved_before_condstore_still_loads() {
        let old = r#"{"uid_validity":7,"uid_next":12,"oldest":1,"complete":true,"messages":{}}"#;
        let known: Indexed = serde_json::from_str(old).unwrap();
        assert_eq!((known.uid_validity, known.uid_next), (7, 12));
        assert_eq!((known.mod_seq, known.exists), (None, None));
        assert_eq!(known.synced, None);
    }

    #[test]
    fn idle_wakes_for_changes_to_the_mailbox_only() {
        use ::imap::types::UnsolicitedResponse as U;
        assert!(announces_change(&U::Exists(3)));
        assert!(announces_change(&U::Expunge(2)));
        assert!(announces_change(&U::Vanished {
            earlier: false,
            uids: vec![4..=6, 9..=9],
        }));
        assert!(!announces_change(&U::Recent(1)));
        // Dovecot's "* OK Still here" while idling.
        assert!(!announces_change(&U::Ok {
            code: None,
            information: Some("Still here".into()),
        }));
    }

    #[test]
    fn retries_wait_longer_each_time_up_to_a_limit() {
        let mut wait = RETRY_FIRST;
        let mut waits = Vec::new();
        for _ in 0..10 {
            waits.push(wait.as_secs());
            wait = next_retry(wait);
        }
        assert_eq!(waits, [5, 10, 20, 40, 80, 160, 300, 300, 300, 300]);
        assert!(IDLE_RENEW < Duration::from_secs(25 * 60));
    }

    #[test]
    fn a_change_wakes_a_wait_once_and_a_stop_ends_it() {
        let client = offline_client();
        let watch = client.watch.clone();
        // Not signed in yet, or no IDLE: returns at once.
        assert!(!client.wait_for_change(Duration::from_secs(5)));
        {
            let mut state = watch.state.lock().unwrap();
            state.can_idle = Some(true);
            // As if the thread were running (none is started in a unit test).
            state.started = true;
        }
        let announcer = watch.clone();
        let thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            announcer.announce();
        });
        let began = Instant::now();
        assert!(client.wait_for_change(Duration::from_secs(10)));
        assert!(began.elapsed() < Duration::from_secs(5));
        thread.join().unwrap();
        // Seen: the next wait times out.
        assert!(!client.wait_for_change(Duration::from_millis(50)));
        // Gone: the wait (and the thread's pauses) end.
        drop(client);
        assert!(watch.stopped());
        assert!(!watch.pause(Duration::from_secs(10)));
    }

    #[test]
    fn reset_watch_wakes_wait_clears_listening_and_ends_backoff() {
        let client = offline_client();
        let watch = client.watch.clone();
        {
            let mut state = watch.state.lock().unwrap();
            state.can_idle = Some(true);
            state.started = true;
            state.listening = true;
        }
        *client.inbox_heard.lock().unwrap() = Some(3);
        let resetter = watch.clone();
        let thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            resetter.reset();
        });
        let began = Instant::now();
        assert!(client.wait_for_change(Duration::from_secs(10)));
        assert!(began.elapsed() < Duration::from_secs(5));
        thread.join().unwrap();
        assert_eq!(watch.heard(), None);

        // A backoff pause also ends early on reset, without stopping the thread.
        let resetter = watch.clone();
        let thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            resetter.reset();
        });
        let began = Instant::now();
        assert_eq!(
            watch.pause_until_reset(Duration::from_secs(10)),
            (true, true)
        );
        assert!(began.elapsed() < Duration::from_secs(5));
        thread.join().unwrap();

        // Provider::reset_watch also clears inbox_heard so the next history checks INBOX.
        *client.inbox_heard.lock().unwrap() = Some(7);
        *client.inbox_retry.lock().unwrap() = true;
        client.reset_watch();
        assert_eq!(*client.inbox_heard.lock().unwrap(), None);
        assert!(!*client.inbox_retry.lock().unwrap());
    }

    #[test]
    fn inbox_heard_allows_one_retry_after_idle_sees_unchanged() {
        // First look after IDLE starts: settles without retrying.
        assert_eq!(after_inbox_look(None, Some(0), false), (Some(0), false));
        // IDLE announced 1 and the folder changed: settles immediately.
        assert_eq!(after_inbox_look(Some(0), Some(1), true), (Some(1), false));
        // IDLE announced 1, but this connection saw no change yet (replica lag): retry once.
        assert_eq!(after_inbox_look(Some(0), Some(1), false), (Some(1), true));
        // Follow-up look still saw no change (e.g. our own write): settle quiet.
        assert_eq!(after_inbox_look(Some(1), Some(1), false), (Some(1), false));
        // Follow-up look caught the lagging arrival: settle quiet.
        assert_eq!(after_inbox_look(Some(1), Some(1), true), (Some(1), false));
    }

    #[test]
    fn uid_next_handles_lagging_search_and_missing_uidnext() {
        // SELECT saw higher UIDNEXT and more messages, but SEARCH lagged and returned none:
        // keep the old cursor so the next look searches the same UID range again.
        assert_eq!(
            next_uid_cursor(500, Some(10), 501, 11, None),
            (500, Some(10))
        );
        // Message was expunged before SEARCH (exists did not grow): safe to advance.
        assert_eq!(
            next_uid_cursor(500, Some(10), 501, 10, None),
            (501, Some(10))
        );
        // Normal arrival found: advance to max(now_next, max_found + 1).
        assert_eq!(
            next_uid_cursor(500, Some(10), 501, 11, Some(500)),
            (501, Some(11))
        );
        // Server omitted UIDNEXT (0): advance from the highest UID found.
        assert_eq!(
            next_uid_cursor(500, Some(10), 0, 11, Some(502)),
            (503, Some(11))
        );
    }

    /// Previews are made with the change feed, which a check waits for: never waiting for
    /// the background connection (the fill holds it a minute at a time on a slow server),
    /// nor once the check was given up; what is not made stays due.
    #[test]
    fn previews_never_wait_for_a_busy_connection_or_a_check_given_up() {
        let client = Arc::new(offline_client());
        let mut due = entry("<a@x>", "t", 1, true);
        due.preview_due = Some(PreviewDue {
            alternative: false,
            html: None,
        });
        client.state.lock().unwrap().folders.insert(
            "INBOX".into(),
            Indexed {
                uid_validity: 9,
                messages: BTreeMap::from([(5, due)]),
                ..Indexed::default()
            },
        );
        let still_due = || {
            client.state.lock().unwrap().folders["INBOX"].messages[&5]
                .preview_due
                .is_some()
        };
        // The fill has the background connection.
        let held = client.background.lock().unwrap();
        let (done, finished) = std::sync::mpsc::channel();
        let filling = client.clone();
        std::thread::spawn(move || {
            filling.fill_previews();
            done.send(()).ok();
        });
        let waited = finished.recv_timeout(Duration::from_secs(5)).is_err();
        drop(held);
        assert!(!waited, "waited for the background connection");
        assert!(still_due());
        // The check given up: not even tried.
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(true));
        crate::quota::unless(&stop, || client.fill_previews());
        assert!(still_due());
    }

    fn offline_client() -> Client {
        let servers = Servers {
            username: "me".into(),
            imap: crate::servers::Server::new("localhost", 1, Security::Tls),
            smtp: crate::servers::Server::new("localhost", 1, Security::Tls),
        };
        Client::new(
            String::new(),
            String::new(),
            servers,
            Credential::Password(String::new()),
        )
    }

    #[test]
    fn a_check_that_changed_nothing_leaves_the_saved_index_alone() {
        let c = offline_client();
        let store = Arc::new(Store::temp());
        *c.store.lock().unwrap() = Some(store.clone());
        let saved = || store.load::<State>(INDEX).is_some();

        c.save_due();
        assert!(saved(), "never saved yet");
        store.remove(INDEX);
        c.save_due();
        assert!(!saved(), "nothing changed: not written again");

        c.state.lock().unwrap().note("t1", Arrival::No);
        c.save_due();
        let kept = store.load::<State>(INDEX).expect("the index moved: saved");
        assert_eq!(kept.seq, 1);

        // A folder looked at for the first time notes nothing in the feed, but is kept.
        store.remove(INDEX);
        let folder = Folder::own("Receipts", Role::Label);
        assert!(
            c.state
                .lock()
                .unwrap()
                .keep_folder(&folder, Indexed::default(), false, 0, &[])
        );
        c.save_due();
        let kept = store
            .load::<State>(INDEX)
            .expect("a folder was indexed: saved");
        assert!(kept.folders.contains_key("Receipts"));
        // Looked at again, the same: not saved again.
        store.remove(INDEX);
        assert!(
            c.state
                .lock()
                .unwrap()
                .keep_folder(&folder, Indexed::default(), false, 0, &[])
        );
        c.save_due();
        assert!(!saved());

        store.remove(INDEX);
        if let Some((_, at)) = c.saved.lock().unwrap().as_mut() {
            *at = Instant::now() - SAVE_EVERY - Duration::from_secs(1);
        }
        c.save_due();
        assert!(saved(), "a while since the last save: saved again");
    }

    /// A save of the index from before it was forgotten or taken up again, done after,
    /// notes a place the new index never has: the new one is saved at the next check.
    #[test]
    fn an_index_forgotten_or_taken_up_is_saved_at_the_next_check() {
        let c = offline_client();
        let store = Arc::new(Store::temp());
        *c.store.lock().unwrap() = Some(store.clone());
        let look = |name: &str| {
            let folder = Folder::own(name, Role::Label);
            let mut state = c.state.lock().unwrap();
            assert!(state.keep_folder(&folder, Indexed::default(), false, 0, &[]));
        };
        look("Receipts");
        c.save_due();
        let before = c.saved.lock().unwrap().expect("saved").0;

        // Forgotten, and the old index's save finishing late; the new index gets as far as
        // the old one was (one folder, nothing in the feed).
        c.forget_rows();
        *c.saved.lock().unwrap() = Some((before, Instant::now()));
        look("Travel");
        store.remove(INDEX);
        c.save_due();
        let kept = store.load::<State>(INDEX).expect("the new index: saved");
        assert!(kept.folders.contains_key("Travel"));
        assert!(!kept.folders.contains_key("Receipts"));
        let renewed = c.saved.lock().unwrap().expect("saved").0;

        // Taken up from another store: written to it at the next check, though a save to
        // the store before noted the place the index was at.
        let other = Arc::new(Store::temp());
        c.keep_rows_in(&other);
        *c.saved.lock().unwrap() = Some((renewed, Instant::now()));
        c.save_due();
        assert!(
            other.load::<State>(INDEX).is_some(),
            "saved to the new store"
        );
    }

    pub(super) fn entry(id: &str, thread: &str, at: i64, seen: bool) -> Entry {
        Entry {
            message_id: id.into(),
            thread: thread.into(),
            from: Person {
                name: "Ana".into(),
                address: "ana@example.com".into(),
            },
            to: vec![],
            cc: vec![],
            subject: "Trip".into(),
            timestamp_ms: at,
            snippet: format!("snippet {id}"),
            seen,
            flagged: false,
            dmarc_domain: None,
            authenticity: Default::default(),
            has_attachments: Some(false),
            invite: Some(false),
            labels: None,
            preview_due: None,
            keywords: Vec::new(),
        }
    }

    /// A thread of two messages: `<a@x>` unread in the inbox, `<b@x>` read in the inbox
    /// with the account's copy of it in Sent too. The folders, and the thread's id.
    fn two_messages(client: &Client) -> (Vec<Folder>, String) {
        let thread = thread_id("<a@x>");
        let folders = vec![
            Folder {
                name: "INBOX".into(),
                role: Role::Inbox,
                shared: None,
            },
            Folder {
                name: "Sent".into(),
                role: Role::Sent,
                shared: None,
            },
        ];
        let indexed = |messages: Vec<(u32, Entry)>| Indexed {
            uid_validity: 7,
            uid_next: 10,
            oldest: 1,
            complete: true,
            messages: messages.into_iter().collect(),
            ..Default::default()
        };
        let mut state = client.state.lock().unwrap();
        state.folders.insert(
            "INBOX".into(),
            indexed(vec![
                (1, entry("<a@x>", &thread, 1_000, false)),
                (2, entry("<b@x>", &thread, 2_000, true)),
            ]),
        );
        state.folders.insert(
            "Sent".into(),
            indexed(vec![(3, entry("<b@x>", &thread, 2_000, true))]),
        );
        drop(state);
        *client.folders.lock().unwrap() = Some(folders.clone());
        (folders, thread)
    }

    /// Every row of these folders' index (All Mail's).
    fn every_row(client: &Client, folders: &[Folder], messages: bool) -> Vec<Summary> {
        let every = Shown::new(View::AllMail, None, &[]);
        client
            .rows(folders, false, messages, &every, None, usize::MAX)
            .unwrap()
    }

    #[test]
    fn messages_are_listed_one_row_each_however_many_folders_hold_them() {
        let client = offline_client();
        let (folders, thread) = two_messages(&client);
        let (a, b) = (message_hash("<a@x>"), message_hash("<b@x>"));
        let rows = every_row(&client, &folders, true);
        let ids: Vec<&str> = rows.iter().map(|r| r.id.as_str()).collect();
        let (row_a, row_b) = (
            crate::mail::message_row_id(&thread, &a),
            crate::mail::message_row_id(&thread, &b),
        );
        // Newest first; the copy in Sent is the same message, not a row of its own.
        assert_eq!(ids, [row_b.as_str(), row_a.as_str()]);
        assert!(rows.iter().all(|r| r.message_count == 1));
        assert!(rows[1].unread && !rows[0].unread);
        assert!(rows[0].labels.contains(&"SENT".to_string()));
        assert!(!rows[1].labels.contains(&"SENT".to_string()));
        assert_eq!(rows[0].snippet, "snippet <b@x>");
        // Threads, as before.
        let threads = every_row(&client, &folders, false);
        assert_eq!(threads.len(), 1);
        assert_eq!(threads[0].id, thread);
        // The feed's threads, as message rows.
        let found = client
            .message_rows(&[thread.clone(), thread_id("<gone@x>")], false)
            .unwrap();
        let ids: Vec<&str> = found[0].iter().flatten().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, [row_a.as_str(), row_b.as_str()]);
        assert!(found[1].is_none());
        // A page token after a message row reads back.
        let token = PageFrom::after(&rows[0]);
        assert_eq!(
            PageFrom::parse(&token).unwrap(),
            PageFrom::After((2_000, row_b.clone()))
        );
        assert!(PageFrom::parse("a1:m:x:y").is_err());
    }

    /// The rows of a mailbox as `listed` made them before it made only what a page shows:
    /// every thread of every folder summarized, sorted, then told apart one by one. What
    /// `Client::rows` must give the start of.
    fn rows_before(
        client: &Client,
        all: &[Folder],
        recipient: bool,
        messages: bool,
        takes: impl Fn(&Summary) -> bool,
        after: Option<(i64, &str)>,
    ) -> Vec<Summary> {
        let state = client.state.lock().unwrap();
        let mut threads: HashMap<&str, Vec<(&Folder, &Entry)>> = HashMap::new();
        for folder in all {
            if let Some(known) = state.folders.get(&folder.name) {
                for entry in known.messages.values() {
                    threads
                        .entry(&entry.thread)
                        .or_default()
                        .push((folder, entry));
                }
            }
        }
        let mut rows: Vec<Summary> = if messages {
            threads
                .into_iter()
                .flat_map(|(id, copies)| message_summaries(id, &copies, recipient))
                .collect()
        } else {
            threads
                .into_iter()
                .map(|(id, copies)| summary(id, &copies, recipient))
                .collect()
        };
        rows.sort_by(|a, b| row_key(b).cmp(&row_key(a)));
        rows.into_iter()
            .filter(|row| takes(row))
            .filter(|row| after.is_none_or(|after| row_key(row) < after))
            .collect()
    }

    /// A mailbox's rows as they were told apart before `Shown`.
    fn in_view_before(row: &Summary, view: View, label_id: Option<&str>, shown: &[Folder]) -> bool {
        let labels: Vec<String> = shown.iter().map(Folder::label).collect();
        let in_shown = row.labels.iter().any(|l| labels.contains(l));
        let all_mail = shown.iter().any(|f| f.role == Role::All);
        match view.base() {
            View::Starred => row.starred,
            View::AllMail => true,
            View::Done if all_mail => gmail_done(row),
            View::Done => in_shown,
            view => in_shown && view.holds(&row.labels, label_id) != Some(false),
        }
    }

    /// An account's index of `threads` threads of up to four messages each, spread over
    /// these folders as a real one is: a thread's messages in the inbox, an archive or a
    /// label, its replies in Sent, some in Trash or Junk, Gmail's All Mail holding them all
    /// again with their labels (some only there). Flags, labels and times come from a fixed seed, with many
    /// rows of the same time, and a message's copies not always of the same time (a date
    /// read from where each was filed).
    fn mixed_index(client: &Client, folders: &[Folder], threads: usize) {
        let mut seed: u64 = 7;
        let mut next = |below: u64| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) % below
        };
        let mut messages: HashMap<String, Vec<(u32, Entry)>> = HashMap::new();
        let mut uid = 0;
        let mut put = |folder: &str, entry: Entry| {
            uid += 1;
            messages
                .entry(folder.to_string())
                .or_default()
                .push((uid, entry));
        };
        let named = |role: Role| folders.iter().find(|f| f.role == role);
        for t in 0..threads {
            let root = format!("<t{t}@x>");
            let thread = thread_id(&root);
            for m in 0..=next(4) {
                let id = if m == 0 {
                    root.clone()
                } else {
                    format!("<t{t}m{m}@x>")
                };
                // Few distinct times, so many rows share one.
                let at = 1_000 * (next(40) as i64 + 1);
                let mut entry = entry(&id, &thread, at, next(3) > 0);
                entry.flagged = next(6) == 0;
                let home = match next(10) {
                    0..=3 => Role::Inbox,
                    4 => Role::Archive,
                    5 => Role::Label,
                    6 => Role::Trash,
                    7 => Role::Junk,
                    _ => Role::Sent,
                };
                let mut labels = Vec::new();
                if let Some(home) = named(home) {
                    // On Gmail's servers a third only in All Mail, by their labels (a
                    // folder not indexed that far).
                    if named(Role::All).is_none() || next(3) > 0 {
                        put(&home.name, entry.clone());
                    }
                    labels.push(home.label());
                }
                // A reply also kept in Sent, or a draft.
                if home != Role::Sent
                    && next(5) == 0
                    && let Some(sent) = named(Role::Sent)
                {
                    put(&sent.name, entry.clone());
                    labels.push("SENT".into());
                }
                if home == Role::Inbox
                    && next(8) == 0
                    && let Some(drafts) = named(Role::Drafts)
                {
                    put(&drafts.name, entry.clone());
                    labels.push("DRAFT".into());
                }
                // Gmail's All Mail: every message but Trash's and Junk's, with its labels,
                // its date sometimes not the one its other copies have.
                if !matches!(home, Role::Trash | Role::Junk)
                    && let Some(all) = named(Role::All)
                {
                    let mut copy = entry.clone();
                    if next(4) == 0 {
                        copy.timestamp_ms += 500;
                    }
                    copy.labels = Some(labels);
                    put(&all.name, copy);
                }
            }
        }
        let mut state = client.state.lock().unwrap();
        for (name, messages) in messages {
            let known = Indexed {
                uid_validity: 7,
                uid_next: uid + 1,
                oldest: 1,
                complete: true,
                messages: messages.into_iter().collect(),
                ..Default::default()
            };
            state.folders.insert(name, known);
        }
    }

    /// The folders of an account with its own servers, and of one on Gmail's.
    fn account_folders(gmail: bool) -> Vec<Folder> {
        let mut folders = vec![
            folder("INBOX", Role::Inbox),
            folder("Sent", Role::Sent),
            folder("Drafts", Role::Drafts),
            folder("Archive", Role::Archive),
            folder("Work", Role::Label),
            folder("Trash", Role::Trash),
            folder("Junk", Role::Junk),
        ];
        if gmail {
            folders.retain(|f| f.role != Role::Archive);
            folders.push(folder("[Gmail]/All Mail", Role::All));
        }
        folders
    }

    /// Each mailbox as `view_folders` gives its folders: the view, its label and the
    /// folders shown.
    fn mailboxes(folders: &[Folder], gmail: bool) -> Vec<(View, Option<String>, Vec<Folder>)> {
        let of = |roles: &[Role]| -> Vec<Folder> {
            folders
                .iter()
                .filter(|f| roles.contains(&f.role))
                .cloned()
                .collect()
        };
        let work = label_id("Work");
        let kept = of(&[
            Role::Inbox,
            Role::Sent,
            Role::Archive,
            Role::Label,
            Role::All,
        ]);
        let mut mailboxes = vec![
            (View::Inbox, None, of(&[Role::Inbox])),
            (View::every(View::Inbox), None, of(&[Role::Inbox])),
            (View::Sent, None, of(&[Role::Sent])),
            (View::Drafts, None, of(&[Role::Drafts])),
            (View::Trash, None, of(&[Role::Trash])),
            (View::Spam, None, of(&[Role::Junk])),
            (View::Label(0), Some(work), of(&[Role::Label])),
        ];
        if gmail {
            for view in [View::Done, View::Starred, View::AllMail] {
                mailboxes.push((view, None, of(&[Role::All])));
            }
        } else {
            mailboxes.push((View::Done, None, of(&[Role::Archive])));
            mailboxes.push((View::Starred, None, capped(&kept)));
            mailboxes.push((View::AllMail, None, kept));
        }
        mailboxes
    }

    /// Every folder a mailbox's rows are made from, as `the_folders_for` gives them: those
    /// shown, and those whose labels show on rows (`label_folders`).
    fn read_for(shown: &[Folder], folders: &[Folder], gmail: bool) -> Vec<Folder> {
        let labelled = if gmail {
            folders
                .iter()
                .filter(|f| matches!(f.role, Role::Inbox | Role::Sent | Role::Drafts | Role::All))
                .cloned()
                .collect()
        } else {
            capped(folders)
        };
        let mut all = shown.to_vec();
        for folder in labelled {
            if !all.iter().any(|f| f.name == folder.name) {
                all.push(folder);
            }
        }
        all
    }

    fn json(rows: &[Summary]) -> serde_json::Value {
        serde_json::to_value(rows).unwrap()
    }

    #[test]
    fn a_page_lists_what_summarizing_every_thread_listed() {
        for gmail in [false, true] {
            let client = offline_client();
            let folders = account_folders(gmail);
            mixed_index(&client, &folders, 150);
            for (view, label, shown) in mailboxes(&folders, gmail) {
                let all = read_for(&shown, &folders, gmail);
                let label_id = label.as_deref();
                let recipient = matches!(view, View::Sent | View::Drafts);
                let takes = Shown::new(view, label_id, &shown);
                for messages in [false, true] {
                    let before = |after| {
                        let in_view = |row: &Summary| in_view_before(row, view, label_id, &shown);
                        rows_before(&client, &all, recipient, messages, in_view, after)
                    };
                    let every = before(None);
                    assert!(every.len() > 3, "{view:?} lists too little to tell");
                    // From the top, and after a row of a time others share, and after one
                    // further down.
                    let middle = every.len() / 2;
                    let mut cursors = vec![
                        None,
                        Some(row_key(&every[2])),
                        Some(row_key(&every[middle])),
                    ];
                    cursors.push(Some((every[3].timestamp_ms, "")));
                    for after in cursors {
                        let wanted = before(after);
                        for needed in [1, 3, 11, usize::MAX] {
                            let rows = client
                                .rows(&all, recipient, messages, &takes, after, needed)
                                .unwrap();
                            let case = format!(
                                "{view:?} gmail {gmail} messages {messages} after {after:?} needed {needed}"
                            );
                            assert!(rows.len() >= needed.min(wanted.len()), "{case}");
                            assert_eq!(json(&rows), json(&wanted[..rows.len()]), "{case}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_search_lists_what_summarizing_every_thread_listed() {
        let client = offline_client();
        let folders = account_folders(true);
        mixed_index(&client, &folders, 150);
        let all: Vec<Folder> = folders.clone();
        // Every third message found.
        let found: HashSet<(String, String)> = {
            let state = client.state.lock().unwrap();
            state
                .folders
                .values()
                .flat_map(|known| known.messages.values())
                .filter(|entry| entry.message_id.len() % 3 == 0)
                .map(|entry| (entry.thread.clone(), message_hash(&entry.message_id)))
                .collect()
        };
        let takes = Found {
            messages: &found,
            threads: found.iter().map(|(thread, _)| thread.as_str()).collect(),
        };
        for messages in [false, true] {
            let wanted = rows_before(&client, &all, false, messages, |row| takes.takes(row), None);
            assert!(!wanted.is_empty());
            let rows = client
                .rows(&all, false, messages, &takes, None, usize::MAX)
                .unwrap();
            assert_eq!(json(&rows), json(&wanted));
        }
    }

    #[test]
    fn a_listing_given_up_on_stops() {
        let client = offline_client();
        let folders = account_folders(false);
        mixed_index(&client, &folders, 20);
        let takes = Shown::new(View::Inbox, None, &folders[..1]);
        let list = || client.rows(&folders, false, true, &takes, None, 50);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        assert!(!crate::quota::unless(&stop, list).unwrap().is_empty());
        stop.store(true, Ordering::SeqCst);
        let Err(given_up) = crate::quota::unless(&stop, list) else {
            panic!("a listing given up on went on");
        };
        assert!(given_up.is::<crate::quota::Held>());
        // Only what was given up on stops.
        assert!(list().is_ok());
    }

    /// How long a large account's inbox of ten messages takes to list, before and now.
    /// `cargo test -p nimbra-core --release -- --ignored a_large_account_lists_its_inbox_quickly --nocapture`
    #[test]
    #[ignore]
    fn a_large_account_lists_its_inbox_quickly() {
        let client = offline_client();
        let mut folders = vec![folder("INBOX", Role::Inbox), folder("Sent", Role::Sent)];
        folders.extend((0..18).map(|n| folder(&format!("Folder {n}"), Role::Label)));
        let mut index: HashMap<String, Vec<(u32, Entry)>> = HashMap::new();
        for n in 0..200_000u32 {
            let thread = thread_id(&format!("<t{}@x>", n / 4));
            let mut entry = entry(
                &format!("<m{n}@x>"),
                &thread,
                i64::from(n) * 1_000,
                n % 2 == 0,
            );
            entry.to = vec![Person {
                name: "Me".into(),
                address: "me@example.com".into(),
            }];
            let home = if n % 20_000 == 0 {
                0
            } else {
                1 + n as usize % 19
            };
            index
                .entry(folders[home].name.clone())
                .or_default()
                .push((n + 1, entry));
        }
        {
            let mut state = client.state.lock().unwrap();
            for (name, messages) in index {
                let known = Indexed {
                    uid_validity: 7,
                    uid_next: 200_001,
                    oldest: 1,
                    complete: true,
                    messages: messages.into_iter().collect(),
                    ..Default::default()
                };
                state.folders.insert(name, known);
            }
        }
        let shown = &folders[..1];
        let takes = Shown::new(View::Inbox, None, shown);
        for messages in [false, true] {
            let started = Instant::now();
            let in_view = |row: &Summary| in_view_before(row, View::Inbox, None, shown);
            let before = rows_before(&client, &folders, false, messages, in_view, None);
            let took_before = started.elapsed();
            let started = Instant::now();
            let now = client
                .rows(&folders, false, messages, &takes, None, 51)
                .unwrap();
            let took_now = started.elapsed();
            assert_eq!(json(&now), json(&before));
            println!(
                "inbox of {} rows, messages {messages}: before {took_before:?}, now {took_now:?}",
                now.len()
            );
        }
    }

    #[test]
    fn a_message_row_opens_its_one_message() {
        let client = offline_client();
        let (_, thread) = two_messages(&client);
        let raw = b"Message-ID: <b@x>\r\nFrom: Ben <ben@example.com>\r\nSubject: Trip\r\n\
                    Date: Tue, 1 Dec 2026 10:00:00 +0000\r\n\r\nSee you there.\r\n";
        client
            .raw
            .lock()
            .unwrap()
            .push_back((message_key("INBOX", 7, 2), Arc::new(raw.to_vec())));
        let id = crate::mail::message_row_id(&thread, &message_hash("<b@x>"));
        let message = client.message(&id).unwrap();
        assert_eq!(message.key, message_key("INBOX", 7, 2));
        assert_eq!(message.address, "ben@example.com");
        // Its copy in Sent makes it the account's own, as in its thread.
        assert!(message.own_copy);
        // A message not in the thread is gone; a thread's id is no message's.
        let other = crate::mail::message_row_id(&thread, &message_hash("<c@x>"));
        assert!(
            client
                .message(&other)
                .is_err_and(|e| crate::mail::is_gone(&e))
        );
        assert!(client.message(&thread).is_err());
    }

    #[test]
    fn a_change_to_a_message_row_takes_only_its_copies_and_its_way_back() {
        let client = offline_client();
        let (folders, thread) = two_messages(&client);
        let copies = client.copies_in(&folders, &thread);
        let b = message_hash("<b@x>");
        let mine = of_message(&copies, Some(&b));
        assert_eq!(mine.len(), 2);
        assert!(mine.iter().all(|(_, _, e)| e.message_id == "<b@x>"));
        assert_eq!(of_message(&copies, None).len(), 3);
        // The thread's way back from before, for `<a@x>`, stays when `<b@x>` comes back.
        client.state.lock().unwrap().kept_from.insert(
            thread.clone(),
            BTreeMap::from([("<a@x>".to_string(), vec!["INBOX".to_string()])]),
        );
        let trash = client.relabel_for(&thread, Some(&b), Change::Trash, &mine);
        assert_eq!(trash.message.as_deref(), Some(b.as_str()));
        assert_eq!(trash.thread, thread);
        assert_eq!(trash.remove, ["INBOX", "SENT"]);
        let back = client.relabel_for(&thread, Some(&b), Change::Untrash, &[]);
        let back = back.back.expect("a way back");
        assert_eq!(back.keys().collect::<Vec<_>>(), ["<b@x>"]);
        let kept = client.state.lock().unwrap().kept_from.get(&thread).cloned();
        assert_eq!(
            kept.unwrap().keys().collect::<Vec<_>>(),
            ["<a@x>"],
            "the rest of the thread keeps its way back"
        );
        // Ids handed back are checked.
        let row = crate::mail::message_row_id(&thread, &b);
        assert_eq!(
            row_parts(&row).unwrap(),
            (thread.as_str(), Some(b.as_str()))
        );
        assert_eq!(row_parts(&thread).unwrap(), (thread.as_str(), None));
        assert!(row_parts("m:t:b").is_err() && row_parts("x").is_err());
    }

    #[test]
    fn the_horizon_is_the_newest_edge_of_the_folders_not_indexed_whole() {
        assert_eq!(horizon(&[]), None);
        assert_eq!(horizon(&[(true, Some(5)), (true, None)]), None);
        // An archive indexed back to 2022 waits for Sent, indexed back to last month.
        assert_eq!(
            horizon(&[(false, Some(2022)), (false, Some(2026))]),
            Some(2026)
        );
        // A whole folder holds nothing back, however recent its oldest message.
        assert_eq!(
            horizon(&[(false, Some(2022)), (true, Some(2026))]),
            Some(2022)
        );
        // One with nothing indexed yet holds every row back.
        assert_eq!(
            horizon(&[(false, Some(2022)), (false, None)]),
            Some(i64::MAX)
        );
    }

    #[test]
    fn a_list_never_goes_past_a_folder_not_indexed_that_far() {
        let folder = Folder {
            name: "Old".into(),
            role: Role::Label,
            shared: None,
        };
        let rows = || -> Vec<Summary> {
            (1..=10)
                .map(|at| {
                    let e = entry(&format!("<m{at}@x>"), &format!("t{at:02}"), at * 100, true);
                    summary(&e.thread, &[(&folder, &e)], false)
                })
                .collect()
        };
        let cases: [&[(bool, Option<i64>)]; 5] = [
            &[(false, Some(450)), (false, Some(100))],
            &[(false, Some(100)), (false, Some(450))],
            &[(true, Some(900)), (false, Some(300))],
            &[(false, None), (false, Some(100))],
            &[(true, Some(900)), (true, Some(1000))],
        ];
        for edges in cases {
            let kept = settled(rows(), edges);
            for (whole, edge) in edges.iter() {
                if !whole {
                    let edge = edge.unwrap_or(i64::MAX);
                    assert!(kept.iter().all(|r| r.timestamp_ms >= edge), "{edges:?}");
                }
            }
            // Only those: every row at or after the horizon stays.
            let expected = rows()
                .iter()
                .filter(|r| horizon(edges).is_none_or(|h| r.timestamp_ms >= h))
                .count();
            assert_eq!(kept.len(), expected, "{edges:?}");
        }
        assert_eq!(settled(rows(), &[(false, Some(450))]).len(), 6);
        assert_eq!(settled(rows(), &[(true, Some(450))]).len(), 10);
    }

    #[test]
    fn a_row_at_the_horizons_time_stays_and_the_folders_behind_the_page_extend() {
        let folder = Folder {
            name: "Old".into(),
            role: Role::Label,
            shared: None,
        };
        let row = |at: i64, thread: &str| {
            let e = entry(&format!("<{thread}@x>"), thread, at, true);
            summary(&e.thread, &[(&folder, &e)], false)
        };
        // Same time, either thread id: kept (one found later at that time is fed).
        let kept = settled(
            vec![row(500, "ffff"), row(500, "0000")],
            &[(false, Some(500))],
        );
        assert_eq!(kept.len(), 2);
        // Every folder not back to the page's last row extends in the same pass.
        let edges = [
            (false, Some(900)),
            (true, Some(950)),
            (false, Some(400)),
            (false, None),
            (false, Some(700)),
        ];
        assert_eq!(to_extend(&edges, Some(600)), [0, 3, 4]);
        assert_eq!(to_extend(&edges, Some(700)), [0, 3]);
        // Fewer rows than the page needs: every folder not whole.
        assert_eq!(to_extend(&edges, None), [0, 2, 3, 4]);
        assert!(to_extend(&[(true, Some(1)), (true, None)], None).is_empty());
    }

    #[test]
    fn a_found_copy_of_a_message_indexed_is_no_new_message_of_its_thread() {
        let indexed = [entry("<a@x>", "t1", 1, true), entry("<b@x>", "t2", 2, true)];
        let found = vec![
            // Another copy of a message indexed (All Mail beside the inbox).
            (10, entry("<a@x>", "t1", 1, true)),
            // A reply to a thread indexed.
            (11, entry("<c@x>", "t2", 3, true)),
            // A thread not indexed at all.
            (12, entry("<d@x>", "t3", 4, true)),
        ];
        let joined = joined(&found, indexed.iter());
        assert_eq!(joined, HashSet::from(["t2".to_string()]));
    }

    #[test]
    fn an_old_threads_replies_are_searched_once_while_the_index_stays() {
        use crate::quota::Priority;
        assert!(searches_replies(false, Priority::Foreground));
        assert!(searches_replies(false, Priority::Interactive));
        // Gmail's All Mail has them; the fill indexes Sent as it lists.
        assert!(!searches_replies(true, Priority::Foreground));
        assert!(!searches_replies(false, Priority::Background));

        let mut searched = RepliesSearched::default();
        assert!(searched.first("t", "Sent", 7, 500));
        assert!(!searched.first("t", "Sent", 7, 500));
        assert!(searched.first("t", "Drafts", 7, 500));
        // Indexed further back, or numbered anew: searched again.
        assert!(searched.first("t", "Sent", 7, 400));
        assert!(searched.first("t", "Sent", 8, 400));
        // Its replies taken out (`cap_below`): searched again.
        searched.forget(&HashSet::from(["t".to_string()]));
        assert!(searched.first("t", "Sent", 7, 500));
        assert!(!searched.first("t", "Sent", 7, 500));
        // Cut short by the connection: made again, in that folder only.
        assert!(searched.first("t", "Drafts", 7, 500));
        searched.forget_in("t", "Sent");
        assert!(searched.first("t", "Sent", 7, 500));
        assert!(!searched.first("t", "Drafts", 7, 500));

        let mut known = Indexed {
            oldest: 500,
            ..Default::default()
        };
        known
            .messages
            .insert(500, entry("<a@x>", "new", 2_000, true));
        assert!(known.behind(1_000));
        assert!(!known.behind(2_000));
        known.complete = true;
        assert!(!known.behind(1_000));
    }

    #[test]
    fn replies_found_below_the_index_are_looked_at_and_not_its_edge() {
        let mut known = Indexed {
            oldest: 500,
            ..Default::default()
        };
        known.messages.insert(500, entry("<a@x>", "t", 2_000, true));
        known.messages.insert(501, entry("<b@x>", "t", 3_000, true));
        assert_eq!(known.looked_at(), "500:*");
        assert_eq!(known.edge_ms(), Some(2_000));
        // An old reply found when its thread was opened.
        known.messages.insert(12, entry("<r@x>", "t", 1_000, true));
        known.messages.insert(13, entry("<s@x>", "t", 1_100, true));
        assert_eq!(known.looked_at(), "12:13,500:*");
        assert_eq!(known.edge_ms(), Some(2_000));
        // At most so many are kept below.
        known.messages.insert(20, entry("<u@x>", "u", 1_200, true));
        assert_eq!(known.cap_below(2, "u"), HashSet::from(["t".to_string()]));
        assert_eq!(known.looked_at(), "13,20,500:*");
        assert!(known.cap_below(2, "u").is_empty());
        assert!(!known.whole());
        known.oldest = 1;
        assert!(known.whole());
    }

    #[test]
    fn the_thread_just_searched_keeps_its_replies_and_others_go_oldest_first() {
        let mut known = Indexed {
            oldest: 1_000,
            ..Default::default()
        };
        // Replies of threads opened before (2023, 2024), then of a 2019 one, lower UIDs.
        for uid in [600, 601] {
            known
                .messages
                .insert(uid, entry(&format!("<a{uid}@x>"), "a", 3, true));
        }
        for uid in [700, 701] {
            known
                .messages
                .insert(uid, entry(&format!("<b{uid}@x>"), "b", 4, true));
        }
        for uid in [5, 6, 7] {
            known
                .messages
                .insert(uid, entry(&format!("<n{uid}@x>"), "now", 1, true));
        }
        known.messages.insert(1_000, entry("<e@x>", "e", 9, true));
        let dropped = known.cap_below(4, "now");
        // The others' oldest went (all of a's, one of b's); the thread just searched kept
        // every reply.
        assert_eq!(dropped, HashSet::from(["a".to_string(), "b".to_string()]));
        let kept: Vec<u32> = known.messages.keys().copied().collect();
        assert_eq!(kept, [5, 6, 7, 701, 1_000]);
        // Too many of its own: its oldest go too, and it is not to be searched again.
        let dropped = known.cap_below(2, "now");
        assert!(dropped.contains("b") && !dropped.contains("now"));
        let kept: Vec<u32> = known.messages.keys().copied().collect();
        assert_eq!(kept, [6, 7, 1_000]);
    }

    #[test]
    fn a_pass_that_only_finds_a_folder_whole_moves_the_list_on() {
        let before = [(false, Some(500)), (true, None)];
        assert!(progressed(true, &before, &before));
        // Extended to no more messages: nothing indexed, but whole now.
        assert!(progressed(
            false,
            &before,
            &[(true, Some(500)), (true, None)]
        ));
        assert!(progressed(
            false,
            &before,
            &[(false, Some(400)), (true, None)]
        ));
        // Nothing moved: the list is all there is.
        assert!(!progressed(false, &before, &before));
    }

    #[test]
    fn a_feed_kept_before_filed_mail_reads_as_it_was() {
        let saved = r#"[[1,"t1",false],[2,"t2",true],[3,"t3","elsewhere"],[4,"t4","later"]]"#;
        let log: VecDeque<(u64, String, Arrival)> = serde_json::from_str(saved).unwrap();
        let kinds: Vec<Arrival> = log.iter().map(|(_, _, a)| *a).collect();
        // An unknown word from a newer version is no arrival, not a broken index.
        assert_eq!(
            kinds,
            [Arrival::No, Arrival::Inbox, Arrival::Elsewhere, Arrival::No]
        );
        // Kept as before: older versions still read the inbox's.
        let kept = serde_json::to_string(&log).unwrap();
        assert_eq!(
            kept,
            r#"[[1,"t1",false],[2,"t2",true],[3,"t3","elsewhere"],[4,"t4",false]]"#
        );
    }

    #[test]
    fn only_the_users_own_folders_file_mail_and_gmails_inbox_is_the_inboxs() {
        let client = offline_client();
        let folder = |name: &str, role| Folder {
            name: name.into(),
            role,
            shared: None,
        };
        assert!(client.files_mail(&folder("Receipts", Role::Label)));
        assert!(!client.files_mail(&folder("Blocked", Role::Label)));
        for role in [
            Role::Inbox,
            Role::Junk,
            Role::Trash,
            Role::Sent,
            Role::Archive,
        ] {
            assert!(!client.files_mail(&folder("X", role)));
        }
        let mut labelled = entry("<a@x>", "t1", 1, false);
        labelled.labels = Some(vec!["Work".into()]);
        assert!(!in_gmail_inbox(&labelled));
        labelled.labels = Some(vec!["INBOX".into(), "Work".into()]);
        assert!(in_gmail_inbox(&labelled));
    }

    #[test]
    fn an_index_kept_before_its_format_is_indexed_afresh_and_its_feed_expires() {
        // Kept by a version that read `dmarc_domain` from whatever header came first, which
        // a sender can write: it must not stand for a pass.
        let mut forged = entry("<a@x>", "t1", 1, true);
        forged.dmarc_domain = Some("paypal.com".into());
        let mut old = State::default();
        old.folders.insert(
            "INBOX".into(),
            Indexed {
                messages: BTreeMap::from([(1, forged)]),
                ..Default::default()
            },
        );
        old.note("t1", Arrival::No);
        old.origins.insert("t2".into(), vec!["INBOX".into()]);
        let mut kept = serde_json::to_value(&old).unwrap();
        kept.as_object_mut().unwrap().remove("format");
        let store = Arc::new(crate::store::Store::temp());
        store.save(INDEX, &kept).unwrap();

        let client = offline_client();
        client.keep_rows_in(&store);
        {
            let state = client.state.lock().unwrap();
            assert_eq!(state.format, INDEX_FORMAT);
            assert!(state.folders.is_empty(), "entries are read again");
            assert_eq!(
                state.origins["t2"],
                ["INBOX"],
                "trashed threads still go back"
            );
        }
        for point in ["0", "1"] {
            assert!(
                client.history(point).unwrap_err().is::<HistoryExpired>(),
                "{point}"
            );
        }

        // One in the current format is taken up as it is.
        store.save(INDEX, &old).unwrap();
        let client = offline_client();
        client.keep_rows_in(&store);
        let state = client.state.lock().unwrap();
        let entry = &state.folders["INBOX"].messages[&1];
        assert_eq!(entry.authenticity(), crate::mail::Authenticity::Pass);
        assert_eq!(state.seq, 1);
    }

    #[test]
    fn a_message_in_two_folders_is_one_message_with_two_labels() {
        let inbox = Folder {
            name: "INBOX".into(),
            role: Role::Inbox,
            shared: None,
        };
        let work = Folder {
            name: "Work".into(),
            role: Role::Label,
            shared: None,
        };
        let sent = Folder {
            name: "Sent".into(),
            role: Role::Sent,
            shared: None,
        };
        let a = entry("<a@x>", "t", 1, false);
        let a_copy = entry("<a@x>", "t", 1, true);
        let reply = entry("<b@x>", "t", 2, true);
        let row = summary(
            "t",
            &[(&inbox, &a), (&work, &a_copy), (&sent, &reply)],
            false,
        );
        assert_eq!(row.message_count, 2);
        // Read in one folder is read: IMAP flags are per copy, the app's are per message.
        assert!(!row.unread);
        assert!(row.labels.contains(&"INBOX".to_string()));
        assert!(row.labels.contains(&label_id("Work")));
        assert!(row.labels.contains(&"SENT".to_string()));
        assert_eq!(row.snippet, "snippet <b@x>");
        assert_eq!(row.timestamp_ms, 2);
        // Done holds what is in no inbox: this thread is not.
        assert!(!View::Done.takes(&row, None) || !row.labels.contains(&"INBOX".to_string()));
    }

    #[test]
    fn gmails_labels_are_the_apps_own() {
        let raw = [
            "\\Inbox",
            "\\Important",
            "Work",
            "\\Sent",
            "Work",
            "\\Starred",
        ];
        assert_eq!(
            gmail_labels(raw.into_iter()),
            vec!["INBOX".to_string(), label_id("Work"), "SENT".to_string()]
        );
    }

    #[test]
    fn gmails_labels_are_read_when_it_sends_them_quoted() {
        // As the parser hands over `X-GM-LABELS ("\\Inbox" "\\Important" "Say \"hi\"")`.
        let raw = [r"\\Inbox", r"\\Important", r#"Say \"hi\""#, r"\Sent"];
        assert_eq!(
            gmail_labels(raw.into_iter()),
            vec![
                "INBOX".to_string(),
                label_id(r#"Say "hi""#),
                "SENT".to_string()
            ]
        );
    }

    #[test]
    fn gmail_remote_archive_does_not_reappear_from_an_older_all_mail_index() {
        for vanished in [false, true] {
            let client = Client::new(
                String::new(),
                String::new(),
                crate::servers::gmail("ana@gmail.com"),
                Credential::Password(String::new()),
            );
            let inbox = folder("INBOX", Role::Inbox);
            let all = folder("[Gmail]/All Mail", Role::All);
            let folders = vec![inbox.clone(), all.clone()];
            *client.folders.lock().unwrap() = Some(folders.clone());

            let thread = thread_id("<archive@example.com>");
            let message = Entry {
                labels: Some(vec!["INBOX".into(), label_id("Work")]),
                ..entry("<archive@example.com>", &thread, 1_000, true)
            };
            // Another conversation may still be in the part of Inbox not indexed yet.
            let older_thread = thread_id("<older@example.com>");
            let older = Entry {
                labels: Some(vec!["INBOX".into()]),
                ..entry("<older@example.com>", &older_thread, 500, true)
            };
            let inbox_index = Indexed {
                uid_validity: 7,
                uid_next: 20,
                oldest: 5,
                messages: [(5, message.clone())].into_iter().collect(),
                ..Default::default()
            };
            let all_index = Indexed {
                uid_validity: 8,
                uid_next: 20,
                oldest: 1,
                complete: true,
                messages: [(10, message.clone()), (1, older)].into_iter().collect(),
                ..Default::default()
            };
            {
                let mut state = client.state.lock().unwrap();
                assert!(state.keep_folder(&inbox, inbox_index.clone(), true, 0, &[]));
                assert!(state.keep_folder(&all, all_index.clone(), true, 0, &[]));
            }
            let shown = Shown::new(View::Inbox, None, std::slice::from_ref(&inbox));
            let done = Shown::new(View::Done, None, std::slice::from_ref(&all));
            let list = |shown: &Shown<'_>, messages| {
                client
                    .rows(&folders, false, messages, shown, None, 50)
                    .unwrap()
            };
            assert_eq!(list(&shown, false).len(), 2);

            // Another device archives the message. The Inbox check has received the
            // disappearance, while the background All Mail index still has its old labels.
            let mut known = inbox_index;
            let mut touched = Vec::new();
            let removed = if vanished {
                drop_vanished(&mut known, std::slice::from_ref(&(5..=5)), &mut touched)
            } else {
                drop_gone(&mut known, &HashSet::new(), &mut touched)
            };
            let removed = confirmed_inbox_removals(&known, removed, |_| Ok(false)).unwrap();
            assert_eq!(touched, [(thread.clone(), false)]);
            {
                let mut state = client.state.lock().unwrap();
                assert!(state.keep_folder(&inbox, known, true, 0, &removed));
                // All Mail was being extended before the Inbox change landed. Its old
                // snapshot cannot replace the corrected copy; a fresh read can land.
                assert!(!state.keep_folder(&all, all_index, true, 0, &[]));
                let corrected = state.folders[&all.name].clone();
                assert!(state.keep_folder(&all, corrected, true, 1, &[]));
            }
            let row = client
                .summaries(std::slice::from_ref(&thread), false)
                .unwrap()
                .pop()
                .unwrap()
                .unwrap();
            assert_eq!(row.labels, [label_id("Work")]);
            let messages = client
                .message_rows(std::slice::from_ref(&thread), false)
                .unwrap()
                .pop()
                .unwrap()
                .unwrap();
            assert_eq!(messages[0].labels, [label_id("Work")]);
            for messages in [false, true] {
                let inbox_rows = list(&shown, messages);
                assert_eq!(inbox_rows.len(), 1);
                assert_eq!(crate::mail::thread_of_row(&inbox_rows[0].id), older_thread);
                let done_rows = list(&done, messages);
                assert_eq!(done_rows.len(), 1);
                assert_eq!(crate::mail::thread_of_row(&done_rows[0].id), thread);
            }

            // The message moves back to Inbox with a new UID on another device.
            let mut state = client.state.lock().unwrap();
            let mut returned = state.folders[&inbox.name].clone();
            returned.messages.insert(20, message);
            assert!(state.keep_folder(&inbox, returned, true, 1, &[]));
            drop(state);
            assert_eq!(list(&shown, false).len(), 2);
            assert!(list(&done, false).is_empty());
        }
    }

    #[test]
    fn gmail_inbox_reconciliation_only_removes_messages_confirmed_absent() {
        let inbox = folder("INBOX", Role::Inbox);
        let all = folder("[Gmail]/All Mail", Role::All);
        let with_inbox = |id| Entry {
            labels: Some(vec!["INBOX".into()]),
            ..entry(id, "t", 1_000, true)
        };
        let first = with_inbox("<one@example.com>");
        let second = with_inbox("<two@example.com>");
        for gmail in [false, true] {
            let mut state = State::default();
            let mut known = Indexed {
                uid_validity: 7,
                uid_next: 20,
                oldest: 5,
                messages: [(5, first.clone()), (6, second.clone()), (7, second.clone())]
                    .into_iter()
                    .collect(),
                ..Default::default()
            };
            state.folders.insert(inbox.name.clone(), known.clone());
            state.folders.insert(
                all.name.clone(),
                Indexed {
                    messages: [(1, first.clone()), (2, second.clone())]
                        .into_iter()
                        .collect(),
                    ..Default::default()
                },
            );
            let removed = drop_gone(&mut known, &HashSet::from([7]), &mut Vec::new());
            let removed = confirmed_inbox_removals(&known, removed, |_| Ok(false)).unwrap();
            assert!(state.keep_folder(&inbox, known, gmail, 0, &removed));
            let indexed = &state.folders[&all.name];
            assert_eq!(in_gmail_inbox(&indexed.messages[&1]), !gmail);
            assert!(in_gmail_inbox(&indexed.messages[&2]));
            let generation = state.gmail_inbox_generation;
            // A UIDVALIDITY reset can leave old messages outside the new index window.
            // No confirmed disappearance means their labels remain intact.
            assert!(state.keep_folder(
                &inbox,
                Indexed {
                    uid_validity: 8,
                    oldest: 10,
                    ..Default::default()
                },
                gmail,
                generation,
                &[]
            ));
            assert!(in_gmail_inbox(&state.folders[&all.name].messages[&2]));
        }
    }

    #[test]
    fn a_gmail_inbox_removal_checks_for_copies_outside_the_index() {
        let gone = ("t1".into(), "<gone@example.com>".into());
        let still_here = ("t2".into(), "<still@example.com>".into());
        for known in [
            Indexed {
                oldest: 5,
                ..Default::default()
            },
            // Indexed to the end, but a message could not be read.
            Indexed {
                oldest: 1,
                complete: true,
                exists: Some(1),
                ..Default::default()
            },
            // The counts agreed when the folder was selected, but a message can
            // arrive while the index is being checked.
            Indexed {
                oldest: 1,
                complete: true,
                exists: Some(0),
                ..Default::default()
            },
        ] {
            // The batched search finds one copy outside the index. Looking for each
            // in turn identifies which message still has its Inbox membership.
            let (mut session, sent) = scripted(
                "* SEARCH 3\r\na3 OK done\r\n* SEARCH\r\na4 OK done\r\n* SEARCH 3\r\na5 OK done\r\n",
            );
            let removed = confirmed_inbox_removals(
                &known,
                vec![gone.clone(), still_here.clone()],
                |criteria| Ok(!session.uid_search(criteria)?.is_empty()),
            )
            .unwrap();
            assert_eq!(removed.as_slice(), std::slice::from_ref(&gone));
            let commands = String::from_utf8_lossy(&sent.lock().unwrap()).into_owned();
            assert!(commands.contains("UID SEARCH OR HEADER Message-ID \"<still@example.com>\" HEADER Message-ID \"<gone@example.com>\""));
        }

        let empty = Indexed {
            oldest: 1,
            complete: true,
            exists: Some(0),
            ..Default::default()
        };
        assert_eq!(
            confirmed_inbox_removals(&empty, vec![gone.clone()], |_| Ok(false)).unwrap(),
            [gone]
        );
    }

    #[test]
    fn a_failed_gmail_inbox_search_keeps_the_labels() {
        let gone = ("t1".to_string(), "<gone@example.com>".to_string());
        let refused = ("t2".to_string(), "<refused@example.com>".to_string());
        // The server refuses every search: nothing is confirmed, and nothing errors.
        let removed = confirmed_inbox_removals(
            &Indexed::default(),
            vec![gone.clone(), refused.clone()],
            |_| Err(anyhow!("BAD")),
        )
        .unwrap();
        assert!(removed.is_empty());
        // The batch matches, and one message's own search fails: only the other is gone.
        let removed = confirmed_inbox_removals(
            &Indexed::default(),
            vec![gone.clone(), refused],
            |criteria| {
                if criteria.starts_with("OR ") {
                    Ok(true)
                } else if criteria.contains("refused") {
                    Err(anyhow!("BAD"))
                } else {
                    Ok(false)
                }
            },
        )
        .unwrap();
        assert_eq!(removed, [gone]);

        // In the index: the copy in All Mail keeps its Inbox label.
        let inbox = folder("INBOX", Role::Inbox);
        let all = folder("[Gmail]/All Mail", Role::All);
        let message = Entry {
            labels: Some(vec!["INBOX".into()]),
            ..entry("<refused@example.com>", "t2", 1_000, true)
        };
        let mut state = State::default();
        let mut known = Indexed {
            messages: [(5, message.clone())].into_iter().collect(),
            ..Default::default()
        };
        assert!(state.keep_folder(&inbox, known.clone(), true, 0, &[]));
        let all_index = Indexed {
            messages: [(1, message)].into_iter().collect(),
            ..Default::default()
        };
        assert!(state.keep_folder(&all, all_index, true, 0, &[]));
        let removed = drop_gone(&mut known, &HashSet::new(), &mut Vec::new());
        let removed = confirmed_inbox_removals(&known, removed, |_| Err(anyhow!("BAD"))).unwrap();
        assert!(state.keep_folder(&inbox, known, true, 0, &removed));
        assert!(in_gmail_inbox(&state.folders[&all.name].messages[&1]));
        assert_eq!(state.gmail_inbox_generation, 0);
    }

    #[test]
    fn gmail_inbox_removal_searches_stay_under_the_byte_cap() {
        // Message-IDs can be up to 998 characters: 32 in one OR would be about 32 KB.
        let removed: Vec<(String, String)> = (0..32)
            .map(|i| {
                let id = format!("<{i:02}{}@example.com>", "x".repeat(960));
                (format!("t{i}"), id)
            })
            .collect();
        let none = Indexed::default();
        let mut searches = Vec::new();
        let confirmed = confirmed_inbox_removals(&none, removed.clone(), |criteria| {
            searches.push(criteria.to_string());
            Ok(false)
        });
        assert_eq!(confirmed.unwrap(), removed);
        // Each criterion is 996 bytes: four make 3996 with their ORs, five would not fit.
        assert_eq!(searches.len(), 8);
        for criteria in &searches {
            assert!(criteria.len() <= REMOVAL_SEARCH_BYTES);
            assert!(criteria.starts_with("OR "));
            assert_eq!(criteria.matches("HEADER Message-ID").count(), 4);
        }
    }

    #[test]
    fn a_gmail_inbox_removal_held_nowhere_else_keeps_reads_in_flight() {
        let inbox = folder("INBOX", Role::Inbox);
        let all = folder("[Gmail]/All Mail", Role::All);
        let with_inbox = |id| Entry {
            labels: Some(vec!["INBOX".into()]),
            ..entry(id, "t", 1_000, true)
        };
        let mut state = State::default();
        let mut known = Indexed {
            messages: [(5, with_inbox("<gone@example.com>"))]
                .into_iter()
                .collect(),
            ..Default::default()
        };
        assert!(state.keep_folder(&inbox, known.clone(), true, 0, &[]));
        // All Mail has another message, and this one's copy already without the label.
        let filed = Entry {
            labels: Some(vec![label_id("Work")]),
            ..entry("<gone@example.com>", "t", 1_000, true)
        };
        let all_index = Indexed {
            messages: [(1, with_inbox("<other@example.com>")), (2, filed)]
                .into_iter()
                .collect(),
            ..Default::default()
        };
        assert!(state.keep_folder(&all, all_index, true, 0, &[]));
        let removed = drop_gone(&mut known, &HashSet::new(), &mut Vec::new());
        assert_eq!(removed.len(), 1);
        assert!(state.keep_folder(&inbox, known, true, 0, &removed));
        // No label changed anywhere else, so a read of All Mail begun before still lands.
        assert_eq!(state.gmail_inbox_generation, 0);
        let all_index = state.folders[&all.name].clone();
        assert!(state.keep_folder(&all, all_index, true, 0, &[]));
        assert!(in_gmail_inbox(&state.folders[&all.name].messages[&1]));
    }

    #[test]
    fn an_index_read_cannot_land_in_a_renumbered_folder() {
        let mut state = State::default();
        let all = folder("[Gmail]/All Mail", Role::All);
        let index = |validity| Indexed {
            uid_validity: validity,
            ..Default::default()
        };
        assert!(state.keep_folder(&all, index(7), true, 0, &[]));
        assert!(state.folder_for_read(&all.name, 7, 0).is_some());
        assert!(state.keep_folder(&all, index(8), true, 0, &[]));
        assert!(state.folder_for_read(&all.name, 7, 0).is_none());
        assert!(state.folder_for_read(&all.name, 8, 0).is_some());
    }

    #[test]
    fn a_gmail_row_takes_its_labels_from_its_messages_and_done_is_what_is_nowhere_else() {
        let all = Folder {
            name: "[Gmail]/All Mail".into(),
            role: Role::All,
            shared: None,
        };
        let inbox = Folder {
            name: "INBOX".into(),
            role: Role::Inbox,
            shared: None,
        };
        let labelled = |id: &str, labels: &[&str], seen: bool| Entry {
            labels: Some(labels.iter().map(|l| l.to_string()).collect()),
            ..entry(id, "t", 1, seen)
        };
        // In the inbox and in Work: every label, from one copy; All Mail is none.
        let both = labelled("<a@x>", &["INBOX", &label_id("Work")], true);
        let row = summary("t", &[(&inbox, &both), (&all, &both)], false);
        assert!(row.labels.contains(&"INBOX".to_string()));
        assert!(row.labels.contains(&label_id("Work")));
        assert!(!row.labels.contains(&all.label()));
        assert!(!gmail_done(&row));
        // Archived: in All Mail alone, with no label. Done.
        let archived = labelled("<a@x>", &[], false);
        let row = summary("t", &[(&all, &archived)], false);
        assert!(gmail_done(&row));
        assert!(row.unread);
        // Only the account's own message (Sent): not Done, and never unread.
        let own = labelled("<a@x>", &["SENT"], false);
        let row = summary("t", &[(&all, &own)], false);
        assert!(!gmail_done(&row));
        assert!(!row.unread);
    }

    /// On Gmail's servers, Done adds the label chosen for Archive; Undo takes it off only
    /// where Done added it.
    #[test]
    fn gmail_done_adds_the_chosen_archive_label_and_undo_takes_off_only_its_own() {
        let work = label_id("Work");
        let client = Client::new(
            String::new(),
            String::new(),
            crate::servers::gmail("ana@gmail.com"),
            Credential::Password(String::new()),
        )
        .with_mailboxes(crate::settings::Mailboxes {
            archive: Some(work.clone()),
            ..Default::default()
        });
        let all = Folder {
            name: "[Gmail]/All Mail".into(),
            role: Role::All,
            shared: None,
        };
        let labelled = |labels: &[&str]| {
            vec![(
                all.clone(),
                1,
                Entry {
                    labels: Some(labels.iter().map(|l| l.to_string()).collect()),
                    ..entry("<a@x>", "t", 1, true)
                },
            )]
        };
        let done = client.relabel_for("t", None, Change::Archive, &labelled(&["INBOX"]));
        assert_eq!(
            (done.add, done.remove),
            (vec![work.clone()], vec!["INBOX".to_string()])
        );
        let undo = client.relabel_for("t", None, Change::Unarchive, &[]);
        assert_eq!(undo.remove, ["ARCHIVE".to_string(), work.clone()]);
        // It had the label before Done: Undo leaves it.
        client.relabel_for("t", None, Change::Archive, &labelled(&["INBOX", &work]));
        let undo = client.relabel_for("t", None, Change::Unarchive, &[]);
        assert_eq!(undo.remove, ["ARCHIVE"]);
    }

    /// core#185: on Gmail, a message trashed from the inbox goes back to the inbox only,
    /// never to All Mail beside it: a copy there took it out of Trash before its move to
    /// the inbox, which then found nothing to move.
    #[test]
    fn gmail_untrash_puts_an_inbox_message_back_in_the_inbox_not_all_mail() {
        let client = Client::new(
            String::new(),
            String::new(),
            crate::servers::gmail("ana@gmail.com"),
            Credential::Password(String::new()),
        );
        let folder = |name: &str, role| Folder {
            name: name.into(),
            role,
            shared: None,
        };
        let (inbox, sent, all) = (
            folder("INBOX", Role::Inbox),
            folder("[Gmail]/Sent Mail", Role::Sent),
            folder("[Gmail]/All Mail", Role::All),
        );
        let labelled = |id: &str, labels: Option<&[&str]>| Entry {
            labels: labels.map(|l| l.iter().map(|l| l.to_string()).collect()),
            ..entry(id, "t", 1, true)
        };
        let copies = [
            // In the inbox; its All Mail copy says no label (looked at before it was
            // filed there, or indexed before labels were read).
            (inbox.clone(), 1, labelled("<a@x>", Some(&["INBOX"]))),
            (all.clone(), 10, labelled("<a@x>", Some(&[]))),
            // The account's reply, in Sent.
            (sent.clone(), 2, labelled("<r@x>", Some(&["SENT"]))),
            (all.clone(), 11, labelled("<r@x>", Some(&["SENT"]))),
            // Archived long ago: in All Mail alone.
            (all.clone(), 12, labelled("<o@x>", None)),
        ];
        let trash = client.relabel_for("t", None, Change::Trash, &copies);
        assert_eq!(trash.add, ["TRASH"]);
        assert_eq!(trash.remove, ["INBOX", "SENT"]);
        let back = client
            .relabel_for("t", None, Change::Untrash, &[])
            .back
            .expect("a way back");
        assert_eq!(back["<a@x>"], ["INBOX"]);
        assert_eq!(back["<r@x>"], ["SENT"]);
        assert_eq!(back["<o@x>"], [all.label()], "archived: back to Done");
    }

    #[test]
    fn another_servers_busy_sign_in_is_not_a_refused_password() {
        let caps = "* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\na1 OK done\r\n";
        for no in ["[UNAVAILABLE] Backend down", "[LIMIT] Too many connections"] {
            let (result, _) = scripted_sign_in(
                &format!("{caps}+ \r\na2 NO {no}\r\n"),
                &Secret::Password("pw".into()),
            );
            let error = result.unwrap_err();
            assert!(
                error.is::<RateLimited>() && !error.is::<SignedOut>(),
                "{no}: {error:#}"
            );
        }
        let (result, _) = scripted_sign_in(
            &format!("{caps}+ \r\na2 NO [AUTHENTICATIONFAILED] Invalid credentials\r\n"),
            &Secret::Password("pw".into()),
        );
        assert!(result.unwrap_err().is::<SignedOut>());
    }

    #[test]
    fn gmails_limits_are_busy_not_a_refusal() {
        for said in [
            "[THROTTLED] Too many requests",
            "Some(Overquota) Account exceeded command or bandwidth limits.",
            "[ALERT] Too many simultaneous connections. (Failure)",
            "[UNAVAILABLE] Temporary System Problem",
        ] {
            assert!(limited_said(said), "{said}");
        }
        assert!(!limited_said(
            "[AUTHENTICATIONFAILED] Invalid credentials (Failure)"
        ));
        // At sign-in: busy, not signed out.
        let (result, _) = scripted_sign_in_to(
            &crate::servers::gmail("ana@gmail.com"),
            "* OK Gimap ready\r\n* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\na1 OK done\r\n+ \r\na2 NO [ALERT] Too many simultaneous connections. (Failure)\r\n",
            &Secret::Password("pw".into()),
        );
        let error = result.unwrap_err();
        assert!(error.is::<RateLimited>(), "{error:#}");
        assert!(!error.is::<SignedOut>());
    }

    #[test]
    fn rows_for_the_feed_come_from_the_index_in_one_pass() {
        let client = offline_client();
        let inbox = Folder {
            name: "INBOX".into(),
            role: Role::Inbox,
            shared: None,
        };
        *client.folders.lock().unwrap() = Some(vec![inbox.clone()]);
        let (t, u) = (thread_id("<a@x>"), thread_id("<c@x>"));
        let mut known = Indexed::default();
        known.messages.insert(1, entry("<a@x>", &t, 1, false));
        known.messages.insert(2, entry("<b@x>", &t, 2, true));
        known.messages.insert(3, entry("<c@x>", &u, 3, true));
        client
            .state
            .lock()
            .unwrap()
            .folders
            .insert("INBOX".into(), known);
        let ids = [t.clone(), thread_id("<gone@x>"), u.clone()];
        let rows = client.summaries(&ids, false).unwrap();
        assert_eq!(rows.len(), 3);
        assert!(rows[1].is_none());
        let row = rows[0].as_ref().unwrap();
        assert_eq!(row.message_count, 2);
        assert_eq!(row.snippet, client.summary(&t, false).unwrap().snippet);
        assert_eq!(rows[2].as_ref().unwrap().id, u);
    }

    #[test]
    fn a_message_sent_to_oneself_is_unread_while_its_inbox_copy_is() {
        let inbox = Folder {
            name: "INBOX".into(),
            role: Role::Inbox,
            shared: None,
        };
        let sent = Folder {
            name: "Sent".into(),
            role: Role::Sent,
            shared: None,
        };
        let received = entry("<a@x>", "t", 1, false);
        let own = entry("<a@x>", "t", 1, true);
        // The Sent copy is read; the Inbox copy is not, and that one counts.
        assert!(summary("t", &[(&inbox, &received), (&sent, &own)], false).unread);
        let read = entry("<a@x>", "t", 1, true);
        assert!(!summary("t", &[(&inbox, &read), (&sent, &own)], false).unread);
        // Only in Sent: the account's own message, never unread.
        let unseen_own = entry("<a@x>", "t", 1, false);
        assert!(!summary("t", &[(&sent, &unseen_own)], false).unread);
    }

    #[test]
    fn a_thread_has_files_when_any_message_does_and_none_only_once_all_were_looked_at() {
        let inbox = Folder {
            name: "INBOX".into(),
            role: Role::Inbox,
            shared: None,
        };
        let work = Folder {
            name: "Work".into(),
            role: Role::Label,
            shared: None,
        };
        let mut a = entry("<a@x>", "t", 1, false);
        a.has_attachments = Some(true);
        let mut a_copy = entry("<a@x>", "t", 1, true);
        a_copy.has_attachments = None;
        let mut reply = entry("<b@x>", "t", 2, true);
        reply.has_attachments = None;
        // One message has files: so does the thread, whatever is not known of the other.
        let copies = [(&inbox, &a), (&work, &a_copy), (&inbox, &reply)];
        assert_eq!(summary("t", &copies, false).has_attachments, Some(true));
        // None known to have files, and one not looked at: not known.
        a.has_attachments = Some(false);
        let copies = [(&inbox, &a), (&inbox, &reply)];
        assert_eq!(summary("t", &copies, false).has_attachments, None);
        // Every message looked at (a copy is enough): none.
        reply.has_attachments = Some(false);
        let copies = [(&inbox, &a), (&work, &a_copy), (&inbox, &reply)];
        assert_eq!(summary("t", &copies, false).has_attachments, Some(false));
    }

    /// Whether the parts' outline of one FETCH answer, as the server sends it, has files.
    fn attached(bodystructure: &str) -> bool {
        has_attachment(&outline(bodystructure))
    }

    /// The parts' outline of one FETCH answer, as the server sends it.
    fn outline(bodystructure: &str) -> imap_proto::BodyStructure<'static> {
        let line = format!("* 1 FETCH (UID 7 BODYSTRUCTURE {bodystructure})\r\n");
        let (_, response) = imap_proto::parser::parse_response(line.as_bytes()).unwrap();
        let imap_proto::Response::Fetch(_, attributes) = response else {
            panic!("not a FETCH: {response:?}");
        };
        attributes
            .into_iter()
            .find_map(|a| match a {
                imap_proto::AttributeValue::BodyStructure(s) => Some(s.into_owned()),
                _ => None,
            })
            .expect("a BODYSTRUCTURE")
    }

    #[test]
    fn a_short_preview_is_made_again_from_the_html_version_where_it_is() {
        let plain =
            r#"("text" "plain" ("charset" "utf-8") NIL NIL "7bit" 3000 60 NIL NIL NIL NIL)"#;
        let html = r#"("text" "html" ("charset" "UTF-8") NIL NIL "QUOTED-PRINTABLE" 9000 120 NIL NIL NIL NIL)"#;
        let file = r#"("text" "html" ("name" "page.html") NIL NIL "base64" 900 12 NIL ("attachment" ("filename" "page.html")) NIL NIL)"#;
        let at = |bodystructure: &str| html_part(&outline(bodystructure), "");
        let one = at(html).unwrap();
        assert_eq!(one.section, "1");
        assert_eq!(
            one.head,
            "Content-Type: text/html; charset=\"UTF-8\"\r\n\
             Content-Transfer-Encoding: quoted-printable\r\n"
        );
        let alternative = format!(r#"({plain}{html} "alternative")"#);
        assert_eq!(at(&alternative).unwrap().section, "2");
        let mixed = format!(r#"({file}({plain}{html} "alternative") "mixed")"#);
        assert_eq!(at(&mixed).unwrap().section, "2.2");
        assert!(at(plain).is_none());
        assert!(at(file).is_none());

        // Due with an HTML version, or where the server makes previews; not without
        // the outline, where only the server can.
        let full = vec![b'x'; ROW_TEXT_BYTES];
        let due = preview_due(false, "", Some(&full), Some(&outline(&alternative))).unwrap();
        assert!(due.alternative && due.html.is_some());
        assert!(preview_due(false, "", Some(&full), Some(&outline(plain))).is_none());
        assert!(preview_due(false, "", Some(&full), None).is_none());
        assert!(preview_due(true, "", Some(&full), None).is_some_and(|d| d.html.is_none()));
    }

    #[test]
    fn folders_are_named_by_path_whatever_the_server_separator() {
        // "/" and no prefix: names as they are.
        let slash = Hierarchy::of(
            [
                ("INBOX", Some("/")),
                ("Sent", Some("/")),
                ("Finance/Taxes", Some("/")),
            ]
            .into_iter(),
        );
        assert_eq!(slash, Hierarchy::default());
        assert_eq!(slash.path("Finance/Taxes"), "Finance/Taxes");
        assert_eq!(slash.folder(" Finance / Taxes ").unwrap(), "Finance/Taxes");
        assert_eq!(
            slash.folder("Reisen & Pläne/2026").unwrap(),
            "Reisen &- Pl&AOQ-ne/2026"
        );

        // "." with every folder under the inbox (Courier, cPanel's Dovecot).
        let dots = Hierarchy::of(
            [
                ("INBOX", Some(".")),
                ("INBOX.Sent", Some(".")),
                ("INBOX.Finance", Some(".")),
                ("INBOX.Finance.Taxes", Some(".")),
            ]
            .into_iter(),
        );
        assert_eq!(dots.separator, '.');
        assert_eq!(dots.prefix, "INBOX.");
        assert_eq!(dots.path("INBOX.Finance.Taxes"), "Finance/Taxes");
        assert_eq!(
            dots.folder("Finance/Investing").unwrap(),
            "INBOX.Finance.Investing"
        );
        assert_eq!(dots.folder("Travel").unwrap(), "INBOX.Travel");
        assert!(
            dots.folder("v1.2").is_err(),
            "a dot would make a folder inside"
        );

        // "." with folders beside the inbox: no prefix.
        let beside = Hierarchy::of(
            [
                ("INBOX", Some(".")),
                ("Sent", Some(".")),
                ("Clients.Acme", Some(".")),
            ]
            .into_iter(),
        );
        assert_eq!(beside.prefix, "");
        assert_eq!(beside.path("Clients.Acme"), "Clients/Acme");
        assert_eq!(beside.folder("Clients/Beta").unwrap(), "Clients.Beta");

        // No separator given (a flat server): "/".
        assert_eq!(
            Hierarchy::of([("INBOX", None)].into_iter()),
            Hierarchy::default()
        );
    }

    #[test]
    fn a_label_path_needs_a_name_in_every_part() {
        assert_eq!(
            label_path(" Finance / Taxes ").unwrap(),
            ["Finance", "Taxes"]
        );
        for bad in ["", " ", "a//b", "/a", "a/", "bad\nname"] {
            assert!(label_path(bad).is_err(), "{bad:?}");
        }
        assert!(label_path(&"x".repeat(201)).is_err());
    }

    #[test]
    fn bodystructure_tells_files_attached() {
        // Text and a PDF attached.
        assert!(attached(
            r#"(("TEXT" "PLAIN" ("CHARSET" "utf-8") NIL NIL "7BIT" 12 1 NIL NIL NIL NIL)("APPLICATION" "PDF" ("NAME" "Plan.pdf") NIL NIL "BASE64" 4200 NIL ("ATTACHMENT" ("FILENAME" "Plan.pdf")) NIL NIL) "MIXED" ("BOUNDARY" "b1") NIL NIL NIL)"#
        ));
        // Only text, without extension data.
        assert!(!attached(
            r#"("TEXT" "PLAIN" ("CHARSET" "utf-8") NIL NIL "7BIT" 12 1)"#
        ));
        // A message that is one file, named only by its Content-Type.
        assert!(attached(
            r#"("APPLICATION" "PDF" ("NAME" "Plan.pdf") NIL NIL "BASE64" 4200)"#
        ));
        // A part called an attachment with no name is not a file (the reader agrees).
        assert!(!attached(
            r#"(("TEXT" "PLAIN" NIL NIL NIL "7BIT" 12 1 NIL NIL NIL NIL)("APPLICATION" "OCTET-STREAM" NIL NIL NIL "BASE64" 10 NIL ("ATTACHMENT" NIL) NIL NIL) "MIXED" ("BOUNDARY" "b1") NIL NIL NIL)"#
        ));
        // A name in RFC 2231 pieces.
        assert!(attached(
            r#"(("TEXT" "PLAIN" NIL NIL NIL "7BIT" 12 1 NIL NIL NIL NIL)("APPLICATION" "ZIP" NIL NIL NIL "BASE64" 5000 NIL ("ATTACHMENT" ("FILENAME*0*" "utf-8''Pl%C3%A0n" "FILENAME*1" ".zip")) NIL NIL) "MIXED" ("BOUNDARY" "b1") NIL NIL NIL)"#
        ));
    }

    #[test]
    fn bodystructure_tells_an_invitation() {
        let invite = |s: &str| has_invite(&outline(s));
        // Outlook's: the event a nameless text/calendar beside the text and HTML.
        assert!(invite(
            r#"(("TEXT" "PLAIN" ("CHARSET" "utf-8") NIL NIL "7BIT" 12 1 NIL NIL NIL NIL)("TEXT" "HTML" ("CHARSET" "utf-8") NIL NIL "7BIT" 40 2 NIL NIL NIL NIL)("TEXT" "CALENDAR" ("CHARSET" "utf-8" "METHOD" "REQUEST") NIL NIL "BASE64" 900 12 NIL NIL NIL NIL) "ALTERNATIVE" ("BOUNDARY" "b1") NIL NIL NIL)"#
        ));
        // A file named .ics, whatever its type says.
        assert!(invite(
            r#"(("TEXT" "PLAIN" NIL NIL NIL "7BIT" 12 1 NIL NIL NIL NIL)("APPLICATION" "OCTET-STREAM" ("NAME" "Meeting.ICS") NIL NIL "BASE64" 900 NIL ("ATTACHMENT" ("FILENAME" "Meeting.ICS")) NIL NIL) "MIXED" ("BOUNDARY" "b1") NIL NIL NIL)"#
        ));
        // A lone invitation is not a file for the paperclip; beside a PDF, the PDF is.
        let ics = r#"("APPLICATION" "OCTET-STREAM" ("NAME" "Meeting.ICS") NIL NIL "BASE64" 900 NIL ("ATTACHMENT" ("FILENAME" "Meeting.ICS")) NIL NIL)"#;
        let pdf = r#"("APPLICATION" "PDF" ("NAME" "Plan.pdf") NIL NIL "BASE64" 4200 NIL ("ATTACHMENT" ("FILENAME" "Plan.pdf")) NIL NIL)"#;
        let text = r#"("TEXT" "PLAIN" NIL NIL NIL "7BIT" 12 1 NIL NIL NIL NIL)"#;
        let mixed = |parts: &str| format!(r#"({parts} "MIXED" ("BOUNDARY" "b1") NIL NIL NIL)"#);
        assert!(!attached(&mixed(&format!("{text}{ics}"))));
        assert!(attached(&mixed(&format!("{text}{ics}{pdf}"))));
        // Text and a PDF: none.
        assert!(!invite(
            r#"(("TEXT" "PLAIN" ("CHARSET" "utf-8") NIL NIL "7BIT" 12 1 NIL NIL NIL NIL)("APPLICATION" "PDF" ("NAME" "Plan.pdf") NIL NIL "BASE64" 4200 NIL ("ATTACHMENT" ("FILENAME" "Plan.pdf")) NIL NIL) "MIXED" ("BOUNDARY" "b1") NIL NIL NIL)"#
        ));
        // A file only typed as a calendar under another name stays a file.
        let notes = r#"("TEXT" "CALENDAR" ("NAME" "notes.txt") NIL NIL "BASE64" 900 12 NIL ("ATTACHMENT" ("FILENAME" "notes.txt")) NIL NIL)"#;
        assert!(!invite(&mixed(&format!("{text}{notes}"))));
        assert!(attached(&mixed(&format!("{text}{notes}"))));
        // Its name encoded (RFC 2231) is still a name.
        let encoded = r#"("TEXT" "CALENDAR" NIL NIL NIL "BASE64" 900 12 NIL ("ATTACHMENT" ("FILENAME*" "utf-8''Agenda%20draft.ics")) NIL NIL)"#;
        assert!(invite(&mixed(&format!("{text}{encoded}"))));
    }

    #[test]
    fn an_index_from_before_invitations_is_looked_at_again_and_lists_only_what_changed() {
        // Kept before invitations were read: its files known, its invitation not.
        let kept = |files: bool| {
            let mut entry = entry("<a@x>", "t1", 1, true);
            entry.has_attachments = Some(files);
            let mut value = serde_json::to_value(&entry).unwrap();
            value.as_object_mut().unwrap().remove("invite");
            serde_json::from_value::<Entry>(value).unwrap()
        };
        let old = kept(true);
        assert_eq!(old.invite, None);
        assert!(old.unlooked(), "looked at again");
        let known = Indexed {
            uid_validity: 7,
            uid_next: 50,
            exists: Some(1),
            mod_seq: Some(900),
            messages: BTreeMap::from([(49, old)]),
            ..Default::default()
        };
        let now = Seen {
            next: 50,
            exists: 1,
            mod_seq: Some(900),
        };
        assert!(!stands(&known, 7, now));
        let text = r#"("TEXT" "PLAIN" NIL NIL NIL "7BIT" 12 1 NIL NIL NIL NIL)"#;
        let ics = r#"("APPLICATION" "OCTET-STREAM" ("NAME" "Meeting.ics") NIL NIL "BASE64" 900 NIL ("ATTACHMENT" ("FILENAME" "Meeting.ics")) NIL NIL)"#;
        let pdf = r#"("APPLICATION" "PDF" ("NAME" "Plan.pdf") NIL NIL "BASE64" 4200 NIL ("ATTACHMENT" ("FILENAME" "Plan.pdf")) NIL NIL)"#;
        let mixed = |parts: &str| {
            outline(&format!(
                r#"({parts} "MIXED" ("BOUNDARY" "b1") NIL NIL NIL)"#
            ))
        };
        // A lone invitation once counted as a file: the paperclip goes, a calendar comes.
        let mut entry = kept(true);
        assert!(entry.look_at(&mixed(&format!("{text}{ics}"))));
        assert_eq!(
            (entry.has_attachments, entry.invite),
            (Some(false), Some(true))
        );
        assert!(!entry.unlooked());
        // A PDF: its row shows the same, so its thread is not listed again.
        let mut entry = kept(true);
        assert!(!entry.look_at(&mixed(&format!("{text}{pdf}"))));
        assert_eq!(
            (entry.has_attachments, entry.invite),
            (Some(true), Some(false))
        );
        // Nothing attached: the same.
        let mut entry = kept(false);
        assert!(!entry.look_at(&outline(text)));
        assert_eq!(
            (entry.has_attachments, entry.invite),
            (Some(false), Some(false))
        );
        // Never looked at: only what shows is a change.
        let mut entry = kept(false);
        entry.has_attachments = None;
        assert!(!entry.look_at(&outline(text)));
        entry.has_attachments = None;
        entry.invite = None;
        assert!(entry.look_at(&mixed(&format!("{text}{pdf}{ics}"))));
        assert_eq!(
            (entry.has_attachments, entry.invite),
            (Some(true), Some(true))
        );
    }

    #[test]
    fn bodystructure_leaves_out_images_in_the_body_and_reads_nested_parts() {
        // related( alternative(text, html), the logo inline with a Content-ID ): no files.
        let logo = r#"((("TEXT" "PLAIN" ("CHARSET" "utf-8") NIL NIL "7BIT" 12 1 NIL NIL NIL NIL)("TEXT" "HTML" ("CHARSET" "utf-8") NIL NIL "7BIT" 40 2 NIL NIL NIL NIL) "ALTERNATIVE" ("BOUNDARY" "b3") NIL NIL NIL)("IMAGE" "PNG" ("NAME" "logo.png") "<logo1>" NIL "BASE64" 900 NIL ("INLINE" ("FILENAME" "logo.png")) NIL NIL) "RELATED" ("BOUNDARY" "b2") NIL NIL NIL)"#;
        assert!(!attached(logo));
        // mixed( that, a photo inline without a Content-ID ): the photo is a file.
        let photo = format!(
            r#"({logo}("IMAGE" "JPEG" ("NAME" "photo.jpg") NIL NIL "BASE64" 9000 NIL ("INLINE" ("FILENAME" "photo.jpg")) NIL NIL) "MIXED" ("BOUNDARY" "b1") NIL NIL NIL)"#
        );
        assert!(attached(&photo));
        // A forwarded message named as a file is one.
        let named = r#"(("TEXT" "PLAIN" NIL NIL NIL "7BIT" 12 1 NIL NIL NIL NIL)("MESSAGE" "RFC822" NIL NIL NIL "7BIT" 800 ("Mon, 1 Dec 2025 10:00:00 +0000" "Fwd" NIL NIL NIL NIL NIL NIL NIL "<f@x>") ("TEXT" "PLAIN" NIL NIL NIL "7BIT" 10 1 NIL NIL NIL NIL) 12 NIL ("ATTACHMENT" ("FILENAME" "fwd.eml")) NIL NIL) "MIXED" ("BOUNDARY" "b1") NIL NIL NIL)"#;
        assert!(attached(named));
        // One shown in the message, unnamed: what is inside it is not looked at, as the
        // reader does not list it.
        let inside = r#"(("TEXT" "PLAIN" NIL NIL NIL "7BIT" 12 1 NIL NIL NIL NIL)("MESSAGE" "RFC822" NIL NIL NIL "7BIT" 800 ("Mon, 1 Dec 2025 10:00:00 +0000" "Fwd" NIL NIL NIL NIL NIL NIL NIL "<f@x>") ("APPLICATION" "PDF" ("NAME" "inner.pdf") NIL NIL "BASE64" 10 NIL ("ATTACHMENT" ("FILENAME" "inner.pdf")) NIL NIL) 12 NIL ("INLINE" NIL) NIL NIL) "MIXED" ("BOUNDARY" "b1") NIL NIL NIL)"#;
        assert!(!attached(inside));
        // Outlook's signature images: related( html, images with a Content-ID and a name
        // but no disposition, or one called an attachment ): no files.
        let outlook = r#"(("TEXT" "HTML" ("CHARSET" "utf-8") NIL NIL "7BIT" 40 2 NIL NIL NIL NIL)("IMAGE" "PNG" ("NAME" "image001.png") "<image001.png@01DD8631.E3EDE0C0>" NIL "BASE64" 2000 NIL NIL NIL NIL)("IMAGE" "PNG" ("NAME" "image002.png") "<image002.png@01DD8631.E3EDE0C0>" NIL "BASE64" 4000 NIL ("ATTACHMENT" ("FILENAME" "image002.png")) NIL NIL) "RELATED" ("BOUNDARY" "b2") NIL NIL NIL)"#;
        assert!(!attached(outlook));
        // mixed( that, an image with a Content-ID outside the related part ): a file.
        let beside = format!(
            r#"({outlook}("IMAGE" "PNG" ("NAME" "image003.png") "<image003.png@01DD8631.E3EDE0C0>" NIL "BASE64" 1000 NIL NIL NIL NIL) "MIXED" ("BOUNDARY" "b1") NIL NIL NIL)"#
        );
        assert!(attached(&beside));
    }

    #[test]
    fn the_row_fetch_asks_for_the_parts_outline() {
        assert!(ROW_FETCH.contains("BODYSTRUCTURE"));
        assert!(ROW_FETCH.starts_with('(') && ROW_FETCH.ends_with(')'));
        assert!(ROW_FETCH.contains(&format!("<0.{ROW_TEXT_BYTES}>")));
    }

    #[test]
    fn the_servers_previews_are_read_quoted_literal_or_nil() {
        let reply = b"* 1 FETCH (UID 4 PREVIEW \"Lunch at \\\"noon\\\"?\")\r\n\
                      * 2 FETCH (UID 7 PREVIEW {10}\r\nCaf\xc3\xa9 open)\r\n\
                      * 3 FETCH (UID 9 PREVIEW NIL)\r\n\
                      * 4 FETCH (FLAGS (\\Seen) UID 12)\r\n\
                      * 5 EXISTS\r\n";
        assert_eq!(
            previews(reply),
            vec![(4, "Lunch at \"noon\"?".into()), (7, "Café open".into())]
        );
    }

    #[test]
    fn the_server_is_asked_for_a_preview_only_when_the_start_said_little() {
        let full = vec![b'x'; ROW_TEXT_BYTES];
        let short = b"Hi".as_slice();
        assert!(preview_due(true, "", Some(&full), None).is_some());
        assert!(preview_due(true, "Delta", Some(&full), None).is_some());
        // The whole text was there, or the preview says enough, or the server can't.
        assert!(preview_due(true, "Hi", Some(short), None).is_none());
        let long = "Your flight to Lisbon is confirmed, see the details below";
        assert!(preview_due(true, long, Some(&full), None).is_none());
        assert!(preview_due(false, "", Some(&full), None).is_none());
    }

    /// A sign-in that hands out `token` for Graph, or none (no `Mail.Send`).
    struct Sender(Option<&'static str>);

    impl crate::graph::Bearer for Sender {
        fn token(&self) -> Result<Option<String>> {
            Ok(self.0.map(str::to_string))
        }

        fn refused(&self, _: &str) {}
    }

    const MICROSOFT_MAIL: &[u8] = b"From: me@contoso.com\r\nTo: ana@example.com\r\nBcc: hidden@example.com\r\nMessage-ID: <s@contoso.com>\r\n\r\nHi\r\n";

    /// `send_microsoft` with an SMTP that answers `smtp`: what it returned, and what SMTP
    /// was given.
    fn sent_microsoft(
        access: Sender,
        message: &[u8],
        smtp: fn() -> Result<()>,
    ) -> (Result<bool>, Option<Vec<u8>>) {
        let given = std::cell::RefCell::new(None);
        let result = send_microsoft(&access, None, message, |raw| {
            *given.borrow_mut() = Some(raw);
            smtp()
        });
        (result, given.into_inner())
    }

    #[test]
    fn a_microsoft_account_sends_through_graph_which_files_it_in_sent() {
        use crate::fetching::serve::{Reply, Server};
        let server = Server::start(&["graph.microsoft.com"]);
        server.reply("/v1.0/me/sendMail", Reply::status(202));
        let (sent, smtp) = sent_microsoft(Sender(Some("a")), MICROSOFT_MAIL, || Ok(()));
        assert!(sent.unwrap(), "filed by Graph");
        assert_eq!(smtp, None, "never over SMTP too");
        assert_eq!(server.requests(), 1);
    }

    #[test]
    fn a_microsoft_account_graph_did_not_take_sends_over_smtp_without_bcc() {
        use crate::fetching::serve::{Reply, Server};
        let server = Server::start(&["graph.microsoft.com"]);
        let without_bcc = crate::mail::without_bcc(MICROSOFT_MAIL);
        // A sign-in never asked for Mail.Send: Graph is never asked.
        let (sent, smtp) = sent_microsoft(Sender(None), MICROSOFT_MAIL, || Ok(()));
        assert!(!sent.unwrap(), "filed by Nimbra");
        assert_eq!(smtp.as_deref(), Some(without_bcc.as_slice()));
        assert_eq!(server.requests(), 0);
        // Graph refusing it (nothing was sent).
        server.reply(
            "/v1.0/me/sendMail",
            Reply::json(
                403,
                &serde_json::json!({"error": {"code": "ErrorAccessDenied"}}),
            ),
        );
        let (sent, smtp) = sent_microsoft(Sender(Some("a")), MICROSOFT_MAIL, || Ok(()));
        assert!(!sent.unwrap());
        assert_eq!(smtp.as_deref(), Some(without_bcc.as_slice()));
        // Too large for Graph.
        let large = [MICROSOFT_MAIL, &vec![b'a'; 4_000_000]].concat();
        let (sent, smtp) = sent_microsoft(Sender(Some("a")), &large, || Ok(()));
        assert!(!sent.unwrap() && smtp.is_some());
        assert_eq!(server.requests(), 1);
    }

    #[test]
    fn graph_failing_once_it_may_have_sent_it_is_never_sent_again_over_smtp() {
        use crate::fetching::serve::{Reply, Server};
        let server = Server::start(&["graph.microsoft.com"]);
        server.reply("/v1.0/me/sendMail", Reply::status(504));
        let (sent, smtp) = sent_microsoft(Sender(Some("a")), MICROSOFT_MAIL, || Ok(()));
        assert!(sent.unwrap_err().is::<crate::mail::MayHaveArrived>());
        assert_eq!(smtp, None);
    }

    #[test]
    fn smtp_turned_off_says_what_would_send_it() {
        use crate::fetching::serve::{Reply, Server};
        let server = Server::start(&["graph.microsoft.com"]);
        let off = || Err(crate::smtp::TurnedOff.into());
        // Without Mail.Send: signing in again would let Graph send it.
        let (sent, _) = sent_microsoft(Sender(None), MICROSOFT_MAIL, off);
        assert!(sent.unwrap_err().is::<crate::smtp::TurnedOff>());
        // With it, signing in again would not help: why Graph did not take it.
        let large = [MICROSOFT_MAIL, &vec![b'a'; 4_000_000]].concat();
        let error = sent_microsoft(Sender(Some("a")), &large, off)
            .0
            .unwrap_err();
        assert!(!error.is::<crate::smtp::TurnedOff>());
        assert!(error.to_string().contains("too large"), "{error}");
        server.reply(
            "/v1.0/me/sendMail",
            Reply::json(
                403,
                &serde_json::json!({"error": {"code": "ErrorAccessDenied"}}),
            ),
        );
        let error = sent_microsoft(Sender(Some("a")), MICROSOFT_MAIL, off)
            .0
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "Microsoft Graph refused the request (403 ErrorAccessDenied)"
        );
        // Any other SMTP failure is SMTP's.
        let (sent, _) = sent_microsoft(Sender(None), MICROSOFT_MAIL, || Err(anyhow!("busy")));
        assert_eq!(sent.unwrap_err().to_string(), "busy");
    }

    /// A shared mailbox read as a whole, of an account on `imap.example.com` (STARTTLS, so
    /// a scripted sign-in reads no greeting).
    fn shared_support() -> Client {
        let servers = Servers {
            username: "me@example.com".into(),
            imap: crate::servers::Server::new("imap.example.com", 143, Security::StartTls),
            smtp: crate::servers::Server::new("smtp.example.com", 587, Security::StartTls),
        };
        Client::shared_mailbox(
            "a1b2c3".into(),
            "support@example.com".into(),
            &servers,
            Credential::Password("unused".into()),
        )
    }

    #[test]
    fn a_shared_mailbox_signs_in_with_the_users_token_as_its_own_address() {
        use base64::Engine as _;
        let client = shared_support();
        assert_eq!(client.servers.username, "support@example.com");
        assert_eq!(client.servers.imap.host, "imap.example.com");
        let caps = "* CAPABILITY IMAP4rev1 AUTH=XOAUTH2\r\na1 OK done\r\n";
        let (result, sent) = scripted_sign_in_to(
            &client.servers,
            &format!("{caps}+ \r\na2 OK AUTHENTICATE completed.\r\n"),
            &Secret::Bearer("EwBdelegate".into()),
        );
        assert!(result.is_ok(), "{result:?}");
        let initial = base64::engine::general_purpose::STANDARD
            .encode("user=support@example.com\x01auth=Bearer EwBdelegate\x01\x01");
        assert_eq!(
            sent,
            format!("a1 CAPABILITY\r\na2 AUTHENTICATE XOAUTH2\r\n{initial}\r\n")
        );
    }

    #[test]
    fn a_whole_shared_mailbox_lists_every_folder_as_its_own_with_its_role() {
        use crate::mail::Role as R;
        let place = shared_support().delegate.clone().unwrap();
        let folders = whole_mailbox(
            vec![
                Folder::own("INBOX", Role::Inbox),
                Folder::own("Sent Items", Role::Sent),
                Folder::own("Drafts", Role::Drafts),
                Folder::own("Deleted Items", Role::Trash),
                Folder::own("Junk Email", Role::Junk),
                Folder::own("Archive", Role::Archive),
                Folder::own("Clients", Role::Label),
                Folder::own("[Gmail]/All Mail", Role::All),
            ],
            &place,
        );
        let roles: Vec<(&str, Option<R>)> = folders
            .iter()
            .map(|f| {
                assert_eq!(f.role, Role::Shared, "{}", f.name);
                let shared = f.shared.as_ref().unwrap();
                assert_eq!(shared.group, "a1b2c3");
                assert_eq!(shared.name, "support@example.com");
                (f.name.as_str(), shared.role)
            })
            .collect();
        assert_eq!(
            roles,
            [
                ("INBOX", Some(R::Inbox)),
                ("Sent Items", Some(R::Sent)),
                ("Drafts", Some(R::Drafts)),
                ("Deleted Items", Some(R::Trash)),
                ("Junk Email", Some(R::Spam)),
                ("Archive", Some(R::Archive)),
                ("Clients", None),
            ]
        );
        // None is the account's own: no system label, so its rows stay out of the
        // account's mailboxes, and each is a label of the shared mailbox.
        assert!(folders.iter().all(|f| f.label().starts_with('f')));
        let labels: Vec<Label> = folders
            .iter()
            .cloned()
            .map(|f| {
                folder_label(
                    f,
                    &Hierarchy::default(),
                    &Namespaces::default(),
                    false,
                    "outlook.office365.com",
                )
            })
            .collect();
        assert_eq!(labels[0].id, label_id("INBOX"));
        assert_eq!(labels[0].name, "INBOX");
        assert!(labels.iter().all(|l| l.shared.is_some() && !l.fixed));
        // Inside it, its Inbox, Trash, Spam and Archive act as its own (`in_place`).
        let inside = in_place(&folders, Some("a1b2c3"));
        for role in [Role::Inbox, Role::Trash, Role::Junk, Role::Archive] {
            assert_eq!(
                inside.iter().filter(|f| f.role == role).count(),
                1,
                "{role:?}"
            );
        }
        assert!(in_place(&folders, None).is_empty());
    }

    #[test]
    fn a_refused_shared_mailbox_is_unavailable_and_never_signed_out() {
        let refusals = crate::watching::Refusals::default();
        let refused: Result<()> = Err(anyhow!(SignedOut {
            account: "a1b2c3".into(),
        })
        .context(ServerSaid("AUTHENTICATE failed.".into())));
        let error = delegate_refused(refused, "support@example.com", &refusals).unwrap_err();
        assert!(!error.chain().any(|e| e.is::<SignedOut>()), "{error:#}");
        assert_eq!(
            error.downcast_ref::<crate::delegated::Unavailable>(),
            Some(&crate::delegated::Unavailable {
                address: "support@example.com".into()
            })
        );
        assert_eq!(
            error.to_string(),
            "Microsoft didn't let you open support@example.com. Check that you have Full Access to it and that IMAP is on for it (your admin can check both). A new permission can take up to an hour to work."
        );
        assert!(refusals.holding());
        // Anything else is as it was: a busy server is not a refusal.
        let busy: Result<()> = Err(anyhow!(RateLimited));
        let refusals = crate::watching::Refusals::default();
        let error = delegate_refused(busy, "support@example.com", &refusals).unwrap_err();
        assert!(error.is::<RateLimited>());
        assert!(!refusals.holding());
        // While it waits after a refusal, nothing is asked of the server.
        let client = shared_support();
        client.refusals.refused();
        let error = client.open().err().unwrap();
        assert!(error.is::<crate::delegated::Unavailable>(), "{error:#}");
        assert!(!error.chain().any(|e| e.is::<SignedOut>()));
    }

    #[test]
    fn the_threads_an_index_kept_are_read_back() {
        let store = Store::temp();
        assert!(indexed_threads(&store).is_empty());
        let mut state = State::default();
        let mut inbox = Indexed::default();
        inbox.messages.insert(1, entry("<a@x>", "t1", 1, true));
        inbox.messages.insert(2, entry("<b@x>", "t2", 2, true));
        let mut sent = Indexed::default();
        sent.messages.insert(9, entry("<c@x>", "t1", 3, true));
        state.folders.insert("INBOX".into(), inbox);
        state.folders.insert("Sent".into(), sent);
        store.save(INDEX, &state).unwrap();
        assert_eq!(indexed_threads(&store), ["t1", "t2"]);
    }
}

/// Against real servers, when asked for (`cargo test -- --ignored live`): IMAP on
/// localhost:10993 and SMTP on localhost:10587 (STARTTLS), any user with password "pass",
/// their CA in NIMBRA_TEST_CA. See tasks/todo.md for the containers.
#[cfg(test)]
mod live {
    use super::*;
    use crate::servers::Server;

    fn client(user: &str) -> Client {
        client_with(user, "pass")
    }

    fn client_with(user: &str, password: &str) -> Client {
        let port = std::env::var("NIMBRA_TEST_IMAP_PORT")
            .ok()
            .and_then(|port| port.parse().ok())
            .unwrap_or(10993);
        let servers = Servers {
            username: user.to_string(),
            imap: Server::new("localhost", port, Security::Tls),
            smtp: Server::new("localhost", 10587, Security::StartTls),
        };
        Client::new(
            "acct".into(),
            user.to_string(),
            servers,
            Credential::Password(password.into()),
        )
    }

    #[test]
    #[ignore]
    fn live_a_refused_password_is_not_sent_again_until_its_wait_ends() {
        let user = format!("r{}@example.org", std::process::id());
        let wrong = client_with(&user, "wrong");
        assert!(wrong.open().is_err_and(|e| e.is::<SignedOut>()));
        assert!(wrong.refusals.holding());
        // Held back: refused without asking, even a password that would work.
        let right = client(&user);
        right.refusals.refused();
        let began = Instant::now();
        assert!(right.open().is_err_and(|e| e.is::<SignedOut>()));
        assert!(began.elapsed() < Duration::from_millis(50));
        // Once the wait is over, it signs in, and the run of refusals ends.
        *right.refusals.0.lock().unwrap() = Some((1, Instant::now()));
        assert!(right.open().is_ok());
        assert!(right.refusals.0.lock().unwrap().is_none());
    }

    fn put(client: &Client, folder: &str, raw: &str, seen: bool) {
        client
            .with(false, |c| {
                let flags = if seen {
                    vec![::imap::types::Flag::Seen]
                } else {
                    vec![]
                };
                c.session
                    .append(folder, raw.as_bytes())
                    .flags(flags)
                    .finish()?;
                Ok(())
            })
            .unwrap();
    }

    fn mail(id: &str, subject: &str, extra: &str, body: &str) -> String {
        format!(
            "From: Ana <ana@example.com>\r\nTo: me@example.org\r\nSubject: {subject}\r\n\
             Date: Mon, 23 Nov 2026 10:00:00 +0000\r\nMessage-ID: {id}\r\n{extra}\
             MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n{body}\r\n"
        )
    }

    #[test]
    #[ignore]
    fn live_people_of_sent_and_received_mail_a_page_at_a_time() {
        let user = format!("p{}@example.org", std::process::id());
        let c = client(&user);
        for i in 0..PEOPLE_PAGE + 5 {
            let raw = format!(
                "From: {user}\r\nTo: \"Lima, Ana\" <ana{i}@example.com>\r\nCc: Bo <bo@example.com>\r\n\
                 Subject: s\r\nDate: Mon, 23 Nov 2026 10:00:00 +0000\r\nMessage-ID: <s{i}@x>\r\n\r\nHi\r\n"
            );
            put(&c, "Sent", &raw, true);
        }
        put(
            &c,
            "INBOX",
            &mail("<r1@x>", "Hello", "Cc: Cy <cy@example.com>\r\n", "Hi"),
            false,
        );

        let (first, next) = c.people_page(true, None).unwrap();
        assert_eq!(first.len(), PEOPLE_PAGE);
        assert!(first.iter().all(|m| m.sent));
        assert_eq!(first[0].to[0].name, "Lima, Ana");
        assert_eq!(first[0].cc[0].address, "bo@example.com");
        assert!(first[0].timestamp_ms > 0);
        let (rest, after) = c.people_page(true, next.as_deref()).unwrap();
        assert_eq!(rest.len(), 5);
        assert_eq!(after, None);
        let mut every: Vec<String> = first
            .iter()
            .chain(&rest)
            .map(|m| m.to[0].address.clone())
            .collect();
        every.sort();
        every.dedup();
        assert_eq!(
            every.len(),
            PEOPLE_PAGE + 5,
            "no message twice, none left out"
        );

        let (received, next) = c.people_page(false, None).unwrap();
        assert_eq!(next, None);
        assert_eq!(received.len(), 1);
        assert!(!received[0].sent);
        assert_eq!(received[0].from.address, "ana@example.com");
        assert_eq!(received[0].cc[0].address, "cy@example.com");
        // Read without marking it read.
        let (rows, _) = c.threads_page(View::Inbox, None, 30, None).unwrap();
        assert!(rows[0].unread);
        assert_eq!(rows[0].people[0].cc[0].address, "cy@example.com");
        assert!(c.people_page(true, Some("not a uid")).is_err());
    }

    /// A message opens while the connection is busy (a look at every folder can hold it
    /// for seconds): on the reader connection, without waiting.
    #[test]
    #[ignore]
    fn live_a_message_opens_while_the_connection_is_busy() {
        let user = format!("b{}x{}@example.org", std::process::id(), line!());
        let c = client(&user);
        put(&c, "INBOX", &mail("<busy@x>", "Hi", "", "Hello."), false);
        let (rows, _) = c.threads_page(View::Inbox, None, 30, None).unwrap();
        let busy = Duration::from_secs(3);
        std::thread::scope(|scope| {
            let (held, holding) = std::sync::mpsc::channel();
            let c = &c;
            scope.spawn(move || {
                c.with(true, |_| {
                    held.send(()).unwrap();
                    std::thread::sleep(busy);
                    Ok(())
                })
                .unwrap();
            });
            holding.recv().unwrap();
            let asked = Instant::now();
            let messages = c.thread(&rows[0].id).unwrap();
            assert_eq!(messages.len(), 1);
            assert!(asked.elapsed() < busy, "waited {:?}", asked.elapsed());
        });
    }

    /// Folders nest by path, whatever the server's separator: run it against the "/"
    /// Dovecot of `docs/testing.md`, and one with `separator = .` and `prefix = INBOX.`.
    #[test]
    #[ignore]
    fn live_folders_nest_by_path() {
        let user = format!("n{}x{}@example.org", std::process::id(), line!());
        let c = client(&user);
        let names = |c: &Client| -> Vec<String> {
            c.labels().unwrap().into_iter().map(|l| l.name).collect()
        };
        let clients = c.create_label("Clients").unwrap();
        let acme = c.create_label("Clients/Acme").unwrap();
        assert_eq!(acme.name, "Clients/Acme");
        let mut listed = names(&c);
        listed.retain(|n| n.starts_with("Clients"));
        assert_eq!(listed, ["Clients", "Clients/Acme"]);
        // Moved inside another folder (made on the way): Acme goes along.
        c.rename_label(&clients.id, "Work/Clients").unwrap();
        let listed = names(&c);
        assert!(listed.contains(&"Work/Clients".to_string()), "{listed:?}");
        assert!(
            listed.contains(&"Work/Clients/Acme".to_string()),
            "{listed:?}"
        );
        assert!(
            !listed.iter().any(|n| n.starts_with("Clients")),
            "{listed:?}"
        );
        // Not inside itself.
        let moved = c
            .labels()
            .unwrap()
            .into_iter()
            .find(|l| l.name == "Work/Clients")
            .unwrap();
        assert!(
            c.rename_label(&moved.id, "Work/Clients/Acme/Clients")
                .is_err()
        );
        // Back to the top.
        c.rename_label(&moved.id, "Customers").unwrap();
        let listed = names(&c);
        assert!(listed.contains(&"Customers/Acme".to_string()), "{listed:?}");
    }

    /// The background fill keeps mail in every folder, past the first sixty-odd, with its
    /// messages: it opens and is found by its words on the device.
    #[test]
    #[ignore]
    fn live_the_fill_keeps_every_folders_mail_with_its_messages() {
        use crate::mailstore::{MailStore, Step, backfill_step};
        let user = format!("k{}x{}@example.org", std::process::id(), line!());
        let c = client(&user);
        for n in 0..MAX_LABEL_FOLDERS + 10 {
            c.create_label(&format!("F{n:03}")).unwrap();
        }
        let last = format!("F{:03}", MAX_LABEL_FOLDERS + 9);
        put(
            &c,
            &last,
            &mail("<far@x>", "Far away", "", "Tangerine."),
            true,
        );
        put(
            &c,
            "INBOX",
            &mail("<near@x>", "Close by", "", "Hello."),
            true,
        );
        let db = MailStore::temp();
        db.set_window(crate::mailstore::Window::Everything).unwrap();
        let mut steps = 0;
        while backfill_step(&c, &db).unwrap() == Step::More {
            steps += 1;
            assert!(steps < 20);
        }
        let found = db
            .search(&Query::parse("Tangerine").unwrap(), 10, |_| None)
            .unwrap();
        assert_eq!(found.len(), 1);
        assert!(found[0].loaded);
        assert_eq!(db.counts().unwrap(), (2, 2));
        std::fs::remove_file(db.path()).ok();
    }

    /// A conversation in a folder past the first sixty-odd, with your reply in Sent: listed
    /// in Sent, its row still says that folder, so keeping the row there (the mail kept on
    /// the device) leaves it in the folder rather than taking it out.
    #[test]
    #[ignore]
    fn live_a_row_listed_elsewhere_keeps_a_far_folders_label() {
        let user = format!("r{}x{}@example.org", std::process::id(), line!());
        let c = client(&user);
        for n in 0..MAX_LABEL_FOLDERS + 10 {
            c.create_label(&format!("F{n:03}")).unwrap();
        }
        // One the server lists past the limit (`label_folders`).
        let near = c.with(false, |conn| c.label_folders(conn)).unwrap();
        let far = (0..MAX_LABEL_FOLDERS + 10)
            .map(|n| format!("F{n:03}"))
            .find(|name| !near.iter().any(|f| &f.name == name))
            .unwrap();
        put(&c, &far, &mail("<idea@x>", "Idea", "", "A thought."), false);
        let reply = mail("<re@x>", "Re: Idea", "References: <idea@x>\r\n", "Yes.")
            .replace("23 Nov 2026 10:00", "23 Nov 2026 11:00");
        put(&c, "Sent", &reply, true);
        let label = c
            .labels()
            .unwrap()
            .into_iter()
            .find(|l| l.name == far)
            .unwrap()
            .id;
        // Opened: the folder is indexed.
        let (rows, _) = c
            .threads_page(View::Label(0), Some(&label), 20, None)
            .unwrap();
        assert_eq!(rows.len(), 1);
        let (rows, _) = c.threads_page(View::Sent, None, 20, None).unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].labels.contains(&label), "{:?}", rows[0].labels);
        assert!(View::Label(0).takes(&rows[0], Some(&label)));
    }

    #[test]
    #[ignore]
    fn live_the_inbox_shows_after_one_fetch_and_fills_in_the_background() {
        let user = format!("f{}x{}@example.org", std::process::id(), line!());
        let c = client(&user);
        c.profile().unwrap();
        for n in 0..450 {
            put(
                &c,
                "INBOX",
                &mail(&format!("<b{n}@x>"), &format!("B{n}"), "", "."),
                true,
            );
        }
        let count = |c: &Client| c.state.lock().unwrap().folders["INBOX"].messages.len();

        // The first page needs the newest `FIRST` alone.
        let (rows, next) = c.threads_page(View::Inbox, None, 30, None).unwrap();
        assert_eq!(rows.len(), 30);
        // All the same date: every row is one of the newest `FIRST`.
        let newest = |r: &Summary| r.subject[1..].parse::<usize>().unwrap() >= 450 - FIRST;
        assert!(rows.iter().all(newest));
        assert!(next.is_some());
        assert_eq!(count(&c), FIRST);

        // Each look adds `MORE`, up to `WINDOW`, and no further.
        c.sync_watched(true).unwrap();
        assert_eq!(count(&c), FIRST + MORE);
        c.sync_watched(true).unwrap();
        c.sync_watched(true).unwrap();
        assert_eq!(count(&c), WINDOW);
    }

    #[test]
    #[ignore]
    fn live_an_inbox_thread_older_than_the_index_is_still_archived() {
        let user = format!("o{}x{}@example.org", std::process::id(), line!());
        let c = client(&user);
        c.profile().unwrap();
        // A day apart, oldest first, as an inbox gathers them.
        let first = chrono::DateTime::parse_from_rfc2822("Mon, 1 Jan 2024 10:00:00 +0000").unwrap();
        for n in 0..450 {
            let at = first + chrono::Duration::days(n);
            let raw = mail(&format!("<o{n}@x>"), &format!("O{n}"), "", ".")
                .replace("Mon, 23 Nov 2026 10:00:00 +0000", &at.to_rfc2822());
            c.with(false, |x| {
                x.session
                    .append("INBOX", raw.as_bytes())
                    .flag(::imap::types::Flag::Seen)
                    .internal_date(at)
                    .finish()?;
                Ok(())
            })
            .unwrap();
        }
        // The app knows the oldest thread from before (its own store, or a list paged to
        // the end on another device): this index has only the inbox's newest `WINDOW`.
        let id = {
            let other = client(&user);
            let mut next: Option<String> = None;
            let mut oldest = None;
            loop {
                let (rows, more) = other
                    .threads_page(View::Inbox, None, 100, next.as_deref())
                    .unwrap();
                oldest = rows
                    .into_iter()
                    .find(|r| r.subject == "O0")
                    .map(|r| r.id)
                    .or(oldest);
                next = more;
                if next.is_none() {
                    break;
                }
            }
            oldest.expect("the oldest thread listed")
        };
        c.threads_page(View::Inbox, None, 30, None).unwrap();
        for _ in 0..3 {
            c.sync_watched(true).unwrap();
        }
        let known = |c: &Client| {
            let state = c.state.lock().unwrap();
            state.folders["INBOX"]
                .messages
                .values()
                .any(|e| e.thread == id)
        };
        assert!(!known(&c), "the oldest thread is past the index");

        // Done goes to the server, rather than being answered as gone.
        c.change(&id, Change::Archive).unwrap();
        assert_eq!(held(&c, &["INBOX", "Archive"]), vec![449, 1]);
    }

    #[test]
    #[ignore]
    fn live_a_preview_the_start_of_the_text_could_not_make_is_made_again() {
        let user = format!("f{}x{}@example.org", std::process::id(), line!());
        let c = client(&user);
        c.profile().unwrap();
        // HTML alone, its first bytes all styles.
        let styles = ".a{color:#123456}\r\n".repeat(150);
        let html = format!(
            "From: Shop <shop@example.com>\r\nTo: me@example.org\r\nSubject: Sale\r\n\
             Date: Mon, 23 Nov 2026 10:00:00 +0000\r\nMessage-ID: <sale@x>\r\n\
             MIME-Version: 1.0\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n\
             <html><head><style>{styles}</style></head>\
             <body><p>Last call for the winter sale.</p></body></html>\r\n"
        );
        put(&c, "INBOX", &html, true);
        // A text version that is only links; its HTML version has the words.
        let links = "https://click.example.com/u/?qs=4f9a8b7c6d5e4f3a2b1c0d9e8f7a6b\r\n".repeat(40);
        let flight = format!(
            "From: Air <air@example.com>\r\nTo: me@example.org\r\nSubject: Flight\r\n\
             Date: Mon, 23 Nov 2026 10:00:00 +0000\r\nMessage-ID: <flight@x>\r\n\
             MIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=b\r\n\r\n\
             --b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{links}\
             --b\r\nContent-Type: text/html; charset=utf-8\r\n\
             Content-Transfer-Encoding: quoted-printable\r\n\r\n\
             <p style=3D\"color:red\">Your flight to Lisbon is confirmed.</p>\r\n--b--\r\n"
        );
        put(&c, "INBOX", &flight, true);
        put(&c, "INBOX", &mail("<lunch@x>", "Lunch", "", "Lunch?"), true);
        let snippet = |subject: &str| {
            let (rows, _) = c.threads_page(View::Inbox, None, 30, None).unwrap();
            rows.into_iter()
                .find(|r| r.subject == subject)
                .unwrap()
                .snippet
        };
        assert_eq!(snippet("Sale"), "");
        assert_eq!(snippet("Flight"), "");
        assert_eq!(snippet("Lunch"), "Lunch?");

        let start = c.state.lock().unwrap().seq.to_string();
        let changes = c.history(&start).unwrap();
        assert_eq!(changes.threads.len(), 2);
        assert_eq!(snippet("Sale"), "Last call for the winter sale.");
        assert_eq!(snippet("Flight"), "Your flight to Lisbon is confirmed.");
        // Asked once.
        let state = c.state.lock().unwrap();
        let mut entries = state.folders["INBOX"].messages.values();
        assert!(entries.all(|e| e.preview_due.is_none()));
    }

    #[test]
    #[ignore]
    fn live_a_quiet_connection_that_was_dropped_is_opened_again() {
        let user = format!("f{}x{}@example.org", std::process::id(), line!());
        let c = client(&user);
        c.profile().unwrap();
        // Quiet for longer than `PROBE_AFTER`, and cut meanwhile without a word.
        {
            let mut slot = c.connection.lock().unwrap();
            let connection = slot.as_mut().unwrap();
            connection.used = Instant::now() - PROBE_AFTER - Duration::from_secs(1);
            let socket = connection.socket.as_ref().unwrap();
            socket.shutdown(std::net::Shutdown::Both).unwrap();
        }
        let started = Instant::now();
        c.threads_page(View::Inbox, None, 30, None).unwrap();
        assert!(started.elapsed() < PROBE_WAIT + Duration::from_secs(5));
    }

    #[test]
    #[ignore]
    fn live_a_large_folder_is_indexed_a_window_at_a_time_by_position() {
        let user = format!("f{}x{}@example.org", std::process::id(), line!());
        let c = client(&user);
        c.profile().unwrap();
        for n in 0..700 {
            put(
                &c,
                "Archive",
                &mail(&format!("<w{n}@x>"), &format!("M{n}"), "", "."),
                true,
            );
        }
        let archive = Folder {
            name: "Archive".into(),
            role: Role::Archive,
            shared: None,
        };
        let known = |c: &Client| c.state.lock().unwrap().folders["Archive"].clone();
        c.with(false, |conn| c.sync_folder(conn, &archive)).unwrap();
        let first = known(&c);
        assert_eq!(first.messages.len(), FIRST);
        assert!(!first.complete);

        // The oldest known goes: the next window is found by UID instead, all the same.
        c.with(false, |conn| {
            Client::select(conn, "Archive")?;
            conn.session
                .uid_store(first.oldest.to_string(), "+FLAGS (\\Deleted)")?;
            conn.session.expunge()?;
            Ok(())
        })
        .unwrap();
        while c
            .with(false, |conn| c.extend_folder(conn, &archive))
            .unwrap()
        {}
        let all: HashSet<u32> = c
            .with(false, |conn| {
                Client::select(conn, "Archive")?;
                Ok(conn.session.uid_search("ALL")?)
            })
            .unwrap();
        let last = known(&c);
        assert!(last.complete);
        assert_eq!(all.len(), 699);
        // Every message there is indexed (the one that went, kept until the next look).
        assert!(all.iter().all(|uid| last.messages.contains_key(uid)));
        assert_eq!(last.oldest, *all.iter().min().unwrap());
    }

    #[test]
    #[ignore]
    fn live_the_inbox_shows_before_other_folders_are_indexed() {
        let user = format!("f{}x{}@example.org", std::process::id(), line!());
        let c = client(&user);
        let (_, start) = c.profile().unwrap();
        let work = c.create_label("Work").unwrap();
        let raw = mail("<f1@x>", "Plans", "", "Soon.");
        put(&c, "INBOX", &raw, true);
        put(&c, "Work", &raw, true);

        // The first page waits for the inbox, not for Sent, Drafts or Work.
        let (rows, _) = c.threads_page(View::Inbox, None, 30, None).unwrap();
        let plans = rows.iter().find(|r| r.subject == "Plans").unwrap();
        assert!(!plans.labels.contains(&work.id), "{:?}", plans.labels);
        let indexed = |c: &Client, name: &str| c.state.lock().unwrap().folders.contains_key(name);
        assert!(!indexed(&c, "Work"));

        // A look for changes indexes it, and says the thread changed: its row has Work now.
        let changes = c.history(&start).unwrap();
        assert!(indexed(&c, "Work"));
        assert!(changes.threads.contains(&plans.id), "{changes:?}");
        let again = c.summary(&plans.id, false).unwrap();
        assert!(again.labels.contains(&work.id), "{:?}", again.labels);
    }

    #[test]
    #[ignore]
    fn live_a_whole_mailbox() {
        let user = format!("t{}@example.org", std::process::id());
        let c = client(&user);
        assert!(check_login(&c.servers, Credential::Password("pass".into())).is_ok());
        assert!(
            check_login(&c.servers, Credential::Password("wrong".into()))
                .is_err_and(|e| e.is::<SignedOut>()),
            "a wrong password is a sign-in to fix"
        );
        let (email, start) = c.profile().unwrap();
        assert_eq!(email, user);

        // Two messages of one thread in the inbox, one unread; a reply in Sent.
        put(
            &c,
            "INBOX",
            &mail("<1@x>", "Trip", "", "Shall we go?"),
            true,
        );
        put(
            &c,
            "INBOX",
            &mail(
                "<2@x>",
                "Re: Trip",
                "In-Reply-To: <1@x>\r\nReferences: <1@x>\r\n",
                "Yes, Friday.",
            ),
            false,
        );
        put(
            &c,
            "Sent",
            &mail(
                "<3@x>",
                "Re: Trip",
                "In-Reply-To: <2@x>\r\nReferences: <1@x> <2@x>\r\n",
                "Great.",
            ),
            true,
        );
        put(
            &c,
            "INBOX",
            &mail("<4@x>", "Invoice", "", "Due soon."),
            true,
        );

        let (rows, _) = c.threads_page(View::Inbox, None, 30, None).unwrap();
        assert_eq!(
            rows.len(),
            2,
            "{:?}",
            rows.iter().map(|r| &r.subject).collect::<Vec<_>>()
        );
        let trip = rows.iter().find(|r| r.subject == "Trip").unwrap();
        // The first page did not wait for Sent: the reply is in the thread once opened,
        // and on its row after.
        assert_eq!(trip.message_count, 2);
        let messages = c.thread(&trip.id).unwrap();
        assert_eq!(messages.len(), 3);
        let (rows, _) = c.threads_page(View::Inbox, None, 30, None).unwrap();
        let trip = rows.iter().find(|r| r.subject == "Trip").unwrap();
        assert_eq!(trip.message_count, 3);
        assert!(trip.unread);
        assert!(trip.labels.contains(&"SENT".to_string()));
        assert_eq!(trip.snippet, "Great.");
        assert_eq!(messages[0].message_id, "<1@x>");
        // The reply in Sent is the account's own copy; what arrived in INBOX is not.
        let own: Vec<(&str, bool)> = messages
            .iter()
            .map(|m| (m.message_id.as_str(), m.own_copy))
            .collect();
        assert_eq!(own, [("<1@x>", false), ("<2@x>", false), ("<3@x>", true)]);

        // The feed sees a new unread message arriving.
        let changes = c.history(&start).unwrap();
        let at = changes.latest.clone();
        put(
            &c,
            "INBOX",
            &mail(
                "<5@x>",
                "Re: Trip",
                "In-Reply-To: <3@x>\r\nReferences: <1@x> <3@x>\r\n",
                "See you.",
            ),
            false,
        );
        let changes = c.history(&at).unwrap();
        assert_eq!(changes.new_unread_inbox, vec![trip.id.clone()]);

        // Read, star, archive (Done), back.
        c.change(&trip.id, Change::MarkRead).unwrap();
        c.change(&trip.id, Change::Star).unwrap();
        let row = c.summary(&trip.id, false).unwrap();
        assert!(!row.unread && row.starred);
        c.change(&trip.id, Change::Archive).unwrap();
        let (inbox, _) = c.threads_page(View::Inbox, None, 30, None).unwrap();
        assert!(!inbox.iter().any(|r| r.id == trip.id));
        let (done, _) = c.threads_page(View::Done, None, 30, None).unwrap();
        assert!(
            done.iter().any(|r| r.id == trip.id),
            "archived mail is in Done"
        );
        c.change(&trip.id, Change::Unarchive).unwrap();
        let (inbox, _) = c.threads_page(View::Inbox, None, 30, None).unwrap();
        assert!(inbox.iter().any(|r| r.id == trip.id));
        let (starred, _) = c.threads_page(View::Starred, None, 30, None).unwrap();
        assert!(starred.iter().any(|r| r.id == trip.id));

        // Back from a snooze: out of Done into the inbox, unread; the reply stays in Sent
        // only, and nothing is left behind in Archive.
        c.change(&trip.id, Change::Archive).unwrap();
        c.relabel(&trip.id, &["INBOX", "UNREAD"], &[]).unwrap();
        let row = c.summary(&trip.id, false).unwrap();
        assert!(row.unread && row.labels.contains(&"INBOX".to_string()));
        let (done, _) = c.threads_page(View::Done, None, 30, None).unwrap();
        assert!(
            !done.iter().any(|r| r.id == trip.id),
            "a copy stayed in Archive"
        );
        let copied = c
            .with(true, |conn| {
                conn.selected = None;
                conn.session.examine("INBOX")?;
                Ok(conn
                    .session
                    .uid_search("HEADER Message-ID \"<3@x>\"")?
                    .len())
            })
            .unwrap();
        assert_eq!(copied, 0, "the user's own reply was copied into the inbox");

        // Labels are folders.
        let label = c.create_label("Reisen & Pläne").unwrap();
        assert!(
            c.labels()
                .unwrap()
                .iter()
                .any(|l| l.name == "Reisen & Pläne")
        );
        c.add_label(&trip.id, &label.id).unwrap();
        let row = c.summary(&trip.id, false).unwrap();
        assert!(row.labels.contains(&label.id) && row.labels.contains(&"INBOX".to_string()));
        assert!(
            !c.folders_only(),
            "a server that copies is not one folder per message"
        );
        let (in_label, _) = c
            .threads_page(View::Label(0), Some(&label.id), 30, None)
            .unwrap();
        assert!(in_label.iter().any(|r| r.id == trip.id));
        c.remove_label(&trip.id, &label.id).unwrap();
        assert!(
            !c.summary(&trip.id, false)
                .unwrap()
                .labels
                .contains(&label.id)
        );
        c.rename_label(&label.id, "Travel").unwrap();
        let travel = c
            .labels()
            .unwrap()
            .into_iter()
            .find(|l| l.name == "Travel")
            .unwrap();
        c.delete_label(&travel.id).unwrap();
        assert!(c.labels().unwrap().is_empty());

        // Trash and back to where it was.
        let invoice = inbox
            .iter()
            .find(|r| r.subject == "Invoice")
            .unwrap()
            .id
            .clone();
        c.change(&invoice, Change::Trash).unwrap();
        let (trash, _) = c.threads_page(View::Trash, None, 30, None).unwrap();
        assert!(trash.iter().any(|r| r.id == invoice));
        c.change(&invoice, Change::Untrash).unwrap();
        let (inbox, _) = c.threads_page(View::Inbox, None, 30, None).unwrap();
        assert!(inbox.iter().any(|r| r.id == invoice));

        // A draft: saved, saved over, read back, deleted.
        let draft = Outgoing {
            to: "bo@example.com".into(),
            bcc: "hidden@example.com".into(),
            subject: "Plans".into(),
            body: "First go".into(),
            ..Default::default()
        };
        let first = c.save_draft(None, &draft).unwrap();
        let second = c
            .save_draft(
                Some(&first.id),
                &Outgoing {
                    body: "Second go".into(),
                    ..draft.clone()
                },
            )
            .unwrap();
        let (drafts, _) = c.threads_page(View::Drafts, None, 30, None).unwrap();
        assert_eq!(drafts.len(), 1);
        // Where the save said it is: Drafts lists it in that thread, and its id reads it.
        assert_eq!(second.thread_id, drafts[0].id);
        let read = c.draft_for_thread(&drafts[0].id).unwrap();
        assert_eq!(read.id, second.id);
        assert_eq!(read.thread_id, drafts[0].id);
        assert!(read.body.contains("Second go"));
        assert!(read.bcc.contains("hidden@example.com"));
        let by_id = c.draft(&second.id).unwrap();
        assert_eq!(by_id.thread_id, second.thread_id);
        assert!(by_id.body.contains("Second go"));
        assert!(c.draft(&first.id).err().unwrap().is::<DraftGone>());
        c.delete_draft(&second.id).unwrap();
        let (drafts, _) = c.threads_page(View::Drafts, None, 30, None).unwrap();
        assert!(drafts.is_empty());

        // Sending: SMTP, then a copy in Sent without its Bcc.
        let sent = Outgoing {
            to: "bo@example.com".into(),
            bcc: "hidden@example.com".into(),
            subject: "Hello from IMAP".into(),
            body: "Sent over SMTP".into(),
            ..Default::default()
        };
        c.send_message(&sent).unwrap();
        let (rows, _) = c.threads_page(View::Sent, None, 30, None).unwrap();
        let row = rows
            .iter()
            .find(|r| r.subject == "Hello from IMAP")
            .expect("filed in Sent");
        let message = &c.thread(&row.id).unwrap()[0];
        assert!(!message.others.iter().any(|a| a.contains("hidden")));

        // Search.
        let (found, _) = c
            .threads_page(View::Search, Some("Friday"), 30, None)
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, trip.id);
        let (found, _) = c
            .threads_page(View::Search, Some("from:ana invoice"), 30, None)
            .unwrap();
        assert_eq!(found.len(), 1);

        // Counts, and the index kept over a new connection.
        let counts = c.counts(&["INBOX".to_string(), "DRAFT".to_string()]);
        assert!(counts.contains_key("INBOX"));
    }

    /// A look at every folder asks each one's numbers in one LIST-STATUS where the server
    /// has it, and opens only the folders where something moved: a flag changed elsewhere
    /// and mail filed there still come.
    #[test]
    #[ignore]
    fn live_a_look_opens_only_the_folders_where_something_moved() {
        let user = format!("ls{}@example.org", std::process::id());
        let c = client(&user);
        let names: Vec<String> = (0..10).map(|n| format!("Pile {n}")).collect();
        c.with(false, |connection| {
            for name in &names {
                connection.session.create(name)?;
            }
            Ok(())
        })
        .unwrap();
        for (n, name) in names.iter().enumerate() {
            put(
                &c,
                name,
                &mail(&format!("<ls{n}@x>"), "Filed", "", "Hi."),
                false,
            );
        }
        c.with(false, |connection| {
            for folder in c.folders(connection)? {
                c.sync_folder(connection, &folder)?;
            }
            Ok(())
        })
        .unwrap();
        c.sync_watched(true).unwrap();
        let before = commands_sent(&c);
        c.sync_watched(true).unwrap();
        let quiet = commands_since(&c, before);
        assert!(
            quiet <= 2,
            "{quiet} commands for a look where nothing moved"
        );

        // Read on another device, and new mail filed: both come with the next look, as
        // looks at folders where nothing moved cost nothing (not only every `SLOW_SYNC`).
        let other = client(&user);
        other
            .with(false, |connection| {
                connection.session.select("Pile 3")?;
                connection.session.uid_store("1:*", "+FLAGS (\\Seen)")?;
                Ok(())
            })
            .unwrap();
        put(
            &other,
            "Pile 7",
            &mail("<ls-new@x>", "Filed later", "", "Hi."),
            false,
        );
        c.sync_watched(false).unwrap();
        let state = c.state.lock().unwrap();
        assert!(state.folders["Pile 3"].messages.values().all(|e| e.seen));
        assert_eq!(state.folders["Pile 7"].messages.len(), 2);
    }

    /// A flag change and a message gone that the look never noticed (HIGHESTMODSEQ and the
    /// count did not move) are put right by the next sweep, and only that look pays for it.
    #[test]
    #[ignore]
    fn live_a_change_condstore_left_out_comes_with_the_next_sweep() {
        let user = format!("sw{}@example.org", std::process::id());
        let c = client(&user);
        for n in 0..4 {
            let raw = mail(&format!("<sw{n}@x>"), "Hi", "", "Hi.");
            put(&c, "INBOX", &raw, false);
        }
        elsewhere(&c, |s| {
            s.uid_store("2", "+FLAGS.SILENT (\\Deleted)")?;
            s.uid_expunge("2").map(drop)
        });
        c.threads_page(View::Inbox, None, 30, None).unwrap();
        c.sync_watched(true).unwrap();
        // (messages, read) in the index.
        let index = |c: &Client| {
            let state = c.state.lock().unwrap();
            let inbox = &state.folders["INBOX"].messages;
            (inbox.len(), inbox.values().filter(|e| e.seen).count())
        };
        assert_eq!(index(&c), (3, 0));
        // Missed changes, as the index sees them: read what the server has unread, and a
        // message the server no longer has, the count left as it was.
        let miss = |c: &Client, swept: u64| {
            let mut state = c.state.lock().unwrap();
            let inbox = state.folders.get_mut("INBOX").unwrap();
            inbox.messages.values_mut().for_each(|e| e.seen = true);
            let stray = inbox.messages[&1].clone();
            inbox.messages.insert(2, stray);
            inbox.swept = Some(swept);
        };
        miss(&c, now_secs());
        c.sync_watched(false).unwrap();
        assert_eq!(index(&c), (4, 4), "not due: nothing moved, nothing asked");
        miss(&c, now_secs() - SWEEP_EVERY.as_secs());
        c.sync_watched(false).unwrap();
        assert_eq!(index(&c), (3, 0), "the sweep put it right");
        let before = commands_sent(&c);
        c.sync_watched(false).unwrap();
        let quiet = commands_since(&c, before);
        assert!(quiet <= 2, "{quiet} commands for the look after a sweep");
    }

    /// An empty folder swept is not due again for `SWEEP_EVERY`: it has no newest flags to
    /// read, and would otherwise take one of a look's sweeps every time.
    #[test]
    #[ignore]
    fn live_an_empty_folder_swept_waits_for_its_next_sweep() {
        let user = format!("se{}@example.org", std::process::id());
        let c = client(&user);
        c.threads_page(View::Done, None, 30, None).unwrap();
        let long_ago = now_secs() - SWEEP_EVERY.as_secs();
        {
            let mut state = c.state.lock().unwrap();
            let archive = state.folders.get_mut("Archive").unwrap();
            assert!(archive.messages.is_empty() && archive.mod_seq.is_some());
            archive.swept = Some(long_ago);
        }
        c.sync_watched(false).unwrap();
        let state = c.state.lock().unwrap();
        let archive = &state.folders["Archive"];
        assert!(!sweep_due(archive, now_secs()), "{:?}", archive.swept);
    }

    #[test]
    #[ignore]
    fn live_scheduled_draft_recovers_only_the_copy_when_sent_was_missing() {
        use crate::scheduled::{self, Scheduled, SendReport};
        let user = format!("scheduled{}@example.org", std::process::id());
        let c = client(&user);
        let store = Arc::new(Store::temp());
        c.keep_rows_in(&store);
        let outgoing = Outgoing {
            to: "bo@example.com".into(),
            subject: "Scheduled recovery".into(),
            body: "Test".into(),
            ..Default::default()
        };
        let saved = c.save_draft(None, &outgoing).unwrap();
        scheduled::add(
            &store,
            Scheduled {
                draft_id: saved.id.clone(),
                at_ms: 0,
                subject: outgoing.subject,
                account: None,
            },
        )
        .unwrap();
        c.folders
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .retain(|f| f.role != Role::Sent);
        assert_eq!(
            scheduled::send_with_report(&store, &c, &saved.id),
            Some(SendReport::Sent(SentCopy::SavedLocally))
        );
        assert_eq!(scheduled::send(&store, &c, &saved.id), None);
        drop(c);
        let mut restarted = client(&user);
        restarted.servers.smtp.port = 1;
        restarted.keep_rows_in(&store);
        assert_eq!(restarted.retry_sent_copies(), Some(SentCopy::Confirmed));
        assert_eq!(restarted.retry_sent_copies(), None);
        let (rows, _) = restarted.threads_page(View::Sent, None, 30, None).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].subject, "Scheduled recovery");
    }

    #[test]
    #[ignore]
    fn live_interrupted_after_smtp_acceptance_recovers_before_the_first_imap_check() {
        let user = format!("interrupted{}@example.org", std::process::id());
        let (store, release) = Store::temp_held();
        drop(release);
        let c = client(&user);
        c.keep_rows_in(&store);
        let outgoing = Outgoing {
            to: "bo@example.com".into(),
            subject: "Accepted before filing".into(),
            body: "Test".into(),
            ..Default::default()
        };
        let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            crate::mail::when_delivered(|| panic!("stop before IMAP"), || c.send_message(&outgoing))
        }));
        assert!(interrupted.is_err());
        drop(c);
        let reopened = Arc::new(Store::temp_like(&store));
        assert_eq!(reopened.names("ok-sent-copy-").len(), 1);
        let mut restarted = client(&user);
        restarted.servers.smtp.port = 1;
        restarted.keep_rows_in(&reopened);
        assert_eq!(restarted.retry_sent_copies(), Some(SentCopy::Confirmed));
        assert_eq!(restarted.retry_sent_copies(), None);
        let (rows, _) = restarted.threads_page(View::Sent, None, 30, None).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].subject, "Accepted before filing");
    }

    #[test]
    #[ignore]
    fn live_missing_sent_keeps_a_recoverable_copy_after_smtp() {
        let user = format!("repro{}@example.org", std::process::id());
        let c = client(&user);
        let store = Arc::new(Store::temp());
        c.keep_rows_in(&store);
        c.open().unwrap();
        *c.folders.lock().unwrap() = Some(Vec::new());
        let outgoing = Outgoing {
            to: "bo@example.com".into(),
            subject: "Recover this copy".into(),
            body: "Test".into(),
            ..Default::default()
        };
        c.send_message(&outgoing).unwrap();
        assert_eq!(store.names("sent-copy-").len(), 1);
        drop(c);

        let mut restarted = client(&user);
        restarted.servers.smtp.port = 1; // No outgoing server during recovery.
        restarted.keep_rows_in(&store);
        *restarted.folders.lock().unwrap() = Some(Vec::new());
        assert_eq!(restarted.retry_sent_copies(), Some(SentCopy::Confirmed));
        assert_eq!(restarted.retry_sent_copies(), None);
        assert!(store.names("sent-copy-").is_empty());
        let (rows, _) = restarted.threads_page(View::Sent, None, 30, None).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].subject, "Recover this copy");
        restarted
            .with(true, |connection| {
                let folder = restarted.folder(connection, Role::Sent)?.unwrap();
                let mailbox = Client::select(connection, &folder.name)?;
                assert_eq!(mailbox.exists, 1);
                Ok(())
            })
            .unwrap();
    }

    /// A message just sent comes with the next look for changes, also while IDLE listens
    /// (when Sent is otherwise looked at only every `SLOW_SYNC`).
    #[test]
    #[ignore]
    fn live_a_sent_message_comes_with_the_next_look_while_idle_listens() {
        let user = format!("sent{}@example.org", std::process::id());
        let c = client(&user);
        c.threads_page(View::Sent, None, 30, None).unwrap();
        c.sync_watched(true).unwrap();
        c.watch.listening(true);
        let (_, start) = c.profile().unwrap();
        let sent = Outgoing {
            to: "bo@example.com".into(),
            subject: "Just sent".into(),
            body: "Hi".into(),
            ..Default::default()
        };
        c.send_message(&sent).unwrap();
        let changes = c.history(&start).unwrap();
        let rows = c.summaries(&changes.threads, true).unwrap();
        assert!(
            rows.iter().flatten().any(|r| r.subject == "Just sent"),
            "not in the changes"
        );
    }

    /// A server that files what it sends in Sent itself, three seconds later: Nimbra
    /// files no second copy.
    #[test]
    #[ignore]
    fn live_a_copy_the_server_files_late_is_not_filed_twice() {
        let user = format!("late{}@example.org", std::process::id());
        let c = client(&user);
        let draft = Outgoing {
            to: "bo@example.com".into(),
            subject: "Filed late".into(),
            body: "Hi".into(),
            ..Default::default()
        };
        let saved = c.save_draft(None, &draft).unwrap();
        let raw = mail(&saved.message_id, "Filed late", "", "Hi");
        let server = std::thread::spawn({
            let user = user.clone();
            move || {
                std::thread::sleep(Duration::from_secs(3));
                put(&client(&user), "Sent", &raw, true);
            }
        });
        c.send_saved_draft(&saved.id).unwrap();
        server.join().unwrap();
        let copies = c
            .with(false, |x| {
                Client::select(x, "Sent")?;
                let id = quote(&saved.message_id)?;
                Ok(x.session
                    .uid_search(format!("HEADER Message-ID {id}"))?
                    .len())
            })
            .unwrap();
        assert_eq!(copies, 1, "two copies in Sent");
    }

    /// A forward written while its message was in the Inbox, saved after another app
    /// filed it elsewhere (desktop#739): its file is read where the message is now.
    #[test]
    #[ignore]
    fn live_a_forwarded_message_filed_elsewhere_since_is_found_again() {
        let user = format!("fw{}@example.org", std::process::id());
        let c = client(&user);
        let id = format!("<fw{}@example.com>", std::process::id());
        put(&c, "INBOX", &mail(&id, "Plan", "", "See attached."), true);
        let key = c
            .with(false, |x| {
                let validity = Client::select(x, "INBOX")?.uid_validity.unwrap_or(0);
                let uid = find_by_message_id(&mut x.session, &id)?.context("not put")?;
                x.session.create("Filed")?;
                x.session.uid_mv(uid.to_string(), "Filed")?;
                Ok(message_key("INBOX", validity, uid))
            })
            .unwrap();
        let mut original = crate::mail::Attachment::original(&key, "Plan");
        original.rfc_message_id = Some(id.clone());
        let draft = Outgoing {
            to: "bo@example.com".into(),
            subject: "Fwd: Plan".into(),
            kept: vec![original],
            ..Default::default()
        };
        let files = c.kept_files(&draft).unwrap();
        assert!(String::from_utf8_lossy(&files[0].bytes).contains("See attached."));
        // Known now: read where it is, nothing searched again.
        assert!(c.kept_files(&draft).is_ok());

        // One that is gone for good is still `ForwardedGone`.
        let mut gone = crate::mail::Attachment::original(&key, "Plan");
        gone.rfc_message_id = Some("<nowhere@example.com>".into());
        let draft = Outgoing {
            kept: vec![gone],
            ..draft
        };
        let gone = c.kept_files(&draft);
        assert!(gone.is_err_and(|error| error.is::<crate::mail::ForwardedGone>()));
    }

    /// Runs a command on `client`'s own connection, with INBOX selected: what another
    /// mail app on the same account would do.
    fn elsewhere(client: &Client, command: impl Fn(&mut Session) -> ::imap::Result<()>) {
        client
            .with(false, |c| {
                Client::select(c, "INBOX")?;
                command(&mut c.session)?;
                Ok(())
            })
            .unwrap();
    }

    /// Marked unread elsewhere in a folder looked at every few minutes (a server without
    /// LIST-STATUS): the next look finds it while the folder is open, and only then.
    #[test]
    #[ignore]
    fn live_the_open_folder_is_looked_at_each_time() {
        let user = format!("o{}@example.org", std::process::id());
        let c = client(&user);
        let other = client(&user);
        other.profile().unwrap();
        let mut known = other.watch.known().unwrap();
        known.after.retain(|a| a != "LIST-STATUS");
        c.watch.keep_known(Some(known));
        c.create_label("Ideas").unwrap();
        put(&other, "Ideas", &mail("<o1@x>", "Note", "", "Hi"), true);
        let label = c
            .labels()
            .unwrap()
            .into_iter()
            .find(|l| l.name == "Ideas")
            .unwrap()
            .id;
        let (_, start) = c.profile().unwrap();
        let (rows, _) = c
            .threads_page(View::Label(0), Some(&label), 30, None)
            .unwrap();
        assert!(!rows[0].unread);
        let at = c.history(&start).unwrap().latest;
        let unread_elsewhere = || {
            other
                .with(false, |o| {
                    Client::select(o, "Ideas")?;
                    o.session.uid_store("1:*", "-FLAGS.SILENT (\\Seen)")?;
                    Ok(())
                })
                .unwrap()
        };
        unread_elsewhere();
        // Not open, and looked at moments ago: not yet.
        assert!(c.history(&at).unwrap().threads.is_empty());
        c.watch_open(Some((View::Label(0), Some(&label))));
        let changes = c.history(&at).unwrap();
        assert_eq!(changes.threads, vec![rows[0].id.clone()]);
        assert!(c.summary(&rows[0].id, false).unwrap().unread);
        // Another folder open: this one waits for its turn again.
        c.watch_open(Some((View::Inbox, None)));
        other
            .with(false, |o| {
                Client::select(o, "Ideas")?;
                o.session.uid_store("1:*", "+FLAGS.SILENT (\\Seen)")?;
                Ok(())
            })
            .unwrap();
        assert!(c.history(&changes.latest).unwrap().threads.is_empty());
    }

    /// A message sent to oneself: read in Sent, unread in the Inbox. The row is unread, and
    /// marking it read reaches the Inbox copy on the server.
    #[test]
    #[ignore]
    fn live_a_message_sent_to_oneself_is_unread_until_read() {
        let user = format!("self{}@example.org", std::process::id());
        let c = client(&user);
        let note = mail("<self@x>", "Note to self", "", "Hi");
        put(&c, "INBOX", &note, false);
        put(&c, "Sent", &note, true);
        let (rows, _) = c.threads_page(View::Inbox, None, 30, None).unwrap();
        let row = rows.iter().find(|r| r.subject == "Note to self").unwrap();
        assert!(row.unread);
        c.change(&row.id, Change::MarkRead).unwrap();
        let unseen = client(&user)
            .with(false, |conn| {
                conn.session.examine("INBOX")?;
                Ok(conn.session.uid_search("UNSEEN")?.len())
            })
            .unwrap();
        assert_eq!(unseen, 0, "the Inbox copy is still unread on the server");
        assert!(!c.summary(&row.id, false).unwrap().unread);
    }

    /// A thread's messages say which are unread: by the \Seen flag of the copies that
    /// arrived, so the user's own are unread only when sent to themselves.
    #[test]
    #[ignore]
    fn live_a_threads_unread_messages_say_so() {
        let user = format!("unread{}@example.org", std::process::id());
        let c = client(&user);
        put(&c, "INBOX", &mail("<u1@x>", "Plans", "", "First"), true);
        let reply = "In-Reply-To: <u1@x>\r\nReferences: <u1@x>\r\n";
        put(
            &c,
            "INBOX",
            &mail("<u2@x>", "Re: Plans", reply, "Second"),
            false,
        );
        put(
            &c,
            "Sent",
            &mail("<u3@x>", "Re: Plans", reply, "Mine"),
            false,
        );
        // Mail to oneself: read in Sent, unread in the Inbox.
        let note = mail("<u4@x>", "Re: Plans", reply, "Note");
        put(&c, "INBOX", &note, false);
        put(&c, "Sent", &note, true);
        let (rows, _) = c.threads_page(View::Inbox, None, 30, None).unwrap();
        let row = rows.iter().find(|r| r.subject.ends_with("Plans")).unwrap();
        let unread: Vec<(String, bool)> = c
            .thread(&row.id)
            .unwrap()
            .into_iter()
            .map(|m| (m.message_id, m.unread))
            .collect();
        assert_eq!(
            unread,
            [
                ("<u1@x>".to_string(), false),
                ("<u2@x>".to_string(), true),
                ("<u3@x>".to_string(), false),
                ("<u4@x>".to_string(), true)
            ]
        );
    }

    /// Proton Mail Bridge's layout, here Dovecot with "Folders" and "Labels" only the parents
    /// of the user's own (so they cannot be opened), and the kind set as Bridge has it seen
    /// once a copy into a folder moved: a label is a copy beside the message's folder, a
    /// folder a move, and neither takes the other away.
    #[test]
    #[ignore]
    fn live_proton_bridge_labels_are_copies_and_folders_are_moves() {
        let user = format!("bridge{}", std::process::id());
        let c = client(&user);
        put(
            &c,
            "INBOX",
            "From: Ana <ana@example.com>\r\nTo: me@example.com\r\nSubject: Plans\r\nMessage-ID: <plans@example.com>\r\nDate: Mon, 1 Dec 2025 10:00:00 +0000\r\n\r\nHello\r\n",
            false,
        );
        c.with(false, |x| {
            for name in ["Folders/Work", "Labels/Todo", "Labels/Waiting"] {
                x.session.create(name)?;
            }
            Ok(())
        })
        .unwrap();
        c.state.lock().unwrap().one_folder = true;
        // Dovecot's layout is Bridge's, but Dovecot does not say it is Proton's: it is
        // taken here as having said so (`says_proton`).
        *c.said_proton.lock().unwrap() = Some(true);
        let labels = c.labels().unwrap();
        assert!(
            c.is_bridge(),
            "Dovecot's Folders and Labels are not Bridge's"
        );
        let by = |name: &str| {
            labels
                .iter()
                .find(|l| l.name == name)
                .unwrap_or_else(|| panic!("no {name}"))
                .clone()
        };
        let (work, todo, waiting) = (by("Folders/Work"), by("Labels/Todo"), by("Labels/Waiting"));
        assert_eq!(work.proton, Some(Proton::Folders));
        assert_eq!(todo.proton, Some(Proton::Labels));
        // One named outside them is made a folder; renamed, it stays one.
        let plans = c.create_label("Plans").unwrap();
        assert_eq!(plans.name, "Folders/Plans");
        assert_eq!(plans.proton, Some(Proton::Folders));
        c.rename_label(&plans.id, "Ideas").unwrap();
        assert!(
            c.labels()
                .unwrap()
                .iter()
                .any(|l| l.name == "Folders/Ideas")
        );

        let (inbox, _) = c.threads_page(View::Inbox, None, 30, None).unwrap();
        let id = inbox[0].id.clone();
        let count = |folder: &str| {
            c.with(false, |x| {
                Ok(x.session.status(folder, "(MESSAGES)")?.exists)
            })
            .unwrap()
        };
        let counts = || {
            [
                "INBOX",
                "Folders/Work",
                "Labels/Todo",
                "Labels/Waiting",
                "Archive",
                "Trash",
            ]
            .map(count)
        };

        // Labels: copies, the message staying in the inbox.
        c.add_label(&id, &todo.id).unwrap();
        c.add_label(&id, &waiting.id).unwrap();
        assert_eq!(counts(), [1, 0, 1, 1, 0, 0]);
        let row = c.summary(&id, false).unwrap();
        assert!(row.labels.contains(&"INBOX".to_string()) && row.labels.contains(&todo.id));
        // A folder: a move out of the inbox, the labels kept.
        c.add_label(&id, &work.id).unwrap();
        assert_eq!(counts(), [0, 1, 1, 1, 0, 0]);
        // A label taken off: that label alone.
        c.remove_label(&id, &waiting.id).unwrap();
        assert_eq!(counts(), [0, 1, 1, 0, 0, 0]);
        // Out of its folder: back into the inbox, still labelled.
        c.remove_label(&id, &work.id).unwrap();
        assert_eq!(counts(), [1, 0, 1, 0, 0, 0]);
        // Done: moved to Archive, never deleted from the inbox, still labelled.
        c.change(&id, Change::Archive).unwrap();
        assert_eq!(counts(), [0, 0, 1, 0, 1, 0]);
        let row = c.summary(&id, false).unwrap();
        assert!(row.labels.contains(&todo.id));
        // Trash: moved there, its label taken off; back out, to Archive with its label.
        c.change(&id, Change::Trash).unwrap();
        assert_eq!(counts(), [0, 0, 0, 0, 0, 1]);
        c.change(&id, Change::Untrash).unwrap();
        assert_eq!(counts(), [0, 0, 1, 0, 1, 0]);
    }

    /// A server that keeps each message in one folder (as Zoho does), here Dovecot with the
    /// kind set as if it had been seen: a label is a move, and back again to the inbox.
    #[test]
    #[ignore]
    fn live_labels_on_a_one_folder_server_move() {
        let user = format!("onefolder{}", std::process::id());
        let c = client(&user);
        put(
            &c,
            "INBOX",
            "From: Ana <ana@example.com>\r\nTo: me@example.com\r\nSubject: Quote\r\nMessage-ID: <quote@example.com>\r\nDate: Mon, 1 Dec 2025 10:00:00 +0000\r\n\r\nHello\r\n",
            false,
        );
        c.state.lock().unwrap().one_folder = true;
        assert!(c.folders_only());
        let (inbox, _) = c.threads_page(View::Inbox, None, 30, None).unwrap();
        let quote = inbox[0].id.clone();
        let clients = c.create_label("Clients").unwrap();
        let travel = c.create_label("Travel").unwrap();
        let count = |folder: &str| {
            c.with(false, |x| {
                Ok(x.session.status(folder, "(MESSAGES)")?.exists)
            })
            .unwrap()
        };

        c.add_label(&quote, &clients.id).unwrap();
        assert_eq!(
            (count("INBOX"), count("Clients")),
            (0, 1),
            "moved, not copied"
        );
        let row = c.summary(&quote, false).unwrap();
        assert!(row.labels.contains(&clients.id) && !row.labels.contains(&"INBOX".to_string()));
        let (inbox, _) = c.threads_page(View::Inbox, None, 30, None).unwrap();
        assert!(inbox.iter().all(|r| r.id != quote));

        // Into another: out of the first.
        c.add_label(&quote, &travel.id).unwrap();
        assert_eq!((count("Clients"), count("Travel")), (0, 1));

        // Out of it: back in the inbox, not in Archive.
        c.remove_label(&quote, &travel.id).unwrap();
        assert_eq!(
            (count("INBOX"), count("Travel"), count("Archive")),
            (1, 0, 0)
        );
        let (inbox, _) = c.threads_page(View::Inbox, None, 30, None).unwrap();
        assert!(inbox.iter().any(|r| r.id == quote));
    }

    /// A reply of the user's own that came back to the inbox (it was sent to an address
    /// that forwards here too), so it is in Sent and in the inbox with one Message-ID, on a
    /// server that keeps each message in one folder: Done moves the inbox's copy to
    /// Archive, and back again, and the one in Sent stays.
    #[test]
    #[ignore]
    fn live_one_folder_done_takes_a_sent_mail_that_came_back() {
        let user = format!("cameback{}", std::process::id());
        let c = client(&user);
        let raw = mail("<cameback@x>", "Re: Order", "", "Hello");
        put(&c, "Sent", &raw, true);
        put(&c, "INBOX", &raw, false);
        c.state.lock().unwrap().one_folder = true;
        let counts = || {
            ["INBOX", "Sent", "Archive"].map(|folder| {
                c.with(false, |x| {
                    Ok(x.session.status(folder, "(MESSAGES)")?.exists)
                })
                .unwrap()
            })
        };
        // Both copies known, as once Sent was looked at.
        c.threads_page(View::Sent, None, 30, None).unwrap();
        let (inbox, _) = c.threads_page(View::Inbox, None, 30, None).unwrap();
        let id = inbox[0].id.clone();

        c.change(&id, Change::Archive).unwrap();
        assert_eq!(counts(), [0, 1, 1], "the inbox's copy was not archived");
        let (inbox, _) = c.threads_page(View::Inbox, None, 30, None).unwrap();
        assert!(inbox.iter().all(|r| r.id != id));

        c.change(&id, Change::Unarchive).unwrap();
        assert_eq!(counts(), [1, 1, 0]);
    }

    /// A server that gives a saved draft a new UID by itself, as Proton Mail Bridge does
    /// moments after it is saved: discarding the draft, or saving it again, by the id it was
    /// saved under still takes it out of Drafts, and no other draft.
    #[test]
    #[ignore]
    fn live_a_draft_the_server_renumbered_is_still_removed() {
        let user = format!("renumbered{}@example.org", std::process::id());
        let c = client(&user);
        let draft = |subject: &str| Outgoing {
            to: "ana@example.com".into(),
            subject: subject.into(),
            body: "Hello".into(),
            ..Default::default()
        };
        // The same message again under a new UID, the old one gone, with Nimbra not told.
        let renumber = |key: &str| {
            let (folder, _, uid) = parse_key(key).unwrap();
            c.with(false, |x| {
                Client::select(x, &folder)?;
                let raw = x.session.uid_fetch(uid.to_string(), "BODY.PEEK[]")?;
                let raw = raw.iter().next().unwrap().body().unwrap().to_vec();
                x.session
                    .append(&folder, &raw)
                    .flag(::imap::types::Flag::Draft)
                    .finish()?;
                expunge_set(x, &uid.to_string())
            })
            .unwrap();
        };
        let subjects = || {
            let (rows, _) = c.threads_page(View::Drafts, None, 30, None).unwrap();
            let mut subjects: Vec<String> = rows.into_iter().map(|r| r.subject).collect();
            subjects.sort();
            subjects
        };
        c.save_draft(None, &draft("Other")).unwrap();

        let first = c.save_draft(None, &draft("First")).unwrap();
        renumber(&first.id);
        // Listed under its new UID: the index no longer has the one it was saved under.
        assert_eq!(subjects(), ["First", "Other"]);
        let second = c.save_draft(Some(&first.id), &draft("Second")).unwrap();
        assert_eq!(subjects(), ["Other", "Second"], "the earlier save was left");

        renumber(&second.id);
        assert_eq!(subjects(), ["Other", "Second"]);
        c.delete_draft(&second.id).unwrap();
        assert_eq!(subjects(), ["Other"], "the draft was left in Drafts");
        // Gone already: nothing to do.
        c.delete_draft(&second.id).unwrap();
        assert_eq!(subjects(), ["Other"]);
    }

    /// The same mail twice in the inbox (imported again, or delivered twice), on a server
    /// that keeps each message in one folder: Trash takes both copies, and back again.
    #[test]
    #[ignore]
    fn live_one_folder_trash_takes_every_copy() {
        let user = format!("twice{}", std::process::id());
        let c = client(&user);
        let raw = mail("<twice@x>", "Renewal", "", "Hello");
        put(&c, "INBOX", &raw, false);
        put(&c, "INBOX", &raw, false);
        c.state.lock().unwrap().one_folder = true;
        let count = |folder: &str| {
            c.with(false, |x| {
                Ok(x.session.status(folder, "(MESSAGES)")?.exists)
            })
            .unwrap()
        };
        let (inbox, _) = c.threads_page(View::Inbox, None, 30, None).unwrap();
        let id = inbox[0].id.clone();

        c.change(&id, Change::Trash).unwrap();
        assert_eq!(
            (count("INBOX"), count("Trash")),
            (0, 2),
            "a copy was left in the inbox"
        );

        c.change(&id, Change::Untrash).unwrap();
        assert_eq!(
            (count("INBOX"), count("Trash")),
            (2, 0),
            "a copy was left in Trash"
        );
        let (inbox, _) = c.threads_page(View::Inbox, None, 30, None).unwrap();
        assert!(inbox.iter().any(|r| r.id == id));

        // One copy already in Trash (left there before): Trash takes the other one too.
        c.with(false, |x| {
            x.selected = None;
            x.session.select("INBOX")?;
            x.session.mv("1", "Trash")?;
            Ok(())
        })
        .unwrap();
        c.sync_watched(true).unwrap();
        c.change(&id, Change::Trash).unwrap();
        assert_eq!((count("INBOX"), count("Trash")), (0, 2));
    }

    /// Hundreds of threads changed at once (`change_many`, `relabel_many`): every thread
    /// ends where it should, in a few commands rather than a few for each thread, and a
    /// thread that is not there fails alone.
    #[test]
    #[ignore]
    fn live_hundreds_of_threads_change_at_once() {
        const N: usize = 600;
        let user = format!("many{}", std::process::id());
        let c = client(&user);
        for n in 0..N {
            let raw = mail(
                &format!("<many{n}@x>"),
                &format!("Invoice {n}"),
                "",
                "Hello",
            );
            put(&c, "INBOX", &raw, n % 2 == 0);
        }
        c.threads_page(View::Inbox, None, 30, None).unwrap();
        let inbox = c
            .with(true, |x| {
                let inbox = c.folder(x, Role::Inbox)?.expect("an inbox");
                c.sync_folder(x, &inbox)?;
                while c.extend_folder(x, &inbox)? {}
                Ok(inbox)
            })
            .unwrap();
        let mut ids: Vec<String> = {
            let state = c.state.lock().unwrap();
            let threads: std::collections::BTreeSet<String> = state.folders[&inbox.name]
                .messages
                .values()
                .map(|entry| entry.thread.clone())
                .collect();
            threads.into_iter().collect()
        };
        assert_eq!(ids.len(), N);
        let all = N as u32;
        let timed = |what: &str, started: Instant| {
            let took = started.elapsed();
            eprintln!("{what} {N} threads in {took:?}");
            assert!(took < Duration::from_secs(30), "{what} took {took:?}");
        };

        // Done, with one thread that is not here among them: it alone fails.
        ids.push("0123456789abcdef01234567".to_string());
        let started = Instant::now();
        let results = c.change_many(&ids, Change::Archive);
        timed("archived", started);
        assert!(results[..N].iter().all(Result::is_ok));
        assert!(results[N].is_err());
        ids.pop();
        assert_eq!(held(&c, &["INBOX", "Archive"]), vec![0, all]);
        let (rows, _) = c.threads_page(View::Inbox, None, 30, None).unwrap();
        assert!(
            rows.is_empty(),
            "the inbox still lists {} threads",
            rows.len()
        );

        // Back to the inbox, then moved to a folder.
        let results = c.change_many(&ids, Change::Unarchive);
        let failed: Vec<String> = results
            .iter()
            .filter_map(|r| r.as_ref().err().map(|e| format!("{e:#}")))
            .collect();
        assert!(
            failed.is_empty(),
            "{} failed: {:?}",
            failed.len(),
            failed.first()
        );
        assert_eq!(held(&c, &["INBOX", "Archive"]), vec![all, 0]);
        let receipts = c.create_label("Receipts").unwrap();
        let started = Instant::now();
        let results = c.relabel_many(&ids, &[&receipts.id], &["INBOX"]);
        timed("moved", started);
        assert!(results.iter().all(Result::is_ok));
        assert_eq!(held(&c, &["INBOX", "Receipts"]), vec![0, all]);

        // A second label, kept with the first: copies, all held after the first.
        let kept = c.create_label("Kept").unwrap();
        let started = Instant::now();
        let results = c.relabel_many(&ids, &[&kept.id], &[]);
        timed("labelled", started);
        assert!(results.iter().all(Result::is_ok));
        assert_eq!(held(&c, &["Receipts", "Kept"]), vec![all, all]);

        // Read, all of them.
        assert!(
            c.change_many(&ids, Change::MarkRead)
                .iter()
                .all(Result::is_ok)
        );
        let unseen = c
            .with(false, |x| {
                Ok(x.session.status("Receipts", "(UNSEEN)")?.unseen)
            })
            .unwrap();
        assert_eq!(unseen, Some(0));

        // Trash, and back where each was.
        let started = Instant::now();
        assert!(c.change_many(&ids, Change::Trash).iter().all(Result::is_ok));
        timed("trashed", started);
        assert_eq!(held(&c, &["Receipts", "Kept", "Trash"]), vec![0, 0, all]);
        assert!(
            c.change_many(&ids, Change::Untrash)
                .iter()
                .all(Result::is_ok)
        );
        assert_eq!(
            held(&c, &["Receipts", "Kept", "Trash", "INBOX"]),
            vec![all, all, 0, 0]
        );
    }

    /// A folder whose UIDs don't follow its dates (mail moved or imported into it), paged
    /// while its index grows a window at a time: every thread once, none twice, newest
    /// first. Paging by offset repeated some rows and never listed others.
    #[test]
    #[ignore]
    fn live_paging_lists_every_thread_once_when_uids_and_dates_disagree() {
        const N: usize = 300;
        let user = format!("order{}", std::process::id());
        let c = client(&user);
        for n in 0..N {
            // Dates that go round every 28 messages while the UIDs only go up.
            let date = format!(
                "Mon, {:02} Nov 2026 {:02}:{:02}:00 +0000",
                1 + n % 28,
                10 + n % 12,
                n % 60
            );
            let raw = format!(
                "From: Ana <ana@example.com>\r\nTo: me@example.org\r\nSubject: Order {n}\r\n\
                 Date: {date}\r\nMessage-ID: <order{n}@x>\r\n\r\nHello\r\n"
            );
            put(&c, "INBOX", &raw, false);
        }
        let mut token: Option<String> = None;
        let mut seen: Vec<Summary> = Vec::new();
        loop {
            let (rows, next) = c
                .threads_page(View::Inbox, None, 50, token.as_deref())
                .unwrap();
            seen.extend(rows);
            match next {
                Some(next) => token = Some(next),
                None => break,
            }
        }
        let ids: HashSet<&str> = seen.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids.len(), seen.len(), "a thread was listed twice");
        // Every thread the folder has, once indexed whole.
        c.with(false, |x| {
            let inbox = c.folder(x, Role::Inbox)?.expect("an inbox");
            while c.extend_folder(x, &inbox)? {}
            Ok(())
        })
        .unwrap();
        let all: HashSet<String> = c
            .rows(
                &[Folder {
                    name: "INBOX".into(),
                    role: Role::Inbox,
                    shared: None,
                }],
                false,
                false,
                &Shown::new(View::AllMail, None, &[]),
                None,
                usize::MAX,
            )
            .unwrap()
            .into_iter()
            .map(|r| r.id)
            .collect();
        let missed = all.iter().filter(|id| !ids.contains(id.as_str())).count();
        // What paging passed before the index found it comes through the feed instead.
        let (_, changed) = {
            let state = c.state.lock().unwrap();
            let fed: HashSet<String> = state.log.iter().map(|(_, id, _)| id.clone()).collect();
            let unfed = all
                .iter()
                .filter(|id| !ids.contains(id.as_str()) && !fed.contains(*id))
                .count();
            (missed, unfed)
        };
        assert_eq!(changed, 0, "a thread neither listed nor in the feed");
        eprintln!(
            "listed {} of {} threads; {missed} came through the feed",
            ids.len(),
            all.len()
        );
    }

    /// An old conversation, as desktop#476 had it: seven messages received in October 2022,
    /// kept in a folder of their own ("Old", 120 messages from 2022), and the nine replies
    /// sent then, the first messages of Sent, under 150 sent since. Sent's newest `FIRST`
    /// leave the replies out. A few messages in the inbox. The conversation's thread id.
    fn old_conversation(c: &Client) -> String {
        let me = "me@example.org";
        let message = |from: &str, id: &str, refs: &str, subject: &str, date: &str| {
            format!(
                "From: {from}\r\nTo: other@example.com\r\nSubject: {subject}\r\n\
                 Date: {date}\r\nMessage-ID: {id}\r\n{refs}\
                 MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nHi\r\n"
            )
        };
        c.create_label("Old").unwrap();
        for n in 0..113 {
            let date = format!(
                "{:02} {} 2022 09:00:00 +0000",
                1 + n % 28,
                ["Jan", "Mar", "May", "Jul"][n / 29]
            );
            put(
                c,
                "Old",
                &message(
                    "Bo <bo@example.com>",
                    &format!("<filler{n}@x>"),
                    "",
                    &format!("Filler {n}"),
                    &date,
                ),
                true,
            );
        }
        for k in 0..7 {
            let (id, refs) = if k == 0 {
                ("<root@x>".to_string(), String::new())
            } else {
                (
                    format!("<old{k}@x>"),
                    format!(
                        "In-Reply-To: <reply{}@x>\r\nReferences: <root@x> <reply{}@x>\r\n",
                        k - 1,
                        k - 1
                    ),
                )
            };
            let date = format!("{:02} Oct 2022 10:00:00 +0000", 1 + 2 * k);
            put(
                c,
                "Old",
                &message("Ana <ana@example.com>", &id, &refs, "Plans", &date),
                true,
            );
        }
        for k in 0..9 {
            let parent = if k == 0 {
                "<root@x>".to_string()
            } else {
                format!("<old{}@x>", k.min(6))
            };
            let refs = format!("In-Reply-To: {parent}\r\nReferences: <root@x> {parent}\r\n");
            let date = format!("{:02} Oct 2022 12:00:00 +0000", 2 + 2 * k);
            put(
                c,
                "Sent",
                &message(me, &format!("<reply{k}@x>"), &refs, "Re: Plans", &date),
                true,
            );
        }
        for n in 0..150 {
            let date = format!("{:02} Nov 2026 {:02}:00:00 +0000", 1 + n / 6, 8 + n % 6);
            put(
                c,
                "Sent",
                &message(me, &format!("<note{n}@x>"), "", &format!("Note {n}"), &date),
                true,
            );
        }
        for n in 0..3 {
            let date = format!("{:02} Dec 2026 10:00:00 +0000", 1 + n);
            put(
                c,
                "INBOX",
                &message(
                    "Cy <cy@example.com>",
                    &format!("<new{n}@x>"),
                    "",
                    &format!("New {n}"),
                    &date,
                ),
                true,
            );
        }
        thread_id("<root@x>")
    }

    /// desktop#476: an old conversation opened shows your replies, older than Sent is
    /// indexed back to, and its row counts them; they stay through the next looks at Sent.
    #[test]
    #[ignore]
    fn live_an_old_conversation_has_your_replies_sent_long_ago() {
        let user = format!("old{}x{}@example.org", std::process::id(), line!());
        let c = client(&user);
        let id = old_conversation(&c);
        let (rows, _) = c.threads_page(View::AllMail, None, 30, None).unwrap();
        assert!(rows.iter().all(|r| r.timestamp_ms > 1_700_000_000_000));
        let sent_oldest = || c.state.lock().unwrap().folders["Sent"].oldest;
        let before = sent_oldest();
        assert!(before > 9, "Sent is not indexed back to the replies");
        assert_eq!(c.summary(&id, false).unwrap().message_count, 7);
        let seq = c.state.lock().unwrap().seq;

        let messages = c.thread(&id).unwrap();
        assert_eq!(messages.len(), 16);
        assert_eq!(messages.iter().filter(|m| m.own_copy).count(), 9);
        // Found by the search alone: Sent is indexed back no further.
        assert_eq!(sent_oldest(), before);
        assert_eq!(c.summary(&id, false).unwrap().message_count, 16);
        let fed = c
            .state
            .lock()
            .unwrap()
            .log
            .iter()
            .any(|(at, thread, _)| *at > seq && *thread == id);
        assert!(fed, "the thread's row is told of its replies");
        // Opened again: nothing found twice.
        assert_eq!(c.thread(&id).unwrap().len(), 16);

        // Sent changes elsewhere (a reply starred, a newer message deleted): the replies
        // found are looked at with the rest, and not taken for gone.
        let other = client(&user);
        other
            .with(false, |x| {
                Client::select(x, "Sent")?;
                x.session.uid_store("1", "+FLAGS (\\Flagged)")?;
                x.session.uid_store("100", "+FLAGS (\\Deleted)")?;
                x.session.expunge()?;
                Ok(())
            })
            .unwrap();
        c.with(false, |x| {
            let sent = c.folder(x, Role::Sent)?.expect("Sent");
            c.sync_folder(x, &sent)
        })
        .unwrap();
        let summary = c.summary(&id, false).unwrap();
        assert_eq!(summary.message_count, 16);
        assert!(summary.starred);
        assert!(
            !c.state.lock().unwrap().folders["Sent"]
                .messages
                .contains_key(&100)
        );
    }

    /// A reply search the server refuses (here Sent is a folder it does not have, as
    /// when one goes after it was indexed: Dovecot makes its own Sent again) is passed
    /// over: the conversation opens with what the index has, and is not searched again.
    #[test]
    #[ignore]
    fn live_an_old_conversation_opens_when_its_reply_search_fails() {
        let user = format!("old{}x{}@example.org", std::process::id(), line!());
        let c = client(&user);
        let id = old_conversation(&c);
        c.threads_page(View::AllMail, None, 30, None).unwrap();
        {
            let mut folders = c.folders.lock().unwrap();
            let sent = folders
                .iter_mut()
                .flatten()
                .find(|f| f.role == Role::Sent)
                .expect("Sent");
            sent.name = "Gone".into();
            let mut state = c.state.lock().unwrap();
            let known = state.folders["Sent"].clone();
            state.folders.insert("Gone".into(), known);
        }
        assert_eq!(c.thread(&id).unwrap().len(), 7);
        // Refused: not asked again while the index stays.
        let made = c.replies_searched.lock().unwrap().made.len();
        assert_eq!(made, 1);
        assert_eq!(c.thread(&id).unwrap().len(), 7);
    }

    /// A reply search cut short by the connection (a timeout, here the socket shut under
    /// it) leaves no reply half read: the connection is opened again, the conversation
    /// opens with what the index has, and the search is made at the next open.
    #[test]
    #[ignore]
    fn live_an_old_conversation_opens_when_its_connection_breaks_mid_search() {
        let user = format!("old{}x{}@example.org", std::process::id(), line!());
        let c = client(&user);
        let id = old_conversation(&c);
        c.threads_page(View::AllMail, None, 30, None).unwrap();
        // Sent and Drafts indexed, so the search is the first command after the break.
        c.with(false, |x| {
            let replies = first_folders(&[], &c.folders(x)?);
            c.ensure_indexed(x, &replies)
        })
        .unwrap();
        c.connection
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|x| x.socket.as_ref())
            .expect("a socket")
            .shutdown(Shutdown::Both)
            .unwrap();
        assert_eq!(c.thread(&id).unwrap().len(), 7);
        assert!(c.replies_searched.lock().unwrap().made.is_empty());
        // The next open, on the connection opened again, finds them.
        assert_eq!(c.thread(&id).unwrap().len(), 16);
    }

    /// desktop#476: All Mail, paged to its end, never passes what Sent is indexed back to,
    /// though an archive is indexed further: every thread once, newest first, and the old
    /// conversation listed with your replies. And the fill keeps it so.
    #[test]
    #[ignore]
    fn live_all_mail_pages_wait_for_sent_and_keep_an_old_conversations_replies() {
        use crate::mailstore::{MailStore, Step, backfill_step};
        let user = format!("old{}x{}@example.org", std::process::id(), line!());
        let c = client(&user);
        let id = old_conversation(&c);
        let mut token: Option<String> = None;
        let mut seen: Vec<Summary> = Vec::new();
        loop {
            let (rows, next) = c
                .threads_page(View::AllMail, None, 50, token.as_deref())
                .unwrap();
            seen.extend(rows);
            match next {
                Some(next) => token = Some(next),
                None => break,
            }
        }
        let ids: HashSet<&str> = seen.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids.len(), seen.len(), "a thread was listed twice");
        // 113 + 1 in Old, 150 sent, 3 received.
        assert_eq!(seen.len(), 267);
        assert!(seen.windows(2).all(|w| row_key(&w[0]) > row_key(&w[1])));
        let row = seen.iter().find(|r| r.id == id).expect("listed");
        assert_eq!(row.message_count, 16);

        // The fill, from the start, on another device.
        let c = client(&user);
        let db = MailStore::temp();
        db.set_window(crate::mailstore::Window::Everything).unwrap();
        let mut steps = 0;
        while backfill_step(&c, &db).unwrap() == Step::More {
            steps += 1;
            assert!(steps < 200);
        }
        let row = db.thread(&id).unwrap().expect("kept");
        assert_eq!(row.message_count, 16);
        std::fs::remove_file(db.path()).ok();
    }

    /// How many messages each folder holds, by name.
    fn held(c: &Client, folders: &[&str]) -> Vec<u32> {
        folders
            .iter()
            .map(|folder| {
                c.with(false, |x| {
                    Ok(x.session.status(folder, "(MESSAGES)")?.exists)
                })
                .unwrap()
            })
            .collect()
    }

    /// Folders chosen in Settings do the jobs: Done files into the chosen archive and the
    /// Done view lists it, Undo brings it back; Delete goes to the chosen Trash. The server's
    /// own Archive and Trash are labels from then on.
    #[test]
    #[ignore]
    fn live_done_and_delete_use_the_folders_chosen_in_settings() {
        let user = format!("ch{}x{}@example.org", std::process::id(), line!());
        let plain = client(&user);
        plain.profile().unwrap();
        for name in ["Old mail", "Bin", "Bulk", "Outbox copies", "Unsent"] {
            plain.with(false, |x| Ok(x.session.create(name)?)).unwrap();
        }
        let mut chosen = crate::settings::Mailboxes::default();
        for (role, name) in [
            (crate::mail::Role::Archive, "Old mail"),
            (crate::mail::Role::Trash, "Bin"),
            (crate::mail::Role::Spam, "Bulk"),
            (crate::mail::Role::Sent, "Outbox copies"),
            (crate::mail::Role::Drafts, "Unsent"),
        ] {
            chosen.set(role, Some(&label_id(name)));
        }
        let c = client(&user).with_mailboxes(chosen);
        for n in 0..3 {
            let raw = mail(&format!("<ch{n}@x>"), &format!("C{n}"), "", ".");
            c.with(false, |x| {
                Ok(x.session.append("INBOX", raw.as_bytes()).finish()?)
            })
            .unwrap();
        }
        let (rows, _) = c.threads_page(View::Inbox, None, 10, None).unwrap();
        let id = |subject: &str| {
            rows.iter()
                .find(|r| r.subject == subject)
                .unwrap()
                .id
                .clone()
        };
        let (done, gone, junk) = (id("C0"), id("C1"), id("C2"));

        c.change(&done, Change::Archive).unwrap();
        assert_eq!(held(&c, &["INBOX", "Old mail", "Archive"]), vec![2, 1, 0]);
        let (rows, _) = c.threads_page(View::Done, None, 10, None).unwrap();
        assert!(rows.iter().any(|r| r.subject == "C0"));
        c.change(&done, Change::Unarchive).unwrap();
        assert_eq!(held(&c, &["INBOX", "Old mail"]), vec![3, 0]);

        c.change(&gone, Change::Trash).unwrap();
        assert_eq!(held(&c, &["INBOX", "Bin", "Trash"]), vec![2, 1, 0]);
        c.change(&junk, Change::Spam).unwrap();
        assert_eq!(held(&c, &["INBOX", "Bulk", "Junk"]), vec![1, 1, 0]);
        // Empty Trash empties the chosen one.
        assert_eq!(c.empty_bin(crate::mail::Bin::Trash).unwrap(), 1);
        assert_eq!(held(&c, &["Bin", "Bulk"]), vec![0, 1]);

        // A draft is kept in the chosen Drafts, and a sent copy in the chosen Sent.
        let draft = Outgoing {
            to: "bo@example.com".into(),
            subject: "Plans".into(),
            body: "First go".into(),
            ..Default::default()
        };
        c.save_draft(None, &draft).unwrap();
        assert_eq!(held(&c, &["Unsent", "Drafts"]), vec![1, 0]);
        let (drafts, _) = c.threads_page(View::Drafts, None, 10, None).unwrap();
        assert_eq!(drafts.len(), 1);
        c.send_message(&Outgoing {
            subject: "Sent here".into(),
            ..draft
        })
        .unwrap();
        assert_eq!(held(&c, &["Outbox copies", "Sent"]), vec![1, 0]);
        let roles = c.role_folders();
        let named = |role| {
            roles
                .iter()
                .find(|(r, _)| *r == role)
                .map(|(_, l)| l.name.as_str())
        };
        assert_eq!(named(crate::mail::Role::Archive), Some("Old mail"));
        assert_eq!(named(crate::mail::Role::Trash), Some("Bin"));
        let labels: Vec<String> = c.labels().unwrap().into_iter().map(|l| l.name).collect();
        assert!(labels.contains(&"Archive".to_string()) && labels.contains(&"Trash".to_string()));
        assert!(!labels.contains(&"Old mail".to_string()));
    }

    /// A thread with a message in the inbox and a label, the user's reply in Sent and a
    /// draft: Trash and Spam take every message, the user's own too, as Gmail and JMAP do,
    /// and Restore and Not spam put each back where it was. And a message sent to oneself
    /// (in the inbox and Sent) goes to Trash whole, and back to both.
    #[test]
    #[ignore]
    fn live_trash_and_spam_take_the_users_own_messages() {
        for one_folder in [false, true] {
            let user = format!("own{}{}", std::process::id(), u8::from(one_folder));
            let me = format!("{user}@example.org");
            let c = client(&user);
            put(&c, "INBOX", &mail("<a@x>", "Plans", "", "Shall we?"), false);
            let reply = format!(
                "From: {me}\r\nTo: ana@example.com\r\nSubject: Re: Plans\r\n\
                 Date: Mon, 23 Nov 2026 11:00:00 +0000\r\nMessage-ID: <r@x>\r\n\
                 In-Reply-To: <a@x>\r\nReferences: <a@x>\r\n\r\nYes\r\n"
            );
            put(&c, "Sent", &reply, true);
            let draft = format!(
                "From: {me}\r\nTo: ana@example.com\r\nSubject: Re: Plans\r\n\
                 Date: Mon, 23 Nov 2026 12:00:00 +0000\r\nMessage-ID: <d@x>\r\n\
                 In-Reply-To: <a@x>\r\nReferences: <a@x>\r\n\r\nAnd\r\n"
            );
            put(&c, "Drafts", &draft, true);
            let note = format!(
                "From: {me}\r\nTo: {me}\r\nSubject: Note\r\n\
                 Date: Mon, 23 Nov 2026 13:00:00 +0000\r\nMessage-ID: <n@x>\r\n\r\nMilk\r\n"
            );
            put(&c, "INBOX", &note, false);
            put(&c, "Sent", &note, true);
            c.sync_watched(true).unwrap();
            let (inbox, _) = c.threads_page(View::Inbox, None, 30, None).unwrap();
            let id = |subject: &str| {
                inbox
                    .iter()
                    .find(|r| r.subject == subject)
                    .unwrap()
                    .id
                    .clone()
            };
            let (plans, note) = (id("Plans"), id("Note"));
            let folders = ["INBOX", "Work", "Sent", "Drafts", "Trash", "Junk"];
            let work = c.create_label("Work").unwrap();
            if one_folder {
                // A label is a move there: the message is in Work only, not the inbox.
                c.state.lock().unwrap().one_folder = true;
            }
            c.add_label(&plans, &work.id).unwrap();
            let start = held(&c, &folders);
            assert_eq!(start[2..], [2, 1, 0, 0]);

            for (away, back, bin) in [
                (Change::Trash, Change::Untrash, 4),
                (Change::Spam, Change::NotSpam, 5),
            ] {
                c.change(&plans, away).unwrap();
                // Only the note is left, in the inbox and Sent.
                let mut there = vec![1, 0, 1, 0, 0, 0];
                there[bin] = 3;
                assert_eq!(
                    held(&c, &folders),
                    there,
                    "{away:?} left a message behind (one folder: {one_folder})"
                );
                c.change(&plans, back).unwrap();
                assert_eq!(
                    held(&c, &folders),
                    start,
                    "{back:?} did not put each back (one folder: {one_folder})"
                );
            }

            c.change(&note, Change::Trash).unwrap();
            let after = held(&c, &folders);
            assert_eq!(
                (after[0], after[2], after[4]),
                // One copy in Trash, or both where each message is in one folder.
                (start[0] - 1, 1, if one_folder { 2 } else { 1 }),
                "the note stayed in the inbox or Sent (one folder: {one_folder})"
            );
            c.change(&note, Change::Untrash).unwrap();
            assert_eq!(
                held(&c, &folders),
                start,
                "the note did not come back whole"
            );
        }
    }

    #[test]
    #[ignore]
    fn live_blocked_senders() {
        use crate::blocking;
        let user = format!("b{}@example.org", std::process::id());
        let c = client(&user);
        let from = |who: &str, id: &str, subject: &str| {
            format!(
                "From: {who}\r\nTo: me@example.org\r\nSubject: {subject}\r\n\
                 Date: Mon, 23 Nov 2026 10:00:00 +0000\r\nMessage-ID: {id}\r\n\
                 MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nHi\r\n"
            )
        };
        // Spark's Blocked folder, with one sender in it already.
        let label = c.create_label("Blocked").unwrap();
        put(
            &c,
            &label.name,
            &from("Old Ads <old@ads.example>", "<b0@x>", "Old"),
            true,
        );
        put(
            &c,
            "INBOX",
            &from("Old Ads <OLD@ads.example>", "<b1@x>", "Left"),
            false,
        );
        put(
            &c,
            "INBOX",
            &from("Ana <ana@example.com>", "<b2@x>", "Lunch"),
            false,
        );
        let store = crate::store::Store::temp();

        // The first look learns the sender and moves what it left in the inbox.
        assert_eq!(blocking::sweep(&c, &store), 1);
        assert_eq!(blocking::load(&store).senders, ["old@ads.example"]);
        let (inbox, _) = c.threads_page(View::Inbox, None, 30, None).unwrap();
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].subject, "Lunch");
        let (blocked, _) = c
            .threads_page(View::Label(0), Some(&label.id), 30, None)
            .unwrap();
        assert!(blocked.iter().any(|t| t.subject == "Left" && !t.unread));

        // New mail: a blocked sender's is moved and not given back to notify about.
        assert!(blocking::set(&store, "Spam@Ads.example", true).unwrap());
        let (_, start) = c.profile().unwrap();
        put(
            &c,
            "INBOX",
            &from("Spam <spam@ads.example>", "<b3@x>", "Sale"),
            false,
        );
        put(
            &c,
            "INBOX",
            &from("Ana <ana@example.com>", "<b4@x>", "Dinner"),
            false,
        );
        let fresh = c.history(&start).unwrap().new_unread_inbox;
        assert_eq!(fresh.len(), 2);
        let kept = blocking::screen(&c, &store, fresh);
        assert_eq!(kept.len(), 1);
        assert_eq!(c.summary(&kept[0], false).unwrap().subject, "Dinner");
        let (inbox, _) = c.threads_page(View::Inbox, None, 30, None).unwrap();
        assert!(!inbox.iter().any(|t| t.subject == "Sale"));

        // Unblocked: their mail stays in the inbox again.
        assert!(blocking::set(&store, "spam@ads.example", false).unwrap());
        let (_, start) = c.profile().unwrap();
        put(
            &c,
            "INBOX",
            &from("Spam <spam@ads.example>", "<b5@x>", "Again"),
            false,
        );
        let fresh = c.history(&start).unwrap().new_unread_inbox;
        assert_eq!(blocking::screen(&c, &store, fresh).len(), 1);
    }

    #[test]
    #[ignore]
    fn live_changes_elsewhere_by_condstore_and_idle() {
        let user = format!("c{}@example.org", std::process::id());
        let c = client(&user);
        let other = client(&user);
        for (n, subject) in ["Lunch", "Report", "Party"].iter().enumerate() {
            put(
                &other,
                "INBOX",
                &mail(&format!("<c{n}@x>"), subject, "", "Hi"),
                false,
            );
        }
        let (_, start) = c.profile().unwrap();
        let (rows, _) = c.threads_page(View::Inbox, None, 30, None).unwrap();
        assert_eq!(rows.len(), 3);
        let id = |subject: &str| {
            rows.iter()
                .find(|r| r.subject == subject)
                .unwrap()
                .id
                .clone()
        };
        let at = c.history(&start).unwrap().latest;
        {
            let state = c.state.lock().unwrap();
            let inbox = &state.folders["INBOX"];
            assert!(inbox.mod_seq.is_some(), "Dovecot has CONDSTORE");
            assert_eq!(inbox.exists, Some(3));
        }

        // Nothing moved: the feed stays where it is.
        assert_eq!(c.history(&at).unwrap().latest, at);

        // Read elsewhere: found by CHANGEDSINCE.
        let uid_of = |subject: &str| {
            let state = c.state.lock().unwrap();
            let thread = id(subject);
            *state.folders["INBOX"]
                .messages
                .iter()
                .find(|(_, e)| e.thread == thread)
                .unwrap()
                .0
        };
        let lunch = uid_of("Lunch");
        elsewhere(&other, |s| {
            s.uid_store(lunch.to_string(), "+FLAGS.SILENT (\\Seen)")
                .map(drop)
        });
        let changes = c.history(&at).unwrap();
        assert_eq!(changes.threads, vec![id("Lunch")]);
        assert!(!c.summary(&id("Lunch"), false).unwrap().unread);
        let at = changes.latest;

        // Deleted elsewhere: noticed by the count, found by UID SEARCH.
        let report = uid_of("Report");
        elsewhere(&other, |s| {
            s.uid_store(report.to_string(), "+FLAGS.SILENT (\\Deleted)")?;
            s.uid_expunge(report.to_string()).map(drop)
        });
        let changes = c.history(&at).unwrap();
        assert_eq!(changes.threads, vec![id("Report")]);
        let (rows, _) = c.threads_page(View::Inbox, None, 30, None).unwrap();
        assert_eq!(rows.len(), 2);
        let at = changes.latest;

        // New mail elsewhere wakes a wait at once (IDLE), well before it would time out.
        // The first wait starts the IDLE thread; nothing has changed for it to see.
        assert!(!c.wait_for_change(Duration::from_secs(3)));
        let began = Instant::now();
        let sender = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(500));
            put(&other, "INBOX", &mail("<c9@x>", "News", "", "Fresh"), false);
        });
        assert!(c.wait_for_change(Duration::from_secs(30)));
        assert!(
            began.elapsed() < Duration::from_secs(10),
            "{:?}",
            began.elapsed()
        );
        sender.join().unwrap();
        let changes = c.history(&at).unwrap();
        assert_eq!(changes.new_unread_inbox.len(), 1);
        // Looking does not wake it again.
        assert!(!c.wait_for_change(Duration::from_secs(3)));

        // While IDLE listens and has heard nothing, a look opens no folder: only the NOOP
        // that reads the tag is sent between the two, and the LIST-STATUS that looks at
        // the other folders.
        let at = changes.latest;
        let before = c.with(false, tag).unwrap();
        assert_eq!(c.history(&at).unwrap().latest, at);
        let after = c.with(false, tag).unwrap();
        assert_eq!(after - before, 2, "the look sent commands");

        // The client gone, the thread ends (and lets go of what it shared).
        let watch = c.watch.clone();
        drop(c);
        let began = Instant::now();
        while Arc::strong_count(&watch) > 1 && began.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(Arc::strong_count(&watch), 1, "the IDLE thread stopped");
    }

    /// The tag of a NOOP on this connection: the commands it has sent, the NOOP with them.
    fn tag(c: &mut Connection) -> Result<u32> {
        let (data, done) = c.session.run("NOOP")?;
        let line = String::from_utf8_lossy(&data[done..]).to_string();
        line.split_whitespace()
            .next()
            .and_then(|t| t.trim_start_matches('a').parse().ok())
            .ok_or_else(|| anyhow!("no tag in {line:?}"))
    }

    /// The commands a client's connections have sent (its spare ones' sign-ins with them),
    /// and how many connections it has: each asking NOOP is counted by the next look.
    fn commands_sent(client: &Client) -> (u32, u32) {
        let main = client.with(false, |c| Ok(tag(c)? - 1)).unwrap();
        let mut spares = client.spares.lock().unwrap();
        let sent: u32 = spares.iter_mut().map(|(c, _)| tag(c).unwrap() - 1).sum();
        (main + sent, 1 + spares.len() as u32)
    }

    /// The commands sent since `before`, a look of `commands_sent`.
    fn commands_since(client: &Client, before: (u32, u32)) -> u32 {
        commands_sent(client).0 - before.0 - before.1
    }

    /// The IMAP commands one search costs, with the index warm and cold: a SELECT and a
    /// SEARCH for each folder searched that has mail, and a FETCH only for what is new.
    /// Search words on a real server: where to look (`in:`), what to leave out, either of
    /// two, a phrase, flags and dates, each finding what it says.
    #[test]
    #[ignore]
    fn live_search_words_find_what_they_say() {
        let user = format!("w{}@example.org", std::process::id());
        let c = client(&user);
        c.with(false, |c| {
            c.session.create("Work")?;
            c.session.create("Work/Clients")?;
            // More folders than the rows ever look in (`capped`): a search still looks.
            for n in 0..MAX_LABEL_FOLDERS + 10 {
                c.session.create(format!("Pile {n:02}"))?;
            }
            Ok(())
        })
        .unwrap();
        let last = format!("Pile {:02}", MAX_LABEL_FOLDERS + 9);
        put(&c, &last, &mail("<w5@x>", "Needle", "", "Found it."), true);
        let from_ben = |m: String| m.replace("Ana <ana@example.com>", "Ben <ben@example.com>");
        put(
            &c,
            "INBOX",
            &mail("<w1@x>", "Invoice March", "", "Please pay the big invoice."),
            false,
        );
        put(
            &c,
            "INBOX",
            &from_ben(mail("<w2@x>", "Lunch", "", "A big lunch.")),
            true,
        );
        put(
            &c,
            "Work/Clients",
            &mail("<w3@x>", "Contract", "", "Invoice attached."),
            true,
        );
        put(
            &c,
            "Trash",
            &mail("<w4@x>", "Old invoice", "", "Gone."),
            true,
        );
        let found = |query: &str| {
            let (rows, _) = c.threads_page(View::Search, Some(query), 20, None).unwrap();
            let mut subjects: Vec<String> = rows.into_iter().map(|r| r.subject).collect();
            subjects.sort();
            subjects
        };
        assert_eq!(found("needle"), ["Needle"]);
        // Only the folder with a match was indexed for it.
        let indexed = |name: &str| c.state.lock().unwrap().folders.contains_key(name);
        assert!(indexed(&last), "the folder with a match");
        assert!(!indexed("Pile 00"), "a folder without one");
        // And what it found opens.
        let (rows, _) = c
            .threads_page(View::Search, Some("needle"), 20, None)
            .unwrap();
        assert_eq!(c.thread(&rows[0].id).unwrap()[0].message_id, "<w5@x>");
        assert_eq!(found("invoice"), ["Contract", "Invoice March"]);
        assert_eq!(found("in:\"work/clients\" invoice"), ["Contract"]);
        assert_eq!(found("in:inbox"), ["Invoice March", "Lunch"]);
        assert_eq!(found("big -from:ana"), ["Lunch"]);
        assert_eq!(found("\"big invoice\""), ["Invoice March"]);
        assert_eq!(found("from:ana OR from:ben subject:lunch"), ["Lunch"]);
        assert_eq!(found("is:unread"), ["Invoice March"]);
        assert_eq!(found("in:trash invoice"), ["Old invoice"]);
        assert_eq!(
            found("in:anywhere invoice"),
            ["Contract", "Invoice March", "Old invoice"]
        );
        assert_eq!(found("invoice -in:inbox"), ["Contract"]);
        assert!(found("in:nowhere").is_empty());
        assert!(found("before:2020 invoice").is_empty());
        assert_eq!(found("after:2020 in:inbox"), ["Invoice March", "Lunch"]);
    }

    #[test]
    #[ignore]
    fn live_search_round_trips() {
        let user = format!("s{}@example.org", std::process::id());
        let c = client(&user);
        c.with(false, |c| {
            c.session.create("Work")?;
            c.session.create("Empty")?;
            Ok(())
        })
        .unwrap();
        put(
            &c,
            "INBOX",
            &mail("<b1@x>", "Budget", "", "The budget."),
            true,
        );
        put(&c, "INBOX", &mail("<b2@x>", "Lunch", "", "Nothing."), true);
        put(
            &c,
            "Work",
            &mail("<b3@x>", "Plan", "", "A budget plan."),
            true,
        );
        put(
            &c,
            "Sent",
            &mail(
                "<b4@x>",
                "Re: Budget",
                "In-Reply-To: <b1@x>\r\nReferences: <b1@x>\r\n",
                "Fine.",
            ),
            true,
        );
        put(
            &c,
            "Archive",
            &mail("<b5@x>", "Old", "", "Old budget."),
            true,
        );

        // Cold: the folders are indexed first.
        let before = commands_sent(&c);
        let began = Instant::now();
        let (found, _) = c
            .threads_page(View::Search, Some("budget"), 10, None)
            .unwrap();
        let cold = commands_since(&c, before);
        let cold_took = began.elapsed();
        let mut subjects: Vec<_> = found.iter().map(|r| r.subject.clone()).collect();
        subjects.sort();
        assert_eq!(subjects, ["Old", "Plan", "Re: Budget"]);

        // Warm: the same search again.
        let before = commands_sent(&c);
        let began = Instant::now();
        let (again, _) = c
            .threads_page(View::Search, Some("budget"), 10, None)
            .unwrap();
        let warm = commands_since(&c, before);
        let warm_took = began.elapsed();
        let ids = |rows: &[Summary]| {
            let mut ids: Vec<String> = rows.iter().map(|r| r.id.clone()).collect();
            ids.sort();
            ids
        };
        assert_eq!(ids(&again), ids(&found));

        // A message the index has not seen: fetched once, in the search.
        put(&c, "Work", &mail("<b6@x>", "New", "", "New budget."), true);
        let before = commands_sent(&c);
        let (fresh, _) = c
            .threads_page(View::Search, Some("budget"), 10, None)
            .unwrap();
        let new = commands_since(&c, before);
        assert_eq!(fresh.len(), 4);
        // Four folders with mail (INBOX, Sent, Archive, Work): a SELECT and a SEARCH each;
        // Empty only its SELECT. The new message is one FETCH more.
        assert_eq!(warm, 9);
        assert_eq!(new, warm + 1);

        // The count right after the search: every matching message (two of them in one
        // thread), from what the search found, with no command sent.
        let before = commands_sent(&c);
        let count = c.search_count("budget").unwrap();
        assert_eq!(
            count,
            Some(SearchCount {
                results: 5,
                exact: false
            })
        );
        assert_eq!(commands_since(&c, before), 0);
        // Another search's count is counted: a SELECT and a SEARCH for each folder with
        // mail, as the search, and no FETCH. Asked again, it is kept.
        let before = commands_sent(&c);
        assert_eq!(
            c.search_count("plan").unwrap(),
            Some(SearchCount {
                results: 1,
                exact: false
            })
        );
        assert_eq!(commands_since(&c, before), warm);
        let before = commands_sent(&c);
        c.search_count("plan").unwrap();
        assert_eq!(commands_since(&c, before), 0);
        // Nothing IMAP can search for, or nothing at all: none, exactly, with no command.
        let before = commands_sent(&c);
        assert_eq!(
            c.search_count("category:work").unwrap(),
            Some(SearchCount::NONE)
        );
        assert_eq!(c.search_count("  ").unwrap(), Some(SearchCount::NONE));
        assert_eq!(commands_since(&c, before), 0);

        // Spare connections the server has ended: their folders are searched on the
        // account's own, with the same result, and the next search opens new ones.
        for (spare, _) in c.spares.lock().unwrap().iter_mut() {
            spare.session.logout().unwrap();
        }
        let (after, _) = c
            .threads_page(View::Search, Some("budget"), 10, None)
            .unwrap();
        assert_eq!(ids(&after), ids(&fresh));
        assert!(c.spares.lock().unwrap().is_empty());
        let (later, _) = c
            .threads_page(View::Search, Some("budget"), 10, None)
            .unwrap();
        assert_eq!(ids(&later), ids(&fresh));
        assert_eq!(c.spares.lock().unwrap().len(), SEARCH_CONNECTIONS - 1);
        eprintln!(
            "search commands: cold {cold} ({cold_took:?}), warm {warm} ({warm_took:?}), one new {new}"
        );
    }

    /// Shared mailboxes on two servers that have them: Dovecot (localhost:19993, bob's
    /// folders under "shared/" and a team's under "Public/") and Stalwart (localhost:18993,
    /// "Shared Folders"), each with a message also in the user's own inbox. Their
    /// self-signed certificates are trusted by fingerprint, as the app does for a server on
    /// this computer. Test accounts only.
    #[test]
    #[ignore]
    fn live_shared_mailboxes_are_kept_apart_from_the_accounts_own() {
        for (port, user) in [(19993, "alice"), (18993, "alice@lab.test")] {
            let connect = |certificate: Option<String>| {
                let mut imap = Server::new("127.0.0.1", port, Security::Tls);
                imap.certificate = certificate;
                let servers = Servers {
                    username: user.into(),
                    imap,
                    smtp: Server::new("127.0.0.1", 1, Security::Tls),
                };
                let credential = Credential::Password("alice-lab-pass".into());
                Client::new("acct".into(), user.into(), servers, credential)
            };
            let c = match connect(None).labels() {
                Ok(_) => connect(None),
                Err(error) => match error.downcast_ref::<crate::tls::CertificateProblem>() {
                    Some(crate::tls::CertificateProblem::Local { fingerprint, .. }) => {
                        connect(Some(fingerprint.clone()))
                    }
                    _ => panic!("{error}"),
                },
            };
            // Indexed first as a server without shared mailboxes would be: then the same
            // message in bob's or the team's mailbox is a thread of the account's own.
            let root = "<same-in-both@lab.test>";
            let threads_of = |c: &Client| -> Vec<(String, String)> {
                let state = c.state.lock().unwrap();
                let mut found: Vec<(String, String)> = state
                    .folders
                    .iter()
                    .flat_map(|(name, known)| {
                        known
                            .messages
                            .values()
                            .filter(|e| e.message_id == root)
                            .map(|e| (name.clone(), e.thread.clone()))
                    })
                    .collect();
                found.sort();
                found
            };
            *c.namespaces.lock().unwrap() = Some(Namespaces::default());
            c.threads_page(View::Inbox, None, 50, None).unwrap();
            for label in c.labels().unwrap() {
                c.threads_page(View::Label(0), Some(&label.id), 50, None)
                    .unwrap();
            }
            let before = threads_of(&c);
            assert!(before.len() >= 2, "{port}: {before:?}");
            assert!(before.iter().all(|(_, t)| *t == thread_id(root)), "{port}");
            // Then as it is: the shared folders' threads are indexed again, apart.
            *c.namespaces.lock().unwrap() = None;
            *c.folders.lock().unwrap() = None;
            let labels = c.labels().unwrap();
            let shared: Vec<&Label> = labels.iter().filter(|l| l.shared.is_some()).collect();
            for label in &shared {
                c.threads_page(View::Label(0), Some(&label.id), 50, None)
                    .unwrap();
            }
            let after = threads_of(&c);
            let folders = c.known_folders().unwrap();
            for (name, thread) in &after {
                let folder = folders.iter().find(|f| &f.name == name).unwrap();
                assert_eq!(*thread, thread_in(folder.group(), root), "{port}");
            }
            assert!(
                after.iter().any(|(_, t)| *t != thread_id(root)),
                "{port}: {after:?}"
            );
            // With the shared folders indexed, All Mail and Starred are still the account's
            // own alone.
            for view in [View::AllMail, View::Starred] {
                let (rows, _) = c.threads_page(view, None, 100, None).unwrap();
                assert!(
                    rows.iter()
                        .all(|r| !r.labels.iter().any(|l| l == crate::mail::SHARED)),
                    "{port}: {view:?}"
                );
            }
            assert!(!shared.is_empty(), "{port}: no shared folders");
            // None of them is the account's own Sent, Trash or the like.
            let folders = c.known_folders().unwrap();
            for role in [
                Role::Inbox,
                Role::Sent,
                Role::Drafts,
                Role::Trash,
                Role::Junk,
            ] {
                assert!(
                    folders
                        .iter()
                        .filter(|f| f.role == role)
                        .all(|f| f.shared.is_none()),
                    "{port}: {role:?}"
                );
            }
            // Each shared mailbox's inbox lists only its own rows, all marked SHARED, and
            // the account's inbox none of them; a message in both is two threads.
            let (own, _) = c.threads_page(View::Inbox, None, 50, None).unwrap();
            assert!(
                own.iter()
                    .all(|r| !r.labels.iter().any(|l| l == crate::mail::SHARED))
            );
            let inboxes = shared
                .iter()
                .filter(|l| l.shared.as_ref().unwrap().role == Some(crate::mail::Role::Inbox));
            let mut kickoffs = own
                .iter()
                .filter(|r| r.subject == "Kickoff on Monday")
                .map(|r| r.id.clone())
                .collect::<Vec<_>>();
            for inbox in inboxes {
                let (rows, _) = c
                    .threads_page(View::Label(0), Some(&inbox.id), 50, None)
                    .unwrap();
                assert!(
                    rows.iter()
                        .all(|r| r.labels.contains(&crate::mail::SHARED.to_string())
                            && r.labels.contains(&inbox.id)),
                    "{port}"
                );
                kickoffs.extend(
                    rows.iter()
                        .filter(|r| r.subject == "Kickoff on Monday")
                        .map(|r| r.id.clone()),
                );
            }
            let apart: HashSet<&String> = kickoffs.iter().collect();
            assert!(kickoffs.len() >= 2, "{port}: {kickoffs:?}");
            assert_eq!(apart.len(), kickoffs.len(), "{port}");
            // Trashed in a shared mailbox: into its own Trash, never the account's, and back.
            let trash = shared
                .iter()
                .find(|l| l.shared.as_ref().unwrap().role == Some(crate::mail::Role::Trash))
                .unwrap();
            let group = &trash.shared.as_ref().unwrap().group;
            let inbox = shared
                .iter()
                .find(|l| {
                    let s = l.shared.as_ref().unwrap();
                    &s.group == group && s.role == Some(crate::mail::Role::Inbox)
                })
                .unwrap();
            let listed = |label: &Label| {
                c.threads_page(View::Label(0), Some(&label.id), 50, None)
                    .unwrap()
                    .0
                    .into_iter()
                    .map(|r| r.id)
                    .collect::<Vec<_>>()
            };
            let id = listed(inbox)[0].clone();
            c.change(&id, Change::Trash).unwrap();
            assert!(listed(trash).contains(&id), "{port}");
            assert!(!listed(inbox).contains(&id), "{port}");
            let (own_trash, _) = c.threads_page(View::Trash, None, 50, None).unwrap();
            assert!(own_trash.iter().all(|r| r.id != id), "{port}");
            c.change(&id, Change::Untrash).unwrap();
            assert!(listed(inbox).contains(&id), "{port}");
            assert!(!listed(trash).contains(&id), "{port}");
            // Moved out of its Inbox to another of its folders, as the app moves mail: into
            // that folder, neither left in the Inbox nor put in the mailbox's Archive.
            let clients = shared
                .iter()
                .find(|l| {
                    let s = l.shared.as_ref().unwrap();
                    &s.group == group && l.name.ends_with("Clients")
                })
                .unwrap();
            let archive = shared.iter().find(|l| {
                let s = l.shared.as_ref().unwrap();
                &s.group == group && s.role == Some(crate::mail::Role::Archive)
            });
            c.relabel(&id, &[clients.id.as_str()], &["INBOX"]).unwrap();
            assert!(listed(clients).contains(&id), "{port}");
            assert!(!listed(inbox).contains(&id), "{port}");
            if let Some(archive) = archive {
                assert!(!listed(archive).contains(&id), "{port}");
            }
            c.relabel(&id, &["INBOX"], &[clients.id.as_str()]).unwrap();
            assert!(listed(inbox).contains(&id), "{port}");
            assert!(!listed(clients).contains(&id), "{port}");
            // And as Move to does: the folder added, then archived out of the Inbox.
            c.relabel(&id, &[clients.id.as_str()], &[]).unwrap();
            c.change(&id, Change::Archive).unwrap();
            assert!(listed(clients).contains(&id), "{port}");
            assert!(!listed(inbox).contains(&id), "{port}");
            if let Some(archive) = archive {
                assert!(!listed(archive).contains(&id), "{port}");
            }
            c.relabel(&id, &["INBOX"], &[clients.id.as_str()]).unwrap();
            assert!(listed(inbox).contains(&id), "{port}");
            assert!(!listed(clients).contains(&id), "{port}");
            // Counted, and never in the unread elsewhere.
            let ids: Vec<String> = shared.iter().map(|l| l.id.clone()).collect();
            assert_eq!(c.counts(&ids).len(), ids.len(), "{port}");
            c.unread_elsewhere().unwrap();
        }
    }

    /// The fill downloads many conversations' messages in a few requests a step, not
    /// one or two for each message: on a slow link (NIMBRA_TEST_IMAP_PORT through a delay)
    /// sixty conversations of three messages are kept in seconds.
    #[test]
    #[ignore]
    fn live_the_fill_downloads_many_conversations_at_once() {
        use crate::mailstore::{MailStore, Step, backfill_progress as progress, backfill_step};
        let user = format!("m{}x{}@example.org", std::process::id(), line!());
        let c = client(&user);
        const THREADS: usize = 60;
        for t in 0..THREADS {
            let root = format!("<t{t}@x>");
            put(
                &c,
                "INBOX",
                &mail(&root, &format!("Topic {t}"), "", "First."),
                true,
            );
            let refs = format!("In-Reply-To: {root}\r\nReferences: {root}\r\n");
            put(
                &c,
                "Sent",
                &mail(
                    &format!("<t{t}r@x>"),
                    &format!("Re: Topic {t}"),
                    &refs,
                    "Reply.",
                ),
                true,
            );
            let refs = format!("In-Reply-To: <t{t}r@x>\r\nReferences: {root} <t{t}r@x>\r\n");
            put(
                &c,
                "INBOX",
                &mail(
                    &format!("<t{t}s@x>"),
                    &format!("Re: Topic {t}"),
                    &refs,
                    "Again.",
                ),
                true,
            );
        }
        let db = MailStore::temp();
        db.set_window(crate::mailstore::Window::Everything).unwrap();
        let mut steps = 0;
        while !progress(&db).unwrap().listed || !progress(&db).unwrap().messages_listed {
            assert_eq!(backfill_step(&c, &db).unwrap(), Step::More);
            steps += 1;
            assert!(steps < 20);
        }
        let began = Instant::now();
        while backfill_step(&c, &db).unwrap() == Step::More {
            steps += 1;
            assert!(steps < 100);
        }
        let took = began.elapsed();
        eprintln!("kept {THREADS} conversations' messages in {took:?}");
        assert_eq!(db.counts().unwrap(), (THREADS as u64, THREADS as u64));
        // Each with all three of its messages, Sent's reply among them.
        for words in ["First", "Reply", "Again"] {
            let found = db
                .search(&Query::parse(words).unwrap(), 100, |_| None)
                .unwrap();
            assert_eq!(found.len(), THREADS, "{words}");
            assert!(found.iter().all(|row| row.loaded && row.message_count == 3));
        }
        std::fs::remove_file(db.path()).ok();
    }

    /// The fill fetches a large message without its large file (`Slim`): the same text,
    /// pictures and attachment list as the whole message, for a few kilobytes; the file
    /// itself comes when opened.
    #[test]
    #[ignore]
    fn live_the_fill_leaves_large_files_for_when_they_are_opened() {
        use base64::Engine as _;
        let user = format!("m{}x{}@example.org", std::process::id(), line!());
        let c = client(&user);
        let b64 = |bytes: &[u8]| {
            let text = base64::engine::general_purpose::STANDARD.encode(bytes);
            text.as_bytes()
                .chunks(76)
                .map(|line| String::from_utf8_lossy(line).into_owned())
                .collect::<Vec<_>>()
                .join("\r\n")
        };
        let pdf: Vec<u8> = (0..600_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let logo: Vec<u8> = (0..2_000u32).map(|i| (i % 13) as u8).collect();
        let raw = format!(
            "From: Ana <ana@example.com>\r\nTo: me@example.org\r\nSubject: Report\r\n\
             Date: Mon, 23 Nov 2026 10:00:00 +0000\r\nMessage-ID: <report@x>\r\n\
             MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"m\"\r\n\r\n\
             --m\r\nContent-Type: multipart/related; boundary=\"r\"\r\n\r\n\
             --r\r\nContent-Type: multipart/alternative; boundary=\"a\"\r\n\r\n\
             --a\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nThe report is attached.\r\n\
             --a\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n\
             <p>The report is attached.</p><img src=\"cid:logo@x\">\r\n--a--\r\n\
             --r\r\nContent-Type: image/png\r\nContent-ID: <logo@x>\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--r--\r\n\
             --m\r\nContent-Type: application/pdf; name=\"report.pdf\"\r\n\
             Content-Disposition: attachment; filename=\"report.pdf\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--m--\r\n",
            b64(&logo),
            b64(&pdf)
        );
        put(&c, "INBOX", &raw, true);
        let (rows, _) = c.threads_page(View::Inbox, None, 10, None).unwrap();
        let id = rows[0].id.clone();
        let whole = c.thread(&id).unwrap();
        let before = c.downloaded();
        let slim = crate::quota::with(crate::quota::Priority::Background, || {
            c.threads(std::slice::from_ref(&id))
        })
        .pop()
        .unwrap()
        .unwrap();
        let took = c.downloaded() - before;
        assert!(took < 20_000, "{took} bytes");
        let (whole, slim) = (&whole[0], &slim[0]);
        assert_eq!(slim.blocks, whole.blocks);
        assert_eq!(slim.html, whole.html);
        assert!(slim.html.as_deref().unwrap().contains("data:image/png"));
        assert_eq!(slim.attachments.len(), 1);
        let (a, b) = (&slim.attachments[0], &whole.attachments[0]);
        assert_eq!(
            (&a.name, &a.attachment_id, &a.mime),
            (&b.name, &b.attachment_id, &b.mime)
        );
        assert!(a.size.abs_diff(b.size) < 1_000, "{} vs {}", a.size, b.size);
        assert_eq!(c.download(&slim.key, &a.attachment_id).unwrap(), pdf);
    }

    /// A step takes only as many conversations as come within `RAWS_A_STEP` (the first
    /// always): the others wait for the next step, not fetched one by one in this one.
    #[test]
    #[ignore]
    fn live_a_fill_step_leaves_what_is_past_its_size_for_the_next() {
        use crate::mailstore::{MailStore, Step, backfill_progress as progress, backfill_step};
        let user = format!("m{}x{}@example.org", std::process::id(), line!());
        let c = client(&user);
        let big = "x".repeat(RAWS_A_STEP * 2 / 3);
        for t in 0..3 {
            put(
                &c,
                "INBOX",
                &mail(&format!("<big{t}@x>"), &format!("Big {t}"), "", &big),
                true,
            );
        }
        let db = MailStore::temp();
        db.set_window(crate::mailstore::Window::Everything).unwrap();
        while !progress(&db).unwrap().listed || !progress(&db).unwrap().messages_listed {
            assert_eq!(backfill_step(&c, &db).unwrap(), Step::More);
        }
        for kept in 1..=3 {
            assert_eq!(backfill_step(&c, &db).unwrap(), Step::More);
            assert_eq!(db.counts().unwrap(), (3, kept));
        }
        assert_eq!(backfill_step(&c, &db).unwrap(), Step::Done);
        std::fs::remove_file(db.path()).ok();
    }
}
