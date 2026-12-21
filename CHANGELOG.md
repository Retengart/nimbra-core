# nimbra-core changelog

Changes to the mail engine (the `nimbra-core` crate) and its Swift API (the `NimbraCore` package). The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org): while on 0.x, a minor version may break the crate or the Swift API, and every such change is marked **Breaking**.

## [Unreleased]

### Breaking
- `Settings` has a new public field, `compose_in_window`, so code that builds one with a struct literal must add it (or use `..Default::default()`). Thanks, [kwinchester531](https://github.com/kwinchester531).

### Added
- `Settings::compose_in_window`: whether new messages, replies and forwards open in a window of their own (desktop app). Off by default, and the engine does nothing with it. Settings backups keep it; a backup made on iOS or Android leaves it out, so importing one keeps the desktop's own, and older versions ignore it. Thanks, [kwinchester531](https://github.com/kwinchester531).
- An app can tell a message that was sent from one that was also filed in Sent: `mail::SentCopy` (filed by the provider, confirmed, kept on this device, or unconfirmed), from `scheduled::send_with_report` (with `SendReport`), `outbox::catch_up_with_report`, `snooze::carry_out_due_with_report` and `Job::send_with_copy`. `Provider::retry_sent_copies` files the copies an IMAP account kept, without sending anything again. A scheduled message sent through `send_with_report` or `carry_out_due_with_report` whose server's answer never came is not sent again by itself: it leaves the schedule as `SendReport::Unknown` and its draft stays in Drafts, so an IMAP account no longer sends it twice. `scheduled::send`, `outbox::catch_up`, `carry_out_due` and `Job::send_then` answer and retry as before. Thanks, [Retengart](https://github.com/Retengart).

### Changed
- The window of mail kept (`Window::cutoff_ms`) now starts at the beginning of a day (UTC), so it moves once a day instead of with the clock, and a thread is kept up to a day longer than the window says. Before, every sync's prune found every kept mailbox's edge older than the moving cutoff, moved it on by the seconds since the last sync, and forgot where the server's page past the window starts (`next_page`): each sync rewrote those rows, and scrolling past the kept mail always listed the server from its first page again. Thanks, [nils-fl](https://github.com/nils-fl).
- A sync that found nothing new no longer writes the feed's point again where it already is. Thanks, [nils-fl](https://github.com/nils-fl).
- IMAP: a mail check that found nothing new no longer saves the whole index again. It used to be turned into JSON, encrypted and written on every check (every 30 seconds by default, per account), a few MB to tens of MB on a large mailbox, while pages and thread opens waited for it. It is saved when its change feed moved, a folder was indexed for the first time or its messages changed, or what the server can do is new to it, and otherwise at most every five minutes. The index is now held only while it is turned into JSON, not while it is encrypted and written, and a record is encrypted where it lies instead of being copied whole once more. The file format is unchanged. Thanks, [nils-fl](https://github.com/nils-fl).

### Fixed
- An IMAP account no longer takes a missing Sent folder, a failed search or a refused APPEND as a message filed in Sent. Until its copy is in Sent, the message is kept in the account's encrypted store, for 14 days at most, so the copy can be filed later without sending the message again; it is appended only when the server took the message and a search found no copy. Thanks, [Retengart](https://github.com/Retengart).

## [0.1.108] - 2026-12-21

### Fixed
- Answering a message whose subject already has another mail program's mark no longer adds a second one: a reply to "AW: Plan", "SV: Plan" or "Re[2]: Plan" keeps it, and a forward of "Fw: Plan" or "WG: Plan" is not "Fwd: Fw: Plan" (`composing::answer`). The reply marks known are Re, AW, SV, Antw, Odp and VS; the forward marks Fwd, Fw, WG, TR, RV, VB, VL and Doorst. Thanks, [kwinchester531](https://github.com/kwinchester531).

## [0.1.107] - 2026-12-20

### Breaking
- `AccountRef` has a new public field, `mailboxes`, so code that builds one with a struct literal must add it (or use `..Default::default()`). Thanks, [kwinchester531](https://github.com/kwinchester531).
- `mailstore::Pace` has a new field, `daily_bytes`: the most the background fill downloads in a day (`None`: no limit). Apps that build a `Pace` must set it, or take the rest from `..Pace::DEFAULT`, the new default pace. Thanks, [kwinchester531](https://github.com/kwinchester531).
- `mailstore::Progress::error` is replaced by `stalled` (a `Stalled`) and `retry_at`: code that read `error` reads them now. Thanks, [kwinchester531](https://github.com/kwinchester531).

### Added
- A Space can be kept off the app's badge while its new mail still notifies: `Settings::unbadged_spaces`, set with `hide_space_from_badge`, and `badges_account`, which says whether an account's Space counts on the badge (not when it is muted or kept off). Removing a Space, going down to one and `migrate` clear it as they clear the muted ones, and a settings backup keeps it per Space (`SpaceBackup::off_badge`); older versions ignore it.
- An account can use folders of its own for Archive, Trash, Spam, Sent and Drafts in place of those its server marks: `AccountRef::mailboxes` (`settings::Mailboxes`, a label id per job, set with `Mailboxes::set`, one folder per job), passed to the IMAP, JMAP and Gmail clients. `Provider::role_folders` (default none) says which folder does each job. A chosen folder that is renamed or deleted on the server falls back to the server's own, and the inbox or a folder the server gives a job can never take another, so Empty Trash never wipes it. On Gmail (IMAP and API) only Archive can be chosen: a label Done adds, which Undo takes off where Done added it. Settings backups keep the choice; older versions ignore it. Thanks, [kwinchester531](https://github.com/kwinchester531).
- `Settings::avatar_colors`: a colour picked for a person's avatar where no picture shows, by address in lower case, one of `label_colors::PALETTE` (the user's own addresses too). Read and change it through `avatar_color` and `set_avatar_color`. Thanks, [kwinchester531](https://github.com/kwinchester531).
- A daily download budget for the background fill (`Pace::daily_bytes`, `Provider::downloaded`). Over it, the fill waits until the oldest hours of the last 24 drop out. What it downloaded is kept by hour in the store's state (`fill_bytes`, kept by `clear_soon`), so a restart does not start the day over. Over IMAP this keeps Gmail's servers under their daily download limit. Thanks, [kwinchester531](https://github.com/kwinchester531).
- The background fill says why it is paused and when it goes on: `mailstore::Stalled` (offline, signed out, asked to slow down, no answer from the server, or the day's download budget used), `Progress::stalled`, and `Progress::retry_at`, when it tries again. `Backfill::wake` ends a wait for the network or for a server that did not answer, for an app that sees the network come back, and never a rate limit's backoff. Thanks, [kwinchester531](https://github.com/kwinchester531).

### Changed
- The background fill fetches many conversations at once (`Provider::threads`, by default one at a time, and `Provider::fill_threads`, by default 10). IMAP fetches up to 50 conversations a step in a few requests for each folder, and leaves those past 32 MB for the next step. Gmail fetches 50 in one batch request, and JMAP fetches 50 in one request. On a link with 150 ms round trips, 60 conversations of three messages took 46 s over IMAP before and take 2 s now. A conversation that cannot be fetched with the others is fetched on its own, so only it is passed over. Thanks, [kwinchester531](https://github.com/kwinchester531).
- Over IMAP the fill fetches a message over 256 KB without its large files: its header, each part's MIME header and every part but the files, with each file left empty and its size in an `X-Nimbra-Left-Out` header, so a file keeps its id and size. Only a file's name and size were ever kept, and opening it fetches the message again. Messages signed or encrypted as a whole are fetched whole. Thanks, [kwinchester531](https://github.com/kwinchester531).
- The mail store's records are sealed with aws-lc-rs, which rustls already builds, instead of the chacha20poly1305 crate: four fewer crates to build (`aead`, `chacha20poly1305`, `poly1305`, `universal-hash`). Their format is the same (ChaCha20-Poly1305, 12-byte nonce, the record's name as associated data), and a record sealed by chacha20poly1305 0.10 still reads. Thanks, [pincetgore](https://github.com/pincetgore).

### Fixed
- A thread read from the mail store without its content no longer reads every kept content first. `LEFT JOIN contents c ON 0` made SQLite walk the whole `contents` table again for each thread it read, so on a big account whose messages the fill has kept, opening a mailbox for the first time (`kept_for`) held the database writer for many minutes or never finished, and keeping each thread a server listed (`stored_thread`) slowed with every content kept. Every check, list and write waited behind it: "The mail server took too long to answer", an empty list. They join a row of NULLs now (`NO_CONTENTS`). Thanks, [wbonis](https://github.com/wbonis).
- `svg::to_png` builds beside an app whose own resvg 0.51 has its `text` feature on, as GPUI's next release does: Cargo turns the feature on for the engine's resvg too, and with it a `font` field in `usvg::Resolvers`, which the engine now leaves to its default (no fonts, as before). Thanks, [pincetgore](https://github.com/pincetgore).
- Keeping a page the server listed (the fill, a mailbox listed again, an expired feed's relist) no longer makes the search entry of every thread on it again: only of a thread that is new, changed what its entry is made of (subject, people, snippet, or a kept content that went), or has none. Making one reads the thread's kept HTML and every quoted reply in it, so on an account with all its mail kept one page could hold the mail database for a minute, and every list waited behind it. A page of 100 unchanged threads with long Gmail reply chains is kept in about 15 ms instead of 5 s.

## [0.1.106] - 2026-12-20

### Added
- Tags on IMAP accounts, kept as IMAP keywords on each message, written as Thunderbird writes its tags' keys (`Work stuff` is `work=20stuff`, a long name hashed as Thunderbird hashes it), so a tag made in Thunderbird is the same tag here and the other way round. A tag is a `Label` with the new `kind: LabelKind::Tag` (`Label::tag`, `Label::is_tag`; the FFI's `Label::tag`), its id `k` and its keyword in hex. `Provider::keeps_tags` (FFI `Engine::keeps_tags`) says whether an account keeps them: an IMAP server whose inbox lets a client make keywords (`\*` in PERMANENTFLAGS), never Gmail, Proton Mail Bridge, Zoho or Exchange. There `labels` lists tags after the folders, `create_tag` (FFI `Engine::create_tag`) makes one, `relabel` and the like add and remove them with UID STORE without copying or moving anything (taking the last tag off never archives), `rename_label` and `delete_label` change every message that has one, a tag's mailbox (`View::Label` with its id) lists its messages from the account's folders, `counts` counts it from the index, and `label:` and `in:` with a tag's name search for its keyword. Tags other mail programs set show too, by their keyword; keywords mail programs set for themselves (`$Junk`, `$Forwarded`, `NonJunk` and the like) are not tags. An index kept before reads its messages' flags once more, for their tags.
- `listing::labels_by_name` puts an account's tag in the row of its name when the account has a folder by that name too, and the FFI's `mailboxes` lists up to `LABELS_SHOWN` tags beside up to `LABELS_SHOWN` folders, so many folders never hide the tags.

### Changed
- The log says which of CONDSTORE, QRESYNC, LIST-STATUS and PREVIEW an IMAP server offers when the account first connects, and when the change feed expired and every kept mailbox is listed again, for diagnostics reports.

### Fixed
- Listing every kept mailbox again after the change feed expired (`mailstore::sync`) goes on where it stopped when it is cut short (a check given up, the app quit), instead of starting over from the first mailbox. On a big account on a slow server it could start over at every check and never finish. What is still to list is kept in the store's state (`relist_due`); older versions ignore it.
- Previews made in the background (IMAP, read with the change feed) no longer hold up a check: they never wait for the background connection while the fill has it, and stop once the check is given up. What is not made stays due for the next time.
- A write to the mail database (`MailStore::write`) whose caller was given up on for good (`quota::unless`) is taken back while it still waits its turn, and returns `quota::Held`, so a check stuck behind a long write no longer waits for ever. A write already begun is still waited for, and a paused fill (`quota::background_unless`) keeps its writes.
- JMAP: making a label inside the Inbox (or another mailbox with a role), or renaming one there, works: it was refused as a second mailbox named Inbox ("A mailbox with name Inbox already exists", Stalwart). Thanks, [wbonis](https://github.com/wbonis).

## [0.1.105] - 2026-12-20

### Breaking
- `gmail::revoke_refresh_token` is gone: nothing ends a Google sign-in at Google any more (see Changed).

### Changed
- Signing out of an account (`accounts::sign_out`, the FFI's `Engine::remove_account`) signs it out on this device only: its sign-in, password and kept mail here are forgotten, and its Google sign-in is no longer revoked at Google. Revoking ended Google's whole grant, so the same account was signed out of Nimbra on every other device too, and those lost the mail they kept. To end Nimbra's access everywhere, remove it under Third-party apps in the Google account.

## [0.1.104] - 2026-12-20

### Breaking
- **Two shorter windows for "Keep mail on this Mac for": `Window::OneWeek` (7 days) and `Window::OneMonth` (30 days)**, first in `Window::ALL`, so an account can keep only its recent mail on the device. A `match` on `Window` needs the two new arms, and `Window::ALL` is now `[Window; 8]`.

### Fixed
- A window the version does not know (one a newer version chose) reads as the default (one year) instead of failing, so a settings file or backup written by a newer version no longer loads as the defaults.

## [0.1.103] - 2026-12-20

### Added
- Spaces in the Swift and Kotlin API, for the iOS and Android apps. `Engine::spaces` (none with fewer than two), `active_space`, `space_accounts` (the ids listed in the Space shown) and `space_default_account` read them; `add_space`, `update_space`, `remove_space`, `move_space`, `set_account_space`, `switch_space` and `mute_space` change them, as on the Mac. `Space` is a new record (id, name, icon, colour, muted), `Account::space` the id of the Space each account is in, `BackupReview::spaces` how many Spaces a backup brings (0 when it leaves the device's alone), and `space_name_chars()` the longest name kept.

### Changed
- All inboxes and the other every-account mailboxes (`every_mailbox`, `cached_every_mailbox`) list the accounts of the Space shown, and leave out accounts that are turned off. With no Spaces they list every account, as before.
- A muted Space's accounts send no notification (`SyncResult::notify` is false) and are left off `badge_count`. They still sync.
- An account added while there are Spaces joins the Space shown, as on the Mac.
- The license is now GPL-3.0-or-later (`LICENSE`), with an additional permission to ship the engine, or an app built on it, through the App Store, Google Play or the Microsoft Store as long as its source stays available under the same license (`APP_STORE_EXCEPTION.md`). The crates' `license` field is `GPL-3.0-or-later`. Earlier releases (0.1.102 and before) stay MIT (`docs/license-history/MIT-LICENSE.txt`).

## [0.1.102] - 2026-12-20

### Breaking
- **`Row::cast`, who a list row can name ([`mail::Cast`]).** A new public field: each sender of the conversation once, newest first, and the recipients (To, then Cc) of the latest message the account sent, so an app can name two people and count the rest, with their pictures. Kept in a new `threads.people` column (NULL for rows kept before it, filled when the conversation is listed again). Thanks, [kwinchester531](https://github.com/kwinchester531).
- `AccountRef` has a new field `space` (`Option<String>`, below): code that builds one as a struct literal adds `space: None`.

### Added
- Spaces: named, ordered groups of accounts (`settings::Space`: id, name, icon, colour from `label_colors::PALETTE`). `Settings::spaces` keeps them in order, `active_space` the one shown, `muted_spaces` those whose accounts' new mail is silent (`notifies_account`), and `AccountRef::space` the one each account is in (none or one that is gone: the first). Fewer than two means none, and every account is in one implicit Space: `migrate` clears a lone Space and drops ids that name none. `spaces_on`, `active_space_id`, `space_of`, `space_accounts` (`on_accounts` in the Space shown), `accounts_in_space` and `space_default_account` read them; `add_space` (the first makes a first Space holding every account), `update_space`, `remove_space` (never the last; its accounts go to the first left, and down to one there are none), `move_space`, `set_account_space`, `switch_space` and `mute_space` change them. Settings files with no Spaces are written as before. Backups carry the Spaces, their mutes and each account's Space, matched by address; a file without Spaces leaves the importing device's. Not in the Swift or Kotlin API yet.

## [0.1.101] - 2026-12-19

### Breaking
- **`Settings::space_next_unread`, whether Space at the bottom of a message opens the next unread conversation.** A new public field, so a `Settings` written out field by field needs it (`..Default::default()` covers it). Off by default and kept in backups; a backup made on iOS or Android leaves it out, so importing one keeps the desktop's own. Thanks, [kzssc](https://github.com/kzssc).

### Added
- IMAP connections use COMPRESS=DEFLATE (RFC 4978) where the server offers it, so syncs move far fewer bytes. A refusal keeps the connection plain, and `NIMBRA_IMAP_COMPRESS=off` turns it off. Thanks, [pincetgore](https://github.com/pincetgore).

### Fixed
- Gmail over IMAP: a message with a label Gmail sends as a literal (`X-GM-LABELS (\Inbox {6}…)`) no longer fails its whole FETCH. The vendored `imap-proto` reads a label as an astring (atom, quoted or literal), and a row that still cannot be read alone is asked once more without `X-GM-LABELS` (`GMAIL_ROW_FETCH_ALONE`), listed in its folder without its other labels instead of passed over. Each such message cost a new connection, so a few in the inbox made it time out, and the account showed offline with its changes waiting.
- Gmail over IMAP: mail marked Done on another device leaves the Inbox when its removal is read, even while All Mail is being downloaded ([#260](https://github.com/nimbra-mail/core/issues/260)). Thanks, [jab098](https://github.com/jab098).

## [0.1.100] - 2026-12-19

### Breaking
- `mail::Summary` has a new field `message_ids` (`Vec<String>`, below): code that builds one as a struct literal adds `message_ids: Vec::new()`.

### Added
- Links to an email, as Apple Mail's `message://` ([desktop#716](https://github.com/nimbra-mail/desktop/discussions/716), [Links](docs/links.md)): `links::message_link(message_id)` writes `nimbra://message/<Message-ID>` (percent-encoded), `links::parse` reads it back (`Link::Message`), and `links::is_link` tells one. The Message-ID is the email's own, so a link holds through moves between folders, on every device and for every provider. `mail::normal_message_id` is the one form Message-IDs are kept and compared in (trimmed, in angle brackets).
- The store finds an email by its Message-ID without the network (`MailStore::find_message`, the conversation's id): a new `message_ids` table, filled from what each provider already syncs for the list (`Summary::message_ids`: Gmail's `Message-ID` header, asked with the list's others; JMAP's `messageId`; the IMAP index's own) and from every message of a kept conversation, and the first time from the contents already kept (in SQL, so a large store opens as fast). `threads.message_id` keeps each row's latest, so `Row::message_id` names a row's email before its messages are read (`Row::latest_message_id`). A table and column older versions do not name, so the database still opens in them.
- `Provider::find_message(message_id)`: the conversation with that email, asked of the server for mail the store has not listed (network, only reads). Gmail: one `threads.list` with `rfc822msgid:` (10 quota units). IMAP and Microsoft: the IMAP index, then `UID SEARCH HEADER Message-ID` in All Mail (Gmail's servers) or the Inbox, Sent and Archive, then the other folders, stopping at the first that has it. JMAP: one `Email/query` with a header filter. Not in the Swift or Kotlin API yet.
- `testing::Fake` (with `test-support`) answers `Provider::find_message` from its threads' `message_ids`, as a server finds an email by its Message-ID, for the apps' tests of links.

## [0.1.99] - 2026-12-19

### Added
- A picture beside the text in the text editor: a table of one row, the signature's own picture in the first cell and the text in the second, both `valign="middle"`, the picture's cell `padding-right:16px`. `clean_simple` keeps tables (with `border`, `cellpadding`, `cellspacing` and a cell's `valign`), and `fits_text_editor` takes a table only in this shape (one row, two cells, a kept picture in the first); any other still sends a signature to the HTML view.

### Changed
- `Settings::migrate` lays a picture kept the old way beside the text (`PicturePlacement::Beside`) out in that table, rather than on a line above the text as 0.1.98 did; one above the text stays on its own line.
- A signature's own pictures (`nimbra-sig:`) are centred on their line of text: every clean writes them with `style="vertical-align:middle"` (in place of any style they came with), and `for_display_with` shows them so, so a line of text beside a logo stands in its middle in the editor, the Preview and the message sent.

### Fixed
- `signature::fits_text_editor` says yes to a signature with its own pictures (`nimbra-sig:`, with `alt`, `width`, `height` or `border`) in its text, as 0.1.98 puts them there: such a signature opened in the app's HTML view only, as if the text editor could not keep it. An image from the web still sends it to the HTML view. A picture's `width` may be a share of the message (`100%`), which every clean keeps.

## [0.1.98] - 2026-12-19

### Breaking
- `signature::with_picture` is gone: a signature's picture now lives in its text (below). `signature::inline_picture(html, picture)` puts one kept the old way there, and `Signature::full_html` uses it for a signature not migrated yet. `backup::SignatureBackup` has a new field `pictures` (`Vec<String>`): code that builds one as a struct literal adds `pictures: Vec::new()` or `..Default::default()`.

### Added
- A signature's own pictures (`nimbra-sig:`, `signature_pictures`) can sit anywhere in its text, as many as it likes, for the text editor to place, move and size them ([desktop#752](https://github.com/nimbra-mail/desktop/discussions/752)). `clean_simple` keeps an `<img>` whose source is a kept picture, with its `alt`, `width` and `height`, and still drops any other image (from the web, `data:`, anything else), which stays for the HTML editor. `signature::pictures(html)` and `Signature::pictures()` give the ids a signature uses, and `Settings::forget_unused_pictures` counts them, so a picture in the text is never deleted as the app starts. Sending needs nothing new: `signature_pictures::embed` already carried every kept picture in the HTML as an inline part.
- Backups carry the pictures a signature's text shows (`SignatureBackup::pictures`, each as it was kept, at most 10 brought back a signature), and another device keeps the same bytes (`signature_pictures::adopt`), so the text's addresses hold there. An earlier version reading such a file keeps the text and shows no picture.

### Changed
- `Settings::migrate` (on `load`) and restoring a backup put a picture kept the old way (`Signature::picture`, beside or above the text) into the text, on a line of its own at the start, at the size it was shown; `picture` is then empty. Files of earlier versions, with `picture`, still read.
- A signature's picture is shown up to its own size: `signature::picture_size` no longer stops at half the picture's pixels, so a small logo (200×53, say) is no longer drawn at 27 points tall whatever size was chosen.
- A server that offers only older encryption Nimbra doesn't use (TLS 1.0 or 1.1, CBC ciphers, or Diffie-Hellman key exchange without elliptic curves, `DHE`) no longer fails with a bare `received fatal alert: HandshakeFailure`: the error says the server's encryption is outdated and to ask the mail provider to update its TLS settings (`tls::handshake_error`, for IMAP and SMTP).

## [0.1.97] - 2026-12-18

### Breaking
- `mailto::Mailto` has a new field `from` (`Option<String>`, below): code that builds one as a struct literal adds `from: None` or `..Default::default()`.

### Added
- `mailto::parse` reads `from=`, which RFC 6068 doesn't have, as the address a link asks to write from (`Mailto::from`, the first valid one), for scripts that start mail from one of several accounts (Thunderbird's `-compose from=`). The app decides whether to honour it: only from other apps, never from a link in mail, and only for one of the user's own addresses. The FFI's `MailtoDraft` doesn't carry it yet.

## [0.1.96] - 2026-12-18

### Fixed
- IMAP: a connection whose replies fell out of step with its commands (a reply left unread, so each command read the one before it, `TagMismatch`) was kept and used again, and every action on it failed until the connection was dropped for another reason. A `TagMismatch` now counts as a broken connection (`broken`): it is dropped, a new one is opened, and the command is tried again where it would be after a lost connection.

## [0.1.95] - 2026-12-18

### Breaking
- In the crate, `mail::Summary` and `listing::Row` have a new field `has_invite` (`Option<bool>`, below): code that builds one as a struct literal adds `has_invite: None`. `Provider::attachment_flags` and `mailstore::attachment_flags` return a `mail::Attached` (`files`, `invite`) for each thread instead of an `Option<bool>`, and `MailStore::keep_attachment_flags` takes them. The Swift and Kotlin API only gain (below).

### Added
- List rows say whether a thread carries a calendar invitation (`Summary::has_invite`, `Row::has_invite`, Swift `ThreadRow.hasInvite`, `nil` by default in its initializer), for a calendar on the row: a part named `.ics`, or a nameless `text/calendar` (or `application/ics`) part as Outlook and Exchange send one. IMAP reads it from the BODYSTRUCTURE it already fetches; messages indexed before this are looked at again from their BODYSTRUCTURE alone, at most 500 a folder a look, as when files were first read, and a thread is listed again only when its paperclip or calendar changes. JMAP reads each message's `attachments` with the rows, only their name and type. Gmail answers it with the files, apart from the rows: a `filename:ics` list of the same mailbox when any row has files, then for a thread on both lists its parts alone, no bodies (10 quota units each); a list or a look that fails leaves it not known, to be asked again. The store keeps it in a new nullable column `threads.invite`, added once on opening as `threads.attachments` was. Swift: `attachmentFacts(accountId:mailbox:threadIds:newestMs:)` (network) answers both for a run of rows, an `AttachmentFacts` (`files`, `invite`) each. `has:attachment` still finds an invitation. Thanks, [kwinchester531](https://github.com/kwinchester531).
- `Settings::add_sent_with_signature(account, line)`: a new account's first signature, `line` (the app's translation of "Sent with Nimbra") with "Nimbra" linked to nimbra.me, only when the account has no signature yet. For an app to call as it adds an account; one the person edits or deletes is never put back. Thanks, [kwinchester531](https://github.com/kwinchester531).
- Accounts can be turned off and on again, keeping their sign-in, kept mail and settings: `accounts::turn_off` (never the last account on; the account shown moves to another) and `accounts::turn_on`, with `Settings::off_accounts` (their ids, beside `muted_accounts`), `Settings::is_off` and `Settings::on_accounts`, the accounts an app checks, lists, counts, notifies about and sends from. One turned off stays in `accounts`, so backups and an older version (which has it on) still see it. `default_account()` passes over one that is off; `accounts::remove` forgets the mark and turns the first account on when the last one on goes; a settings file is read with an account on. Not in the Swift API. Thanks, [kwinchester531](https://github.com/kwinchester531).

### Changed
- `has_attachments` (Swift `ThreadRow.hasAttachments`) leaves a calendar invitation out: a thread whose only file is an invitation has none, and shows its calendar (`has_invite`) instead of a paperclip. Rows kept before this are told apart as they are asked (Gmail) or looked at (IMAP) again.
- Swift: `attachmentFlags(accountId:mailbox:threadIds:newestMs:)` is deprecated: it answers `attachmentFacts`'s `files` alone, and costs as much. Use `attachmentFacts`.

### Fixed
- `MailStore::page` / `page_of`: opening a mailbox never listed (adopting it from All Mail) read and sorted every kept thread inside one write, holding the database's writer for as long as that took: on a busy computer over two minutes, with every other write, and the app's lists, waiting behind it. The threads are now picked on a reader, and the write only adds them, asking again just those kept since the reader looked.
- Linux: a process could crash with SIGSEGV as it exited while a `MailStore` writer was committing. OpenSSL's cleanup at exit freed the locks SQLCipher's encryption takes; OpenSSL is now initialized without it (`OPENSSL_INIT_NO_ATEXIT`) before the first database opens.
- IMAP: Done, or a move out of a folder, on a conversation older than the folder's index reaches (the inbox's newest 300 messages, more as a list is paged) went nowhere: it was answered as gone, so the app counted it done and the conversation came back with the next look. The folder is now indexed further back, up to 3,000 more messages, until the conversation is found; past that, or once the whole folder is indexed, it is gone as before. Thanks, [nils-fl](https://github.com/nils-fl).
- Proton Mail Bridge, and other servers that keep each message in one folder: Done on a mail of the user's own that came back to the inbox (a reply also sent to an address that forwards here) did nothing, and the mail was back at the next look. It is in Sent and in the inbox with one Message-ID, and the copy in Sent was taken for where it stays. The inbox's copy now moves to Archive. Thanks, [chrisonline](https://github.com/chrisonline).
- Proton Mail Bridge: the draft of a sent message could stay in Drafts. Bridge gives a draft a new UID moments after it is saved, so the one deleted was no longer there. A draft Nimbra saved that is not under its UID any more is now found by its Message-ID, when it is sent, discarded or saved again. Thanks, [chrisonline](https://github.com/chrisonline).

## [0.1.94] - 2026-12-18

### Breaking
- `settings::Signature` has a new field, `picture` (below): code that builds one as a struct literal adds `picture: None`. `backup::SignatureBackup` has one too. Settings files and backups without it still load, with none.

### Added
- `MailStore::search_messages`: `search` of the messages a list of messages keeps one by one (`mail::message_row_id`), never their conversations, newest first. With conversations off, an app can show the matches already on the device at once instead of waiting on the servers. `search` is unchanged. Thanks, [wbonis](https://github.com/wbonis).
- Signature pictures chosen from the computer ([desktop#752](https://github.com/nimbra-mail/desktop/discussions/752)), sent inside each message instead of linked from a server. `signature_pictures::add(bytes)` reads a PNG, JPEG, GIF or WebP of up to 10 MB, turns it upright, makes it fit 600×192 pixels (twice the largest size it is shown at) and writes it again as PNG or JPEG (whichever is lighter; PNG when it has transparency) of at most 100 KB, which also leaves out the file's metadata (where a photo was taken). It is kept in the data folder's `signature-pictures`, named by its SHA-256, and refused with a `PictureError` (`TooLarge`, `NotAPicture`, `TooDetailed`, `NotSaved`).
- `Signature::picture`, a `SignaturePicture` (`id`, `width`, `height`, `alt`, `placement`: `Beside` or `Above`, `size`: `Small`, `Medium` or `Large`, 40, 64 or 96 px tall), and `Signature::full_html()`: the text with its picture laid out (`signature::with_picture`; beside it is a borderless table, the picture centred on the text). Use `full_html` for what a message carries; `html` stays the text alone.
- The picture is written `<img src="nimbra-sig:<sha256>">`, which `signature::clean` keeps (only a well-formed one) and `image_sources` leaves out. `Outgoing` sends it as an inline part (`multipart/related`, `Content-ID`, `Content-Disposition: inline`), as pasted pictures go, with every provider; one no longer kept is left out of the message. `signature_images::cached` and `data_uri` (so `for_display`) show it from the data folder.
- `signature::from_message(html)`: a signature as it comes back in a message (a draft from the server, or the composer's page), its `data:` pictures made the kept picture again (`signature_pictures::adopt`, which also keeps one made on another device), so it matches the signature it was saved with.
- Backups carry each signature's picture (`backup::PictureBackup`, base64), prepared again on import as a chosen file is.
- `Settings::forget_unused_pictures()`: deletes kept pictures no signature uses, for the app to call as it starts.

### Changed
- FFI: `Engine::signature_for` returns the signature's `full_html` (with its picture).

## [0.1.93] - 2026-12-17

### Breaking
- `mail::Attachment` has a new field, `rfc_message_id` (below): code that builds one as a struct literal adds `rfc_message_id: None`. Attachments kept without it still load, with none. The Swift and Kotlin API are unchanged.

### Fixed
- IMAP: forwarding a message with files failed with `ForwardedGone` once the message was no longer at its UID ([desktop#739](https://github.com/nimbra-mail/desktop/issues/739)). A forward's files are read again on every save and send, from the key the message had when the forward was written; a message archived, filed by Sieve or moved by another app since was no longer there. Such a message is now found again by its Message-ID, which attachments read from a message now carry (`mail::Attachment::rfc_message_id`, else the index's for that key): first where the index has it, then by a search of each folder of its own mailbox (the folder it was in first, Trash and Junk last; a shared mailbox's message only in that mailbox). Where it was found is remembered for the session, and so is a message found nowhere, which stays `ForwardedGone`. And a message the folder already open did not show is asked for once more after opening the folder again: Dovecot may not show a session a message that came after its last look at that folder.

## [0.1.92] - 2026-12-17

### Breaking
- `settings::AccountRef` has a new field, `shared_mailboxes` (below): code that builds one as a struct literal adds `shared_mailboxes: Vec::new()`. `backup::AccountBackup` has one too, `shared_mailboxes`. Settings files and backups without them still load, with none.

### Added
- Microsoft 365 shared mailboxes over IMAP ([desktop#732](https://github.com/nimbra-mail/desktop/issues/732)): a Microsoft account can open a mailbox its user has Full Access to (support@, billing@) beside its own. Exchange lists no shared namespaces, so each is signed in to on its own, as Microsoft documents: XOAUTH2 with the account's own token and the shared mailbox's address as the user name (`imap_mail::Client::shared_mailbox`), one connection each and no IDLE (its Inbox is looked at on every check). The whole mailbox shows under Shared, as IMAP namespace and JMAP shares do: its folders are labels with `Label::shared` (their role there too), its rows carry `mail::SHARED` and stay out of the account's own mailboxes, counts, badge and notifications. Its ids, labels and message keys carry its id and `;` (`scoping`, now shared with JMAP's shared accounts), so its `INBOX` and the account's never meet. Archive, Trash, Spam and moves act inside it; a move or label between it and another mailbox is `mail::OtherMailbox`; search, sending and new labels stay the account's own. Every Microsoft account's connection is now a `delegated::Delegated` (`accounts::imap_connection`), which with no shared mailbox hands everything to the account's own.
- `AccountRef::add_shared_mailbox(address)` (refused with `settings::SharedMailboxRefused`: not an address, the account's own address or an alias, already there, not a Microsoft account, or more than `settings::MOST_SHARED_MAILBOXES`), `remove_shared_mailbox(address)`, `shared_mailbox(address)` and `shared_mailboxes`, each a `settings::SharedMailbox { id, address }`. Backups keep their addresses (`AccountBackup::shared_mailboxes`); importing adds those a Microsoft account does not open yet.
- `accounts::check_shared_mailbox(account, credential, address)`: tries the IMAP sign-in before a shared mailbox is added. Refused, it is `delegated::Unavailable`: "Microsoft didn't let you open {address}. Check that you have Full Access to it and that IMAP is on for it (your admin can check both). A new permission can take up to an hour to work." (Exchange gives the same answer for both). The same error comes from a shared mailbox Microsoft stops letting in: it is never `SignedOut`, the account's token is kept, its own mail goes on, and the shared mailbox is tried again only after a wait (`watching::Refusals`), its labels kept as they were.
- Each shared mailbox keeps its index in a store inside its account's (`Store::within`), so removing or signing out the account deletes it; one taken out of the account has its store deleted, and its threads gone, when the account next connects.

### Changed
- A Microsoft account's IMAP listing (`imap_mail::Client`, signed in with `Credential::Microsoft`) leaves out Exchange's folders that hold no mail (Calendar, Contacts, Notes, Tasks, Journal, Outbox, Sync Issues, Conversation History, and Exchange Online's RSS Feeds, Social Activity Notifications, Quick Step Settings, Yammer Root and the like) and every folder inside them, in its own mailbox and in shared mailboxes alike. Exchange gives them no special-use attribute, so they are known by their default names in the mailbox's own language: each mailbox's language is told from its listing (the one of English's and Outlook's names for the desktop app's languages, `EXCHANGE_NOT_MAIL`, with the most of its names at the top, at least 3; none, nothing is left out), so a shared mailbox in German loses its Kalender while a user's own "Agenda" in an English mailbox is kept. A folder with a special-use attribute and the Inbox are always kept, and one indexed before is treated as a folder deleted on the server. Other IMAP servers, Gmail and JMAP are unchanged.

### Fixed
- Microsoft accounts: when the IMAP server refuses a token Microsoft just gave, the error now says what the server answered ("It said: …"), so a refused address can be told from IMAP turned off. SMTP's refusal is as before, as its server gives no words to pass on.
- IMAP and JMAP: a meeting invitation from Outlook or Exchange showed no `.ics` file and was not shown as an invitation, because its event comes as a `text/calendar` part with no file name. Such a part is now listed as `invite.ics` (`text/calendar`), as other mail apps show it, unless the message also has a named calendar file for the same event.
- IMAP: forwarding a message that is no longer where it was on the server (moved or deleted since it was opened) failed to save its draft, and Send said the draft had been sent or deleted from another device. A forward whose message can't be read now fails with its own error, `ForwardedGone` ("The forwarded message is no longer on the server…"), which is never taken for the draft being gone. The log says why the message could not be read: its folder's UIDVALIDITY changed, or the server has no message with that UID.
- IMAP on QQ Mail: the newest messages in the Inbox were passed over ("Bye Response: no explanation given") and never showed. The parser now reads raw 8-bit text (UTF-8, or another charset as bytes) in a quoted string, as IMAP4rev2 allows and as QQ Mail and other Chinese servers send a header or text; a partial range echoed whole (`BODY[TEXT]<0.2048>`); and `INTERNALDATE NIL`, which made it panic. A message whose list row still cannot be read whole is asked for again alone without its date, then without its preview too, and listed with what reads (the log says what was left out), rather than passed over. Its flags are always kept, so it never shows as new mail for want of them.

## [0.1.91] - 2026-12-17

### Breaking
- `microsoft::SignIn::finish`, `Authorization::finish` and `Authorization::exchange` return a `microsoft::SignedIn` (the account's `email` and the `username` the servers are signed in to with, whose `servers()` builds its `Servers`) instead of the address alone.
- `mail::Label` has a new field, `fixed` (below): code that builds one as a struct literal adds `fixed: false`, or uses `Label::new`. In Swift and Kotlin, `Label` gains `fixed` with a default of `false`, so existing calls still build.

### Added
- `mail::Label::fixed`: one of the server's own folders, listed like the user's own but never renamed or deleted, so the apps offer neither. Swift and Kotlin: `Label.fixed`.

### Fixed
- JMAP on Mailflare: its mailbox ids (`<box>~inbox`, `<box>~f~<folder>`) and identity ids (`<box>~ana@example.com`) were dropped as not JMAP ids, so the account had no Inbox, Sent or Trash ("This mailbox has no Trash.") and could not send. Mailbox ids may now hold `~` (`jmap::is_mailbox_id`, as blob ids already could), and identity ids are any printable ASCII, as they only travel in JSON. A top-level mailbox without a role that holds the Inbox and another role (Mailflare's box) is the account's home (`Mailboxes::home`): it is not a label, the folders in it are named from it down, and a new label is made in it, as Mailflare makes none at the top. Only the first box's Inbox, Sent, Drafts and Trash are used; Mailflare's other boxes in the same account show as labels.
- An address in an error ("This account cannot send from …", "… is not an email address.") keeps its `@` and `+` (`mail::sanitize_address`): it showed as "userexample.com".
- Microsoft work and school accounts whose address is an alias of their sign-in name (UPN) can send: smtp.office365.com refuses XOAUTH2 for the alias with 535 5.7.3, so the servers are now signed in to with the ID token's `preferred_username` when the account is a tenant's (not a personal one) and that is an address. The account and its From address are still `email`. `Engine` signs in that way; an account added before needs Sign in again.
- NetEase mail (163.com, 126.com, yeah.net, 188.com and their VIP and business mail): its built-in folders without an IMAP role (广告邮件, 订阅邮件, 病毒文件夹, and its Drafts, Sent, Trash and Junk where the server does not flag them) are listed with `fixed` set, and `rename_label` and `delete_label` refuse them with "That folder is one the account needs." instead of sending the server a DELETE it answers with "can't delete system mailbox".

## [0.1.90] - 2026-12-17

### Changed
- The browser sign-in page shows the new app icon (`assets/app-icon.png`, `app-icon-dark.png`).

## [0.1.89] - 2026-12-17

### Breaking
- `mail::Label` has a new field, `shared` (below): code that builds one as a struct literal adds `shared: None`, or uses `Label::new`. In Swift and Kotlin, `Label` gains `shared` with a default of `nil`/`null`, so existing calls still build.
- `settings::Settings` has a new field, `muted_accounts`, and `backup::AccountBackup` one, `notifications_muted`: code that builds either as a struct literal adds them. Thanks, [Tsopic](https://github.com/Tsopic).

### Added
- The model for shared mailboxes (a team's, another user's): a label that is a shared mailbox's folder has `mail::Label::shared`, a `mail::Shared` (the mailbox's stable `group` id, its shown `name`, and the folder's `role` in it, a `mail::Role`: Inbox, Sent, Drafts, Trash, Spam or Archive), and every row from one carries the label `mail::SHARED`. Such rows are listed only in their own folders (`View::Label`), never in the account's Inbox, Starred, Sent, Drafts, Done, All Mail, Snoozed, Trash or Spam (`View::holds`, `View::takes`), and none of their messages is binned (`Bin`). `Label::counts_total` says a shared Drafts counts every thread. `listing::labels_by_name` leaves shared folders out, `listing::same_labels` compares `shared` too, and `Engine::mailboxes` lists none of them among the labels. Swift and Kotlin: `Label.shared`, a `SharedPlace` with a `SharedRole`.
- IMAP shared mailboxes: another user's mailbox shared with the account, or a public one. Where the server keeps them comes from NAMESPACE (asked once, when the server offers it), and each is a group of folders under its own `mail::Shared` (Dovecot's `shared/<user>/` and `Public/`, Stalwart's `Shared Folders/<owner>/`, Cyrus's `Other Users.<user>.`). A folder's role in its mailbox comes from its special-use, else from its name there. Their threads are their own: the same message in the account's own folders and in a shared mailbox is two threads. Archive, Trash, Spam and Inbox act inside the thread's mailbox (Trash goes to that mailbox's Trash), and a move or label into another mailbox is refused with `mail::OtherMailbox`. A shared folder can't be renamed or deleted from Nimbra. Servers without NAMESPACE, or without shared namespaces, are listed as before. A shared mailbox's folders already indexed are read again once, with their threads apart; the account's own index is kept as it is.
- JMAP shared accounts (a team's mailbox, folders another user shares): every mail account the session lists that is not the user's own (`isPersonal` false, at most 16) is a shared mailbox, its key the `group` (its account id, or a short digest of a long one), its name the session's. Its mailboxes are its labels, those with a role too (`Shared::role`); its ids carry its key and `;` (`b;T12`, `m:b;T12:b;M4`, `b;jmap-P1`), so ids that are the same in two accounts stay apart. Read, star, mark read, archive, trash, spam and move within it go to that account, Archive, Trash and Spam to its own (refused where it has none, never the account's own); a move or label between it and another mailbox is refused with `mail::OtherMailbox`. Its mail stays out of the account's own mailboxes, search, unread badge and notifications. A draft kept in it is sent from the account's own address, then deleted there. The change feed's point holds every account's state (still the plain state while there is no shared account, so kept points keep working); an account newly shared starts from its state then, the threads of one no longer shared are said changed and are gone, and one that fails is left out of that check (its point kept) without holding up the account's own. The event stream wakes the app for changes in any of them (Stalwart's per-user shares send none: those are found on the regular check).
- `watching::jittered` and `watching::Refusals`: a retry's wait give or take a fifth, and refused sign-ins in a row. Thanks, [kwinchester531](https://github.com/kwinchester531).
- Settings remember which accounts have new mail notifications muted (`Settings::muted_accounts`), and settings backups keep it per account (`AccountBackup::notifications_muted`). Thanks, [Tsopic](https://github.com/Tsopic).

### Changed
- IMAP and JMAP: after a server refuses an account's password or token (on IMAP, a NO at sign-in that is not a busy server's), no sign-in or request is tried for 10 minutes, then 20, 40, and an hour at most, until one works: a wrong password is no longer sent on every check, which some servers answer by locking the account. Calls meanwhile are `SignedOut` at once. Thanks, [kwinchester531](https://github.com/kwinchester531).
- IMAP IDLE and JMAP push reconnect after a random fifth more or less of their wait (5 seconds to 5 minutes), so clients that lost a server together do not all come back in the same instant. Thanks, [kwinchester531](https://github.com/kwinchester531).
- IMAP: a sign-in a server turns down for the moment (`[UNAVAILABLE]`, `[LIMIT]`, `[THROTTLED]`, `[OVERQUOTA]`, too many connections) is `RateLimited` on every server, as it was on Gmail's, not a refused password. Thanks, [kwinchester531](https://github.com/kwinchester531).

### Fixed
- IMAP: a shared mailbox's folders (a public `Sent`, say) are no longer taken for the account's own Sent, Drafts, Trash, Spam or Archive, and are no longer mixed into All Mail, Starred, search, or the unread counts of other folders.
- IMAP: a folder named `Junk Mail` without a special-use attribute is known as Spam.
- Folders with long names that begin alike (on IMAP, the first two dozen or so characters of their path) no longer show each other's mail: the mail store kept them under one record (`listing::record`), named by the start of their id alone. A long id's record now ends in a digest of the whole id; shorter ids keep theirs. Mailboxes kept under such a shared record are dropped when the store opens and listed afresh.
- IMAP: NetEase mail (163.com, 126.com, yeah.net, 188.com, and their VIP and business mail) opens its folders. Its servers refused every SELECT with "Unsafe Login" until the client named itself with IMAP ID (RFC 2971), so the account signed in but showed no mail. Right after signing in to one of these hosts, every connection (IDLE's too) now sends `ID ("name" "Nimbra" "version" "<nimbra-core's version>")`, nothing of the device or the account. Other servers are told nothing.

## [0.1.88] - 2026-12-17

### Added
- `leaving::Step::end_all`: ends steps that are not to go out (an action cancelled before its turn came) with an error of the app's choosing, without asking the server. Each still waits for its thread's change before it, so a change after it (an Undo) is not held up.
- `testing::Fake::refused_threads`: changes to these threads are refused while the rest go through, to test how an app puts them back.
- Microsoft accounts send through Microsoft Graph (`POST /me/sendMail`, the message's MIME) when their sign-in allows it, so mail goes out for Microsoft 365 organizations that turn SMTP sign-ins off ([desktop#638](https://github.com/nimbra-mail/desktop/issues/638)). `microsoft::Config::with_send` makes a sign-in also ask for `Mail.Send`; sign-ins ask for nothing more otherwise, so organizations that allow only what their admin approved still sign in. Microsoft keeps the consent, so later sign-ins of the account have it too. `microsoft::Tokens::send_token`, `graph::send_mail` and `graph::SendAccess` send; Graph files the message in Sent Items itself, so Nimbra adds no copy of its own. A sign-in without `Mail.Send`, a message over about 3 MB, or one Graph refuses goes over SMTP as before; one Graph may have taken before its answer was lost is `MayHaveArrived`, never sent again.
- `smtp::TurnedOff`: Microsoft refused SMTP for the account (535 5.7.139, SMTP sign-ins turned off for the organization or the mailbox). Signing in again with `Config::with_send` fixes it. It was a refused token before, said as "The account may have SMTP turned off".

### Changed
- The mail store says in the log any write that took 3 s or more, with where in the code it was handed over (a file and line, never anything of the mail). When a read waits for the writer longer than it may, its log line now says which write was running, for how long, and how many were waiting behind it.

### Fixed
- JMAP: messages open on servers whose blob ids hold a `~`, as Mailflare's do (`msg~…`), and drafts and sent mail are saved there; every message failed with "unexpected blob id". Blob ids are otherwise checked as strictly as before.

## [0.1.87] - 2026-12-16

### Breaking
- `mailstore::Progress` has two new fields, `messages` and `step_since` (below): code that builds one as a struct literal adds them, or ends with `..Default::default()`.
- The offline queue holds `outbox::Action` rather than `mail::Change`: a change as before, labels added and taken off together (`Relabel`, a label or a move), a delete for good (`Delete`) or an emptied Trash or Spam (`Empty`). `Outbox::changes`, `outbox::queue_all`, `outbox::with_caught_up`, `leaving::Step::change` and `leaving::Changes::unsaved` take it; `outbox::queue` and `leaving::Steps::start` take anything that turns into one. A change is kept as before, so queues written by earlier versions still read. `catch_up` makes each batch with `Action::make_many`. Thanks, [kwinchester531](https://github.com/kwinchester531).

### Added
- `Progress::messages`: how many rows of the messages' All Mail the fill has listed so far, so an app can say how far that step is (it was shown as the conversations' count, which does not move then). `Progress::stage()` names the step the fill is at ("listing conversations", "listing messages", "downloading messages"), and `Progress::step_since` says when the step under way started.
- `Provider::fill_page`: how many rows the fill lists a step. 50 by default; 500 on IMAP, where a page is a pass over the whole index whatever its size, so a large account is listed in a tenth of the passes (a 30,000-conversation account's messages in about 60 steps rather than 600).
- `Provider::watch_open(open)`: the mailbox the user has open, or none. IMAP looks at its folder with every check for changes, not only every five minutes, so a change made elsewhere (read on the phone) shows while it is open on servers without LIST-STATUS and CONDSTORE. The inbox (IDLE watches it), searches and mailboxes of several folders are left as they are. Gmail and JMAP ignore it. Thanks, [kwinchester531](https://github.com/kwinchester531).
- `outbox::setting_out`, `outbox::settled`, `outbox::settled_now` and `outbox::recover`: an action is written down before it goes to the server and taken off once settled, and a run that never heard back about one (a crash, a force quit, lost power) leaves it for the next run, which queues it as the store opens. Quitting takes off what it put in the offline queue itself. Thanks, [kwinchester531](https://github.com/kwinchester531).

### Changed
- The fill says in the log what it is at when it starts and each time it moves on to another step, with how far it has come, and says any step that took a minute or more. Never anything of the mail itself.
- IMAP with CONDSTORE: every ten minutes a look also reads the flags of a folder's 200 newest messages and checks they are still there, so a read, a star or a delete the server's change report left out still shows. At most two folders a look, the inbox first; one FETCH each. Servers without CONDSTORE read every flag with each look already. Thanks, [kwinchester531](https://github.com/kwinchester531).

### Fixed
- IMAP: a row listed in the inbox, Sent or Trash read its labels from the first 66 folders only, while the change feed reads every folder indexed. On an account with more folders, keeping such a row in the mail store took its conversation out of a folder past the limit, so that folder listed only some of its mail (a conversation with your reply in Sent, for one). A row's labels now come from every folder indexed but Trash and Junk, as search already had them. Thanks, [kwinchester531](https://github.com/kwinchester531).

## [0.1.86] - 2026-12-16

### Added
- `mailstore::relist_kept(client, db, view, label_id, messages)`: lists a kept mailbox's first page afresh from the server, as an expired change feed does for every mailbox, so rows the feed missed are put right (for an app's Reload, and once a session). Whether the mailbox was kept. Thanks, [kwinchester531](https://github.com/kwinchester531).
- `quota::unless(stop, work)` and `quota::go_on()`: work an app stops waiting for (a newer load took its place, or it ran out of time) is given up on once `stop` is set. Its requests waiting for units fail with `quota::Held`, and long work between requests (an IMAP page, a mail store page, the fill) stops at its next `go_on`. `quota::with`, `interactive` and `background` now keep what holds the caller, so a stop reaches every priority its parts ask at.
- `Provider::lists_messages_cheaply`: whether listing messages one by one costs no request for each (IMAP and JMAP; not Gmail, where each message's row is a request of its own). Defaults to true.

### Changed
- IMAP: where the server has LIST-STATUS (RFC 5819), a look at the folders asks every folder's numbers in one command, and with CONDSTORE opens only the folders where something moved. Folders other than the inbox are then looked at with every check rather than every five minutes, so a read or a filed message elsewhere shows within the check interval. The sidebar's counts take one command too. Servers without LIST-STATUS work as before. Measured on a local server with 45 folders and 120 ms round trips: a look where nothing moved went from 46 commands and 5.6 s to 2 commands and 0.3 s. Thanks, [kwinchester531](https://github.com/kwinchester531).
- An IMAP mailbox's page now costs what it shows, not the whole account: only the threads with a copy in the folders shown are read, rows are placed by their time before they are made, and only as many are made as the page needs. On an account of 200,000 messages a 10-message inbox lists in about 27 ms, from 450 ms (conversations) and 820 ms (messages one by one). The index is saved only when a page changed it.
- Lists of messages one by one open from the mail store like conversations: the fill keeps the messages' All Mail (IMAP and JMAP only, see `lists_messages_cheaply`), so other lists of messages are adopted from it, and `sync` keeps each kept list up to date from the change feed. `Progress::messages_listed` says when the messages' All Mail is down to the window; `done` waits for it.
- When `sync` cannot read the messages of the threads that changed, the lists of messages keep what they have and those threads are read again with the next changes (at most 500), rather than every list of messages being dropped and listed afresh.
- Telling message rows from conversations' in the mail store uses the index on `threads.id`.

### Fixed
- A mailbox the store had all of was marked as kept only down to the window at every sync, so a short list (an inbox of a few conversations) was listed from the server again each time it was opened, showing mail the change feed had not announced yet without keeping it. A whole mailbox now stays whole until the feed brings it mail older than the window.

## [0.1.85] - 2026-12-16

### Breaking
- `mail::Label` has a new field, `proton` (below): code that builds one as a struct literal adds `proton: None`, or uses `Label::new`. In Swift and Kotlin, `Label` gains `proton` with a default of `nil`/`null`, so existing calls still build.

### Added
- Proton Mail Bridge support. The IMAP engine knows Bridge by its folders (`Folders` and `Labels` at the top, neither selectable) and by its IMAP `ID`, which has to name Proton (a server with the same folders, such as Dovecot holding mail copied from Proton, is not Bridge), and each label it lists says which of the two it is in: `mail::Label::proton`, `Some(mail::Proton::Folders)` for "Folders/Work" and `Some(mail::Proton::Labels)` for "Labels/Todo", `None` on every other server. `mail::Proton::shown` gives a name without Bridge's part ("Work"), and `part`, `named`, `holder` and `inside` the rest. Swift and Kotlin: `Label.proton`, a `ProtonPlace`. On Bridge, `create_label` makes a folder unless the name starts with `Labels/` (`"Labels/Todo"` makes a label); a label cannot nest, and a rename cannot turn a folder into a label or a label into a folder. Thanks, [chrisonline](https://github.com/chrisonline).

### Fixed
- **Proton Mail Bridge: a label no longer moves the message out of its folder.** Bridge keeps each message in one folder and in any number of labels. Once Bridge was seen moving a copy into a folder, every change afterwards was treated as a move, so giving a conversation a label took it out of the Inbox, and archiving one with a label expunged its Inbox copy. Now a label is copied in beside the message and taken off by expunging only that label's copy, and a folder (the Inbox, Archive, Trash, Spam and `Folders/…`) is always a move that leaves the labels alone. A folder made or renamed without `Folders/` or `Labels/` in its name goes in `Folders`, as Bridge makes none outside them. A label's copy that is the only one known of its message is never expunged: it moves to Archive instead. Thanks, [chrisonline](https://github.com/chrisonline).
- `listing::same_labels` compares a label's Bridge place too, so labels kept from before an app knew it (with none) are replaced by the ones listed now.

## [0.1.84] - 2026-12-16

### Added
- Mail listed one message at a time, as well as in conversations, for an app's "Conversation view: off": `Provider::messages_page`, `Provider::message_rows` and `Provider::message` (one message of a row), with `Provider::lists_messages` saying whether the provider does it (Gmail, IMAP and JMAP do). A message's row is named `mail::message_row_id(thread, message)` (`m:<thread>:<message>`, read back with `mail::message_row`), and the actions that take a thread's id (`change`, `change_many`, `relabel`, `relabel_many`, `add_label`, `remove_label`, `delete_thread`) take it too and change that message alone. `mailstore::messages_page` keeps these lists under their own mailboxes (`mailstore::stored_messages_name`) beside the conversations, with no change to the database's tables, and `sync` keeps them up to date (when it cannot read the messages, it still keeps the conversations and drops the lists of messages, to be listed afresh); `MailStore::forget_messages` drops them all when the user goes back to conversations, and `recheck` takes a message row's id too; searches, the sidebar's counts and the badge stay counts of conversations. `Row::message` is the message of a message row, and `Settings::conversations` (on unless turned off) is the user's choice. Each new trait method has a default, so other providers and the Swift API are unchanged.

## [0.1.83] - 2026-12-16

### Breaking
- Keychain errors in an error's chain are `keyring_core::Error` (was `keyring::Error`): an app that tells them apart (`is::<keyring::Error>()`) checks `keyring_core::Error` instead. The variants are the same (`NoEntry`, `NoStorageAccess`, `PlatformFailure`).

### Changed
- Dependencies: ureq 3 (was 2), base64 0.23, getrandom 0.4, resvg 0.51, tungstenite 0.30 and chacha20poly1305 0.11, and in-range updates of the rest. HTTPS keeps its behaviour: the engine's own TLS settings (`tls::https_config`, now through a connector of its own, without ureq's TLS or ring), the same timeouts, redirect limits, size caps and no proxy. The mail store's records keep their format (ChaCha20-Poly1305, 12-byte nonce, the record's name as associated data), with a test that one sealed by the old crate still reads.
- `rusqlite` 0.44 (`libsqlite3-sys` 0.41, SQLCipher 4.21.0 on SQLite 3.54.1, from 4.20.0). SQLCipher's defaults are unchanged (4,096-byte pages, HMAC-SHA512, PBKDF2-HMAC-SHA512, no plaintext header), so the mail database opens as it is; a test opens one written by SQLCipher 4.20.0. An app that pins `libsqlite3-sys` to match (the desktop on Windows) moves to 0.41 with it.
- `mail-parser` 1.0, a rewrite of the parser. Attachment ids are still a part's place among the message's own parts, as before, so ids kept with mail find the same files. What it reads differently: MIME delimiters only at the start of a line (a body no longer ends at a boundary in mid-line); the text and HTML bodies follow RFC 8621 exactly; adjacent encoded words in headers are joined without a space; a damaged quoted-printable or base64 body is decoded as far as it goes rather than left raw; a text file attached is saved as sent (its bytes, not converted to UTF-8); input with no header block at all is no message.
- The keychain is on keyring 4's crates: `keyring-core` 1.1 and each system's store (`apple-native-keyring-store`, `windows-native-keyring-store`, `zbus-secret-service-keyring-store`), replacing `keyring` 3. keyring 4 itself only wraps these, and replaces any store set before it on first use, so the engine uses them directly and makes the system's store the default only when the app or a test gave none. Saved sign-ins are found as before: generic passwords by service and account in the login Keychain, `{user}.{service}` in Credential Manager (still split in parts past 1200 characters), and on Linux the Secret Service items keyring 3 made (`service`, `username` and `target` "default", in the default collection).
- Linux: `secret-service` 4 to 5, the version the Secret Service store uses, so the engine builds one D-Bus client (zbus 5) instead of zbus 4.

## [0.1.82] - 2026-12-16

### Added
- `contacts::fold`: text as typing is matched against it, lowercase and without accents (Unicode NFD, nonspacing marks dropped).
- `secret_store::Unavailable` and `secret_store::unavailable(&error)`: the system's secret store did not start, for an app to say so in its own words.

### Changed
- Every keychain entry is opened through `secret_store::entry`, which makes the store ready first, instead of each caller doing so.

### Fixed
- **Address suggestions ignore accents** ([desktop#579](https://github.com/nimbra-mail/desktop/issues/579)). `eva` finds Éva and `éva` finds Eva, in the people learnt from mail (`contacts::rank_with`, `Contacts::suggest`, `contacts::people`) and in saved contacts (`SystemBook::matches`), as the search index already did. Accents written as separate combining marks match too.
- **Linux: a keyring that never starts no longer hangs every use of it** ([desktop#577](https://github.com/nimbra-mail/desktop/issues/577)). D-Bus starts the Secret Service on first use; a keyring installed but unable to take its name made each keychain call wait out D-Bus's two minutes, and adding an account looked stuck. Starting is now given 20 seconds, once per run; after that every keychain use fails at once with `Unavailable`. The desktop's prompts that follow (a new keyring's password) still wait for the person.
- **JMAP: servers whose thread ids are not plain words load** ([desktop#565](https://github.com/nimbra-mail/desktop/issues/565)). A thread's id must now be 1 to 255 printable ASCII characters without spaces, rather than RFC 8620's `A-Za-z0-9_-`: Mailflare names a thread after its first Message-ID (`abc.123@example.com`), which listed once and then failed every sync of the Inbox and labels with "unexpected thread id". Thread ids only travel inside JSON and the mail database; every other id (accounts, messages, mailboxes, blobs, which go into URLs) keeps the strict rule. A message whose thread id breaks even that rule is passed over when read, instead of failing its list later.

## [0.1.81] - 2026-12-15

### Fixed
- **Proton Mail Bridge: folders and labels with a quote or backslash in their name load.** The IMAP parser (vendored `imap-proto`) kept a quoted mailbox name's escapes, so a label named `Say "hi"` was asked for as `Say \"hi\"`, and the server answered "no such mailbox".
- **Proton Mail Bridge: messages are read whole.** Bridge writes some message structures in a way the IMAP parser (vendored `imap-proto`) refused: an attached email (a forward as attachment, a bounce), a part marked inline or attachment with no file name, and a part whose type it could not read. Each such message failed its reply, was passed over without its attachments counted, and cost a new connection; they are read now.
- **One folder the server refuses no longer stops every look for new mail.** A folder gone since it was listed (deleted or renamed on the web) failed each check, and every mailbox with it, until the app quit; it is now passed over for that look and the folders are listed again.

## [0.1.80] - 2026-12-15

### Added
- `testing::keychain_in_memory` (with `test-support`): every keyring entry, the engine's and the app's, kept in memory for the rest of the test run, so an app's tests never read or write the system's keychain. It replaces the crate's own test helper.

### Changed
- With `test-support`, the Linux secret store is no longer made ready (the desktop's prompt to create a keyring), as in the crate's own tests: an app's tests no longer ask for one.

## [0.1.79] - 2026-12-15

### Added
- **S/MIME** ([desktop#478](https://github.com/nimbra-mail/desktop/discussions/478)), in the new `smime` module. Mail written can be signed and/or encrypted (`Outgoing::protection`, `smime::Protection`); mail read has its signature checked and its encryption undone (`Message::security`, `listing::Header::security`, `smime::Security`), on every provider. An account's certificate is imported from a PKCS#12 file (`smime::import`, `certificate`, `remove`) and kept in the Keychain only. Signatures are trusted through the system's certificate authorities (`Trusted`, `Untrusted`, `Mismatch`, `Invalid`); certificates that come in trusted signatures are kept to encrypt to (`smime::missing_certificates`). Encrypted mail is encrypted to the sender too, so the Sent copy stays readable; a draft is encrypted to its writer alone and sealed for its recipients when sent. Per-account defaults: `Settings::smime_of` and `set_smime_of`. OpenSSL is linked from the system on Linux and built in elsewhere.
- `From<&Draft> for Outgoing`: a draft as it is sent. `gmail::Client::with_address`: the account's address, which S/MIME signs as when a message names no From. `mime::is_part_index` and `is_smime_type`.
- Kept threads with an S/MIME message read before are read again once, opened.
- **Attachment reminder setting:** `Settings::attachment_reminder`, on by default, kept in backups, and `Preferences.attachmentReminder` in the Swift API. Thanks, [kwinchester531](https://github.com/kwinchester531).
- **When the server took a message:** `sending::Job::send_then` and `mail::when_delivered` call back once, as soon as the server has the message (on IMAP before it is filed in Sent; on the others when sending returns), never when it fails, so an app can say it was sent at once. Thanks, [kwinchester531](https://github.com/kwinchester531).
- `Outgoing::inline_image_size` and `Outgoing::has_inline_images` report inline `data:image/...` pictures in outgoing HTML, and `Outgoing::attachment_size` includes them alongside file attachments. Thanks, [zwsn](https://github.com/zwsn).
- `Provider::reset_watch` wakes an in-flight `wait_for_change` and drops idle push connections (IMAP IDLE and JMAP WebSocket) so apps can reconnect them right after waking from sleep or changing networks. Thanks, [zwsn](https://github.com/zwsn).

### Changed
- **Formatted signatures keep their fonts:** `signature::clean_simple` keeps the fonts, sizes, colours and alignment the text editor sets (`span`, `font`, `strike` and their styles), and `fits_text_editor` accepts them; anything else it cleans away, so the signature opens in the text editor again. Thanks, [kwinchester531](https://github.com/kwinchester531).

### Fixed
- **Reopened drafts keep their inline images.** `mime::draft` (IMAP and JMAP) and `gmail::Client::draft` now resolve `cid:` inline image parts back into `data:` URLs just like opened threads, so editing and re-saving a draft with embedded pictures does not drop them. Thanks, [zwsn](https://github.com/zwsn).
- **Image-only messages can be sent.** `outbox::ready` now treats messages with inline embedded images (or kept draft attachments) as non-empty, and rejects oversized inline images upfront against the 25 MB limit. Thanks, [zwsn](https://github.com/zwsn).
- **IMAP connections recover faster from silent drops and sleep.** TCP sockets now enable keepalive, `IDLE_RENEW` runs every 4 minutes instead of 10, `Connection::alive` checks wall-clock time as well as monotonic time (which pauses during macOS sleep), an IDLE notification that hits replica lag gets one follow-up INBOX check, and `sync_folder` no longer skips past a new message when `UIDNEXT` is omitted or `UID SEARCH` briefly lags behind `EXISTS`. Thanks, [zwsn](https://github.com/zwsn).
- **Gmail change feed no longer skips arrivals during eventual-consistency lag.** `gmail::Client::history` keeps `start` when no history records are returned and otherwise advances only to the highest returned record id rather than a newer top-level `historyId`. Thanks, [zwsn](https://github.com/zwsn).
- **Undoing a delete on Gmail over IMAP puts the thread back in the inbox.** Trash kept All Mail as a place to put a message back beside the inbox when its All Mail copy said no label (looked at before it was filed there, or indexed before labels were read), so Restore copied it to All Mail, which took it out of Trash, and its move to the inbox then found nothing: it was left in All Mail only, and the next look took it out of the inbox. A message now goes back to All Mail only when it had no label anywhere. Labels Gmail sends quoted (`"\\Inbox"`) are read too: they were dropped, so a message never showed it was in the inbox. Thanks, [justanoobcoder](https://github.com/justanoobcoder), for the report.

### Breaking
- `mime::message`, `attachment` and `draft` take the account's `smime::Keys` (`Keys::none()` for a file); `Message` has `security` and `Draft` has `protection`. Saved drafts that ask for S/MIME and are encrypted to a certificate this device does not have do not open (`mime::draft` gives `None`). A message encrypted to a certificate this device does not have reads as before, its `smime.p7m` a file, with `security.encryption` `Locked`; so does one signed with its content inside a signature that does not hold, with the verdict `Invalid`.

## [0.1.78] - 2026-12-15

### Added
- An outgoing server can sign in apart from the account, with a login and password of its own: `Server::username` (set with `signing_in_as`, saved only when there is one), `Servers::smtp_has_own_login` and `smtp_username`, and the password's own Keychain entry (`servers::stored_smtp_password`, `store_smtp_password`, `forget_smtp_password`). Sending uses it; `forget_password` forgets both.

### Breaking
- `accounts::check_password` takes the outgoing server's own password as a third argument (`None` when it signs in as the account).

## [0.1.77] - 2026-12-14

### Fixed
- **Mail with a tag ending in a character of several bytes no longer crashes `rich::link_bare_urls`.** A tag whose last character before its `>` took more than one byte (an unquoted attribute in curly quotes, `class=”note”>`) was read by its last two bytes, which split the character and panicked: the app closed as soon as it showed that email. The tag's end is now read by its text.

## [0.1.76] - 2026-12-14

### Added
- `rich::link_bare_urls` makes each web address written out as text in an email's HTML (`http://` or `https://`, outside a link, a script, a style, a title or a form field) a link, for the email's own view, as Gmail shows one. Tags, comments and the rest of the HTML stay byte for byte.

### Fixed
- **Web addresses written as text in HTML mail are links in the reader.** `rich::from_html` links them as `from_text` already did for plain-text mail, each in its own span with the styles of the text around it; a link's own text keeps its link.

## [0.1.75] - 2026-12-14

### Fixed
- **Mail kept under the old HTML limits shows as HTML.** A kept thread is never fetched again on its own, so messages kept before 0.1.67 raised the limits (2 MB of HTML, 6 MB of embedded images) still had no HTML, or had images left out, after the update. The store lets go of those messages once (any with no HTML or with a `cid:` link left in it), and they are fetched again when opened; their search entries stay until then.

## [0.1.74] - 2026-12-14

### Fixed
- `composing::answer` gives a reply to a message with HTML an `Answered::quoted_html`: the message cleaned (`signature::clean_message`) in Gmail's reply block (`gmail_attr` attribution and `blockquote class="gmail_quote"`), so its links, emphasis and colours are kept, as a forward's already are. None when `quote_replies` is off; `quoted` keeps the text for the plain part. Thanks, [kwinchester531](https://github.com/kwinchester531).

## [0.1.73] - 2026-12-14

### Breaking
- **`MailStore::search` takes a parsed search.** It is `search(&Query, count, label)` now, `label` giving a label's id by its name for `in:`; `can_search(&Query)` says whether the kept mail can answer it. Thanks, [kwinchester531](https://github.com/kwinchester531).

### Added
- **Gmail-style search words on every account.** The new `query` module reads `from:`, `to:`, `cc:`, `bcc:`, `with:`, `subject:`, `in:`, `is:read`, `is:unread`, `is:starred`, `has:attachment`, `filename:`, `before:`, `after:`/`since:`, `"phrases"`, `OR`, `-` (leave out) and grouping, with dates in many forms and month names in every app language (`DateWords`). Gmail gets it as its own query; IMAP as `SEARCH` criteria, in the folders `in:` names; JMAP as an `Email/query` filter; the kept mail from its index. `Query::matches` checks a row and says when it cannot tell; a row with all its messages kept settles its people (`from:`, `to:`, `cc:`, `with:`, and their `-` forms). Thanks, [kwinchester531](https://github.com/kwinchester531).
- `mailstore::answers_whole` says when the kept mail answers a search whole, so an app can skip the servers once everything is kept. Thanks, [kwinchester531](https://github.com/kwinchester531).
- `ThemeColors::Custom` and `Settings::custom_colors`: a light and a dark set of the user's own colors (`#rrggbb`, empty or invalid for the app's own) and whether the sidebar's icons are plain, kept in backups beside `theme_colors` and Mac-only in the FFI's backup like it. Unknown names still read as Nimbra. Thanks, [kwinchester531](https://github.com/kwinchester531).

### Changed
- JMAP can open a message with a simple text or HTML body and large attachments without downloading the files first. Opening a file still downloads the original message. Thanks, [Tsopic](https://github.com/Tsopic).
- **IMAP search looks in every folder** and indexes only the folders with a match, instead of indexing up to 66 whole folders first (which could run past the app's time limit and miss mail in the rest). Thanks, [kwinchester531](https://github.com/kwinchester531).
- The kept mail's index has the text of Gmail-style quoted history (`gmail_quote`), which the reader's text leaves out, so a word only quoted is found. Threads kept before are indexed again once. Thanks, [kwinchester531](https://github.com/kwinchester531).

### Fixed
- JMAP accounts no longer ask for sidebar counts on every quiet check when the server has no mailbox for a category. Thanks, [Tsopic](https://github.com/Tsopic).

## [0.1.72] - 2026-12-13

### Breaking
- **The window is the only limit on what is kept.** Messages no longer have a cap of 1 GB per account: `CONTENT_BUDGET` is gone, and inside "Keep mail on this Mac for" everything stays. `backfill::Progress::done` now also needs every thread's messages kept (`listed` is what `done` meant before), and `Progress` has three new fields. Thanks, [kwinchester531](https://github.com/kwinchester531).

### Added
- **"Keep mail on this Mac for" can differ by account.** `Settings::keep_mail_of(account)` is the account's own choice (`set_keep_mail_of`, kept in `keep_mail_for`), else `keep_mail` as before. Removing an account forgets its choice. Settings kept before it have none of their own. Thanks, [kwinchester531](https://github.com/kwinchester531).
- `backfill::Progress` says how far the messages are: `listed` (All Mail's rows are kept down to the window), `with_messages` and `without_messages`. Thanks, [kwinchester531](https://github.com/kwinchester531).

### Changed
- **The background fill keeps every thread's messages, not only its row.** Once All Mail is kept down to the window, `Backfill` (and `backfill_step`) fetches the messages of each thread kept without them, ten a step, newest first, and keeps them: a thread opens at once, offline too, and `MailStore::search` finds the words in its messages, not only its subject, people and preview. On IMAP it uses the background connection, so opening a message never waits behind it. A thread the server no longer has is passed over until the next run, never kept without its messages. Thanks, [kwinchester531](https://github.com/kwinchester531).
- **A mailbox never opened opens from the device once the fill has All Mail.** `MailStore::page` (and `page`) keeps a mailbox that is part of All Mail from the threads already kept, as far down as All Mail, instead of asking the server for its first page: a folder or label opened for the first time shows at once, offline too. `sync` keeps it up to date as any other. Thanks, [kwinchester531](https://github.com/kwinchester531).
- A JMAP mailbox's first page, asked for again, is brought up to date with `Email/queryChanges` and `Email/changes` where the server can, reading again only the threads that changed: one request when nothing did. Older pages are anchored on the last message before them, so new mail doesn't shift or repeat them. A page whose ids the server answers malformed (repeated, or not valid ids) is an error instead of being shown. Thanks, [Tsopic](https://github.com/Tsopic).

### Fixed
- **A shorter window gives the space back.** `MailStore::set_window` took out what is older but left the file at its size; the database is now rebuilt without its free pages, as a clear does. Thanks, [kwinchester531](https://github.com/kwinchester531).
- **Clearing the mail kept on the device keeps its window.** `MailStore::clear_soon` forgot it too, so the fill went back a year (the default) until the next launch. Thanks, [kwinchester531](https://github.com/kwinchester531).
- **On an IMAP server without All Mail, the fill keeps mail in every folder.** All Mail read only the first 66 folders, so mail in the others was never kept on the device, opened offline or found by search there. Thanks, [kwinchester531](https://github.com/kwinchester531).
- Saving or forgetting a secret no longer reads the old one from the Keychain first, which could ask the user for a separate Keychain authorization. Only Windows, which saves a long secret in parts, still reads it to clean them up. Thanks, [Tsopic](https://github.com/Tsopic).
- **On IMAP, an old conversation shows the replies you sent.** Opening a thread older than Sent and Drafts are indexed back to now searches them on the server for its replies (at most 50 a folder) and adds them, and its row counts them. A list page never goes past what any of its folders is indexed back to, so All Mail and the fill no longer jump past Sent's older mail when an archive folder is indexed further back. A message that joins a thread already listed, as older mail is indexed, now updates its row. Thanks, [rvb38](https://github.com/rvb38), for the report.

## [0.1.71] - 2026-12-13

### Added
- `listing::CountClock`, `listing::COUNT_EVERY` and `listing::counts_due`: when a connection last counted each label for the sidebar, in memory. `Provider::count_clock` gives a connection's (Gmail, IMAP and JMAP keep one; the default is `None`), and `Provider::counts` notes every label it answered for.

### Changed
- `listing::sync` (with `counts_wanted`) and `mailstore::sync` count the sidebar also when the feed brings no change, when its labels are due: never counted on this connection (so once a session, from launch), or not for `COUNT_EVERY` (5 minutes). Before, an account whose feed was quiet was never counted.
- Gmail's counts come from each label's own `threadsUnread` (`labels.get`, 1 quota unit each) in one batch request for every label, instead of a paged `threads.list` per label (10 units a page). The inbox's tabs (unread in the inbox) and Drafts (every thread in its list) are still counted from a list, as the first page in the same batch. A label's count is now its unread threads wherever they are, archived ones too, as on every other kind of account and in Gmail's own sidebar; Spam's and the inbox's are as before.
- IMAP counts (`counts`, `unread_elsewhere`) ask one folder at a time, each on the connection on its own, so a page or a change asked for meanwhile goes between two folders instead of waiting for all of them.

### Fixed
- Gmail counted only the first eight of the user's labels: every one is counted now.
- On Gmail over IMAP with All Mail unticked in "Show in IMAP", `unread_elsewhere` was always 0. It now searches each label's folder for the same unread outside the inbox, a thread in two labels counted once where it is indexed, and says once in the log that All Mail is not shown. That search runs only when due (never on this connection, the feed moved since, or older than `COUNT_EVERY`); in between, the last count is returned.

## [0.1.70] - 2026-12-13

### Added
- `Provider::listing_snapshot` and `listing::Snapshot`: the point in the change feed, the account's address, its labels and their counts in one request, for a provider that can batch them (JMAP does; the default is `None`, and `listing::first_page` then asks as before).
- `mailstore::initial_page`: starts an empty store from a provider's `listing_snapshot` and the first page of a mailbox, so a cold inbox takes two requests. `None` for a store that already has a sync point or mailboxes, which go through `sync` so no change is skipped.
- `Backfill::start_adaptive`: `Backfill::start` for a provider with its own request scheduler (JMAP): after each page it pauses as long as the page took, from 150 ms up to the pace's pause, and at least 5 s after a rate limit.
- `mail::Busy`: the server answered but had no room for the request in time (a JMAP request that waited too long for a slot); nothing was changed and it is worth trying again soon. Not `Offline`: the account is reachable. `mail::Errors` keeps the mark for every thread of a batch it ended.
- `mail::retry_later`: whether an error says the request was not made and is worth making again later by itself (`Offline`, `RateLimited` or `Busy`).

### Changed
- A JMAP request the server is too busy to take (`mail::Busy`) is retried like offline work instead of failing: `apply` and `applyMany` queue the change (`Queued`), `outbox::catch_up` keeps it and a server's rate limit queued for the next pass (stopping there, never counted towards `Stuck`, never dropped), and a send waits (`Stage::Held`, `outbox::Failed::Offline`, `SendOutcome.waitingForConnection`) instead of being refused, since nothing left. Other calls report it as `NimbraError.busy`.
- JMAP batches the initial sync point, folders and counts. API requests share the server's `maxConcurrentRequests` (at most 4) across clients for the same account, with a slot kept for what the user is waiting on, and opening a conversation can download two messages at once. Downloads take no request slot, so a large attachment no longer holds up lists and syncs; a request that waits 30 s for a slot fails with "The mail server is busy; try again in a moment.", not as `Offline`, and older mail (backfill) waits it out without showing an error. Thanks, [Tsopic](https://github.com/Tsopic).

## [0.1.69] - 2026-12-13

### Added
- `rich::Kind::Image` has `width` and `height`: the size the HTML gave a picture (its attributes, or its style in pixels), so a reader can draw a signature's icons as small as the mail meant. Blocks kept before have none (`serde(default)`).

### Fixed
- `rich::from_html` keeps lines written one `<div>` each (Gmail's, Outlook's and the composers' own HTML) in one paragraph, a line break apart, as a browser shows them; an empty `<div>` (or a `<br>` between two) still ends the paragraph. Every line used to become a paragraph of its own.

## [0.1.68] - 2026-12-13

### Breaking
- **`push::enable_gmail`, `push::enable_graph` and `push::renew_graph` take a `push::Folders`** (the inbox, or every folder), and `renew_graph` takes the kept `Registration` instead of a subscription id; `push::Registration` has two new fields, `folders` and `folders_subscription_id`. Crate only: the Swift and Kotlin API keep their signatures (see Added), and the Mac app does not use push.

### Added
- **Push for every folder:** while `Preferences.notifyAllFolders` is on, `enablePush` and `renewPush` ask the push server for new mail filed in the user's own folders and labels too (`folders: "all"`). Gmail's one watch per address is made for what the server answers (`{"watch": "all"}`: every change but to Sent, Drafts, Spam and Trash, `Client::watch_all`; `"inbox"`, or an older server's 204: the inbox). Microsoft gets a second Graph subscription, to unread mail in the whole mailbox (`graph::subscribe_all`, or every new message when Graph refuses the filter), registered with its own `clientState`; its pushes are silent wakes (`"p":"f"`). Renewing makes, renews or ends it as the preference says, and `disablePush` ends it too. `PushRegistration` says what is covered now (`allFolders`, last, `false` by default) and keeps the second subscription (`foldersSubscriptionId`, last, `nil` by default), so a record built in app code needs no change; keep both with the rest. When the second subscription cannot be made, the inbox push stands and `allFolders` is `false` until a renewal makes it.

### Fixed
- **Settings backup keeps the label order here:** importing a file with no label order for an account (a phone's, which keeps none) leaves the importing device's own order for that account instead of clearing it. An order in the file still replaces it.

## [0.1.67] - 2026-12-13

### Breaking
- **`NimbraError.CertificateName`**, a new case (Kotlin: `NimbraException.CertificateName`). A Swift `switch` over `NimbraError` that lists every case needs one for it (iOS: `MailError.init`); Kotlin's `when` with an `else` needs nothing. See Added.

### Added
- **Empty Trash and Empty Spam:** `Engine.emptyBin(accountId:bin:)` deletes everything in the account's Trash or Spam for good, every page of it (`Provider::empty_bin`), and says how many it deleted; Gmail needs full access first (`NeedsFullAccess`).
- **An account's nickname and colour:** `Account.nickname` and `Account.color`, set with `Engine.setAccountNickname(accountId:nickname:)` and `Engine.setAccountColor(accountId:color:)`; the colours on offer are `colorPalette()` (Gmail's own, as on the Mac).
- **Label colours:** `Label.color` and `MailboxEntry.color`, set with `Engine.setLabelColor(accountId:labelId:color:)`, on Gmail's server where it keeps them (so they show in Gmail too), else on the device, as on the Mac. A renamed IMAP folder keeps its colour, and so do the folders inside it.
- **Storage per account:** `Engine.storage()` gives what each account takes on the device (`AccountStorage`: its encrypted store, after what was waiting to be written), and `Engine.clearAccountMail(accountId:)` clears one account's kept mail, as `clearKeptMail()` does for all. The phones keep no mail database, so there is no "keep mail for" or kept-mail count.
- **Settings backup:** `Engine.exportSettings()` makes the same file the Mac does (`settingsBackupFileName()`), without any password or token, and without the Mac's own preferences, so a Mac that imports it keeps its own. `Engine.reviewSettingsBackup(bytes:)` says what an import would do (`BackupReview`: accounts here, added signed out, missing), and `Engine.importSettingsBackup(bytes:)` does it, from a phone's file or a Mac's.
- **Images in the reader, badge and notifications for all folders:** `Preferences.readerImages`, `Preferences.badgeAllFolders` and `Preferences.notifyAllFolders`. With all folders counted, `Engine.countUnreadElsewhere(accountId:)` asks the server for the unread in the user's own folders and labels and keeps it, and `badgeCount()` adds it. With all folders notified, `checkForChanges` names new mail filed there with the inbox's and lists it in `SyncResult.newUnreadElsewhere`; blocked senders' is put away first, as in the inbox.
- **A certificate for another name:** setting up an account with its own servers (`addImapAccount`, `updateImapPassword`) whose server shows a certificate that checks out for other names fails with `NimbraError.CertificateName`: which server, the names, and the name to offer (`suggested`, the first whose server answers with its certificate checked, as on the Mac). With a yes, put it in that server's `host` and call the same method again.
- **Which messages are unread:** `MailMessage.unread` (last, `false` by default, so a record built in app code needs no change), from `readThread` as the server says and from `cachedThread` as last read, so a conversation opens on its unread messages, as on the Mac.
- **A draft edited elsewhere:** `Engine.draftState(accountId:draftId:threadId:savedAtMs:)` says whether a draft being edited is still saved, was deleted, or was sent elsewhere (Gmail), as the Mac asks while a draft is open.

### Changed
- **Large HTML mail is shown as HTML.** Reports with big tables, inline CSS and SVG up to 16 MB now reach the web view (`mail::MAX_HTML_BYTES`, was 2 MB), and embedded images may add up to 24 MB to a message (`mail::INLINE_IMAGE_BUDGET`, was 6 MB). The native text, styled blocks and previews still read only the first 2 MB (`mail::MAX_READ_HTML_BYTES`).

### Fixed
- **One large embedded image no longer hides the rest.** An image too large for what is left of the budget is skipped, and the smaller ones after it are still drawn; it used to stop inlining at the first that didn't fit, on Gmail and on IMAP mail.
- **IMAP lists every conversation once, and the inbox's unread count holds still.** A list was paged by position ("rows 50 to 100") while its index grew 100 messages at a time by UID, and mail moved or imported into a folder has new UIDs with old dates, so each batch the index found moved the rows above the page: pages repeated rows and never reached others (600 messages paged as 600 rows of only 190 conversations). The local store then took the mailbox as whole early, and the apps counted its unread from the rows they had (a number that changed while scrolling). Pages now start after the last row of the page before (its date and thread), never repeating or skipping one; a conversation the index finds after paging passed its date comes through the change feed (`history`); page tokens kept by earlier versions still work.

## [0.1.66] - 2026-12-13

### Added
- **Actions on many threads at once.** `Provider::change_many` and `Provider::relabel_many` take a selection and give one result for each thread, in order; in the Swift and Kotlin API, `Engine::apply_many` and `Engine::relabel_many`, with a `ThreadOutcome` (done, queued, or failed with a reason) for each, and threads that couldn't go out for the connection queued together (`outbox::queue_all`). Other servers still go one thread at a time behind the same call.
- **`leaving::Step::run_all`** makes the steps of a selection together with `change_many`, each still after its thread's change before it (one that waits for a change that could not go out waits with it).

### Changed
- **IMAP sends a selection in a few commands.** Done, Trash, Spam, read, star and moves on hundreds of threads now hold the connection once, find every thread's messages in one look at the index, send the flag stores, copies, moves and deletes as UID sets grouped by folder (on a server that keeps copies, a label is a copy: the first one is made at once to see that it stays, the rest go together) (at most 250 UIDs a command), and look at each folder they touched and save the index once, where each thread used to do all of that alone: 600 threads take a fraction of a second on a local server, and no longer a full rewrite of the index each. A folder not indexed yet is looked at before anything goes into it, so an undo right after finds every thread. A thread that isn't there any more fails alone.
- **Gmail sends a selection as batch requests**, 50 calls each: Done, Trash, Spam, read, star and moves on 100 threads are two HTTP requests where they were 100 (`change_many`, `relabel_many`), still charged to the rate limit call by call. Each thread keeps its own result: one no longer in Gmail fails alone, one Gmail stays too busy for fails as rate-limited, and a batch that can't go out fails its threads as offline. A thread without a usable answer goes on its own; Not spam and Restore still go one thread at a time, as they look at the thread first.
- **JMAP sends a selection in one request.** Done, Trash, Spam, read, star and moves on many threads read every thread's messages in one request and send every message's change in one more (split only past the server's `maxObjectsInGet`, `maxObjectsInSet` and `maxCallsInRequest`), where each thread took two requests of its own; where trashed mail came from is still remembered for each message, and the index is saved once. A thread that is gone, or one of whose messages the server refused, fails alone.
- **The offline queue catches up in batches** of up to 100 (`outbox::AT_ONCE`): runs of the same change, each thread once, in order.

### Fixed
- **Every account's connection passes everything on.** The wrapper that learns contacts from the mail it sees (`contacts::Learning`, around every account's connection) left `keeps_label_colors`, `set_label_color` and `inbox_threads_with` to the trait's defaults, so Gmail's label colours were never set on Gmail, and it would have hidden `change_many` and `relabel_many` too. A test now fails if it leaves out any method of `Provider`.

## [0.1.65] - 2026-12-13

### Added
- **Search in Trash and Spam with `in:anywhere`.** Gmail's word now works on every account: IMAP (Microsoft and other servers, and Gmail with an app password) also searches the Trash and Junk folders, and JMAP no longer leaves out its Spam and Trash mailboxes. Its count is kept apart from the same search without it. `mail::searches_anywhere` and `mail::ANYWHERE` tell a search that has it.
- **The engine for Android.** `scripts/build-android-core.sh` builds `nimbra-ffi` for Android (arm64-v8a and x86_64, API 29) with cargo-ndk and generates its Kotlin bindings (package `com.riangle.nimbra.core`, kept in git under `android/kotlin`), as `build-ios-core.sh` does for Swift; a release carries them as `NimbraCoreAndroid.zip`. On Android, SQLCipher uses OpenSSL's libcrypto built into the engine, and TLS checks certificates against Mozilla's roots only. In Kotlin, the errors' `message` fields are named `reason` (`NimbraError.Failed`, `Invalid`, `Keychain`, `SecretError.Unavailable`, `DnsError.Failed`), since an exception can't have a field of that name; Swift keeps `message`.

### Fixed
- **The right Archive on IMAP servers that don't flag their folders.** A folder of the user's own named like a special one, however deep (an "Archive" kept inside "My Folders", as an account moved from Outlook brings), became the account's Archive, and Done showed it. Names now count only for a folder at the top or right inside INBOX, "Archived" (Infomaniak's) counts as an archive, and a folder the server flags (SPECIAL-USE) always wins over one only named like it. Thanks, [rvb38](https://github.com/rvb38), for the report.

## [0.1.64] - 2026-12-12

### Added
- **JMAP push over WebSocket** (RFC 8887). A JMAP account whose server offers WebSocket push gets mail changes over it, on the API server's own host and port and only over `wss`; the event stream, then polling, stay as fallbacks. Adds `tungstenite` (handshake only). Thanks, [Tsopic](https://github.com/Tsopic).

### Changed
- **A trusted sender's images load when their mail can't be checked.** `remote_images::trusted` (and `images_load` in the Swift API) now lets in an address entry for a message whose DMARC is `Unknown` (a provider whose results Nimbra doesn't know, or a sender with no DMARC record), as most mail apps trust a sender by address; a message that failed DMARC is still never let in, and a domain entry still needs one that passed. Before, an IMAP account at a provider Nimbra doesn't know could never use the list. Thanks, [Kageetai](https://github.com/Kageetai), for the report.

### Fixed
- **A sent or discarded IMAP draft leaves Drafts at once.** Deleting a draft (`delete_draft`, also after `send_draft` and `send_saved_draft`) took it off the server but didn't look at Drafts again, so while IDLE listened it stayed in the index, and in the app's Drafts and its conversation, until the next slow sync, up to five minutes. Drafts is now synced and the index kept right after, as saving a draft already did. Thanks, [rvb38](https://github.com/rvb38), for the report.

## [0.1.63] - 2026-12-12

### Added
- **`MailStore::kept` and `mailstore::KeptMail`: what an account's mail database keeps.** Its conversations, the messages in them as the server counts them, and the oldest conversation's time, for an app's settings to show beside the account's size.
- **`Store::size_on_disk`: how many bytes an account takes.** Its records and its mail database with the database's write-ahead log, links not followed.

### Fixed
- **Clearing kept mail frees the space.** `MailStore::clear_soon` deleted every row but left the file at its size, so clearing gave no space back. The database is now rebuilt without its free pages (`VACUUM`) and its write-ahead log emptied right after the clear, on its writer, so Settings › clear kept mail (and `accounts::clear_kept_mail`, `Engine::clear_kept_mail` in Swift) frees what it says.
- **Long sign-ins are saved on Windows.** Windows' Credential Manager keeps at most 2560 bytes a credential, so a Microsoft 365 work account's refresh token was refused ("longer than platform limit of 2560 chars"). A Google or Microsoft sign-in too long for one credential is now saved in parts (`secret_store::save`, `load`, `forget`); one that fits is saved whole, as before, so saved sign-ins still read.

## [0.1.62] - 2026-12-12

### Breaking
- **`Settings::reader_images`, whether the reader shows images.** A new public field, so a `Settings` written out field by field needs it (`..Default::default()` covers it). On by default and kept in backups; off, the app leaves images out for plain reading.

## [0.1.61] - 2026-12-12

### Breaking
- **`Settings::images_from` and `Preferences::images_from`, senders whose remote images always load.** A new public field, so a `Settings` or `Preferences` written as a struct literal needs it (or `..Default::default()` for `Settings`). Settings kept before it read as an empty list.
- **`Settings::row_buttons`, the buttons on a list row.** A new public field, so a `Settings` written as a struct literal needs it (or use `..Default::default()`). Settings kept before it read as Done, Snooze and Remind me.
- **`mail::ReplyTo::references`, `mail::Message::references` and `listing::Header::references`.** New public fields, so a struct literal of these needs them. A message's References header is read (Gmail, IMAP, JMAP, Microsoft), kept in its header, and handed to the reply made from it; a saved reply keeps its own when it is opened again. Headers kept before this read as none, until their thread is read again. `ReplyRef::references` in the Swift API defaults to empty, so Swift code that makes a `ReplyRef` keeps working.

### Added
- **`remote_images`: load a sender's images while remote images are held back.** An entry is an address or a domain (which takes in its subdomains), in lower case; it counts only for a message that passed DMARC, so a forged sender never loads a tracking pixel. A personal mail provider's domain (`gmail.com`, `icloud.com`) is never an entry, only an address there. `Settings::loads_images_from`, `always_load_images`, `forget_images_from` and `stop_loading_images` keep the list; settings are cleaned when read (`migrate`), and the list is in a settings backup. In Swift: `imagesLoad`, `imagesEntry` and `imagesListed`.
- **`settings::RowButton` and `Settings::set_row_button`.** Which buttons a conversation's row shows under the pointer: Done, Snooze, Remind me, Read, Star, Trash and Spam, in `RowButton::ALL`'s order, at most `MAX_ROW_BUTTONS` (4). A button a newer version added reads as missing.
- **`tls::https_config`, the engine's TLS settings for HTTPS.** For an app's own ureq agents (`AgentBuilder::tls_config`), so they take the same certificates as the engine does. Every HTTPS request of the engine's own (Gmail, Microsoft Graph, JMAP, sign-in, autoconfig, pictures, DNS over HTTPS) now uses them, instead of ureq's built-in roots.

### Fixed
- **A certificate an authority the system trusts signed is taken.** Certificates were checked only against Mozilla's roots, built in, so antivirus that looks inside mail (Norton 360's Email Protection, Kaspersky, ESET) or a work network that inspects TLS, each with a root of its own installed in the system, stopped every connection with `UnknownIssuer` while browsers on the same computer worked. A certificate none of Mozilla's roots signed is now checked by the operating system's verifier (`rustls-platform-verifier`: Windows' certificate store, the Keychain, the CA bundle on Linux), and taken when it trusts it. Only that case goes to the system: a certificate for the wrong name, expired or revoked is still refused. The error for an issuer neither trusts now says what usually causes it. Thanks, [ososstar](https://github.com/ososstar), for the report.
- **A reply keeps the thread's References.** A reply's References header held only the answered message's Message-ID, so a reply deep in a thread lost the thread's root: Nimbra over IMAP, and other clients that thread by References, put it in a conversation of its own. It is now the answered message's References followed by its Message-ID (RFC 5322 3.6.4), one ID a line, keeping the root and the closest 199 in a very long chain. Thanks, [ju-li](https://github.com/ju-li), for the report.

## [0.1.60] - 2026-12-11

### Breaking
- **An account's nickname and colour: `AccountRef::nickname` and `AccountRef::color`.** Two new public fields, so an `AccountRef` written as a struct literal needs them. `set_nickname` keeps a nickname as the sender name is kept (one line, trimmed), and `shown_name` gives it, or the address when there is none; `set_color` takes one of `label_colors::PALETTE` or none. Both are kept in backups, and settings kept before them read as none.
- **`Server::certificate`, a certificate the user trusted for a server on this computer.** A new public field, so a `Server` written as a struct literal needs it (or use `Server::new`). Set with `Server::trusting`; that one certificate is then taken (`tls::connect_trusting`, `tls::secure_trusting`), and any other is refused again. It is never used for a host that is not on this computer, whose certificate is always checked against the authorities. Settings kept before it read as none.

### Added
- **A backup brings back accounts, not only their settings.** A settings backup keeps how each account is reached (`backup::Connection`: Gmail, its servers, or its JMAP server), never its sign-in or a certificate trusted on one device. Importing adds the file's accounts that are not on the device, signed out (`Plan::added`), after checking each connection; files without connections import as before.
- **`tls::CertificateProblem`, for a certificate the user can still decide on.** A certificate that checks out but is for other names (a user's own alias for a hosting company's server, such as DreamHost's) is `OtherName`, with the names it is for; `tls::names_to_try` turns them into host names to offer, and the one picked is checked again like any other. A server on this computer (`tls::is_local`: `127.0.0.1`, `::1`, `localhost`, such as Proton Mail Bridge) whose certificate no authority signed is `Local`, with its SHA-256 fingerprint. Thanks, [dapperfu](https://github.com/dapperfu), for the report.

### Changed
- **Two larger interface sizes, 150% and 175%.** `ZOOM_STEPS` now ends in 150 and 175 (an array of six), so `Settings::zoom` keeps a saved 150 or 175, and a larger value turns into 175 instead of 125. An app can offer fewer where the larger ones would not fit the screen.

### Fixed
- **A plain part that holds HTML no longer previews its CSS.** `snippet` and `plain_snippet` left the contents of `<style>` and `<script>` blocks and `<!-- … -->` comments in a plain part's preview, so mail from a webmail editor that starts with a `<style>` block showed its CSS in the list. They are now left out, as in an HTML part. Thanks, [temp](https://github.com/temp), for the report.

## [0.1.59] - 2026-12-11

### Added
- **`Settings::notification_actions`, the buttons on new-mail notifications.** Archive, Mark as Read and the new Trash (`NotificationAction`), in a fixed order, changed through `set_notification_action`. Settings kept before it read as Archive and Mark as Read, and a button a newer version adds is skipped.

## [0.1.58] - 2026-12-11

### Added
- **`Settings::language`, the language the app speaks.** A locale id ("de", "pt-BR"), or None to follow the system's (settings kept before it read as None).

## [0.1.57] - 2026-12-10

### Fixed
- **One change or message a server never takes no longer holds an account offline.** A catch-up that stops at the same change or message while the server answers (it dropped that one request, say, and only that one) sets it aside after `outbox::TRIES` tries in a row, about a minute: a change is counted as made and the queue goes on, and a message goes to Drafts (`CaughtUp::kept`) and waits on if Drafts cannot be reached. Until then the account stayed offline for good while its mail listed fine. A catch-up that finds the server unreachable is never counted. In the Swift API, `catchUp` does the same, with nothing new to call.

### Added
- `outbox::Stuck`, each account's count of such catch-ups and why the last one stopped (`why`), for a log or a report; `outbox::TRIES`; and `CaughtUp::set_aside`, the changes set aside (counted in `changes` too).

### Breaking
- `outbox::catch_up` takes the account's `&mut outbox::Stuck`, kept by the app in memory.

## [0.1.56] - 2026-12-10

### Added
- **Forward as an attachment: `composing::Answer::ForwardAsAttachment`, `Message::key`, `Header::key` and `mail::ORIGINAL`.** A forward that carries the message exactly as it arrived, as a `message/rfc822` attachment named after its subject (`Attachment::original`, "Message.eml" without one), its own files inside it and nothing quoted; a message without a key is forwarded as before. `Message::key` and `Header::key` are the provider's id of the message (Gmail's message id, the IMAP or JMAP key), kept in the mail store and empty for a message kept before. `Provider::download` with the attachment id `mail::ORIGINAL` gives the raw message (Gmail asks for `format=raw`; IMAP and JMAP read it as they do for attachments), so a draft and a sent forward fetch it as they fetch kept files. A message attached goes as it is (`7bit`, or `8bit` for UTF-8, line ends made CRLF), never base64 as RFC 2046 asks; one that cannot (bytes that are not UTF-8, a line over 998 octets) goes as an `application/octet-stream` file. In the Swift API: `AnswerKind.forwardAsAttachment` and `MailMessage.key`.

### Fixed
- **A forwarded newsletter stays centred.** Widths and heights in a forwarded message are read the way browsers read them, so `102.5`, `102,5`, `100%;` and `560px` are kept (as `102.5`, `102`, `100%` and `560`) instead of dropped: a newsletter whose product pictures were `width="102.5"` showed them at full size and shifted right of centre. What is written out is only digits, one point and a `%`, as before.
- **A forwarded message keeps its page background.** The body's `bgcolor`, or its `background-color` or `background` style, goes on the forwarded part when it is a plain colour; a picture or anything else is left out.

### Breaking
- `mail::Message` and `listing::Header` have a new field, `key`; `composing::Answer` has a new variant, `ForwardAsAttachment`. In the Swift API, `MailMessage` has a new field, `key`, and `AnswerKind` a new case, `forwardAsAttachment`. Code that writes out a `Header` in full (the desktop app's sample data) needs `key` too.

## [0.1.55] - 2026-12-10

### Added
- **`Provider::unread_elsewhere` and `listing::unread_elsewhere`.** Unread conversations in the user's own folders and labels that are not also in the inbox, never Spam, Trash, Sent, Drafts, Archive, All Mail or the Blocked label: for a Dock badge that counts mail a filter files away. Gmail counts a search of the user's labels (`is:unread has:userlabels -in:inbox -in:sent -in:drafts`), a request per 500; IMAP adds up its own folders' unread (STATUS), and on Gmail's IMAP servers runs the same search in All Mail; JMAP asks the server for the total in one query. Thanks, [KSDaemon](https://github.com/KSDaemon), for the suggestion.
- **`settings::BadgeCount` and `Settings::badge_count`.** Whether the badge counts the inboxes (the default, also for settings kept before) or every folder; kept in settings backups.
- **`notifying::badge`.** The badge's number for a `BadgeCount`: `inbox_badge`, plus each connected account's `unread_elsewhere` for `AllFolders`.
- **`Changes::new_unread_elsewhere`, `settings::NotifyAbout` and `Provider::watch_elsewhere`.** New unread mail a filter or rule files into the user's own folders and labels, not in the inbox, for notifications about every folder: never Spam, Trash, Sent, Drafts, Archive or Blocked, and a thread new in the inbox too is only the inbox's. Gmail reads it from the labels of each message added; IMAP from its own folders' new mail, and while `watch_elsewhere` is on it asks each of them for new mail (STATUS UIDNEXT) on every look instead of every five minutes; JMAP from the mailboxes of each message created. The IMAP index kept before reads as it was. `Settings::notify_about` is `Inbox` by default and kept in backups. Thanks, [KSDaemon](https://github.com/KSDaemon), for the suggestion.
- **`signature::clean_message`, `composing::Source::html` and `Answered::quoted_html`.** A forward of a message with HTML carries it as it was: its formatting, links, tables and pictures, cleaned by the signature allowlist with room for a whole message: 4 MB in, 2 MB out; its `data:` PNG, JPEG, GIF and WebP pictures, classes and ids, table columns and captions, `!important`, and the styles email templates use (`background` without `url(`, `font`, `float`, Outlook's `mso-` and more) kept; its style sheets cleaned rule by rule, `@media` kept, `@import`, `@font-face`, `url(` and escapes left out, every selector scoped to the message (`.nimbra-forwarded`) so nothing restyles what is written above it; no scripts, forms, frames, handlers or `javascript:`. It goes in Gmail's forward block (`class="gmail_quote"`). The text version stays in `quoted`.

### Changed
- **Pictures kept in outgoing HTML go as inline parts.** `data:image/…;base64` pictures in `Outgoing::html` are sent as parts of a `multipart/related` with a Content-ID, the HTML pointing at them (`cid:`), since Gmail and Outlook show no `data:` pictures. They count toward the attachment limit, and read back as before.

### Fixed
- **A conversation opened from Trash or Spam no longer hides a message moved there later.** `mailstore::page` reused a conversation's kept messages while its snippet and count were unchanged, so a reply trashed after the rest still said it was not in Trash and was set aside as "1 message not in Trash". Kept messages are now used only while their Trash and Spam places agree with the row's labels; otherwise the conversation is read again. Thanks, [kwinchester531](https://github.com/kwinchester531).

### Breaking
- `composing::Source` has a new field, `html` (`None` keeps a forward as text).
- `mail::Provider` has a new required method, `unread_elsewhere`. Nothing outside the crate implements the trait.

## [0.1.54] - 2026-12-10

### Added
- **`Provider::empty_bin`.** Empties Trash or Spam (`mail::Bin`): deletes everything in it for good, every page of it, and says how many it deleted. Gmail lists the folder's messages and deletes them 1000 a request (`messages.batchDelete`, which needs full mail access); IMAP flags each Trash or Junk folder's messages deleted and expunges them; JMAP destroys the mailbox's messages a read's worth at a time; other providers delete each conversation listed. At most `mail::MOST_EMPTIED` (100,000) at once. Thanks, [krzysztof-grobelny](https://github.com/krzysztof-grobelny), for the suggestion.
- **`Provider::draft_exists`.** Whether Drafts still has a draft, for a composer to find out that it was sent or discarded elsewhere. Gmail asks with a light request; other providers read the draft.
- **`Provider::sent_since`.** After a save over a draft found it gone: whether a message in its thread was sent since the last save, so the draft went out from another device rather than being discarded. Gmail asks the thread; other providers say no.
- **Gmail rows kept in the mail store (`Provider::keep_listed_in`).** Every row Gmail fetches is kept in the account's mail store at the thread's version (`MailStore::listed`, `MailStore::keep_listed_soon`), and looked for there before it is fetched again, so a search of older mail after a relaunch costs Gmail's list alone instead of a request per 20 rows. Rows go with the window, when kept mail is cleared and when their thread is deleted, and at most 20,000 are kept.
- **`quota::Priority::Interactive` and `quota::interactive`.** For a search someone is typing: while one waits, every other request gives way to it, as the background gives way to the foreground. Gmail's pause after a slow-down still holds it.
- **Kept-mail search finds `with:` words.** `MailStore::search("with:ana@example.com")` finds the threads that address was in, and each message's sender is in the search index, so a thread they wrote to earlier is found too.

### Changed
- The README calls Nimbra an email client.
- The README's Discord link goes through nimbra.me/discord.

### Fixed
- **Gmail fetches a row once when two lists ask at once.** A row another list (the search panel and the list itself, say) is fetching already is waited for, not fetched again.
- **Long plain-text messages are kept whole.** A plain-text body was cut at 20,000 characters, so a long one (a server's log, a report sent as text) ended mid-line with nothing to say so. Its text is now kept up to 4,000,000 characters (`mail::MAX_TEXT_CHARS`), in as many blocks as it has paragraphs; the apps decide how much to show at first.
- **A Gmail draft sent or discarded elsewhere.** A save over it fails with `DraftGone` (Gmail answers 404, or 400 "Message not a draft" once it was sent), and `mail::is_gone` says so. Sending it fails with `DraftGone` too, sending nothing, so a draft already sent elsewhere is never sent twice.

## [0.1.53] - 2026-12-09

### Added
- **Settings backups (`backup`).** `backup::export` writes the preferences, and what is set up for each account (its name, typed addresses, signatures, label colours and label order), to one JSON file, with room for what only one app keeps (`app`). `Backup::read` checks a file to import (its kind, format and size, and every value in it), `Backup::plan` says which of its accounts are on this device, and `Backup::apply` puts it in `Settings`. Accounts are found by their address, never by id, and no sign-in goes in the file.

## [0.1.52] - 2026-12-09

### Breaking
- **`mail::Message` has a new field, `bin`.** A struct literal needs it.
- **`MailThread` from a kept row has every message.** Those its mailbox sets aside are included, oldest first, each with its `bin`.

### Added
- **Messages in Trash or Spam are set aside, as Gmail does.** `mail::Message::bin` (and `MailMessage.bin` in the Swift API) says a message is in Trash or Spam: from Gmail's labels, over IMAP when every copy is in Trash or Junk, over JMAP when every copy's mailboxes are. A conversation listed outside Trash and Spam no longer shows or counts those messages: `Row::fill` puts them in `Row::aside` ("1 deleted message", for the apps to show on asking). One listed in Trash or Spam shows only its messages there, and when none would show, all do. `Row::listed` and `Row::place` say where a row is listed, and its count, labels, unread and starred follow the messages it shows. Thanks, [kwinchester531](https://github.com/kwinchester531), for the report.

### Fixed
- **Restore and Not spam leave the rest of a Gmail conversation alone.** They acted on the whole conversation, so marking a reply not spam also brought back an older message deleted from it. They now act on the conversation's messages in Trash or Spam only. Thanks, [kwinchester531](https://github.com/kwinchester531), for the report.

## [0.1.51] - 2026-12-09

### Breaking
- **`mail::Message` has a new field, `unread`.** A struct literal needs it.

### Added
- **A thread's unread messages open.** `mail::Message::unread` says a message is not read yet (no copy of it that arrived is seen: the account's own sent copy doesn't count, so mail to oneself is unread until read), from Gmail's UNREAD label, IMAP's \Seen flag or JMAP's `$seen`, and `Row::fill` comes with those `Earlier` messages `expanded`, so a conversation opens on what is new. Thanks, [kwinchester531](https://github.com/kwinchester531).
- **Mark done after answering.** `Settings::done_after_answer`, and `Preferences.doneAfterAnswer` in the Swift API (default off): a conversation is to be marked done once a reply to it, or a forward of it, has been sent. The apps act on it after a send succeeds; the engine only keeps the choice.

## [0.1.50] - 2026-12-09

### Added
- **What an alias's signature follows.** The Swift engine's `aliasSignature` says whether an alias starts with its account's default or with its own signature (or none), so a picker can show the choice even when its own is the account's default too.

## [0.1.49] - 2026-12-09

### Breaking
- **`settings::Alias`, `settings::AccountRef` and `mail::Outgoing` have new fields.** A struct literal needs them: `own: Default::default()` for `AccountRef`, or `..Default::default()` for the others (`Alias` is `Default` now, as `Outgoing` was). The Swift API only gains fields, each with a default.

### Added
- **More of Gmail's "Send mail as" settings are kept with each alias.** `Alias::relay` is the SMTP server Gmail hands the alias's mail to (empty when Gmail sends it itself), `reply_to` its Reply-To address, `gmail_default` whether Gmail starts new mail from it, and `gmail_signature` its Gmail signature, cleaned. The account's own address is in Gmail's list too: `Provider::send_as` now includes it, and `set_gmail_aliases` keeps its reply-to address and signature in `AccountRef::own` (`OwnSendAs`), apart from the aliases. Settings written before load with none of them.
- **Reply-To on outgoing mail.** `Outgoing::reply_to` is written as a Reply-To header on every path (Gmail, SMTP, JMAP). `AccountRef::reply_to` gives an alias's or the account's own address's, and the Swift engine fills it in from the alias a message is from when `OutgoingMessage.replyTo` is nil.
- **A new message can start from Gmail's default address.** `AccountRef::default_from` is the alias Gmail starts new mail from; `start_answer` falls back to it when the message was not sent to one of the account's addresses.
- **Mail that may fail DMARC is told apart.** `AccountRef::sent_unaligned` says when Gmail sends an alias itself for a domain that is not the account's, so its From matches neither SPF nor DKIM (Swift: `Alias.unaligned`). A Workspace alias on the account's own domain, or one Gmail relays through its own SMTP server, is not.
- **A signature per alias.** `Settings::alias_signature` keeps an alias's own signature (or none); `default_signature_from` gives the one a message from an alias starts with, else the account's default. `import_gmail_signature` makes an address's Gmail signature one of the account's: an alias's own, or for the account's own address its default. Deleting or unsharing a signature, and removing an account, clear the choices that named it. Swift: `signature_for`, `set_alias_signature`, `import_gmail_signature`, and `Alias.gmailSignature` and `Account.gmailSignature` while there is one to import; `Account.replyTo` is the own address's reply-to.

## [0.1.48] - 2026-12-09

### Added
- **Gmail's slow-downs are remembered over a relaunch.** An app that calls `quota::keep_slow_downs` (the Mac app does, at start) has each account's last "slow down" from Gmail kept in `gmail-slow-downs.json` in its data folder, by account id, with how many came in a row. Opened again within five minutes, the account's requests start where they left off: the rate still lowered, what is left of the pause and of the background's wait, and no burst. Before, a relaunch went at full speed into a limit Gmail still held. Off by default, so the notification extension still touches no file.
- **`quota::held_back`** says whether Gmail told an account to slow down in the last minute, so an app can tell a request that waited on Gmail's limit from a slow server.
- **The log says which of Gmail's limits was hit.** Each "slow down" is logged with its status, a fixed name for the limit (too many requests at once, the account's per-minute limit, `rateLimitExceeded`, the project's quota) and the wait Gmail asked for. Never the server's own text.

### Fixed
- **The first look through past mail for people no longer runs into Gmail's limit.** `Contacts::scan_step` read up to 3,000 messages at the priority of what someone waits for, racing the list, sync and the background download on a new account until Gmail said to slow down, and holding everything back after. Its requests now go in the background: they give way to the rest and stay out for a while after a slow-down.

## [0.1.47] - 2026-12-09

### Breaking
- **`avatars::Source` and the Swift `AvatarSourceId` have a fifth case, `google`.** A `match` or `switch` over every source needs a case for it: in the Mac app, the Settings row for each source; on iOS, `PushSnapshot`'s `snapshotID`.

### Added
- **Label colours.** `Label::color` is a label's colour as its server keeps it (`#rrggbb`): Gmail's labels are read with theirs. `Provider::keeps_label_colors` says whether a server keeps them, and `set_label_color` gives a Gmail label a colour, with the text colour Gmail pairs with it, or takes it off. Elsewhere the app keeps the colour on the device: `Settings::label_colors`, through `label_color`, `set_label_color`, `move_label_color` (a renamed IMAP folder is a new id) and `forget_label_colors`. `label_colors::PALETTE` is the colours the apps offer, all ones Gmail takes. `Label::new` makes one without a colour. The Swift API is unchanged.
- **IMAP asks the server for a preview the start of the text could not make.** When the first 2048 bytes of a message make a preview under 40 characters (an HTML page that starts with styles, a text version of only links) and the server offers PREVIEW (RFC 8970), its preview is asked for once, in the background, and kept when it is longer. The vendored imap-proto reads the `PREVIEW` fetch attribute; the desktop's `imap-proto` patch moves to the release with it. Thanks, [kwinchester531](https://github.com/kwinchester531).
- **IMAP makes a short preview again from the start of the HTML version.** Where a message's preview is still under 40 characters (the server has no PREVIEW, or its preview is the same text version, as Dovecot's is) and its BODYSTRUCTURE has an HTML version, the first 32 KB of that version are fetched once, in the background, and the preview made from them is kept when it is longer. Thanks, [kwinchester531](https://github.com/kwinchester531).
- **Sender pictures from Google's favicon service, off by default.** A new source, `google` (`AvatarSourceId.google`, `avatars::Source::Google`), asks `www.google.com/s2/favicons` for the icon of the sender's organisation, under the same rules as `website` (never a personal mail provider's, never a domain under a company-run suffix, not for mail that failed authentication). It finds icons for sites that turn away apps, hide their icon behind a script or answer too slowly. Google sees the sender's domain and the reader's IP address, so it waits until the user turns it on; it comes after `website` for users who reordered the others. Thanks, [kwinchester531](https://github.com/kwinchester531).

### Fixed
- **Lines drawn with characters stay out of plain-text previews.** Dividers and underlines a sender draws (`-----`, `=====`, `* *`) showed in list previews, sometimes filling them. `plain_preview` now leaves out words made only of `-=_*~#` three or more long, or of stars alone; a dash or number sign in a sentence (`Paris - Rome`, `#1991`) stays. Thanks, [kwinchester531](https://github.com/kwinchester531).
- **A site icon its page says is small is still tried.** A home page's icon link that says it is under 64 pixels was left out, but the size a page gives is not always the icon's (one says 32x32 for a 64-pixel icon), so a site whose `/favicon.ico` is missing showed no icon. Such links are now tried after `/favicon.ico`, and the icon itself must still be at least 32 pixels. Thanks, [kwinchester531](https://github.com/kwinchester531).

## [0.1.46] - 2026-12-08

### Added
- **The theme's colour set.** `Settings.theme_colors` (`ThemeColors`: Nimbra, Mono, One, Nord, JetBrains, Meridian; `ALL` and `name()` for the apps' pickers) keeps the colours chosen for the light and dark themes beside `theme`, so the Mac and iOS apps share it. It defaults to Nimbra, and a name from a newer version reads as Nimbra. Thanks, [kwinchester531](https://github.com/kwinchester531).

### Fixed
- **IMAP previews show the sender's own words.** `mime::snippet` took a plain part as it was, so a header block a sender wrote into the body, HTML tags and entities, a whole HTML page sent as plain text, and the link addresses of a text version showed in list previews. These are now left out (`plain_preview`); a plain-only message keeps its links. Rows already indexed keep their old preview until fetched again. Thanks, [kwinchester531](https://github.com/kwinchester531).
- **A `<` in a plain-text preview no longer cuts it short.** A `<` before a letter with no `>` after it (`a<b and more`) was taken for an HTML tag cut off at the end of the fetched text, and the rest of the preview was dropped. Only a bare name or a begun attribute on the last line (`<img src="http://ex`) is taken for one now.

## [0.1.45] - 2026-12-08

### Changed
- **IMAP shows a first page after one FETCH, however large the folder.** A folder looked at for the first time indexes its newest 100 messages (`FIRST`), not 300, so the inbox of a large account shows after one FETCH. The inbox is filled to 300 in the background, 100 each look for changes (`sync_watched`), and the list pages back 100 at a time (`MORE`). Gmail's All Mail is indexed after the other folders the first page did not wait for: only Done, Starred and search need it, and they index it when opened.
- **IMAP finds a dropped connection in seconds.** A connection unused for a minute is asked a NOOP, given 5 seconds, before it is used: a router or a sleep can drop one without a word, and a read on it waited 60 seconds to find out. One that does not answer is opened again.
- **A slow IMAP sign-in gets a second try beside it.** A sign-in that has not answered in 10 seconds gets a second one on a new connection, and the first to sign in is used (`hedged`).

### Fixed
- **A sent message shows in Sent at once while IDLE listens.** While the IDLE connection listened, Sent was opened only every 5 minutes (`SLOW_SYNC`) and `deliver` did not index the copy it filed there, so a message just sent was missing from Sent, even after a reload, for up to 5 minutes. `deliver` now indexes Sent once the message is filed, as `save_draft` does for Drafts. Thanks, [kwinchester531](https://github.com/kwinchester531).
- **No second copy in Sent on servers that file it late.** `deliver` looked once for the server's own copy in Sent, 1.5 s after sending, and filed its own when none was there yet, so a server that filed later ended up with two. It now looks every second, up to 5 times, and files a copy only if the server's never came. Thanks, [kwinchester531](https://github.com/kwinchester531).

## [0.1.44] - 2026-12-08

### Changed
- **IMAP sends fewer commands, so it is faster on slow links.** Each IMAP command waits a full round trip, which on a slow or distant link is a second or more. Three of them are no longer sent when they are not needed:
  - Opening a thread no longer selects a folder the connection has open already (a thread's messages are mostly in one).
  - Threads fetched ahead of the reader at background priority (`quota::background`) now go over the background connection, never in the way of the list or the thread being opened.
  - While the IDLE connection listens to the inbox, a look for changes (`history`) opens the inbox only after IDLE announced a change, and Sent and Drafts only every 5 minutes (`SLOW_SYNC`), as other folders. Without IDLE it looks at all three every time, as before.
- **IMAP signs in and shows the first page sooner.** On a link where each round trip takes a second, the inbox showed after about 20 seconds the first time and now after about 11; signing in took 8 round trips and now takes 5 to 6.
  - What the server can do is read from its greeting when it says so there, and kept in the account's store (`State::known`) so later connections and launches do not ask again. The IDLE connection still asks each time and keeps what it hears; a sign-in that fails forgets it.
  - With SASL-IR (Gmail, Dovecot and most servers), `AUTHENTICATE PLAIN` sends the password with the command: one round trip, not two.
  - A first page indexes only the folders it shows. Sent and Drafts come with the first look for changes, or when a thread is opened (`thread` indexes them first, so a thread always has its replies). A row may show its thread without the account's own reply for the moment between the two.
  - A folder another connection is indexing is waited for, not indexed again.

### Fixed
- **IMAP folders open after a message was read on another connection.** Marking a message read on one connection makes some servers (with CONDSTORE, such as iCloud) report the new flags on the others, ahead of their next reply. When that came before a SELECT's reply, the imap crate could not read it and the folder failed with `Unexpected Response: Fetch(…)`. The folder is now selected again, and that reply reads. When the report came before a message's body, the body was missed and the message was said to be gone; the reply with the body is now the one read.
- **Errors from IMAP and JMAP servers no longer say Gmail.** What is not on the server any more was told as `Gmail error 404: That message is not here any more.` for every kind of account. It now reads `That message is not here any more.` alone; Gmail's own errors still say Gmail.
- **Website icons drawn with a palette or 24-bit colours.** A favicon kept as an ICO of bitmaps was read only when its colours were 32-bit, so a site whose only icon is an older 8-bit one (as morningbrew.com's) gave its senders initials. Bitmaps of 1, 4, 8 and 24 bits are now drawn too, their mask making the see-through pixels. Thanks, [kwinchester531](https://github.com/kwinchester531).
- **No icon from a bulk-mail service for the companies it sends for.** Constant Contact (`ccsend.com`), Mailchimp (`mailchimpapp.com`) and AWeber (`aweber.com`) send a customer's mail from their own domain when the customer's can't be used, and Medallia (`medallia.com`) sends companies' surveys from its own, so the Website and Business sources showed the service's icon on mail from many unrelated senders. These domains now count as `is_personal`, as mail providers for everyone do. Thanks, [kwinchester531](https://github.com/kwinchester531).

## [0.1.43] - 2026-12-07

### Fixed
- **Website icons for companies whose bare domain has no https site.** The icon was asked only at the sender's organisation's own domain (`delta.com` for mail from `t.delta.com`), and many companies answer there over plain http only, with a redirect to `www`, so their senders kept their initials. When that domain cannot be reached over https, the icon is now asked at its `www` host. Thanks, [kwinchester531](https://github.com/kwinchester531).
- **A quiet mail database lets go of its page cache.** Each account's five connections kept up to SQLite's 2 MB of pages each from the first sync on. They now release them after 10 seconds without a read or write; the next read takes them from the file again. Thanks, [kwinchester531](https://github.com/kwinchester531).
- **Large IMAP folders index in seconds, not half a minute.** A folder's newest messages, each older page and the people pages were found with `UID SEARCH ALL` (or `UID 1:n`), which sends every UID the folder has: on a Gmail account with 431,892 messages in All Mail and 204,606 in Sent that took about 30 seconds per folder, and a first load ran past the app's limit. They are now asked by position (FETCH by sequence number), so the cost depends on the page, not the folder; when the oldest message known went in the meantime, by UID SEARCH as before.

## [0.1.42] - 2026-12-07

### Breaking
- **`AccountRef` has a `name` field.** Code that builds an `AccountRef` adds `name: String::new()` (or the account's name). Settings files without it load as before, with no name.

### Added
- **A name for an account's own address.** `AccountRef::name` is the name mail from the account's own address goes out with, as in `John Smith <john@smith.com>`; `set_name` cleans and keeps it, and `sent_from` gives the `Outgoing::from` to send with: the alias written from, else the account's address with its name. Gmail is left out, as it puts the name from its own settings on that mail. Before, IMAP and Microsoft accounts sent from the bare address.
- **What syncing does, in the log.** An IMAP folder indexed for the first time (its role, never a label's name: how many messages, how long) and the fill of older mail pausing, stopping or finishing are printed, for the app's debug log and diagnostics.

### Changed
- **Gmail over IMAP reads its own labels.** On Gmail's servers (an app password) a message's labels come with it (X-GM-LABELS), and Done, All Mail, Starred and search read `[Gmail]/All Mail` once, rather than every label's folder, where each message is again. Archiving, putting back in the inbox and labels add or take off the label on the message. Done is Gmail's own: mail in no inbox, whichever app archived it. An index kept before is indexed afresh once.

### Fixed
- **Gmail accounts with an app password no longer load for ever.** The fill of older mail looked at every label's folder, 300 messages each, on the connection the inbox waits for: with many labels and an empty inbox the app kept loading and slowed down. The fill now has a connection of its own, two connections never index the same folder at once, and All Mail outside Gmail looks at most at the folders rows take labels from.
- **No more "Archive" label on Gmail.** Archiving on Gmail's servers made an "Archive" label when the message had no other: it now only leaves the inbox. A folder called Archive on Gmail is a label like any other.
- **A folder indexed for the first time no longer floods the change feed.** Only threads indexed elsewhere count as changed, so a large account does not expire the feed and list every mailbox again.
- **The feed's rows come from the index in one pass**, without waiting for the connection, rather than a pass over the index for each thread.
- **Gmail's limits are a wait, not a sign-out.** `[THROTTLED]`, `[OVERQUOTA]`, `[UNAVAILABLE]`, too many connections at once and the day's bandwidth are `RateLimited`, at sign-in too, rather than a refused password or an error.

## [0.1.41] - 2026-12-07

### Fixed
- **Images in the body are no longer listed as attachments.** A message's `attachments` left out an image only when it was marked inline and had a Content-ID, so signature images Outlook sends with a Content-ID but no Content-Disposition (`image001.png`, `image002.png`…), or marked as attachments, were listed as files under the message as well as shown in it. An image the HTML shows through a `cid:` link is now part of the body whatever its disposition says, on Gmail and on IMAP and JMAP mail; one it never shows is still a file. An IMAP thread's paperclip (`has_attachments`, read from BODYSTRUCTURE) likewise leaves out an image with a Content-ID inside a multipart/related part.

## [0.1.40] - 2026-12-07

### Added
- **`thread_summaries`: several threads' rows at once, fresh.** Each comes back as its row, or `None` when the thread is gone from the account, so an app can tell whether mail it notified about was read, archived or deleted elsewhere even when the inbox it keeps does not list it (only its newest threads are kept). Gmail asks 50 threads per batch request; IMAP, Microsoft and JMAP accounts, one thread at a time. Network.

### Changed
- **Labels starting with an emoji or a symbol come first.** `sort_labels`, `labels_by_name` and each account's `labels` sorted by code point after lowercasing, so a name starting with an emoji came after every letter (and "Finance Old" between "Finance" and "Finance/Taxes"). `label_order` now sorts each level of a nested name on its own, with names starting with an emoji or other symbol before those starting with a letter or digit, as the Unicode collation order (and Finder) lists them. Thanks, [kwinchester531](https://github.com/kwinchester531).

### Fixed
- **On IMAP, Trash and Spam take the whole conversation, your own messages too.** Your replies in Sent and your drafts stayed where they were when you deleted a conversation, unlike on Gmail and JMAP, and a message you sent yourself stayed in Sent while the app showed it only in Trash. Every message now goes, and Restore and Not spam put each one back in the folders it came from, a reply back in Sent rather than into the Inbox. Where each message was is kept per message (`kept_from`); a thread trashed before still comes back as it did. On a server that copies, a message restored to more than one folder is no longer copied from where it had just moved.
- **Moving a message on a one-folder IMAP server takes every copy of it.** Where the server keeps each message in one folder, a change that moves a message (Trash, Spam, a label, back to the Inbox) moved only its first copy, so a second copy of the same mail in that folder (imported again, delivered twice) stayed behind on the server while Nimbra showed it moved. The other copies now go where the first one went, or to the target folder when a copy is already there. Thanks, [kwinchester531](https://github.com/kwinchester531).

## [0.1.39] - 2026-12-06

### Fixed
- **An IMAP folder's unread count is of threads, not messages.** `counts` returned STATUS UNSEEN, the folder's unread messages, where Gmail, Microsoft and JMAP count unread threads, so an IMAP folder's sidebar count changed with what was open: threads while the folder was listed, messages once the server's count came in. It now groups the unread messages the index has by thread, and counts each unread message older than the index reaches as a thread of its own. STATUS is still the only request. Thanks, [kwinchester531](https://github.com/kwinchester531).

## [0.1.38] - 2026-12-06

### Fixed
- **A message sent to yourself is unread until you read it.** An IMAP row counted a message read if any copy was, so the Sent copy (read) hid the unread Inbox copy, and opening it never marked that copy read on the server. The account's own copies in Sent and Drafts no longer decide whether a message is read; a message only in Sent is still never unread. Thanks, [kwinchester531](https://github.com/kwinchester531).

## [0.1.37] - 2026-12-06

### Added
- **Senders' pictures for push notifications.** `PushItem.authenticity` says whether the sender is vouched for: Gmail's from the thread's row, Microsoft's from Graph's Authentication-Results, read as the account's IMAP server gives them. `use_shared_folder` keeps the senders' pictures store (only it) in a folder of the app's choosing, before the `Engine` is made; the iOS app gives its App Group's, and lets go of what was kept in the data folder. `PushPictures` reads the pictures kept there where no engine is open (the Notification Service Extension): only once the app has made that store and its key, never writing or making either, and never asking the network. It takes the first of the user's sources with a picture kept, at the size asked or the nearest kept, with the same rules as `sender_picture` (none for mail that failed its checks, a brand logo only for mail that passed).

### Fixed
- **A Gmail account Gmail slows down recovers instead of looking frozen.** After Gmail said to slow down, only the background fill stopped: the list, threads and the change feed went on at the full rate within a second, and each refused request was tried three more times, so an account over its per-minute quota (another app on it, or a project limit lower than ours) could stay over it for hours. Now every request for the account waits a moment (5 s, then 20 s, then a minute, or as long as Gmail says), the account's rate halves (down to 25 units a second) and comes back a step each calm minute, the fill stays out longer each time (10 s up to 5 minutes), and a refused request is tried once more, after the pause. An account Gmail never slows down keeps the full rate.

## [0.1.36] - 2026-12-06

### Fixed
- **Read and unread changes are no longer lost on some IMAP servers.** A CONDSTORE server can raise a folder's HIGHESTMODSEQ yet leave the message that changed out of its CHANGEDSINCE answer; the index took the new HIGHESTMODSEQ and never asked about that change again, so a message read in Nimbra turned unread again, and reads made in other apps never showed. When no message in the answer reaches the new HIGHESTMODSEQ, `sync_folder` now asks for every indexed message's flags, as on a server without CONDSTORE. Servers that answer in full make no extra request. Thanks, [kwinchester531](https://github.com/kwinchester531).
- **An IMAP message opens while the connection is busy.** `thread` and `download` waited for whatever held the account's one connection, and a look for changes or the folder counts go through every folder, so on an account with dozens of folders a message took seconds to open. While that connection is busy they read on a second one now, opened when first needed and kept. Thanks, [kwinchester531](https://github.com/kwinchester531).

## [0.1.35] - 2026-12-06

### Added
- **Spam has an unread count.** `count_ids` asks for `"SPAM"` and `count_of(View::Spam)` reads its unread threads, so a real message caught as spam is seen in the sidebar. Gmail counts Spam's unread threads with `includeSpamTrash` (not only those in the inbox, as for a label); IMAP counts the Junk folder's unseen messages, JMAP the junk mailbox's unread threads. Trash, Sent and All Mail still have no count. ([desktop#173](https://github.com/nimbra-mail/desktop/discussions/173))

## [0.1.34] - 2026-12-06

### Fixed
- **An IMAP account's first page no longer waits for every folder.** `threads_page` indexed the 300 newest messages of every folder (up to 66) before it gave the first page, so a large account (a Gmail one with an app password and dozens of labels) took many minutes to show its Inbox. It now waits for the folders shown, Sent and Drafts only. The other folders are indexed a few seconds' worth at each `history` call, and the threads they touch come in its changes, so rows get those labels as they are indexed. ([desktop#185](https://github.com/nimbra-mail/desktop/issues/185))

### Changed
- **An IMAP folder's last look is kept across launches**, so the first `history` after a launch looks only at the folders due one rather than at every folder. An index saved before has none kept: each folder is looked at once.

## [0.1.33] - 2026-12-06

### Added
- **Folders nest on every kind of account.** A label's name is its path, "Parent/Child", for IMAP and JMAP accounts as for Gmail: `create_label` with a path makes it inside its parent (made too when it is not there), and `rename_label` with a new path moves it inside another label or back to the top, the labels inside it going along. IMAP uses each server's own separator, read from its folder list ("/" on most, "." on many self-hosted servers), and the "INBOX." prefix of servers that keep every folder inside the inbox; a name holding the server's own separator is refused, as it would make a folder inside.

### Changed
- **IMAP folders are named by path on every server.** On a server that writes folders inside others with "." (and keeps them under "INBOX."), `labels` named them as the server does ("INBOX.Clients.Acme"); they are "Clients/Acme" now, so the apps show them as a tree. Their ids do not change.
- **The FFI's `rename_label` reads the labels again after a rename**, as the labels inside a renamed one change their names (and an IMAP folder's id is its name).

### Breaking
- **A Gmail label's rename moves the labels inside it too.** `rename_label` renamed only the label, and the Mac app renamed those inside it one by one; the engine does it now, parents first (`listing::moved_inside`). An app that renames them itself should stop: the engine has done it by then.

## [0.1.32] - 2026-12-06

### Fixed
- **Gmail forwards show the forwarded message.** The reader left out Gmail's whole quote block (`gmail_quote`), which holds a reply's earlier messages but also a forwarded message, so a forward showed only the note above it. Only a block that quotes a reply is left out now; a forward, and everything in it, is kept. Thanks, [kwinchester531](https://github.com/kwinchester531).
- **Every folder gets its unread count.** IMAP and JMAP accounts showed a count for only their first 8 folders in the sidebar. Every folder is counted now. Thanks, [kwinchester531](https://github.com/kwinchester531).

## [0.1.31] - 2026-12-05

### Fixed
- **iCloud+ custom domains get iCloud's servers straight away.** An address on your own domain whose mail iCloud hosts (MX `mx01.mail.icloud.com`) is now known from its mail server, as Google's, Microsoft's and Zoho's are, instead of asking Thunderbird's ISPDB, which named the part before the @ as the user name. Thanks, [austindotzip](https://github.com/austindotzip).
- **One message no longer stops an IMAP folder from loading.** A reply the IMAP library cannot read (a message described in a way its parser does not know) failed its whole batch of 100, and the retry failed the same way, so a large iCloud mailbox could show "imap.mail.me.com ended the connection" on every first sync. The batch is now asked again without the parts outline (BODYSTRUCTURE, the usual culprit), and failing that halved down to the message at fault, which is passed over and logged; the rows, the attachments recheck and the people lookup all go this way. A connection broken by an unreadable reply now says "Nimbra could not read a reply from <host>", not that the server ended it.

## [0.1.30] - 2026-12-05

### Added
- **JMAP on servers other than Fastmail** (Stalwart and others). Discovery now asks where the domain's `_jmap._tcp` SRV record points (RFC 8620), then the domain's own `.well-known/jmap`, then `mail.{domain}`'s, and takes a session given without signing in (Stalwart's, with no accounts) as a sign that JMAP is there. The app's DNS resolver may answer SRV (`Resolver::srv`); one that does not falls back to the other two places.
- **JMAP accounts that sign in with a password** (HTTP Basic), as most servers other than Fastmail take: `jmap::check_password_login` and `Server::login` (`uses_password`), and in Swift `addJmapPasswordAccount(email:sessionUrl:password:login:)` and `Account.jmapPassword`. `jmap::check_password_or_token` takes either in one field: the password, or refused, a secret shaped like an API token as one (Stalwart's API keys are Bearer only); `addJmapPasswordAccount` with no login uses it. `updateJmapToken` takes the account's own kind, a new password or a new token. Accounts kept before read as token accounts, as they are.
- **`dns::srv`**: a domain's SRV records, checked and ordered.

## [0.1.29] - 2026-12-05

### Added
- **`Account.fastmail`** (Swift `fastmail`, default `false`): the account is a JMAP account on Fastmail's own server, so the apps can name it "Fastmail" without keeping a list of their own. `Server::is_fastmail` says the same in Rust.

### Fixed
- **A JMAP draft deleted by the app now leaves the list.** Sending a draft, saving over one or deleting a thread for good forgot the deleted messages' threads at once, so the change feed could not say which thread they were in, and a row for the draft stayed in the store (opening it said the draft was still saving). The threads are kept until the feed names the messages gone.
- **Mail a JMAP account sends to itself is one message**, as with Gmail and IMAP: its copy in Sent and its copy in the Inbox share a Message-ID and are shown once, with the labels of both, and the account's own. The two copies left the desktop app with two messages under one key, and one of them showed no body.

## [0.1.28] - 2026-12-05

### Breaking
- **`AccountRef` has a new field, `jmap`** (the account's JMAP session, `None` for every other kind). Code that builds an `AccountRef` by its fields needs `jmap: None`.
- **`AliasSource` has a new case, `Jmap`**, for an alias that is one of a JMAP account's identities. An exhaustive `match` over it needs the case (the desktop's alias list does).
- **`AccountKind` has a new case, `Jmap`** (in Swift, `.jmap`), and `Alias` a new field, `fromServer` (default `false`). An exhaustive `switch` over `AccountKind` needs the case.

### Added
- **JMAP accounts, Fastmail first.** A fourth kind of account next to Gmail, Microsoft and IMAP, signed in with an API token (kept in the Keychain, never in the settings). Its mail is read, searched, changed, drafted and sent over JMAP (RFC 8620, RFC 8621), so the store, the outbox, undo send, send later, snooze and notifications work with it as with the others.
  - Mailboxes with a role are Inbox, Sent, Drafts, Trash, Spam and Archive; every other mailbox is a label, and a message can have several. Archiving takes a message out of the inbox, and into Archive only when no label holds it. Trash and Spam remember where a message was, so taking it back out puts it there again.
  - Sending puts the message in Drafts and submits it in one request, from the identity its From address is, to everyone in To, Cc and Bcc (Bcc never in the message itself); the server files it in Sent. When the answer never comes, Sent is checked for it, and a message that may have gone is never sent twice.
  - New mail arrives as the server announces it (its event stream), as IMAP IDLE does; when the stream is refused or not there, the app checks on its timer.
  - The account's identities are its aliases (`refresh_aliases`).
- **`AccountRef::kind()` and `accounts::Kind`.** One place that says which kind an account is, in place of reading it from whether it has servers.
- **Signing in to JMAP from Swift.** `Engine.discoverJmap(email:)` finds the session (Fastmail's for its domains and for a domain whose mail Fastmail runs, else the domain's `.well-known/jmap`), `Engine.addJmapAccount(email:sessionUrl:token:)` checks the token and adds the account, and `Engine.updateJmapToken(accountId:token:)` signs it in again. All three go to the network. A Fastmail account added over IMAP stays an IMAP account.

### Changed
- **JMAP accounts are kept apart in the settings file**, under `jmap_accounts`, with their places in the list. An older app passes over that field, so it never takes a JMAP account for a Gmail one (which an entry without servers meant to it). An older app that saves its settings drops them, though: the account has to be added again in a newer one.

## [0.1.27] - 2026-12-05

### Added
- **Linux keeps sign-ins in the Secret Service.** On Linux, `keyring` uses the desktop's Secret Service (GNOME Keyring, KWallet) over D-Bus, through zbus (pure Rust, nothing links libdbus); before, it fell back to a store in memory and every sign-in was lost on quit. The encrypted store uses OpenSSL's libcrypto there, as on Windows. CI builds and tests on Linux too.
- **A desktop that logs in without a password works too.** Automatic login never makes the Secret Service's default collection, and every read and save was refused. Before its first use of the store, nimbra-core asks the service to make it (`secret_store`); the desktop asks for the new keyring's password itself.

## [0.1.26] - 2026-12-05

### Added
- **`Provider::folders_only` (in Swift, `Engine.foldersOnly(accountId:)`).** True for an IMAP account that keeps each message in one folder: Zoho (known by its hosts), or a server seen to move a message it was asked to copy (remembered with the account's index). Apps offer Move to there instead of adding labels. False for Gmail and Microsoft.

### Fixed
- **Adding a label on Zoho took the conversation out of the inbox, and it looked like nothing happened.** Zoho's IMAP COPY moves the message. On a one-folder account a label is now a move on purpose: into a label is out of the inbox (and any other label), out of a label is back into the inbox (rather than into an Archive folder made for it), and nothing is copied out of Sent.
- **Zoho's own Templates and Snoozed folders are no longer listed as labels.**

## [0.1.25] - 2026-12-04

### Breaking
- **`AppPasswordProvider` has a new case, `Apple`** (in Swift, `.apple`). An exhaustive `switch` over it needs the case: on iOS, the help part and the setup message for `NimbraError.needsAppPassword`.

### Added
- **iCloud's app-specific password.** `AppPasswordProvider::Apple`: a refused password to iCloud's servers (any host under me.com) carries `NeedsAppPassword(Apple)`, as Yahoo's and AOL's do, since iCloud Mail takes only an app-specific password and says no more than "Authentication Failed".

### Fixed
- **iCloud accounts could not load their mail, and said "You're offline".** iCloud sends `NIL` for the transfer encoding of a part with no Content-Transfer-Encoding header; imap-proto 0.16 (which `imap` 3.0.0-alpha.15 depends on) rejected it, `imap` reported that as a BYE, and one such message failed every FETCH of its batch. The workspace now patches imap-proto 0.16.7 with 0.17's fix, which reads `NIL` as 7bit (`vendor/imap-proto`, see its `NIMBRA.md`). An app that depends on nimbra-core needs the same `[patch.crates-io]`.
- **A server that ends the connection is no longer "offline".** A BYE that comes back after reconnecting (or a reply that cannot be read) is now an error naming the server ("imap.mail.me.com ended the connection"), not `Offline`; only a connection that fails (an I/O error, or lost) is.

### Changed
- **Signing out ends the Google sign-in at Google.** `accounts::sign_out` revokes the account's refresh token at Google (best effort) before deleting what the device keeps, and `Engine::remove_account` uses it, so a removed Gmail account leaves the Google Account's Third-party apps list. Dropping a duplicate sign-in still only forgets it, since it shares its grant with the account that stays.

## [0.1.24] - 2026-12-03

### Added
- **Send as: email aliases.** An account can send from other addresses it owns: typed in for any account (`AccountRef::add_alias`, `remove_alias`), and for Gmail its verified "Send mail as" addresses (`Provider::send_as`, `GET settings/sendAs`, no new scope), which `set_gmail_aliases` keeps apart from the typed ones. `Outgoing.from` puts an alias (with its name, quoted or RFC 2047 encoded as it needs) in the From header on Gmail, IMAP and Microsoft alike; the SMTP envelope stays the account's own address. A reply starts from the address its message was sent to (`composing::sent_to`: To, then Cc, then the new `Delivered-To`, read into `mime::Headers`, `mail::Message` and `listing::Header`), never goes to or copies one of the user's aliases, and mail from an alias wears its account's picture (`accounts::own_account`). Saved drafts keep their From (`Draft.from`). In the Swift API: `Account.aliases`, `addAlias`, `removeAlias`, `refreshAliases` (the one that goes to the network), `OutgoingMessage.from`, `DraftStart.from` and `DraftMessage.from`. **Breaking**: `composing::answer` takes every own address (`&[impl AsRef<str>]`) for `me`; `AccountRef`, `Outgoing`, `Draft`, `mail::Message` and `listing::Header` have new fields; in Swift, `Account`, `DraftStart` and `DraftMessage` do.

## [0.1.23] - 2026-12-03

### Added
- **More mail text sizes.** `TextSize` gains `Medium` (16 points), `Huge` (21) and `Largest` (24), in between and above the four there were, with `TextSize::ALL` (smallest first), `index` and `step(by)` (stops at either end). Saved settings keep their names ("medium", "huge", "largest" for the new ones). The Swift API is unchanged: its `TextSize` gets the nearest of its four (`Medium` as `default`, `Huge` and `Largest` as `extraLarge`).

### Changed
- **Post-quantum key exchange for IMAP and SMTP.** Mail connections now use rustls on aws-lc-rs (it was ring) and offer X25519MLKEM768 first, then X25519, P-256 and P-384. A server that supports ML-KEM (Gmail and Fastmail today) uses it; any other picks the classic exchange it already used. A handshake that fails for any reason but the certificate is tried once more without ML-KEM, for the rare firewall that drops the larger first message, and a host that worked only that way goes without it for as long as the app runs. The handshake now waits at most 15 seconds on the server. Ciphers prefer AES-256-GCM and ChaCha20-Poly1305, with AES-128-GCM last (some servers, Zoho for one, still choose it). `tls::upgrade` is gone: `tls::secure(host, open)` takes a function that opens the connection (or agrees STARTTLS), so it can open it again for the second try. HTTPS (ureq) is unchanged.

## [0.1.22] - 2026-12-03

### Fixed

- A request after a quiet spell (the iOS app woken by a push, or opened after a while) no longer fails as "offline": connections kept open are dropped after 30 seconds unused, instead of being reused after the server has closed them.

## [0.1.21] - 2026-12-01

### Added
- **Push (iOS).** New mail the moment it arrives, through Nimbra's push server ([Push](docs/push.md)). `Engine` registers the device (`registerPushDevice`, `forgetPushDevice`) and each account (`enablePush(accountId:target:existing:)`, `renewPush`, `disablePush`, with a `PushRegistration` to keep): a Gmail watch on the inbox (`gmail::Client::watch`, `stop_watch`) or a Microsoft Graph subscription (`graph::subscribe`, `renew`, `unsubscribe`). Enabling again with the kept registration ends the old one first (at the server, and a Graph subscription at Graph), so none stays alive. A Graph subscription's `clientState` is kept in the Keychain per subscription, and only once Graph and the push server both took it. The Gmail token the push server proves the address with is one asked for with `userinfo.email` alone (the sign-in's own only when Google refuses that). `PushPeek` reads what a push is about for the Notification Service Extension (`peekGmail`, `peekGraph`, a `PushNews`) with no store, settings or folders, every request (token renewals and quota waits too) ending by its deadline. A peek names no blocked thread (`blocking::is_blocked`): none in the Blocked label (on Gmail its id comes from the label list, read only when there is new mail) and none whose latest message from someone else is from a blocked sender, the addresses given bare or with a name. `EngineConfig.push` (off by default) makes sign-ins also ask for the Google account's address and Graph's `Mail.Read`; the Mac app's sign-ins are unchanged. `imap_mail::thread_id_for` names the thread a message read elsewhere is in, as the IMAP listing does. **Breaking** (Swift): new `NimbraError` cases `NeedsConsent(accountId:)`, `Unsupported`, `UnknownDevice` and `DeviceRejected` (the push server refused the device's key: make a new device id and secret).

### Changed
- **The Blocked label blocks by itself.** A thread that carries the Blocked label (or is in the Blocked folder) is blocked whoever sent it, as is one from a blocked sender: a Gmail filter, Spark or Gmail's web that labels mail "Blocked" now keeps it out of every inbox and from notifying. One rule, `blocking::is_blocked(thread, senders, blocked_label)`, pure (no store, no network), so a push or a peek can ask it of a row it already has. `blocking::screen` puts such new mail away (out of the inbox, read) and never gives it back to notify about; it reads the threads' rows with `summaries` (on Gmail, one batch request). `blocking::Screen` (the label's id and the blocked senders, from the store alone: `Screen::load`) drops blocked mail from an inbox's page (`drop_threads`, `drop_rows`; other mailboxes are left as they are).
- **Inbox lists never show blocked mail.** `listing::stored`, `refresh` and `more` leave blocked threads out of an inbox (one account's, All inboxes, a Split Inbox category), also rows kept before they were blocked. A page may come back short, even empty, with its next page still where the server said. `listing::account_view` has no store: callers drop blocked rows with the account's `Screen`. In the Swift API, `refreshMailbox`, `loadMore`, `cachedThreads`, `cachedAllInboxes`, `cachedEveryMailbox`, `allInboxes` and `everyMailbox` do it for you. Unread counts are still the server's: blocked mail is put away read, so they settle as it is.
- **The Blocked label is learnt from at every sweep.** `blocking::sweep` learns the senders of the label's newest 25 threads each time (200 the first time), only from threads newer than the last learnt, and never a sender the user unblocked: `Blocklist::unblocked` (blocking them again takes them off it). It puts away what is both in the label and in the inbox (`Provider::inbox_threads_with`, by default the label's newest 100 threads that are also in the inbox), and blocked senders' threads among the newest 100 inbox threads, or 300 once and after the list grows. Mail that arrives already read (and so is not screened as it arrives) is put away by the next sweep. On Gmail a sweep that moves nothing costs about 30 quota units when the rows are known. `Blocklist` keeps the label's id, the unblocked senders, how far it learnt and whether the deep look was made; lists kept before read with those empty.
- **Move to Inbox from the Blocked label takes the label off.** `blocking::label_to_leave` gives the label to take off when moving to Inbox from it (or for a thread kept as carrying it), or the thread would be put straight back; it does not unblock the sender. `blocking::unblock` unblocks a sender and moves their thread back. In the Swift API, `moveToInbox` does both moves in one change (it fails as offline rather than waiting when it takes the label off), and `unblockSender` keeps the sender from being learnt again. The Swift API's signatures are unchanged.
- **Move to Inbox from the Blocked label unblocks the sender.** Moving a thread out of the Blocked label also unblocks its sender (the latest message from someone other than the user, the one `blocking::blocks` judges): off the block list and on `Blocklist::unblocked`, also when only the label blocked them, so the thread is no longer hidden from inbox lists and the next sweep neither learns them back nor puts it away again. One rule, `blocking::release(client, store, thread_id, change, label)`, moves the thread and gives back the sender it unblocked. `blocking::unblock` (and `release`) now saves the list only once the thread has moved: a move that fails, or is made offline, leaves the sender blocked (it used to unblock them on this device while the thread stayed in the label). In the Swift API, `moveToInbox` does it; only the docs of `moveToInbox` and `unblockSender` changed.

### Fixed
- A refresh token refused with `invalid_grant` is forgotten only when it is still the one saved: when another process (the app's extension) renewed and saved a new one meanwhile, that one is used instead of signing the account out (Gmail and Microsoft, Graph's tokens too). One saved right after the forget is read back and kept too, and a sign-in that keeps changing under a renewal is `Offline` (try again), never signed out.
- Gmail's change feed names a thread with several new messages once (`Changes::new_unread_inbox`), also when they are not next to each other in the feed.

## [0.1.20] - 2026-12-01

### Changed
- **App passwords for Yahoo and AOL.** A refused password to Yahoo's or AOL's servers (any host under yahoo.com or aol.com, IMAP or SMTP) now says they take only an app password, as Gmail's did: their refusal says no more than "invalid credentials", so the host decides. Gmail keeps its rule (only when its refusal asks for an app password), and every other server stays plain signed out. **Breaking** (Swift): `NimbraError.NeedsAppPassword(accountId:provider:)` has a new `provider`, an `AppPasswordProvider` (`.google`, `.yahoo`, `.aol`), so the app can say whose app password to make. In the crate: `mail::NeedsAppPassword(AppPasswordProvider)` (was a unit struct), whose message names the provider.

## [0.1.19] - 2026-12-01

### Added
- **Busy is its own error.** `NimbraError::Busy` is Gmail's rate limit, still after the engine's own retries: nothing was changed, so the app can wait a little and try the same call again instead of showing a failure. **Breaking** (Swift): a new case of `NimbraError`.

## [0.1.18] - 2026-12-01

### Added
- **Shared signatures.** `Signature` has a `shared` flag (kept settings without it read as not shared): a shared signature is in every account's `signatures_of`, can be any account's default, and stays when the account it was made in is removed. `Settings::set_signature_shared(id, shared, account)` shares one, or makes it `account`'s alone again (the others lose it, falling back to their first). The Swift API is unchanged: shared signatures come with each account's.

## [0.1.17] - 2026-11-30

### Changed
- **Gmail's rate limit, gentler.** When Gmail says how long to wait (`Retry-After`), the request waits that long (up to 20 s a try) and the background fill stays out that long (up to a minute). For the first minute of an account's session the background fill goes at most 60 units a second, so the start (the list, sync and the fill at once) stays under Gmail's per-minute limit.

## [0.1.16] - 2026-11-30

### Breaking
- Swift: `Preferences` has a new field `secureDns` (`Bool`): code that builds it with its initializer passes it too (`true`, the default). In the crate, `Settings` has new fields `notification_pictures` and `secure_dns`, both on by default. Thanks, [slukedev](https://github.com/slukedev).

### Added
- Encrypted DNS for sender pictures (`Settings::secure_dns`, on by default): BIMI records and the addresses of picture downloads are looked up at 1.1.1.1 over HTTPS rather than the network's resolver (`private_net`, applied by `settings::load` and `settings::save`). Thanks, [slukedev](https://github.com/slukedev).
- `Settings::notification_pictures` (on by default): whether new-mail notifications carry the sender's picture. Thanks, [slukedev](https://github.com/slukedev).

### Fixed
- Sender pictures show for iCloud and Yahoo mail: iCloud's DMARC result, which it writes in its own `Authentication-Results` header, is now read (`mail::provider_results`; only the topmost result per method counts, so a header the sender wrote below cannot override the provider's), and Yahoo's `dmarc=pass(p=REJECT)` reads as a pass. `INDEX_FORMAT` goes to 2, so IMAP folders are indexed again once. Thanks, [slukedev](https://github.com/slukedev).
- Contact photos, Gravatar and site icons show unless authentication failed, rather than only on a DMARC pass; only Business Logos still need one, as BIMI asks. Thanks, [slukedev](https://github.com/slukedev).
- Business Logos are found for brands that publish BIMI only on their sending subdomain: the sender's own domain is checked first, then the organisation's, cached per domain for a week. Thanks, [slukedev](https://github.com/slukedev).
- Site icons made only of BMP images (as Google's and Stripe's are) give a picture. Thanks, [slukedev](https://github.com/slukedev).

## [0.1.15] - 2026-11-29

### Breaking
- Swift: `ThreadRow` has a new field `hasAttachments` (`Bool?`): code that builds it with its initializer (sample data, tests) passes it too (`nil` where it is not known). In the crate, `mail::Summary` and `listing::Row` have a new field `has_attachments` (`Option<bool>`).

### Added
- List rows say whether a thread has files attached (`Summary::has_attachments`, `Row::has_attachments`, Swift `ThreadRow.hasAttachments`; images shown in the body are not files), for a paperclip on the row. `None` when not known. IMAP (Microsoft too): the row fetch asks for each message's BODYSTRUCTURE in the same FETCH, read by the rule a thread being read lists files by (a part with a file name, but not an image shown in the body: inline, with a Content-ID); messages indexed before this are looked at from their BODYSTRUCTURE alone, at most 500 a folder a look, newest first, with no new index format. Gmail: the rows and their call are unchanged (`format=metadata`, nothing more to wait for); `Provider::attachment_flags` (`mailstore::attachment_flags`, which keeps the answers; Swift `attachmentFlags(accountId:mailbox:threadIds:newestMs:)`, network) answers for a run of rows shown, apart from the list, with one more `threads.list` of the same mailbox (or search) and `has:attachment`, up to a day past the newest row, newest first, read until it passes the rows or ends (at most 2 pages of 100, 10 quota units each, through the same limiter): a thread it lists has files, one it passes does not, and when it does not get that far the rest stay not known rather than guessed. The store keeps it in a new nullable column `threads.attachments` (1, 0 or NULL), added once on opening (the schema stays 2, so the database still opens in earlier versions; nothing is listed again for it). A row listed again without knowing keeps what was known, unless its thread changed (a new message or date): then it is not known again, to be asked again.
- `mail::View::Scheduled` (number 16): the Mac app's mailbox of messages waiting to be sent later. Kept on the Mac, so no provider lists anything for it, and it has no `Mailbox` on iOS.

## [0.1.14] - 2026-11-29

### Breaking
- Swift: `saveDraft` answers a `SavedDraft` (`id`, `messageId`, `threadId`) rather than the draft's id alone, and `DraftMessage` has a new field `threadId`: code that builds it with its initializer passes it too (`""` where it is not known). In the crate, `Provider::save_draft` and `keep_as_draft` return a `mail::SavedDraft`, `mail::Draft` has a new field `thread_id`, and `Provider` a new method `draft`, which every provider implements.

### Fixed
- A draft that is not a reply opens again after it was saved: Gmail gives such a draft a new message and a new thread at every save, so asking Drafts for it by the thread it was listed under answered `DraftGone`. A save now answers where the draft is (`SavedDraft`, from Gmail's own answer to `drafts.create` and `drafts.update`; on IMAP the message's key and thread), and `Provider::draft` reads a draft by its id, which stays the same across saves (`drafts.get`; `DraftGone` when Drafts no longer has it). Swift: `draft(accountId:draftId:)`, network.
- Swift: a thread whose draft is no longer in the account's Drafts (`draftForThread`, `DraftGone` in the crate) fails with `NotFound`, as anything gone does, rather than `Failed` with its words, so the app can tell it apart without reading the message.

## [0.1.13] - 2026-11-29

### Fixed
- Edit draft finds a thread's draft past the first 100 in Drafts: `draft_for_thread` reads Drafts page by page (500 a page, at most 20 pages, each through the rate limiter) until it finds it.
- A draft moved to Trash no longer stays in the kept Drafts: like Gmail, every kept mailbox but Spam and Trash leaves out a thread that only a message in Spam or Trash would bring (`mail::View::takes`), so Sent, Starred, Important and labels too. On opening, threads the store kept in a mailbox only by such a message are taken out of it, once (their rows stay, for Trash); the schema stays 2, so the database still opens in earlier versions.
- The Drafts count leaves out drafts in Trash, as the Drafts list does: Gmail's count is now read from the Drafts list's own request (`threads.list` with `labelIds=DRAFT`, which leaves out Spam and Trash) rather than the DRAFT label's `threadsTotal`, which still counts a draft moved to Trash.
- A draft saved again (or sent) with the same message count and snippet is read again rather than opened from its kept copy: `listing::merge` no longer carries over what was read of a draft thread whose date moved, and the store drops a thread's kept messages when its date moves.
- A draft whose plain text Gmail wrapped (`On …, Ana <ana@example.com>` then `wrote:` on a line of its own) keeps that attribution with its quote when opened (`Draft::quoted`), and `composing::message_html` quotes it as one line, as it does an attribution without a date (`Ana wrote:`).

### Added
- In the crate: `mailstore::recheck` brings one thread's kept row up to date from the server now, or takes it out when the server no longer has it (network). `mail::DraftGone` is the error `Provider::draft_for_thread` fails with when the account's Drafts has no draft for the thread.
- Editing a draft again keeps its quote as it was: `composing::draft_parts` splits a saved draft's HTML into what was written (without the wrapper and line breaks `message_html` put around it, so saving again no longer nests another wrapper and adds an empty line each time) and its quote block, and `composing::message_html_quoting` saves what was written with that quote block unchanged, rather than rebuilding it from text. Swift: `draftParts(html:)` (a new `DraftQuote` record) and `messageHtmlQuoting(written:signature:quote:)`, both memory only.

## [0.1.12] - 2026-11-29

### Breaking
- Swift: `AvatarSourceId` has a new case, `apple`, so a `switch` over it in the app needs that case too. Saved settings are unaffected: a saved order of picture sources gets `apple` at the top, on, with the rest kept as it was. In the crate, `avatars::Source::Apple` (first in `Source::ALL`, so a `match` over it needs the case). Thanks, [slukedev](https://github.com/slukedev).
- Swift: `ThreadRow` and `MailMessage` have a new field `authenticity` (a new `Authenticity` enum: `pass`, `fail`, `unknown`): code that builds them with their initializer (a sample engine, tests) passes it too (`.unknown`). Thanks, [slukedev](https://github.com/slukedev).
- Swift: `MailMessage` has a new field `ownCopy`, and in the crate `mail::Message` and `listing::Header` a new field `own_copy`: code that builds them field by field or with their initializer sets it too (`false`). Thanks, [slukedev](https://github.com/slukedev).
- In the crate: `mail::Summary`, `mail::Message`, `listing::Header` and `listing::Row` have a new field `authenticity`, and `Settings` a new field `avatar_sources`: code that builds them field by field sets them too (`Default::default()`, or `..Settings::default()`). `listing::ROWS` is 5, so each mailbox is listed afresh once and its rows gain `authenticity`. Thanks, [slukedev](https://github.com/slukedev).
- In the crate: `mail::dmarc_domain` and `mime::message` take the provider that took the mail in (a new `mail::Receiver`: `Gmail`, `Imap(host)` or `Nobody`), as does the new `mail::authenticity`: only `Authentication-Results` that provider added are believed. Thanks, [slukedev](https://github.com/slukedev).

### Added
- Sender pictures from more places, in an order the user chooses. Swift: `Engine.senderPicture(address:authenticity:pixels:)` (network on a miss) gives a `SenderPicture` (`bytes`, `kind`: a new `ImageKind` enum, `source`) from the first of the user's sources that has one: `business` (the BIMI logo, for mail that passed DMARC), `gravatar` and `website` (the icon of the sender's organisation's site: its Apple touch icon, the best icon its home page links to, or its favicon; never a personal mail provider's such as gmail.com or yahoo.co.jp). Only `business` is on until the user turns the others on: Gravatar is sent a SHA-256 hash of the sender's address (easy to reverse for an address someone already knows) and the reader's IP address, and a site icon tells the sender's site the reader's IP address. These are asked only for mail that passed DMARC (`authenticity` `pass`), and nothing is asked for mail whose authentication failed, so a forged message never wears the real sender's face. SVGs are drawn into PNGs in the engine, with nothing loaded from outside them and nothing that is costly to draw (filters, masks, patterns, clip paths, markers, more than 2000 elements or 4000 once copies are made). Pictures are kept once for every account in an app-wide encrypted store, for a week, and that a source has none for a day; failures such as being offline are not kept. Thanks, [slukedev](https://github.com/slukedev).
- Swift: `Engine.cachedSenderPictures(requests:)` gives the same from what is kept alone, for a whole list at once and without the network; `Engine.avatarSources()` and `Engine.setAvatarSources(sources:)` (`AvatarSource`: an `AvatarSourceId` and `enabled`) read and set the order and switches, kept in the settings both apps share; `Engine.clearAvatarCache()` forgets every picture and brand logo kept. Thanks, [slukedev](https://github.com/slukedev).
- In the crate: `avatars` (`picture`, `cached`, `clear`, `Source`, `normalize`, `enabled`, `is_personal`), `Settings::avatar_sources` with `set_avatar_sources` and `avatar_order` (a source a later version adds appears at its default place and switch, the user's order kept), `mail::Authenticity` with `mail::authenticity`, `mail::organisation` (a domain's organisational domain under the Public Suffix List) and `mail::ascii_domain`, `svg` (`is_plain`, `to_png`) and `fetching::get`, the hardened download every picture goes through (https on public hosts only, at every redirect, with timeouts and size caps), telling a missing picture from a failure worth trying again. Thanks, [slukedev](https://github.com/slukedev).
- Searching for mail exchanged with someone: a new search word, `with:` and an address (`with:ana@example.com`), finds mail from them, to them or copied to them, on every kind of account. Gmail runs it as `{from:a to:a cc:a}` (its API, its search counts and over IMAP), other IMAP servers, Microsoft's included, as `OR OR FROM a TO a CC a`, with the other words typed. Only one plain address is taken, so no other search word or IMAP criterion can ride in on it. Swift: `peopleSearchQuery(address:)` (memory only) gives the search for an address. In the crate, `mail::people_search_query`. Thanks, [slukedev](https://github.com/slukedev).
- Outlook and Microsoft 365 accounts have a profile photo, from Microsoft Graph's `/me/photo` with a token for `User.Read` alone, asked for with the account's own sign-in (`Engine.accountPhoto`, network). The sign-in page now also asks for `User.Read`; a sign-in made before answers `notAllowed` until the user signs in again, and its mail is unaffected: a refused Graph token never signs the account out. In the crate, `graph::my_photo`, `microsoft::Tokens::graph_token` with `microsoft::NeedsConsent`, and `fetching::get_signed_in` (the hardened download with a bearer token, sent to the origin asked only). Thanks, [slukedev](https://github.com/slukedev).
- Account pictures the user chooses, and Gravatar for the user's own address. Swift: `Engine.setAccountPicture(accountId:bytes:)` keeps a picture for any account in its encrypted store, never sent anywhere (a PNG, JPEG, GIF or WebP of 32 to 2048 pixels a side, at most 1 MB; anything else is `invalid`), `clearAccountPicture` forgets it and `chosenAccountPicture` reads it (disk). `keptAccountPhoto` now gives the picture shown: the chosen one, else the provider's, else the Gravatar of the account's address while the `gravatar` source is on, which `accountPhoto` asks for when the provider has none. Clearing kept mail keeps the chosen picture. In the crate, `accounts::choose_photo`, `clear_chosen_photo`, `chosen_photo`, `shown_photo`, `refresh_photo` and `avatars::own_gravatar`; `avatars::showable` is public. Thanks, [slukedev](https://github.com/slukedev).
- The user's own mail shows their account's picture: Swift `Engine.ownPicture(address:held:)` (disk, no network) gives an `OwnPicture` (`accountId`, `bytes`, `kind`) for an address that is one of the accounts'. `held` (a new `MailHeld` enum) says how the mail is held: `ownCopy` (Sent, Drafts, the outbox or send later) shows it with no check; `received(authenticity:)` (the Inbox and every other mailbox, mail to self that is not the sent copy) only on `pass`, so a forged "From: me" never wears the user's picture. In the crate, `accounts::own_account` with `accounts::Held`. Thanks, [slukedev](https://github.com/slukedev).
- Swift: `MailMessage.ownCopy` says a message is the account's own copy of what the user wrote: Gmail's `SENT` or `DRAFT` label (already in the thread's answer), or over IMAP a copy in the Sent or Drafts mailbox (Gmail's `[Gmail]/Sent Mail` included). Pass `MailHeld.ownCopy` to `ownPicture` for it, so the user's replies inside a conversation show their picture. Messages kept before are `false` (the safe side) until their thread is read again; no new request is made. In the crate, `mail::Message::own_copy` and `listing::Header::own_copy`. Thanks, [slukedev](https://github.com/slukedev).
- The mail store keeps each thread's `authenticity` (schema 2), so rows read back from it, its search included, keep their say rather than coming back `unknown`. A store from 0.1.10 or 0.1.11 gains the column without losing kept mail; its rows are `unknown` and without a brand domain until listed again, and the next sync lists every kept mailbox's first page afresh (as when the change feed expires). Gmail's batched rows (`summaries`) read it too. Thanks, [slukedev](https://github.com/slukedev).
- Apple Contacts, read on the device only and opt-in: the app reads Contacts while the user has it on and hands every card over at once with `Engine.setSystemContacts(contacts:)` (`SystemContact`: `identifier`, `name`, `given`, `family`, `nickname`, `organization`, `emails` as `ContactEmail` with a label, `thumbnail`, `isMe` for the user's own card), which takes the place of the last set and says how many it kept; `clearSystemContacts()` forgets them (call it when the user turns Apple Contacts off or access is denied) and `systemContactsCount()` counts them. They feed `suggestContacts` (counting for more, with the name saved in Contacts), the new `Engine.searchPeople(query:limit:)` (`FoundPerson`, Apple Contacts first, then the people the accounts write with) and a new sender picture source, `apple` (`AvatarSourceId.apple`): a card's thumbnail, first in the default order and on, asked only for mail that passed DMARC like every other source, and read from the device each time rather than kept with the other pictures. Kept in an app-wide encrypted store; at most 50,000 contacts with an address, 10 addresses each, names on one line and cut, thumbnails only as PNG or JPEG of a size that can be read, at most 128 KB each and 64 MB together; an unchanged set is not written again. The photo on the user's own card is an account's picture when the card lists the account's address: after the chosen picture and the provider's photo, before Gravatar, which is then not asked (`keptAccountPhoto`, `accountPhoto`, `ownPicture`). `clearKeptMail` and removing the last account forget them too. None of it uses the network. In the crate, `system_contacts` (`SystemBook` with `my_photo`, `SystemContact`, `Email`, `Match`, `Taken`), `contacts::rank_with` and `contacts::people`, `avatars::ContactPhotos` with `picture_with` and `cached_with`, and a `card` argument on `accounts::shown_photo` and `refresh_photo` (new in this release, so nothing released changes): the photo on the user's own card, or `None`. Thanks, [slukedev](https://github.com/slukedev).

### Changed
- `Engine.brandLogo(domain:)` is deprecated: `senderPicture` gives the same logo as a bitmap, with the user's other sources. Thanks, [slukedev](https://github.com/slukedev).
- Brand logos are looked up at the sender's organisational domain under the Public Suffix List alone (its `sp=` policy for mail from a subdomain), never at the subdomain itself nor under a suffix that is not ICANN's such as `github.io`, so a sender cannot learn who read their mail by writing from a subdomain made for each recipient. Thanks, [slukedev](https://github.com/slukedev).
- The IMAP index is kept in a new format (1): an index kept before is not taken up, so every folder is indexed afresh once and its feed expires (each mailbox is listed afresh, with nothing counted as new mail). Where trashed threads came from is kept. Thanks, [slukedev](https://github.com/slukedev).

### Fixed
- Brand logos and sender pictures believe only the `Authentication-Results` the user's own provider added: Google's (`mx.google.com`) on Gmail, and on IMAP one under the IMAP host's organisational domain or its provider's (iCloud, Fastmail, and others). One the sender wrote to look like a provider's, on mail the provider added none to, no longer passes, and the From domain is compared in its ASCII form. A message opened from a file (`parse_message`) is `unknown`. Brand domains and passes read by the older code (the IMAP index, the mail store) are not believed: they are read again. Microsoft writes its results with no authserv-id, so on Outlook and Microsoft 365 accounts the topmost results with none are believed: a message Microsoft added no results to would be judged by the sender's own. Thanks, [slukedev](https://github.com/slukedev).
- Brand logos: a server error, rate limit or timeout fetching a logo no longer counts as no logo for a day, and a logo is fetched only from public addresses, at every redirect. A logo that starts with a comment or a `<!DOCTYPE svg ...>` (as drawing apps save them) is shown; one with entities, scripts, embedded HTML, event handlers or links outside itself still is not. Thanks, [slukedev](https://github.com/slukedev).
- The mail store waits for its writer when it is closed or let go: `MailStore::close` (signing out) and dropping the last handle return once the writes handed over are done and the database is closed. Before, the writer finished on its own, so signing out could remove the files under a write still under way, and quitting just after could crash while SQLCipher was cleaning up.

## [0.1.11] - 2026-11-29

### Added
- In the crate: `Provider::search_count(query)`, how many results a search has, for a "See all N results" row, as `SearchCount { results, exact }` (`None` where the provider cannot say). `results` is conversations on Gmail and messages on IMAP. An empty or blank query is exactly 0 on both, with no request. Gmail's is the `resultSizeEstimate` of a `threads.list` with the search's own `q` and one result: one request, 10 quota units, at foreground priority, and never exact. IMAP's is the number of matching messages: right after the same search (one of the last 4, within 2 minutes) it is what that search found in every folder, before taking each folder's newest 200, with no command sent; otherwise a SELECT and a UID SEARCH in each folder the search looks in, on the connections the search uses, with nothing fetched or indexed. The Swift API is unchanged.

### Fixed
- IMAP search is faster. Each folder searched costs a SELECT and a SEARCH, and a FETCH only for matches not yet indexed: it used to select every folder again and look up its UIDVALIDITY (EXAMINE, then SELECT) before fetching, even with nothing to fetch. An empty folder is not searched, and a server that refuses `CHARSET UTF-8` is asked without it from then on instead of twice for every folder. Folders are searched side by side on up to three connections (the account's own and two spare ones kept for searches, opened again after 10 minutes unused); a folder a spare connection could not search is searched on the account's own, so the results are the same. A search of five folders goes from 20 IMAP commands, one after another, to 9 spread over three connections: 1.1 s to 0.4 s with 50 ms to the server. Indexing a folder for the first time also skips the EXAMINE and second SELECT.

## [0.1.10] - 2026-11-29

### Added
- In the crate: `Provider::summaries(ids, recipient)`, several threads' rows in one call (each its row, or `None` when the thread is gone). Gmail's (`gmail::Client::summaries`) asks for up to 20 threads in one batch request (10 for background work), within the account's quota, asks again for just the threads Gmail was too busy for, and falls back to one request per thread when a batch cannot be read; other providers fetch them one by one.
- In the crate: `mailstore`, the local mail store ([docs/local-store.md](docs/local-store.md)). Every thread listed or opened is kept in one encrypted SQLite database per account (SQLCipher with Apple's CommonCrypto, keyed from the account's existing store key, so no new Keychain entry), with no cap of 300 rows a mailbox. `mailstore::page` lists a mailbox from the store first and asks the server only past what is kept, keeping its page token so paging goes on after a relaunch; `mailstore::sync` applies the change feed to every kept mailbox at once (moves, labels, read and starred, deletes), however many threads changed, and an expired feed lists each mailbox's first page again without dropping what is kept; `MailStore::search` searches what is kept, offline (full-text, inside the encrypted file); `Backfill` and `backfill_step` fill older mail in the background through All Mail, resumable and paced. `Window` is the setting "Keep mail on this Mac for" (3 months, 6 months, 1 year by default, 2 years, 5 years, everything; `MailStore::window` and `set_window`, and `Settings::keep_mail` for the app to keep the choice). Nothing older than it is kept: past it, pages come from the server and are not stored, and `prune` (run after each sync and when the window changes) drops older threads, drafts aside. Messages have a cap of 1 GB per account (`CONTENT_BUDGET`), least recently opened first; their rows stay. Drafts are never pruned. `relabel_soon` and `keep_content_soon` write without waiting, in order, for the main thread. Changed threads come through `Provider::summaries` (Gmail's batch requests). `MailStore::for_store` brings in the mailboxes the record store kept (`view-*`, `label-*`) once; the outbox, snoozes, messages being sent and the rest stay where they are. The Swift API is unchanged.
- New dependency: `rusqlite` with `bundled-sqlcipher`. On Apple targets it builds SQLCipher on CommonCrypto (`Security.framework`), so nothing else ships; never build a release with `OPENSSL_DIR` set, which would link OpenSSL instead.

### Fixed
- Gmail no longer answers "too many requests" while the background fill runs beside scrolling. In the crate: `quota`, the account's share of Gmail's rate limit, kept on this side. Every Gmail request takes its cost in quota units (a thread's row 10, a list page 10, the change feed 2) from a bucket of 200 a second, and waits when it is short. Requests someone waits for go first; background ones (`quota::background`, which the fill uses) only take what is left and never the last 100 units, and stay out for 10 s after Gmail says to slow down. Batches of rows are split to fit the bucket (20 threads, 10 in the background). The fill shows no error for a rate limit: it waits and goes on. Pausing or stopping it gives up its place in the queue at once. When Gmail stays busy after the retries, the error is `mail::RateLimited` (its message is the same as before). `Pace::pause` is 1 s, for servers without the limiter.

### Changed
- Gmail lists faster: a page of the list fetches its changed threads' rows in one batch request rather than one request each, the change feed's sync does the same, every Gmail request reuses kept-alive connections instead of making a new TLS connection, and list and row requests ask Gmail only for the fields they read. A 30-thread page with no rows kept goes from 31 requests to 3: measured on a real Gmail account, from 2.7 to 3.0 seconds a page to 0.24 to 1.3. A thread deleted between listing a page and fetching its row is left out of the page rather than failing it.
- IMAP: on a server with QRESYNC (RFC 7162), it is turned on, and a look at a folder learns what was deleted (`VANISHED`) in the same request as the flags that changed, instead of listing every UID to compare.
- `accounts::clear_kept_mail` also clears the account's mail database, and `store::wipe` (signing out) closes it before removing its folder.
- The Swift API reference (setting up `Engine` and every call by area) moved from the README to [docs/swift.md](docs/swift.md).

## [0.1.9] - 2026-11-28

### Breaking
- `Discovery` has a new case, `google(servers:)`, for gmail.com, googlemail.com and any domain whose mail Google runs (they were `needsOAuth(provider: "Google")`). Continue with Google stays the way in; `servers` are Gmail's (`imap.gmail.com` 993 and `smtp.gmail.com` 465, TLS, the full address as the user name) for adding the account with `addImapAccount` and an app password. `needsOAuth` is now Microsoft's or another provider's only. In the crate, `discover::Found::Google(Servers)`. Thanks, [slukedev](https://github.com/slukedev).
- `NimbraError` has a new case, `NeedsAppPassword(accountId:)`: as `SignedOut`, when Gmail refused the Google account's own password because, with 2-Step Verification on, it takes only an app password. A `switch` on `NimbraError` covers it. Thanks, [slukedev](https://github.com/slukedev).

### Added
- In the crate: `servers::gmail(email)`, `Servers::is_gmail()`, `Servers::normalize_password(typed)` (control characters around a password, such as a line break or tab, go; a Google app password loses the spaces Google shows it with, and no other provider's password loses any) and `mail::NeedsAppPassword`, next to `mail::SignedOut` from IMAP and `smtp::AuthFailed` from SMTP. `addImapAccount` and `updateImapPassword` normalize the password before checking and keeping it. Thanks, [slukedev](https://github.com/slukedev).

### Changed
- IMAP search leaves out the words only Gmail has (`label:`, `in:`, `category:`, `filename:`, `larger:`, `is:important`, `has:userlabels` and the like) rather than searching for them as text, which found nothing. A search of nothing else finds nothing on IMAP, rather than every message, so the same query can be run on every account.
- Gmail over IMAP (an app password) is searched with Gmail's own search words as typed (X-GM-RAW), so `label:`, `category:` and the rest keep working there; other IMAP servers leave them out as above.

### Fixed
- Two `addImapAccount` (or sign-in) calls for the same address at once no longer both keep it: the second is refused as already here and its saved sign-in forgotten. Thanks, [slukedev](https://github.com/slukedev).
- Gmail over IMAP: Important (`\Important`) is no longer listed as a label, as All Mail and Starred are not, and a message sent through Gmail is not filed in Sent again (Gmail files it itself). Thanks, [slukedev](https://github.com/slukedev).

## [0.1.8] - 2026-11-28

### Breaking
- Swift: `DraftStart` has new fields `cc` and `bcc`, `MailMessage` a new field `bcc`, `ThreadRow` a new field `brandDomain`, and `Preferences` new fields `newestFirst`, `subjectOwnLine` and `textSize`: code that builds them with their initializer (a sample engine, tests) passes them too (`[]`, `nil`, or `false`, `true` and `.default` for the preferences' defaults).
- Swift: `DnsResolver` has a new requirement, `txt(name:)`: an app's resolver answers TXT records too (with `kDNSServiceType_TXT`, each record's character strings joined), or throws `DnsError.failed`, and then no brand logo is shown.

### Added
- Swift: `Engine.moveAccount(accountId:to:)` moves an account to another place in the list of accounts, as the Mac's Settings › Accounts does (`Settings::move_account`); the default account stays the default.
- Swift: `Engine.accountPhoto(accountId:)` (network) asks for the account's profile photo, an `AccountPhoto` (`.image(bytes:)`, `.unchecked(bytes:)`, `.noPhoto`, `.notAllowed`), and keeps it; `Engine.keptAccountPhoto(accountId:)` gives the one kept, to show at once. In the crate, `accounts::keep_photo`, `accounts::kept_photo` and `accounts::PHOTO` keep it as the Mac does.
- Swift: brand logos. `ThreadRow.brandDomain` says whose logo may stand for the sender, and `Engine.brandLogo(domain:)` (DNS and network on a miss) gives that domain's logo as SVG bytes (`bimi::logo`), kept once for every account in an app-wide store.
- Swift: `Engine.clearKeptMail()` clears the mail kept on the device for every account, as the Mac's Settings › Privacy does; the mail on the server, the sign-ins and the settings stay. In the crate, `accounts::clear_kept_mail(store, client)`.
- Swift: `Preferences.newestFirst`, `Preferences.subjectOwnLine` and `Preferences.textSize` (a new `TextSize` enum: `small`, `default`, `large`, `extraLarge`), read from and saved to the same settings as the Mac's, with their defaults for settings kept before them.
- Swift: `MailMessage.bcc`: who the account's own message went to unseen.

### Fixed
- Swift: reply-all keeps Cc and Bcc. `Engine.startAnswer` dropped them, so a reply-all on iOS went to the sender and their To only: `DraftStart.cc` and `DraftStart.bcc` now carry who `composing::answer` keeps there.

## [0.1.7] - 2026-11-28

### Breaking
- `Settings` has two new fields, `newest_first` and `subject_own_line`: code that builds a `Settings` field by field sets them too (or uses `..Settings::default()`).

### Added
- `Settings::newest_first`: a conversation shows its latest message first and the older ones under it. `Settings::subject_own_line`: a list row shows the subject and the start of the email on lines of their own. `newest_first` is off by default and `subject_own_line` on, also for settings kept before them.

### Fixed
- Gmail messages are dated as Gmail shows them: by the time their sender wrote on them (the Date header, now asked for with each thread's and message's metadata), rather than when Gmail took them in, which for bulk mail can be most of an hour apart. When that header is missing, not a date, or over a day after the message came in, the time it came in counts, on IMAP as on Gmail (`mail::shown_time`). Rows kept before are listed again once with these times (`listing::ROWS`).
- Previews (Gmail's snippets and the ones read from IMAP) drop the characters that take no room, such as the zero-width and filler characters newsletters pad their preview with, and keep each run of spaces as one space, so a row no longer ends in a long blank run cut off with "…". Line breaks and tabs count as spaces, a word of nothing but joiners or combining marks (padding of joiners with spaces between) goes too, and emoji keep their joiners. `listing::ROWS` is 4, so each mailbox is listed afresh once and rows kept before get their cleaned previews.

## [0.1.6] - 2026-11-27

### Breaking
- `Settings` has a new field, `list_width`: code that builds a `Settings` field by field sets it too (or uses `..Settings::default()`).

### Added
- `Settings::list_width`: the mail list's width, as dragged (452 by default, and for settings kept before it).

## [0.1.5] - 2026-11-27

### Breaking
- `Message` and `listing::Header` have a new field, `bcc` (who a sender's own copy went to unseen; `Header`'s reads as empty from data kept before it), and `composing::Answered` has new fields `cc` and `bcc`: code that builds them field by field sets them too.

### Changed
- IMAP search understands more of Gmail's search words: `bcc:`, `has:attachment` (a multipart/mixed message), and `newer_than:` and `older_than:` with days, weeks, months or years (`7d`, `2w`, `3m`, `1y`). They used to be searched for as text.
- `composing::answer`: reply-all keeps everyone in the field they were in. On someone else's message, the sender and their To go on To and their Cc on Cc (they all went on To before). On my own message, its To on To and, for reply-all, its Cc on Cc and its Bcc on Bcc.

## [0.1.4] - 2026-11-27

### Breaking
- `Earlier` has a new field, `html`: code that builds an `Earlier` field by field sets it too (`None` when the message has no HTML).

### Added
- Every message of a thread keeps its original HTML: `Earlier::html` (from `Row::fill`), and kept threads (`MailThread`) carry it for each message, not only the latest.

### Changed
- `composing::answer`: a reply to my own message (From is `me`) goes to its To (and Cc for reply-all) without me, not back to me; a note only to myself still comes back to me.
- A reply whose `ReplyTo::thread_id` is empty (written from another account than its thread's) is sent and saved to Gmail without a thread, with its In-Reply-To and References as before; it used to be refused.
- `Row::loaded` is kept as `fetched`. Rows kept before earlier messages had their HTML read as not fetched, so their messages are downloaded again when opened.

## [0.1.3] - 2026-11-27

### Breaking
- `TextSize` has a new variant, `ExtraLarge`: a `match` on it covers that too.
- `Summary` has a new field, `brand_domain`: code that builds a `Summary` sets it too (`None` when unknown).
- `Meta` has a new field, `rows` (the rows' format, `listing::ROWS`): code that builds a `Meta` field by field sets it too.
- `Settings` has a new field, `interface_zoom`: code that builds a `Settings` field by field sets it too (or uses `..Settings::default()`).

### Added
- Brand logos (BIMI): `bimi::logo(store, domain)` gives a domain's logo (an SVG, at most 32 KB, kept in the store for a week) when its DMARC policy is enforced and its BIMI record names one; `Summary::brand_domain` and `Row::brand_domain` say whose logo may stand for the sender (the latest message passed DMARC for that domain, by the receiving server's own Authentication-Results); `mail::dmarc_domain`; `dns::txt`, and `Resolver::txt` (an app's resolver may answer TXT; by default it doesn't).
- `Store::open_shared(name)`: an app-wide store, no account's, encrypted with its own key; the Mac app keeps brand logos there, once for every account.
- `TextSize::ExtraLarge` (saved as `"extralarge"`): 19pt text on 32pt lines in the reader.
- `Settings::interface_zoom` (percent, saved as `interface_zoom`, 100 when missing) and `Settings::zoom()`, which keeps it to one of `ZOOM_STEPS` (90, 100, 110, 125): how large the whole interface is drawn.

## [0.1.2] - 2026-11-27

### Breaking
- In the crate, `View::AllInboxes` is now `View::ALL_INBOXES`, one of the new `View::Every` mailboxes (see Added). A `match` on `View` covers `View::Every(_)`.

### Added
- Every account's mailbox, not just the inbox: `Engine.everyMailbox(mailbox:perAccount:)` and `cachedEveryMailbox(mailbox:)` list one mailbox (Trash, Sent, Drafts, Primary…) of every account together, newest first, as `allInboxes` lists the inbox (which now calls them). Gmail's own mailboxes (the Split Inbox categories and Important) leave out the accounts with their own servers; a label is refused (labels are each account's own). `AllInboxesPage.unread` is each account's count of that mailbox: unread threads, or every draft for Drafts. Network / disk.
- In the crate: `View::Every`, `View::every`, `View::base`, `View::gmail_only`, `View::number`; `listing::account_view`, `takes_part`, `count_of`, `mailbox_count`, and `labels_by_name` (every account's labels, one per name).

## [0.1.1] - 2026-11-27

### Breaking
- `NimbraError.SignedOut(account:)` is now `SignedOut(accountId: String?)`: always an account id on this device, or `nil` when the address being added (`addImapAccount`, a new account's `finish…SignIn`) did not take the password or sign-in. It was an empty string there before. A refused SMTP password while adding is now `SignedOut` too, not `Failed`. Match on `accountId` instead of `account`.
- `ThreadRow` has a new field, `senderAddress` (see Added): code that builds a `ThreadRow` itself (previews, tests) passes it. In the crate, so does code that builds a `mail::Summary` (`sender_address`).

### Added
- `Engine.updateImapPassword(accountId:password:)`: signs in to an account with its own servers again with a new password, checked with its IMAP and SMTP servers as adding one is. The account keeps its id, its stored mail and its signatures; a refused password is `SignedOut` for that account and leaves the old one. Network.
- `ThreadRow.senderAddress`: the address of whoever `sender` names (the latest message's sender, or in Sent and Drafts its first recipient), so an avatar's tone and a quick reply are right before the thread is read. `nil` when there is none, and for rows kept by 0.1.0 until their thread changes. In the crate: `Summary::sender_address` and `Row::sender_address`.
- `accounts::check_password` in the crate: both servers' check that adding an account and a new password share.

### Fixed
- After a change-feed sync, `refreshMailbox`'s `nextPage` started after as many threads as were listed before the changes, so `loadMore` skipped a thread for each one that left the list. It now starts right after the threads returned, and nothing is kept if finding it fails.

## [0.1.0] - 2026-11-26

The first release: the engine the macOS app ran, split out of it so the iOS app can run it too.

### Added
- **The engine as its own crate,** moved out of the desktop app with its history and its tests, and no UI:
  - Providers: Gmail (with incremental sync from its change feed), Microsoft, and any IMAP and SMTP server (IDLE for live updates), behind one `Provider` interface, with TLS through rustls and certificates always checked.
  - MIME parsing of untrusted mail with limits, and HTML or text as styled blocks.
  - Server discovery: well-known providers, MX records (custom domains at Google, Microsoft or Zoho), and the usual host names when a domain publishes nothing.
  - The encrypted on-disk store, with its key in the Keychain.
  - Sending with undo send and send later, snooze and reminders ("only if nobody replies"), signatures per account, address suggestions, labels, blocked senders, email links and preferences.
- **The logic both apps share,** moved from the Mac app into the engine: the listing cache and offline mailboxes, All inboxes, the Split Inbox lists, the outbox (the offline queue and what quitting has to finish), the HTML sent and what a reply or forward starts with, accounts, live updates, the rules for notifications, the badge and mark-read timing, and contact ranking.
- **The `NimbraCore` Swift package** (`crates/nimbra-ffi`, through UniFFI):
  - One `Engine` for accounts and sign-in, mailboxes, reading, actions, snooze, drafts, sending, contacts, signatures and preferences. Every method blocks, and its doc says whether it goes to the network.
  - `SecretStore`, which the app implements: every secret (refresh tokens, passwords, the store's key) goes to the app's Keychain with the accessibility it chooses.
  - `DnsResolver`, which the app implements (`useDnsResolver`): discovery's MX lookups go through the system's resolver, since the iOS sandbox has none of its own.
  - The app's own data and cache folders, passed to `Engine`, with no default.
  - Sign-in through the app's own redirect (`begin`/`finishGoogleSignIn`, `begin`/`finishMicrosoftSignIn`, with PKCE): the app runs `ASWebAuthenticationSession` and passes in its client ids, as nothing is built in for iOS.
  - `NimbraFFI.xcframework` for iPhone and the Apple silicon simulator, attached to the release, so the package resolves by URL and checksum without building Rust.
