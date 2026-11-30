//! Live e2e for mail from outside (docs/plans/mail.md, C1): SMTP into
//! Stalwart, the RCPT hook, LMTP into the backend, encryption on arrival,
//! storage and the pool. Driven by `scripts/test-mail-inbound.sh`; gated on
//! `KUTUP_LIVE_SERVER` and `KUTUP_LIVE_SMTP` so a normal `cargo test` skips it:
//!   KUTUP_LIVE_SERVER=https://localhost:38443 KUTUP_LIVE_SMTP=127.0.0.1:2525 \
//!     cargo test -p kutup-server --test mail_inbound_live -- --nocapture

mod common;

use std::io::{BufRead as _, BufReader, Write as _};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use common::{b64, bearer, register, User};
use kutup_crypto::mail_forwarding;
use kutup_crypto::mail_key::{self, MailKeyEntryV1, MailKeyListV1, DEFAULT_FLAGS};
use reqwest::blocking::Client;
use serde_json::{json, Value};

fn client() -> Client {
    crate::common::client_builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap()
}

/// An address with its key, as the browser holds it.
struct Address {
    address: String,
    secret_key: Vec<u8>,
    public_key: Vec<u8>,
}

/// Gives `user` an address key the way the Account app does at sign-in.
fn set_up_address(c: &Client, base: &str, user: &User) -> Address {
    let addresses: Value = bearer(c.get(format!("{base}/api/v1/mail/addresses")), &user.token)
        .send()
        .unwrap()
        .json()
        .unwrap();
    let id = addresses[0]["id"].as_str().unwrap().to_string();
    let address = addresses[0]["address"].as_str().unwrap().to_string();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    let key = mail_key::generate_address_key(&address, now).unwrap();
    let envelope = mail_key::seal_address_key(
        &user.master_key,
        kutup_crypto::account_record::MasterKeyGeneration::FIRST,
        &user.binding,
        &address,
        &key.secret_key,
    )
    .unwrap();
    let hex32 = |value: String| -> [u8; 32] { hex::decode(value).unwrap().try_into().unwrap() };
    let list = MailKeyListV1 {
        incarnation_id: hex32(user.identity.incarnation_id()),
        authority_key_id: hex32(user.identity.authority_key_id()),
        address: address.clone(),
        sequence: 1,
        previous_hash: None,
        issued_at: "2026-10-10T12:00:00Z".into(),
        keys: vec![MailKeyEntryV1::v4(
            key.fingerprint,
            key.sha256_fingerprint,
            true,
            DEFAULT_FLAGS,
        )],
    }
    .sign(user.identity.authority_signing_key())
    .unwrap();
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/addresses/{id}/keys")),
        &user.token,
    )
    .json(&json!({
        "publicKey": b64(&key.public_key),
        "privateKeyEnvelope": b64(&envelope),
        "keyList": { "data": b64(&list.data), "signature": b64(&list.signature) },
    }))
    .send()
    .unwrap();
    assert!(r.status().is_success(), "add key: {}", r.status());
    Address {
        address,
        secret_key: key.secret_key.to_vec(),
        public_key: key.public_key,
    }
}

/// A minimal SMTP client: each command's final reply code.
struct Smtp {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
}

impl Smtp {
    fn connect(address: &str) -> Self {
        let stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        let mut smtp = Smtp {
            reader: BufReader::new(stream.try_clone().unwrap()),
            writer: stream,
        };
        assert_eq!(smtp.reply(), 220);
        smtp
    }

    fn reply(&mut self) -> u16 {
        loop {
            let mut line = String::new();
            self.reader.read_line(&mut line).unwrap();
            assert!(line.len() >= 4, "short reply: {line:?}");
            if line.as_bytes()[3] == b' ' {
                return line[..3].parse().unwrap();
            }
        }
    }

    fn command(&mut self, line: &str) -> u16 {
        self.writer
            .write_all(format!("{line}\r\n").as_bytes())
            .unwrap();
        self.reply()
    }

    fn data(&mut self, message: &[u8]) -> u16 {
        assert_eq!(self.command("DATA"), 354);
        for line in message.split_inclusive(|b| *b == b'\n') {
            if line.starts_with(b".") {
                self.writer.write_all(b".").unwrap();
            }
            self.writer.write_all(line).unwrap();
        }
        self.writer.write_all(b".\r\n").unwrap();
        self.reply()
    }
}

fn messages(c: &Client, base: &str, token: &str) -> Vec<Value> {
    // Stalwart's spam filter may file a test sender under Spam (no SPF or
    // DKIM); both folders are the account's mail.
    ["inbox", "spam"]
        .iter()
        .flat_map(|folder| {
            let page: Value = bearer(
                c.get(format!("{base}/api/v1/mail/messages?folder={folder}")),
                token,
            )
            .send()
            .unwrap()
            .json()
            .unwrap();
            page["messages"].as_array().unwrap().clone()
        })
        .collect()
}

#[test]
fn mail_from_outside_arrives_encrypted() {
    let (Ok(base), Ok(smtp_address)) = (
        std::env::var("KUTUP_LIVE_SERVER"),
        std::env::var("KUTUP_LIVE_SMTP"),
    ) else {
        eprintln!("KUTUP_LIVE_SERVER / KUTUP_LIVE_SMTP not set; skipping");
        return;
    };
    let c = client();
    let user = register(&c, &base);
    let used_before = common::used(&c, &base, &user.token);
    let Address {
        address,
        secret_key,
        ..
    } = set_up_address(&c, &base, &user);
    let (local, domain) = address.split_once('@').unwrap();
    let tag = uuid::Uuid::new_v4().simple().to_string();

    let first = format!(
        "From: =?UTF-8?Q?=C3=87a=C4=9Flar?= <caglar@sender.test>\r\n\
To: {address}\r\n\
Subject: =?UTF-8?B?w4dhcsWfYW1iYSB0b3BsYW50xLFzxLE=?=\r\n\
Date: Fri, 09 Oct 2026 10:00:00 +0000\r\n\
Message-ID: <first-{tag}@sender.test>\r\n\
MIME-Version: 1.0\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
G\u{fc}nayd\u{131}n,\r\n\
.a line that starts with a dot\r\n"
    );
    let reply = format!(
        "From: caglar@sender.test\r\nTo: {address}\r\nSubject: Re: hi\r\n\
Message-ID: <reply-{tag}@sender.test>\r\nIn-Reply-To: <first-{tag}@sender.test>\r\n\r\nok\r\n"
    );

    let mut smtp = Smtp::connect(&smtp_address);
    assert_eq!(smtp.command("EHLO sender.sender.test"), 250);
    assert_eq!(smtp.command("MAIL FROM:<caglar@sender.test>"), 250);
    // Case and a +tag do not matter; an unknown address is refused at RCPT
    // by the hook, before any data is sent.
    assert_eq!(
        smtp.command(&format!(
            "RCPT TO:<{}+news@{}>",
            local.to_uppercase(),
            domain
        )),
        250
    );
    assert_eq!(
        smtp.command(&format!("RCPT TO:<nobody-{tag}@{domain}>")),
        550
    );
    assert_eq!(smtp.data(first.as_bytes()), 250);
    // The same message again (a mailing-list copy) is accepted, not stored.
    assert_eq!(smtp.command("MAIL FROM:<caglar@sender.test>"), 250);
    assert_eq!(smtp.command(&format!("RCPT TO:<{address}>")), 250);
    assert_eq!(smtp.data(first.as_bytes()), 250);
    assert_eq!(smtp.command("MAIL FROM:<caglar@sender.test>"), 250);
    assert_eq!(smtp.command(&format!("RCPT TO:<{address}>")), 250);
    assert_eq!(smtp.data(reply.as_bytes()), 250);
    assert_eq!(smtp.command("QUIT"), 221);

    // Stalwart queues, then delivers over LMTP.
    let deadline = Instant::now() + Duration::from_secs(90);
    while messages(&c, &base, &user.token).len() < 2 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_secs(1));
    }
    // A moment more, so a wrongly stored duplicate would show.
    std::thread::sleep(Duration::from_secs(3));
    let got = messages(&c, &base, &user.token);
    assert_eq!(
        got.len(),
        2,
        "two messages, the duplicate not stored: {got:?}"
    );
    let first_row = got
        .iter()
        .find(|m| m["messageId"] == format!("first-{tag}@sender.test"))
        .expect("first message");
    let reply_row = got
        .iter()
        .find(|m| m["messageId"] == format!("reply-{tag}@sender.test"))
        .expect("reply");
    assert_eq!(first_row["subject"], "Çarşamba toplantısı");
    assert_eq!(first_row["from"]["address"], "caglar@sender.test");
    assert_eq!(first_row["from"]["name"], "Çağlar");
    assert_eq!(first_row["to"][0]["address"], address.as_str());
    assert_eq!(first_row["protection"], "zeroAccess");
    assert_eq!(first_row["seen"], false);
    assert_eq!(
        reply_row["threadId"], first_row["threadId"],
        "a reply joins its parent's thread"
    );

    // What is stored opens with the address key and holds the message as
    // sent, byte for byte, below the headers Stalwart prepended.
    let id = first_row["id"].as_str().unwrap();
    let stored = bearer(
        c.get(format!("{base}/api/v1/mail/messages/{id}/content")),
        &user.token,
    )
    .send()
    .unwrap()
    .bytes()
    .unwrap();
    assert_eq!(stored.len() as i64, first_row["size"].as_i64().unwrap());
    for plain in [
        &b"a line that starts with a dot"[..],
        format!("first-{tag}").as_bytes(),
    ] {
        assert!(
            !stored.windows(plain.len()).any(|w| w == plain),
            "stored bytes hold no plaintext"
        );
    }
    let opened = mail_key::decrypt(&secret_key, &stored, None).unwrap();
    let tail = &opened.data[opened.data.len().saturating_sub(first.len())..];
    assert!(
        tail == first.as_bytes(),
        "decrypted message ends with what was sent:\n--- sent\n{first}\n--- stored\n{}",
        String::from_utf8_lossy(&opened.data)
    );

    // Another account cannot read it.
    let other = register(&c, &base);
    let r = bearer(
        c.get(format!("{base}/api/v1/mail/messages/{id}/content")),
        &other.token,
    )
    .send()
    .unwrap();
    assert_eq!(r.status(), 404);

    // Mail is charged to the account's one pool and shown as Mail.
    let storage: Value = bearer(c.get(format!("{base}/api/v1/account/storage")), &user.token)
        .send()
        .unwrap()
        .json()
        .unwrap();
    let sizes: i64 = got.iter().map(|m| m["size"].as_i64().unwrap()).sum();
    assert_eq!(storage["mail"]["count"], 2);
    assert_eq!(storage["mail"]["bytes"].as_i64().unwrap(), sizes);
    assert!(common::used(&c, &base, &user.token) >= used_before + sizes);

    // With an administrator: a full pool defers mail (452, the sender keeps
    // trying), a disabled account refuses it, and deleting the account
    // deletes its mail (the gate script then checks rows and objects).
    let Ok(admin) = std::env::var("KUTUP_LIVE_ADMIN") else {
        eprintln!("KUTUP_LIVE_ADMIN not set; skipping the administrator checks");
        return;
    };
    let (username, password) = admin
        .split_once(':')
        .expect("KUTUP_LIVE_ADMIN is username:password");
    let admin = common::admin_token(&c, &base, password, username);
    let update = |body: Value| {
        let r = bearer(
            c.put(format!("{base}/api/v1/admin/accounts/{}", user.id)),
            &admin,
        )
        .json(&body)
        .send()
        .unwrap();
        assert!(r.status().is_success(), "admin update: {}", r.status());
    };
    let rcpt = |expected: u16| {
        let mut smtp = Smtp::connect(&smtp_address);
        assert_eq!(smtp.command("EHLO sender.sender.test"), 250);
        assert_eq!(smtp.command("MAIL FROM:<caglar@sender.test>"), 250);
        assert_eq!(smtp.command(&format!("RCPT TO:<{address}>")), expected);
        assert_eq!(smtp.command("QUIT"), 221);
    };
    let used_now = common::used(&c, &base, &user.token);
    update(json!({ "storageQuotaBytes": used_now }));
    rcpt(452);
    update(json!({ "storageQuotaBytes": 10_i64 << 30, "state": "suspended" }));
    rcpt(550);
    update(json!({ "state": "active" }));
    rcpt(250);
    let r = bearer(
        c.delete(format!("{base}/api/v1/admin/accounts/{}", user.id)),
        &admin,
    )
    .send()
    .unwrap();
    assert_eq!(r.status(), 204, "delete account");
    rcpt(550);
    // The gate checks no row or object of this account is left.
    println!("PURGED-USER {}", user.id);
}

/// One multipart send or draft request.
fn form(parts: Vec<(&str, Vec<u8>)>) -> reqwest::blocking::multipart::Form {
    parts.into_iter().fold(
        reqwest::blocking::multipart::Form::new(),
        |form, (name, bytes)| {
            form.part(
                name.to_string(),
                reqwest::blocking::multipart::Part::bytes(bytes).file_name(name.to_string()),
            )
        },
    )
}

fn folder(c: &Client, base: &str, token: &str, name: &str) -> Vec<Value> {
    let page: Value = bearer(
        c.get(format!("{base}/api/v1/mail/messages?folder={name}")),
        token,
    )
    .send()
    .unwrap()
    .json()
    .unwrap();
    page["messages"].as_array().unwrap().clone()
}

#[test]
fn mail_between_kutup_users_and_outside() {
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        eprintln!("KUTUP_LIVE_SERVER not set; skipping");
        return;
    };
    let c = client();
    let alice_user = register(&c, &base);
    let bob_user = register(&c, &base);
    let alice = set_up_address(&c, &base, &alice_user);
    let bob = set_up_address(&c, &base, &bob_user);
    let domain = alice.address.split_once('@').unwrap().1.to_string();
    let tag = uuid::Uuid::new_v4().simple().to_string();
    let message_id = format!("{tag}@{domain}");
    // The message as the browser builds it: no Bcc header.
    let mime = format!(
        "From: Alice <{}>\r\nTo: Bob <{}>, dave@outside.test\r\nSubject: =?UTF-8?Q?=C3=96zel?=\r\n\
Message-ID: <{message_id}>\r\nDate: Sat, 10 Oct 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\n\
Content-Type: text/plain; charset=utf-8\r\n\r\nSadece Bob ve Dave okusun.\r\n",
        alice.address, bob.address
    );
    let split = mail_key::encrypt_split(
        &[&alice.public_key, &bob.public_key],
        &alice.secret_key,
        mime.as_bytes(),
    )
    .unwrap();
    let meta = |key_packets: Value, extra: Value| -> Vec<u8> {
        let mut meta = json!({
            "subject": "Özel",
            "fromName": "Alice",
            "to": [{ "address": bob.address, "name": "Bob" }, { "address": "dave@outside.test" }],
            "bcc": [{ "address": "carol@outside.test" }],
            "messageId": message_id,
            "keyPackets": key_packets,
        });
        meta.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        serde_json::to_vec(&meta).unwrap()
    };
    let packets = json!({ "self": b64(&split.key_packets[0]), bob.address.clone(): b64(&split.key_packets[1]) });
    let send = |meta: Vec<u8>, with_mime: bool| {
        let mut parts = vec![("meta", meta), ("data", split.data_packet.clone())];
        if with_mime {
            parts.push(("mime", mime.as_bytes().to_vec()));
        }
        bearer(
            c.post(format!("{base}/api/v1/mail/send")),
            &alice_user.token,
        )
        .multipart(form(parts))
        .send()
        .unwrap()
    };

    // A key packet for the wrong key, an unknown Kutup address and missing
    // plaintext for outside recipients are refused before anything is sent.
    let swapped = json!({ "self": b64(&split.key_packets[0]), bob.address.clone(): b64(&split.key_packets[0]) });
    let r = send(meta(swapped, json!({})), true);
    assert_eq!(r.status(), 409);
    assert_eq!(r.json::<Value>().unwrap()["code"], "keyChanged");
    let r = send(
        meta(
            packets.clone(),
            json!({ "cc": [{ "address": format!("nobody-{tag}@{domain}") }] }),
        ),
        true,
    );
    assert_eq!(r.status(), 422);
    assert_eq!(r.json::<Value>().unwrap()["code"], "unknownRecipient");
    assert_eq!(send(meta(packets.clone(), json!({})), false).status(), 400);

    let r = send(meta(packets.clone(), json!({})), true);
    assert_eq!(r.status(), 200, "send: {}", r.text().unwrap_or_default());
    let sent: Value = send_result(r);
    let statuses: Vec<(String, String)> = sent["recipients"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["address"].as_str().unwrap().into(),
                r["status"].as_str().unwrap().into(),
            )
        })
        .collect();
    assert!(statuses.contains(&(bob.address.clone(), "delivered".into())));
    assert!(statuses.contains(&("dave@outside.test".into(), "sent".into())));
    assert!(statuses.contains(&("carol@outside.test".into(), "sent".into())));
    assert_eq!(sent["message"]["folder"], "sent");
    assert_eq!(sent["message"]["bcc"][0]["address"], "carol@outside.test");
    assert_eq!(sent["message"]["protection"], "zeroAccess");

    // Bob's copy: in his inbox, end to end, opening with his key and signed
    // by Alice, with no Bcc anywhere.
    let inbox = folder(&c, &base, &bob_user.token, "inbox");
    let row = inbox
        .iter()
        .find(|m| m["messageId"] == message_id.as_str())
        .expect("delivered to Bob");
    assert_eq!(row["protection"], "endToEnd");
    assert_eq!(row["from"]["address"], alice.address.as_str());
    assert_eq!(row["subject"], "Özel");
    assert_eq!(row["bcc"], json!([]));
    let id = row["id"].as_str().unwrap();
    let copy = bearer(
        c.get(format!("{base}/api/v1/mail/messages/{id}/content")),
        &bob_user.token,
    )
    .send()
    .unwrap()
    .bytes()
    .unwrap();
    assert!(
        !copy.windows(8).any(|w| w == b"carol@ou"),
        "no Bcc in Bob's copy"
    );
    let opened = mail_key::decrypt(&bob.secret_key, &copy, Some(&alice.public_key)).unwrap();
    assert_eq!(&*opened.data, mime.as_bytes());
    assert!(opened.signed && opened.verified);
    // Alice's own copy opens with her key.
    let own = sent["message"]["id"].as_str().unwrap();
    let copy = bearer(
        c.get(format!("{base}/api/v1/mail/messages/{own}/content")),
        &alice_user.token,
    )
    .send()
    .unwrap()
    .bytes()
    .unwrap();
    assert_eq!(
        &*mail_key::decrypt(&alice.secret_key, &copy, None)
            .unwrap()
            .data,
        mime.as_bytes()
    );

    // Bob answers: the reply joins the thread on both sides.
    let reply_id = format!("re-{tag}@{domain}");
    let reply_mime = format!(
        "From: {}\r\nTo: {}\r\nSubject: Re: Özel\r\nMessage-ID: <{reply_id}>\r\nIn-Reply-To: <{message_id}>\r\n\r\nTamam.\r\n",
        bob.address, alice.address
    );
    let reply = mail_key::encrypt_split(
        &[&bob.public_key, &alice.public_key],
        &bob.secret_key,
        reply_mime.as_bytes(),
    )
    .unwrap();
    let r = bearer(c.post(format!("{base}/api/v1/mail/send")), &bob_user.token)
        .multipart(form(vec![
            (
                "meta",
                serde_json::to_vec(&json!({
                    "subject": "Re: Özel",
                    "to": [{ "address": alice.address }],
                    "messageId": reply_id,
                    "inReplyTo": message_id,
                    "references": [message_id],
                    "threadId": row["threadId"],
                    "keyPackets": { "self": b64(&reply.key_packets[0]), alice.address.clone(): b64(&reply.key_packets[1]) },
                }))
                .unwrap(),
            ),
            ("data", reply.data_packet.clone()),
        ]))
        .send()
        .unwrap();
    assert_eq!(r.status(), 200, "reply: {}", r.text().unwrap_or_default());
    let reply_row = send_result(r)["message"].clone();
    assert_eq!(reply_row["threadId"], row["threadId"]);
    assert_eq!(reply_row["protection"], "endToEnd");
    let thread: Value = bearer(
        c.get(format!(
            "{base}/api/v1/mail/threads/{own_thread}",
            own_thread = sent["message"]["threadId"].as_str().unwrap()
        )),
        &alice_user.token,
    )
    .send()
    .unwrap()
    .json()
    .unwrap();
    assert_eq!(
        thread.as_array().unwrap().len(),
        2,
        "Alice's thread: her sent copy and Bob's reply"
    );

    // Filing: read, star, archive; counts follow; Trash, then gone for good
    // with its storage refunded.
    let patch = |body: Value| {
        let r = bearer(
            c.patch(format!("{base}/api/v1/mail/messages")),
            &bob_user.token,
        )
        .json(&body)
        .send()
        .unwrap();
        assert_eq!(r.status(), 200);
        r.json::<Value>().unwrap()["updated"].as_u64().unwrap()
    };
    let counts = |token: &str| -> Value {
        bearer(c.get(format!("{base}/api/v1/mail/counts")), token)
            .send()
            .unwrap()
            .json()
            .unwrap()
    };
    let unread = |counts: &Value, name: &str| {
        counts
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["folder"] == name)
            .map(|f| f["unread"].as_i64().unwrap())
            .unwrap_or(0)
    };
    assert_eq!(unread(&counts(&bob_user.token), "inbox"), 1);
    assert_eq!(
        patch(json!({ "ids": [id], "seen": true, "starred": true })),
        1
    );
    assert_eq!(unread(&counts(&bob_user.token), "inbox"), 0);
    assert_eq!(folder(&c, &base, &bob_user.token, "starred").len(), 1);
    assert_eq!(
        patch(json!({ "ids": [id], "folder": "sent" })),
        0,
        "received mail cannot go to Sent"
    );
    assert_eq!(patch(json!({ "ids": [id], "folder": "archive" })), 1);
    let found: Value = bearer(
        c.get(format!(
            "{base}/api/v1/mail/messages?folder=all&q=%C3%B6zel"
        )),
        &bob_user.token,
    )
    .send()
    .unwrap()
    .json()
    .unwrap();
    assert!(found["messages"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m["id"] == id));
    let delete = |ids: Value| -> u64 {
        let r = bearer(
            c.post(format!("{base}/api/v1/mail/messages/delete")),
            &bob_user.token,
        )
        .json(&json!({ "ids": ids }))
        .send()
        .unwrap();
        r.json::<Value>().unwrap()["updated"].as_u64().unwrap()
    };
    assert_eq!(
        delete(json!([id])),
        0,
        "only Trash, Spam and Drafts delete for good"
    );
    let used = common::used(&c, &base, &bob_user.token);
    assert_eq!(patch(json!({ "ids": [id], "folder": "trash" })), 1);
    assert_eq!(delete(json!([id])), 1);
    assert!(common::used(&c, &base, &bob_user.token) < used);

    // Drafts: text saved and replaced, attachments uploaded once each.
    let encrypt_own = |bytes: &[u8]| {
        let split =
            mail_key::encrypt_split(&[&alice.public_key], &alice.secret_key, bytes).unwrap();
        [split.key_packets[0].as_slice(), &split.data_packet].concat()
    };
    let draft_meta = |subject: &str| {
        serde_json::to_vec(&json!({ "subject": subject, "to": [{ "address": bob.address }], "messageId": format!("d-{tag}@{domain}") })).unwrap()
    };
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/drafts")),
        &alice_user.token,
    )
    .multipart(form(vec![
        ("meta", draft_meta("Taslak")),
        ("body", encrypt_own(b"draft one")),
    ]))
    .send()
    .unwrap();
    assert_eq!(r.status(), 200, "draft: {}", r.text().unwrap_or_default());
    let draft: Value = r.json().unwrap();
    let draft_id = draft["id"].as_str().unwrap().to_string();
    assert_eq!(draft["folder"], "drafts");
    // Not encrypted to her own key: refused.
    let r = bearer(
        c.put(format!("{base}/api/v1/mail/drafts/{draft_id}")),
        &alice_user.token,
    )
    .multipart(form(vec![
        ("meta", draft_meta("x")),
        ("body", b"plain".to_vec()),
    ]))
    .send()
    .unwrap();
    assert_eq!(r.status(), 400);
    let r = bearer(
        c.put(format!("{base}/api/v1/mail/drafts/{draft_id}")),
        &alice_user.token,
    )
    .multipart(form(vec![
        ("meta", draft_meta("Taslak 2")),
        ("body", encrypt_own(b"draft two")),
    ]))
    .send()
    .unwrap();
    assert_eq!(r.json::<Value>().unwrap()["subject"], "Taslak 2");
    let part = encrypt_own(b"Content-Type: text/plain; name=a.txt\r\n\r\nek\r\n");
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/drafts/{draft_id}/attachments")),
        &alice_user.token,
    )
    .multipart(form(vec![("part", part.clone())]))
    .send()
    .unwrap();
    assert_eq!(r.status(), 200);
    let attachment = r.json::<Value>().unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let listed: Value = bearer(
        c.get(format!("{base}/api/v1/mail/drafts/{draft_id}/attachments")),
        &alice_user.token,
    )
    .send()
    .unwrap()
    .json()
    .unwrap();
    assert_eq!(listed[0]["id"], attachment.as_str());
    let fetched = bearer(
        c.get(format!(
            "{base}/api/v1/mail/drafts/{draft_id}/attachments/{attachment}"
        )),
        &alice_user.token,
    )
    .send()
    .unwrap()
    .bytes()
    .unwrap();
    assert_eq!(&fetched[..], &part[..]);
    // Deleting the draft takes its attachment with it and frees the space.
    let used = common::used(&c, &base, &alice_user.token);
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/messages/delete")),
        &alice_user.token,
    )
    .json(&json!({ "ids": [draft_id] }))
    .send()
    .unwrap();
    assert_eq!(r.json::<Value>().unwrap()["updated"], 1);
    assert!(common::used(&c, &base, &alice_user.token) < used);
    let r = bearer(
        c.get(format!("{base}/api/v1/mail/drafts/{draft_id}/attachments")),
        &alice_user.token,
    )
    .send()
    .unwrap();
    assert_eq!(r.status(), 404);
    // The gate checks the sink got the outside copy, DKIM-signed, without Bcc.
    println!("OUTSIDE-MESSAGE-ID {message_id}");
}

fn send_result(response: reqwest::blocking::Response) -> Value {
    response.json().unwrap()
}

/// Sends a plain message from `user` to `to` (outside addresses get the
/// plaintext too), as the browser does.
fn send_plain(
    c: &Client,
    base: &str,
    user: &User,
    from: &Address,
    to: &[String],
    body: &str,
) -> reqwest::blocking::Response {
    let domain = from.address.split_once('@').unwrap().1;
    let message_id = format!("{}@{domain}", uuid::Uuid::new_v4().simple());
    let mime = format!(
        "From: {}\r\nTo: {}\r\nSubject: safety\r\nMessage-ID: <{message_id}>\r\n\r\n{body}\r\n",
        from.address,
        to.join(", ")
    );
    let split =
        mail_key::encrypt_split(&[&from.public_key], &from.secret_key, mime.as_bytes()).unwrap();
    let mut parts = vec![
        (
            "meta",
            serde_json::to_vec(&json!({
                "to": to.iter().map(|a| json!({ "address": a })).collect::<Vec<_>>(),
                "subject": "safety",
                "messageId": message_id,
                // Sending to yourself takes your own key packet as a recipient too.
                "keyPackets": if to.contains(&from.address) {
                    json!({ "self": b64(&split.key_packets[0]), from.address.clone(): b64(&split.key_packets[0]) })
                } else {
                    json!({ "self": b64(&split.key_packets[0]) })
                },
            }))
            .unwrap(),
        ),
        ("data", split.data_packet),
    ];
    if to.iter().any(|a| !a.ends_with(&format!("@{domain}"))) {
        parts.push(("mime", mime.into_bytes()));
    }
    bearer(c.post(format!("{base}/api/v1/mail/send")), &user.token)
        .multipart(form(parts))
        .send()
        .unwrap()
}

fn code(response: reqwest::blocking::Response) -> (u16, String) {
    let status = response.status().as_u16();
    let body: Value = response.json().unwrap_or(Value::Null);
    (
        status,
        body["code"].as_str().unwrap_or_default().to_string(),
    )
}

#[test]
fn sending_safety() {
    let (Ok(base), Ok(admin)) = (
        std::env::var("KUTUP_LIVE_SERVER"),
        std::env::var("KUTUP_LIVE_ADMIN"),
    ) else {
        eprintln!("KUTUP_LIVE_SERVER / KUTUP_LIVE_ADMIN not set; skipping");
        return;
    };
    let c = client();
    let (username, password) = admin
        .split_once(':')
        .expect("KUTUP_LIVE_ADMIN is username:password");
    let admin = common::admin_token(&c, &base, password, username);
    let status = |user: &User| -> Value {
        bearer(c.get(format!("{base}/api/v1/mail/sending")), &user.token)
            .send()
            .unwrap()
            .json()
            .unwrap()
    };

    // A new account: 50 outside recipients a day.
    let user = register(&c, &base);
    let me = set_up_address(&c, &base, &user);
    let now = status(&user);
    assert_eq!(now["newAccount"], true);
    assert_eq!(now["perDay"], 50);
    let many: Vec<String> = (0..51).map(|i| format!("r{i}@outside.test")).collect();
    assert_eq!(
        code(send_plain(&c, &base, &user, &me, &many, "too many")),
        (429, "sendLimit".into())
    );
    let r = send_plain(&c, &base, &user, &me, &["one@outside.test".into()], "hello");
    assert_eq!(r.status(), 200, "send: {}", r.text().unwrap_or_default());
    assert_eq!(status(&user)["sentDay"], 1);

    // Paused by an administrator: nothing goes outside, Kutup mail still flows.
    let update = |target: &User, body: Value| {
        let r = bearer(
            c.put(format!(
                "{base}/api/v1/admin/accounts/{}/mail-sending",
                target.id
            )),
            &admin,
        )
        .json(&body)
        .send()
        .unwrap();
        assert_eq!(r.status(), 204, "admin update");
    };
    update(&user, json!({ "paused": true }));
    assert_eq!(status(&user)["paused"], "admin");
    assert_eq!(
        code(send_plain(
            &c,
            &base,
            &user,
            &me,
            &["two@outside.test".into()],
            "paused"
        )),
        (403, "sendingPaused".into())
    );
    assert_eq!(
        send_plain(
            &c,
            &base,
            &user,
            &me,
            std::slice::from_ref(&me.address),
            "to myself"
        )
        .status(),
        200
    );
    update(
        &user,
        json!({ "paused": false, "perDay": 1000, "perHour": 1000 }),
    );
    assert_eq!(status(&user)["paused"], Value::Null);
    assert_eq!(status(&user)["perDay"], 1000);

    // Ten recipients that do not exist: Stalwart's report comes back and
    // pauses the account for its bounces.
    let bouncer = register(&c, &base);
    let bouncer_address = set_up_address(&c, &base, &bouncer);
    let missing: Vec<String> = (0..10).map(|i| format!("gone{i}@bounce.test")).collect();
    assert_eq!(
        send_plain(&c, &base, &bouncer, &bouncer_address, &missing, "hello").status(),
        200
    );
    let deadline = Instant::now() + Duration::from_secs(90);
    while status(&bouncer)["paused"] != "bounces" && Instant::now() < deadline {
        std::thread::sleep(Duration::from_secs(1));
    }
    assert_eq!(status(&bouncer)["paused"], "bounces");
    // The administrator sees it, paused and flagged, with its bounces.
    let senders: Value = bearer(
        c.get(format!("{base}/api/v1/admin/mail/senders?attention=true")),
        &admin,
    )
    .send()
    .unwrap()
    .json()
    .unwrap();
    let row = senders
        .as_array()
        .unwrap_or_else(|| panic!("senders: {senders}"))
        .iter()
        .find(|s| s["accountId"] == bouncer.id.as_str())
        .expect("paused sender listed");
    assert_eq!(row["pausedReason"], "bounces");
    assert_eq!(row["flagReason"], "bounces");
    assert!(row["bouncesWeek"].as_i64().unwrap() >= 10);
    assert_eq!(row["sentWeek"], 10);
    // Resuming clears the pause; the flag stays until cleared.
    update(&bouncer, json!({ "paused": false }));
    assert_eq!(status(&bouncer)["paused"], Value::Null);

    // Role addresses: nobody may register them, and postmaster@ reaches an
    // administrator (here one with an address key).
    let reserved = c
        .post(format!("{base}/api/v1/auth/register"))
        .json(&json!({ "username": "postmaster" }))
        .send()
        .unwrap();
    assert_eq!(reserved.status(), 400);
    let Ok(smtp_address) = std::env::var("KUTUP_LIVE_SMTP") else {
        return;
    };
    let r = bearer(
        c.put(format!("{base}/api/v1/admin/accounts/{}", user.id)),
        &admin,
    )
    .json(&json!({ "role": "admin" }))
    .send()
    .unwrap();
    assert!(r.status().is_success());
    let domain = me.address.split_once('@').unwrap().1.to_string();
    let mut smtp = Smtp::connect(&smtp_address);
    assert_eq!(smtp.command("EHLO reporter.sender.test"), 250);
    assert_eq!(smtp.command("MAIL FROM:<reporter@sender.test>"), 250);
    assert_eq!(smtp.command(&format!("RCPT TO:<postmaster@{domain}>")), 250);
    assert_eq!(smtp.command("QUIT"), 221);
}

/// GnuPG in the gate's home for Dave, the outside correspondent
/// (scripts/test-mail-inbound.sh made his key and serves it by WKD).
fn gpg(home: &str, args: &[&str], input: &[u8]) -> (bool, Vec<u8>, String) {
    let mut child = std::process::Command::new("gpg")
        .env("GNUPGHOME", home)
        .args(["--batch", "--yes", "--quiet", "--trust-model", "always"])
        .args(["--pinentry-mode", "loopback", "--passphrase", ""])
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("gpg");
    child.stdin.take().unwrap().write_all(input).unwrap();
    let output = child.wait_with_output().unwrap();
    (
        output.status.success(),
        output.stdout,
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// RFC 3156 `multipart/encrypted` around `armored`.
fn pgp_mime(headers: &str, armored: &str) -> Vec<u8> {
    format!(
        "{headers}MIME-Version: 1.0\r\n\
Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"pgp\"\r\n\r\n\
--pgp\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\r\n\
--pgp\r\nContent-Type: application/octet-stream; name=\"encrypted.asc\"\r\n\r\n{}\r\n--pgp--\r\n",
        armored
            .replace("\r\n", "\n")
            .replace('\n', "\r\n")
            .trim_end()
    )
    .into_bytes()
}

#[test]
fn pgp_with_a_gnupg_correspondent() {
    let (Ok(base), Ok(smtp_address), Ok(home)) = (
        std::env::var("KUTUP_LIVE_SERVER"),
        std::env::var("KUTUP_LIVE_SMTP"),
        std::env::var("KUTUP_LIVE_GPG_HOME"),
    ) else {
        eprintln!("KUTUP_LIVE_SERVER / KUTUP_LIVE_SMTP / KUTUP_LIVE_GPG_HOME not set; skipping");
        return;
    };
    let dave = "dave@outside.test";
    let c = client();
    let user = register(&c, &base);
    let alice = set_up_address(&c, &base, &user);
    let domain = alice.address.split_once('@').unwrap().1.to_string();
    let tag = uuid::Uuid::new_v4().simple().to_string();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // Dave's key is found through his domain's Web Key Directory, the one
    // GnuPG made; an address without a key is not.
    let (_, listing, _) = gpg(&home, &["--with-colons", "--list-keys", dave], b"");
    let fingerprint = String::from_utf8(listing)
        .unwrap()
        .lines()
        .find_map(|line| {
            line.strip_prefix("fpr:::::::::")
                .map(|f| f.trim_end_matches(':').to_lowercase())
        })
        .expect("Dave's fingerprint");
    let found: Value = bearer(
        c.get(format!("{base}/api/v1/mail/keys/outside?email={dave}")),
        &user.token,
    )
    .send()
    .unwrap()
    .json()
    .unwrap();
    assert_eq!(found["source"], "wkd", "found: {found}");
    assert_eq!(found["fingerprint"], fingerprint.as_str());
    // Every usable key the source served, the newest first (one here).
    assert_eq!(found["keys"].as_array().unwrap().len(), 1, "found: {found}");
    assert_eq!(found["keys"][0]["fingerprint"], fingerprint.as_str());
    let dave_key = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        found["publicKey"].as_str().unwrap(),
    )
    .unwrap();
    let missing = bearer(
        c.get(format!(
            "{base}/api/v1/mail/keys/outside?email=nobody-{tag}@outside.test"
        )),
        &user.token,
    )
    .send()
    .unwrap();
    assert_eq!(missing.status(), 404);

    // Alice writes to Dave end to end: PGP/MIME, signed inside; her sent
    // copy is end to end. Dave trusts her key for the signature check.
    let (ok, _, err) = gpg(
        &home,
        &["--import"],
        mail_key::armor_public_key(&alice.public_key)
            .unwrap()
            .as_bytes(),
    );
    assert!(ok, "import Alice: {err}");
    let message_id = format!("pgp-{tag}@{domain}");
    let headers = format!(
        "From: Alice <{}>\r\nTo: {dave}\r\nSubject: PGP test\r\nMessage-ID: <{message_id}>\r\n\
Date: Sat, 10 Oct 2026 10:00:00 +0000\r\n",
        alice.address
    );
    let inner = format!("Content-Type: text/plain; charset=utf-8\r\n\r\nGizli PGP {tag}\r\n");
    let armored = mail_key::encrypt_armored_signed(
        &[&dave_key, &alice.public_key],
        &alice.secret_key,
        inner.as_bytes(),
        now,
    )
    .unwrap();
    let package = pgp_mime(&headers, &armored);
    let plain = format!("{headers}\r\nGizli PGP {tag}\r\n");
    let split =
        mail_key::encrypt_split(&[&alice.public_key], &alice.secret_key, plain.as_bytes()).unwrap();
    let send = |pgp: Value, parts: Vec<(&str, Vec<u8>)>| {
        let meta = serde_json::to_vec(&json!({
            "subject": "PGP test",
            "to": [{ "address": dave }],
            "messageId": message_id,
            "keyPackets": { "self": b64(&split.key_packets[0]) },
            "pgp": pgp,
        }))
        .unwrap();
        let mut all = vec![("meta", meta), ("data", split.data_packet.clone())];
        all.extend(parts);
        bearer(c.post(format!("{base}/api/v1/mail/send")), &user.token)
            .multipart(form(all))
            .send()
            .unwrap()
    };
    let recipients = json!([{ "recipients": [dave] }]);
    // Plaintext dressed as PGP/MIME, or plaintext nobody needs, is refused.
    let fake = pgp_mime(
        &headers,
        "-----BEGIN PGP MESSAGE-----\n\nnot encrypted\n-----END PGP MESSAGE-----",
    );
    assert_eq!(send(recipients.clone(), vec![("pgp0", fake)]).status(), 400);
    assert_eq!(
        send(
            recipients.clone(),
            vec![
                ("pgp0", package.clone()),
                ("mime", plain.clone().into_bytes())
            ]
        )
        .status(),
        400
    );
    let r = send(recipients, vec![("pgp0", package)]);
    assert_eq!(r.status(), 200, "send PGP");
    let sent = send_result(r);
    assert_eq!(sent["message"]["protection"], "endToEnd", "sent: {sent}");
    assert_eq!(
        sent["recipients"],
        json!([{ "address": dave, "status": "sent" }])
    );
    // The gate decrypts what reached the sink with Dave's GnuPG.
    println!("PGP-MESSAGE-ID {message_id}");
    println!("PGP-MARKER Gizli PGP {tag}");

    // Dave writes back with GnuPG, signed and encrypted to Alice's key, over
    // SMTP: it is end to end on arrival and opens twice in the browser.
    let (ok, encrypted, err) = gpg(
        &home,
        &[
            "--armor",
            "--sign",
            "--encrypt",
            "-r",
            &alice.address,
            "-u",
            dave,
        ],
        format!("Content-Type: text/plain; charset=utf-8\r\n\r\nReply {tag}\r\n").as_bytes(),
    );
    assert!(ok, "Dave encrypts: {err}");
    let reply = pgp_mime(
        &format!(
            "From: Dave <{dave}>\r\nTo: {}\r\nSubject: Re: PGP test\r\nMessage-ID: <reply-{tag}@outside.test>\r\n\
In-Reply-To: <{message_id}>\r\nDate: Sat, 10 Oct 2026 10:05:00 +0000\r\n",
            alice.address
        ),
        &String::from_utf8(encrypted).unwrap(),
    );
    let mut smtp = Smtp::connect(&smtp_address);
    assert_eq!(smtp.command("EHLO mx.outside.test"), 250);
    assert_eq!(smtp.command(&format!("MAIL FROM:<{dave}>")), 250);
    assert_eq!(smtp.command(&format!("RCPT TO:<{}>", alice.address)), 250);
    assert_eq!(smtp.data(&reply), 250);
    assert_eq!(smtp.command("QUIT"), 221);
    let deadline = Instant::now() + Duration::from_secs(90);
    let row = loop {
        if let Some(row) = messages(&c, &base, &user.token)
            .into_iter()
            .find(|m| m["messageId"] == format!("reply-{tag}@outside.test"))
        {
            break row;
        }
        assert!(Instant::now() < deadline, "Dave's reply never arrived");
        std::thread::sleep(Duration::from_secs(1));
    };
    assert_eq!(row["protection"], "endToEnd", "reply: {row}");
    let stored = bearer(
        c.get(format!(
            "{base}/api/v1/mail/messages/{}/content",
            row["id"].as_str().unwrap()
        )),
        &user.token,
    )
    .send()
    .unwrap()
    .bytes()
    .unwrap();
    let outer = mail_key::decrypt(&alice.secret_key, &stored, None).unwrap();
    let outer = String::from_utf8(outer.data.to_vec()).unwrap();
    let start = outer
        .find("-----BEGIN PGP MESSAGE-----")
        .expect("armored part");
    let end = outer
        .find("-----END PGP MESSAGE-----")
        .expect("armored end")
        + "-----END PGP MESSAGE-----".len();
    let opened = mail_key::decrypt(
        &alice.secret_key,
        &outer.as_bytes()[start..end],
        Some(&dave_key),
    )
    .unwrap();
    assert!(String::from_utf8_lossy(&opened.data).contains(&format!("Reply {tag}")));
    assert!(
        opened.signed && opened.verified,
        "Dave's signature verifies"
    );
}

/// The address's current key list, verified.
fn current_list(c: &Client, base: &str, user: &User) -> (String, mail_key::SignedMailKeyListV1) {
    let id = address_id(c, base, user);
    let list = list_for(c, base, user, &id);
    (id, list)
}

/// The current key list of the user's address `id`, verified.
fn list_for(c: &Client, base: &str, user: &User, id: &str) -> mail_key::SignedMailKeyListV1 {
    let addresses: Value = bearer(c.get(format!("{base}/api/v1/mail/addresses")), &user.token)
        .send()
        .unwrap()
        .json()
        .unwrap();
    let row = addresses
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == id)
        .unwrap();
    let decode = |field: &str| {
        base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            row["keyList"][field].as_str().unwrap(),
        )
        .unwrap()
    };
    mail_key::SignedMailKeyListV1::verify(
        &decode("data"),
        &decode("signature"),
        &user.identity.authority_public_key(),
    )
    .unwrap()
}

/// The next list after `previous`, with `keys`, signed by the account.
fn next_list(
    user: &User,
    previous: &mail_key::SignedMailKeyListV1,
    keys: Vec<MailKeyEntryV1>,
) -> Value {
    let mut keys = keys;
    keys.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
    let list = MailKeyListV1 {
        sequence: previous.list.sequence + 1,
        previous_hash: Some(previous.hash()),
        issued_at: "2026-10-10T13:00:00Z".into(),
        keys,
        ..previous.list.clone()
    }
    .sign(user.identity.authority_signing_key())
    .unwrap();
    json!({ "data": b64(&list.data), "signature": b64(&list.signature) })
}

/// Enables the user's disabled address `id` with its chain's next list (its
/// primary key to be encrypted to again); the new list's sequence.
fn enable_again(c: &Client, base: &str, user: &User, id: &str) -> u64 {
    let previous = list_for(c, base, user, id);
    let keys = previous
        .list
        .keys
        .iter()
        .map(|key| MailKeyEntryV1 {
            flags: if key.primary {
                key.flags | mail_key::FLAG_NOT_OBSOLETE
            } else {
                key.flags
            },
            ..key.clone()
        })
        .collect();
    let r = bearer(
        c.put(format!("{base}/api/v1/mail/addresses/{id}/enable")),
        &user.token,
    )
    .json(&json!({ "keyList": next_list(user, &previous, keys) }))
    .send()
    .unwrap();
    assert_eq!(r.status().as_u16(), 200, "{}", r.text().unwrap_or_default());
    previous.list.sequence + 1
}

#[test]
fn address_keys_rotate_and_change_flags() {
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        eprintln!("KUTUP_LIVE_SERVER not set; skipping");
        return;
    };
    let c = client();
    let user = register(&c, &base);
    let first = set_up_address(&c, &base, &user);
    let (id, list1) = current_list(&c, &base, &user);
    let old = list1.list.keys[0].clone();

    // A new key, primary from now on; the old one stays to open old mail.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    let new = mail_key::generate_address_key(&first.address, now).unwrap();
    let envelope = mail_key::seal_address_key(
        &user.master_key,
        kutup_crypto::account_record::MasterKeyGeneration::FIRST,
        &user.binding,
        &first.address,
        &new.secret_key,
    )
    .unwrap();
    let new_entry =
        MailKeyEntryV1::v4(new.fingerprint, new.sha256_fingerprint, true, DEFAULT_FLAGS);
    let rotated = next_list(
        &user,
        &list1,
        vec![
            MailKeyEntryV1 {
                primary: false,
                ..old.clone()
            },
            new_entry.clone(),
        ],
    );
    let r = bearer(c.post(format!("{base}/api/v1/mail/addresses/{id}/keys")), &user.token)
        .json(&json!({ "publicKey": b64(&new.public_key), "privateKeyEnvelope": b64(&envelope), "keyList": rotated }))
        .send()
        .unwrap();
    assert_eq!(r.status(), 200, "rotate");
    let lookup: Value = bearer(
        c.get(format!("{base}/api/v1/mail/keys?email={}", first.address)),
        &user.token,
    )
    .send()
    .unwrap()
    .json()
    .unwrap();
    assert_eq!(
        lookup["keys"][0]["fingerprint"],
        hex::encode(new.fingerprint),
        "new key first: {lookup}"
    );
    assert_eq!(lookup["keys"][0]["primary"], true);
    assert_eq!(lookup["keyLists"].as_array().unwrap().len(), 2);

    // The old key marked obsolete and compromised by a list of the same keys.
    let (_, list2) = current_list(&c, &base, &user);
    let put = |list: Value| {
        bearer(
            c.put(format!("{base}/api/v1/mail/addresses/{id}/key-list")),
            &user.token,
        )
        .json(&json!({ "keyList": list }))
        .send()
        .unwrap()
    };
    let retired = MailKeyEntryV1 {
        primary: false,
        flags: 0,
        ..old.clone()
    };
    // Leaving a key out, or a list that does not follow, is refused.
    assert_eq!(
        put(next_list(&user, &list2, vec![new_entry.clone()])).status(),
        400
    );
    assert_eq!(
        put(next_list(
            &user,
            &list1,
            vec![retired.clone(), new_entry.clone()]
        ))
        .status(),
        409
    );
    let r = put(next_list(
        &user,
        &list2,
        vec![retired.clone(), new_entry.clone()],
    ));
    assert_eq!(r.status(), 200, "mark the old key");
    let address: Value = r.json().unwrap();
    let old_row = address["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["fingerprint"] == hex::encode(&old.fingerprint))
        .unwrap()
        .clone();
    assert_eq!(old_row["flags"], 0);
    assert_eq!(old_row["primary"], false);
    // Three lists in the chain now.
    let (_, list3) = current_list(&c, &base, &user);
    assert_eq!(list3.list.sequence, 3);
}

/// A name sealed the way Mail seals it in the browser: bound to the
/// account's key binding.
fn sealed_name(
    user: &User,
    kind: kutup_crypto::mail_names::MailNameKind,
    id: &str,
    name: &str,
) -> String {
    sealed_name_at(user, kind, id, 1, name)
}

/// [`sealed_name`] at `revision`.
fn sealed_name_at(
    user: &User,
    kind: kutup_crypto::mail_names::MailNameKind,
    id: &str,
    revision: u64,
    name: &str,
) -> String {
    let id = *uuid::Uuid::parse_str(id).unwrap().as_bytes();
    b64(&kutup_crypto::mail_names::seal_name(
        &user.master_key,
        kutup_crypto::account_record::MasterKeyGeneration::FIRST,
        &user.binding,
        kind,
        &id,
        revision,
        name,
    )
    .unwrap())
}

/// Renames `kind`/`id` (a folder, label or filter) to `name` sealed at
/// `revision`, on top of `base`; returns the status and the body.
#[allow(clippy::too_many_arguments)]
fn rename_place(
    c: &reqwest::blocking::Client,
    base_url: &str,
    user: &User,
    kind: kutup_crypto::mail_names::MailNameKind,
    id: &str,
    base: Option<i64>,
    revision: u64,
    name: &str,
) -> (u16, Value) {
    let path = match kind {
        kutup_crypto::mail_names::MailNameKind::Folder => "folders",
        kutup_crypto::mail_names::MailNameKind::Label => "labels",
        kutup_crypto::mail_names::MailNameKind::Filter => "filters",
    };
    let mut body = json!({ "name": sealed_name_at(user, kind, id, revision, name) });
    if let Some(base) = base {
        body["baseNameRevision"] = json!(base);
    }
    let r = bearer(
        c.patch(format!("{base_url}/api/v1/mail/{path}/{id}")),
        &user.token,
    )
    .json(&body)
    .send()
    .unwrap();
    let status = r.status().as_u16();
    (status, r.json().unwrap_or(Value::Null))
}

/// A rename is stored only on top of the name it started from, newer than it.
fn renames_are_guarded(
    c: &reqwest::blocking::Client,
    base_url: &str,
    user: &User,
    kind: kutup_crypto::mail_names::MailNameKind,
    id: &str,
) {
    let rename =
        |base, revision, name| rename_place(c, base_url, user, kind, id, base, revision, name);
    assert_eq!(rename(None, 2, "Yeni").0, 400);
    assert_eq!(rename(Some(1), 1, "Yeni").0, 400);
    assert_eq!(rename(Some(1), 2, "Yeni").0, 204);
    let (status, late) = rename(Some(1), 3, "Eski");
    assert_eq!(status, 409);
    assert_eq!(
        (late["code"].as_str(), late["revision"].as_i64()),
        (Some("revisionConflict"), Some(2))
    );
    // Past what JavaScript holds exactly: refused, so nobody can stop renames for good.
    assert_eq!(rename(Some(2), 1 << 53, "Son").0, 400);
    assert_eq!(rename(Some(2), 3, "Yeni ad").0, 204);
}

#[test]
fn folders_and_labels() {
    use kutup_crypto::mail_names::MailNameKind::{Folder, Label};
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        eprintln!("KUTUP_LIVE_SERVER not set; skipping");
        return;
    };
    let c = client();
    let user = register(&c, &base);
    let address = set_up_address(&c, &base, &user);
    let account = address.address.clone();
    // A message to yourself: one copy in the Inbox, one in Sent.
    let r = send_plain(
        &c,
        &base,
        &user,
        &address,
        std::slice::from_ref(&account),
        "filed",
    );
    assert!(r.status().is_success(), "send: {}", r.status());
    let inbox = folder(&c, &base, &user.token, "inbox");
    let message = inbox[0]["id"].as_str().unwrap().to_string();
    assert_eq!(inbox[0]["customFolder"], Value::Null);
    assert_eq!(inbox[0]["labels"], json!([]));

    // Three folders, each inside the one before; a fourth level is refused.
    let new_folder = |parent: Option<&str>, name: &str| {
        let id = uuid::Uuid::new_v4().to_string();
        let r = bearer(c.post(format!("{base}/api/v1/mail/folders")), &user.token)
            .json(&json!({ "id": id, "parentId": parent, "name": sealed_name(&user, Folder, &id, name), "color": "#3366cc" }))
            .send()
            .unwrap();
        (id, r.status().as_u16())
    };
    let (work, status) = new_folder(None, "İş");
    assert_eq!(status, 201);
    let (clients, status) = new_folder(Some(&work), "Müşteriler");
    assert_eq!(status, 201);
    let (acme, status) = new_folder(Some(&clients), "Acme");
    assert_eq!(status, 201);
    assert_eq!(new_folder(Some(&acme), "Too deep").1, 400);
    // A name that is not sealed is refused.
    let r = bearer(c.post(format!("{base}/api/v1/mail/folders")), &user.token)
        .json(&json!({ "id": uuid::Uuid::new_v4().to_string(), "name": b64(b"Plain name"), "color": "#3366cc" }))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);
    // No cycles: Work cannot go inside Acme.
    let r = bearer(
        c.patch(format!("{base}/api/v1/mail/folders/{work}")),
        &user.token,
    )
    .json(&json!({ "parentId": acme }))
    .send()
    .unwrap();
    assert_eq!(r.status().as_u16(), 400);
    // Clients moves to the top; it brings Acme along.
    let r = bearer(
        c.patch(format!("{base}/api/v1/mail/folders/{clients}")),
        &user.token,
    )
    .json(&json!({ "parentId": null, "color": "#cc3366" }))
    .send()
    .unwrap();
    assert_eq!(r.status().as_u16(), 204);
    // A rename names the revision it started from: two devices renaming at
    // once do not overwrite each other, and a name never goes back.
    let base_url = &base;
    let rename = |base: Option<i64>, revision: u64, name: &str| {
        let mut body = json!({ "name": sealed_name_at(&user, Folder, &work, revision, name) });
        if let Some(base) = base {
            body["baseNameRevision"] = json!(base);
        }
        bearer(
            c.patch(format!("{base_url}/api/v1/mail/folders/{work}")),
            &user.token,
        )
        .json(&body)
        .send()
        .unwrap()
    };
    assert_eq!(rename(None, 2, "İş").status().as_u16(), 400);
    assert_eq!(rename(Some(1), 1, "İş").status().as_u16(), 400);
    assert_eq!(rename(Some(1), 2, "İş").status().as_u16(), 204);
    let late = rename(Some(1), 3, "Work");
    assert_eq!(late.status().as_u16(), 409);
    let late: Value = late.json().unwrap();
    assert_eq!(
        (late["code"].as_str(), late["revision"].as_i64()),
        (Some("revisionConflict"), Some(2))
    );
    assert_eq!(rename(Some(2), 3, "İş yeri").status().as_u16(), 204);
    let places: Value = bearer(c.get(format!("{base}/api/v1/mail/places")), &user.token)
        .send()
        .unwrap()
        .json()
        .unwrap();
    let find = |id: &str| {
        places["folders"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["id"] == id)
            .unwrap()
            .clone()
    };
    assert_eq!(find(&clients)["parentId"], Value::Null);
    assert_eq!(find(&clients)["color"], "#cc3366");
    assert_eq!(find(&acme)["parentId"], clients.as_str());
    // The name comes back sealed, and opens only as this folder's.
    let key = user.master_key;
    let sealed = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        find(&acme)["name"].as_str().unwrap(),
    )
    .unwrap();
    let acme_bytes = *uuid::Uuid::parse_str(&acme).unwrap().as_bytes();
    assert_eq!(
        kutup_crypto::mail_names::open_name(&key, &user.binding, Folder, &acme_bytes, &sealed)
            .unwrap()
            .0,
        "Acme"
    );

    // The message goes into Acme; it is listed and counted there.
    let r = bearer(c.patch(format!("{base}/api/v1/mail/messages")), &user.token)
        .json(&json!({ "ids": [message], "folder": "custom", "customFolder": acme }))
        .send()
        .unwrap();
    assert_eq!(r.json::<Value>().unwrap()["updated"], 1);
    assert!(folder(&c, &base, &user.token, "inbox")
        .iter()
        .all(|m| m["id"] != message.as_str()));
    let in_acme = folder(&c, &base, &user.token, &format!("folder:{acme}"));
    assert_eq!(in_acme.len(), 1);
    assert_eq!(in_acme[0]["folder"], "custom");
    assert_eq!(in_acme[0]["customFolder"], acme.as_str());
    let counts: Value = bearer(c.get(format!("{base}/api/v1/mail/counts")), &user.token)
        .send()
        .unwrap()
        .json()
        .unwrap();
    let count = |key: String| {
        counts
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["folder"] == key.as_str())
            .map(|row| row["total"].as_i64().unwrap())
    };
    assert_eq!(count(format!("folder:{acme}")), Some(1));
    // Someone else's folder id, or a folder that is not there, is refused.
    let r = bearer(c.patch(format!("{base}/api/v1/mail/messages")), &user.token)
        .json(&json!({ "ids": [message], "folder": "custom", "customFolder": uuid::Uuid::new_v4().to_string() }))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);

    // A label on the message: listed and counted, kept through a move.
    let label = uuid::Uuid::new_v4().to_string();
    let r = bearer(c.post(format!("{base}/api/v1/mail/labels")), &user.token)
        .json(&json!({ "id": label, "name": sealed_name(&user, Label, &label, "Faturalar"), "color": "#22aa55" }))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201);
    renames_are_guarded(&c, &base, &user, Label, &label);
    let r = bearer(c.patch(format!("{base}/api/v1/mail/messages")), &user.token)
        .json(&json!({ "ids": [message], "addLabels": [label] }))
        .send()
        .unwrap();
    assert_eq!(r.json::<Value>().unwrap()["updated"], 1);
    let labelled = folder(&c, &base, &user.token, &format!("label:{label}"));
    assert_eq!(labelled.len(), 1);
    assert_eq!(labelled[0]["labels"], json!([label]));

    // Deleting Clients (and Acme in it) moves the message to Archive, label kept.
    let r = bearer(
        c.delete(format!("{base}/api/v1/mail/folders/{clients}")),
        &user.token,
    )
    .send()
    .unwrap();
    let deleted: Value = r.json().unwrap();
    assert_eq!(deleted, json!({ "folders": 2, "moved": 1 }));
    let archived = folder(&c, &base, &user.token, "archive");
    let moved = archived
        .iter()
        .find(|m| m["id"] == message.as_str())
        .expect("in Archive");
    assert_eq!(moved["labels"], json!([label]));
    // Deleting the label leaves the message where it is.
    let r = bearer(
        c.delete(format!("{base}/api/v1/mail/labels/{label}")),
        &user.token,
    )
    .send()
    .unwrap();
    assert_eq!(r.status().as_u16(), 204);
    let archived = folder(&c, &base, &user.token, "archive");
    assert_eq!(
        archived
            .iter()
            .find(|m| m["id"] == message.as_str())
            .unwrap()["labels"],
        json!([])
    );
    let places: Value = bearer(c.get(format!("{base}/api/v1/mail/places")), &user.token)
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(places["folders"].as_array().unwrap().len(), 1);
    assert_eq!(places["labels"], json!([]));
}

/// Sends `subject` from `user` to themselves (an Inbox copy and a Sent copy).
fn send_to_self(c: &Client, base: &str, user: &User, address: &Address, subject: &str) {
    let domain = address.address.split_once('@').unwrap().1;
    let message_id = format!("{}@{domain}", uuid::Uuid::new_v4().simple());
    let mime = format!(
        "From: {0}\r\nTo: {0}\r\nSubject: {subject}\r\nMessage-ID: <{message_id}>\r\n\r\nbody\r\n",
        address.address
    );
    let split =
        mail_key::encrypt_split(&[&address.public_key], &address.secret_key, mime.as_bytes())
            .unwrap();
    let packet = b64(&split.key_packets[0]);
    let meta = json!({
        "to": [{ "address": address.address }],
        "subject": subject,
        "messageId": message_id,
        "keyPackets": { "self": packet, address.address.clone(): packet },
    });
    let r = bearer(c.post(format!("{base}/api/v1/mail/send")), &user.token)
        .multipart(form(vec![
            ("meta", serde_json::to_vec(&meta).unwrap()),
            ("data", split.data_packet),
        ]))
        .send()
        .unwrap();
    assert!(r.status().is_success(), "send: {}", r.status());
}

#[test]
fn filters_file_mail_on_arrival_and_on_existing_mail() {
    use kutup_crypto::mail_names::MailNameKind::{Filter, Folder, Label};
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        eprintln!("KUTUP_LIVE_SERVER not set; skipping");
        return;
    };
    let c = client();
    let user = register(&c, &base);
    let address = set_up_address(&c, &base, &user);
    let post = |path: &str, body: Value| {
        bearer(c.post(format!("{base}{path}")), &user.token)
            .json(&body)
            .send()
            .unwrap()
    };

    // Mail from before the filter exists, to apply it to later.
    send_to_self(&c, &base, &user, &address, "Eski fatura");

    let invoices = uuid::Uuid::new_v4().to_string();
    assert_eq!(post("/api/v1/mail/folders", json!({ "id": invoices, "name": sealed_name(&user, Folder, &invoices, "Faturalar"), "color": "#3366cc" })).status().as_u16(), 201);
    let paid = uuid::Uuid::new_v4().to_string();
    assert_eq!(post("/api/v1/mail/labels", json!({ "id": paid, "name": sealed_name(&user, Label, &paid, "Ödenecek"), "color": "#22aa55" })).status().as_u16(), 201);

    // Subject contains "FATURA" (any case, Turkish İ folded): into the folder, labelled, starred.
    let filter = uuid::Uuid::new_v4().to_string();
    let r = post(
        "/api/v1/mail/filters",
        json!({
            "id": filter,
            "name": sealed_name(&user, Filter, &filter, "Faturalar"),
            "match": "all",
            "conditions": [{ "field": "subject", "op": "contains", "value": "FATURA" }],
            "actions": { "folder": format!("custom:{invoices}"), "labels": [paid], "star": true },
        }),
    );
    assert_eq!(r.status().as_u16(), 201);
    renames_are_guarded(&c, &base, &user, Filter, &filter);
    // A filter that names no action, or someone else's folder, is refused.
    let bad = uuid::Uuid::new_v4().to_string();
    let name = sealed_name(&user, Filter, &bad, "Bad");
    assert_eq!(post("/api/v1/mail/filters", json!({ "id": bad, "name": name, "match": "all", "conditions": [{ "field": "subject", "value": "x" }], "actions": {} })).status().as_u16(), 400);
    assert_eq!(post("/api/v1/mail/filters", json!({ "id": bad, "name": name, "match": "all", "conditions": [{ "field": "subject", "value": "x" }], "actions": { "folder": format!("custom:{}", uuid::Uuid::new_v4()) } })).status().as_u16(), 400);

    // On arrival: the Inbox copy and the Sent copy are both filed.
    send_to_self(&c, &base, &user, &address, "Ekim faturası");
    send_to_self(&c, &base, &user, &address, "Merhaba");
    let filed = folder(&c, &base, &user.token, &format!("folder:{invoices}"));
    let new: Vec<&Value> = filed
        .iter()
        .filter(|m| m["subject"] == "Ekim faturası")
        .collect();
    assert_eq!(new.len(), 2, "both copies filed: {filed:?}");
    for m in &new {
        assert_eq!(m["labels"], json!([paid]));
        assert_eq!(m["starred"], true);
    }
    assert!(
        new.iter().any(|m| m["direction"] == "inbound")
            && new.iter().any(|m| m["direction"] == "outbound")
    );
    let inbox = folder(&c, &base, &user.token, "inbox");
    assert!(inbox.iter().any(|m| m["subject"] == "Merhaba"));
    assert!(
        inbox.iter().any(|m| m["subject"] == "Eski fatura"),
        "older mail is left alone until applied"
    );

    // Apply to existing: the older invoice is filed too.
    let r = post("/api/v1/mail/filters/apply", json!({ "ids": [filter] }));
    assert_eq!(r.status().as_u16(), 202);
    let run = r.json::<Value>().unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let started = Instant::now();
    loop {
        let status: Value = bearer(
            c.get(format!("{base}/api/v1/mail/filters/runs/{run}")),
            &user.token,
        )
        .send()
        .unwrap()
        .json()
        .unwrap();
        if status["finished"] == true {
            assert_eq!(status["failed"], false);
            assert!(status["changed"].as_i64().unwrap() >= 1);
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "run did not finish"
        );
        std::thread::sleep(Duration::from_millis(300));
    }
    let filed = folder(&c, &base, &user.token, &format!("folder:{invoices}"));
    assert!(filed.iter().any(|m| m["subject"] == "Eski fatura"));

    // Switched off, a filter does nothing.
    let r = bearer(
        c.patch(format!("{base}/api/v1/mail/filters/{filter}")),
        &user.token,
    )
    .json(&json!({ "enabled": false }))
    .send()
    .unwrap();
    assert_eq!(r.status().as_u16(), 204);
    send_to_self(&c, &base, &user, &address, "Kasım faturası");
    assert!(folder(&c, &base, &user.token, "inbox")
        .iter()
        .any(|m| m["subject"] == "Kasım faturası"));

    // Deleting the folder drops it from the filter, which keeps its label and star.
    let r = bearer(
        c.delete(format!("{base}/api/v1/mail/folders/{invoices}")),
        &user.token,
    )
    .send()
    .unwrap();
    assert!(r.status().is_success());
    let filters: Value = bearer(c.get(format!("{base}/api/v1/mail/filters")), &user.token)
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(
        filters[0]["actions"],
        json!({ "labels": [paid], "star": true })
    );
    // Deleting the label too leaves only the star.
    bearer(
        c.delete(format!("{base}/api/v1/mail/labels/{paid}")),
        &user.token,
    )
    .send()
    .unwrap();
    let filters: Value = bearer(c.get(format!("{base}/api/v1/mail/filters")), &user.token)
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(filters[0]["actions"], json!({ "star": true }));
}

/// Waits until `user` has the message with `message_id` (inbox or spam).
fn wait_for(c: &Client, base: &str, user: &User, message_id: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        if let Some(row) = messages(c, base, &user.token)
            .into_iter()
            .find(|m| m["messageId"] == message_id)
        {
            return row;
        }
        assert!(Instant::now() < deadline, "{message_id} never arrived");
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// A message row's content, opened with the account's address key.
fn open_row(c: &Client, base: &str, user: &User, address: &Address, row: &Value) -> String {
    let stored = bearer(
        c.get(format!(
            "{base}/api/v1/mail/messages/{}/content",
            row["id"].as_str().unwrap()
        )),
        &user.token,
    )
    .send()
    .unwrap()
    .bytes()
    .unwrap();
    let opened = mail_key::decrypt(&address.secret_key, &stored, None).unwrap();
    String::from_utf8_lossy(&opened.data).into_owned()
}

fn smtp_send(smtp_address: &str, to: &str, message: &str) -> (u16, u16) {
    let mut smtp = Smtp::connect(smtp_address);
    assert_eq!(smtp.command("EHLO lists.sender.test"), 250);
    assert_eq!(smtp.command("MAIL FROM:<writer@sender.test>"), 250);
    let rcpt = smtp.command(&format!("RCPT TO:<{to}>"));
    let data = if rcpt == 250 {
        smtp.data(message.as_bytes())
    } else {
        0
    };
    smtp.command("QUIT");
    (rcpt, data)
}

#[test]
fn distribution_lists_and_role_groups() {
    let (Ok(base), Ok(smtp_address), Ok(admin)) = (
        std::env::var("KUTUP_LIVE_SERVER"),
        std::env::var("KUTUP_LIVE_SMTP"),
        std::env::var("KUTUP_LIVE_ADMIN"),
    ) else {
        eprintln!("KUTUP_LIVE_SERVER / KUTUP_LIVE_SMTP / KUTUP_LIVE_ADMIN not set; skipping");
        return;
    };
    let c = client();
    let (username, password) = admin
        .split_once(':')
        .expect("KUTUP_LIVE_ADMIN is username:password");
    let admin = common::admin_token(&c, &base, password, username);
    let (alice_user, bob_user, carol_user, dave_user) = (
        register(&c, &base),
        register(&c, &base),
        register(&c, &base),
        register(&c, &base),
    );
    let alice = set_up_address(&c, &base, &alice_user);
    let bob = set_up_address(&c, &base, &bob_user);
    let carol = set_up_address(&c, &base, &carol_user);
    // Dave receives the role group's mail as an administrator below.
    set_up_address(&c, &base, &dave_user);
    let domain = alice.address.split_once('@').unwrap().1.to_string();
    let tag = uuid::Uuid::new_v4().simple().to_string();
    let name = format!("team-{}", &tag[..8]);
    let team = format!("{name}@{domain}");

    // An administrator makes the list; its name is now taken for groups and
    // accounts alike.
    let create = |name: &str| {
        bearer(c.post(format!("{base}/api/v1/admin/mail/groups")), &admin)
            .json(&json!({
                "id": uuid::Uuid::new_v4().to_string(), "name": name, "displayName": "Team", "kind": "list", "postPolicy": "anyone",
                "storageQuotaBytes": 10_000_000, "owners": [alice_user.id],
            }))
            .send()
            .unwrap()
    };
    let r = create(&name);
    assert_eq!(r.status(), 200, "create group");
    let group: Value = r.json().unwrap();
    let id = group["group"]["id"].as_str().unwrap().to_string();
    assert_eq!(group["group"]["address"], team.as_str());
    assert_eq!(code(create(&name)), (409, "nameTaken".into()));
    assert_eq!(
        code(create(&alice_user.username)),
        (409, "nameTaken".into())
    );
    assert_eq!(create("postmaster").status(), 400);

    // Its owner sets the members; a member cannot.
    let set_members = |user: &User, members: Value| {
        bearer(
            c.put(format!("{base}/api/v1/mail/groups/{id}/members")),
            &user.token,
        )
        .json(&json!({ "members": members }))
        .send()
        .unwrap()
    };
    let three = json!([
        { "accountId": alice_user.id, "role": "owner" },
        { "accountId": bob_user.id, "role": "member" },
        { "accountId": carol_user.id, "role": "member" },
    ]);
    assert_eq!(set_members(&alice_user, three.clone()).status(), 200);
    assert_eq!(set_members(&bob_user, three.clone()).status(), 403);
    assert_eq!(
        set_members(
            &alice_user,
            json!([{ "accountId": bob_user.id, "role": "member" }])
        )
        .status(),
        400,
        "a group keeps an owner"
    );

    // Mail from outside: one stored copy, each member opens their own.
    let used_before = common::used(&c, &base, &bob_user.token);
    let message_id = format!("list-{tag}@sender.test");
    let message = format!(
        "From: writer@sender.test\r\nTo: {team}\r\nSubject: Team news\r\nMessage-ID: <{message_id}>\r\n\r\nHello team {tag}\r\n"
    );
    assert_eq!(smtp_send(&smtp_address, &team, &message), (250, 250));
    for (user, address) in [
        (&alice_user, &alice),
        (&bob_user, &bob),
        (&carol_user, &carol),
    ] {
        let row = wait_for(&c, &base, user, &message_id);
        assert_eq!(row["protection"], "zeroAccess");
        assert!(open_row(&c, &base, user, address, &row).contains(&format!("Hello team {tag}")));
    }
    assert!(messages(&c, &base, &dave_user.token)
        .iter()
        .all(|m| m["messageId"] != message_id.as_str()));
    // The group pays, not its members.
    assert_eq!(common::used(&c, &base, &bob_user.token), used_before);
    let group_used = || -> i64 {
        let all: Value = bearer(c.get(format!("{base}/api/v1/admin/mail/groups")), &admin)
            .send()
            .unwrap()
            .json()
            .unwrap();
        all.as_array()
            .unwrap()
            .iter()
            .find(|g| g["id"] == id.as_str())
            .unwrap()["storageUsedBytes"]
            .as_i64()
            .unwrap()
    };
    assert!(group_used() > 0);
    // The same message again (a retried delivery) is not stored twice.
    assert_eq!(smtp_send(&smtp_address, &team, &message), (250, 250));
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(
        messages(&c, &base, &carol_user.token)
            .iter()
            .filter(|m| m["messageId"] == message_id.as_str())
            .count(),
        1
    );

    // Members only: outside mail and non-members are refused.
    let r = bearer(
        c.patch(format!("{base}/api/v1/admin/mail/groups/{id}")),
        &admin,
    )
    .json(&json!({ "postPolicy": "members" }))
    .send()
    .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(smtp_send(&smtp_address, &team, &message).0, 550);
    let recipients = |user: &User| {
        bearer(
            c.get(format!("{base}/api/v1/mail/groups/recipients?email={team}")),
            &user.token,
        )
        .send()
        .unwrap()
    };
    assert_eq!(recipients(&dave_user).status(), 403);

    // A member writes to the list from Kutup: one key packet per other member.
    let lookup: Value = recipients(&bob_user).json().unwrap();
    let addresses: Vec<String> = lookup["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["address"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(addresses.len(), 3);
    let kutup_id = format!("kutup-{tag}@{domain}");
    let mime = format!(
        "From: {}\r\nTo: {team}\r\nSubject: From Bob\r\nMessage-ID: <{kutup_id}>\r\n\r\nBob to the team {tag}\r\n",
        bob.address
    );
    let split = mail_key::encrypt_split(
        &[&bob.public_key, &alice.public_key, &carol.public_key],
        &bob.secret_key,
        mime.as_bytes(),
    )
    .unwrap();
    let send = |packets: Value| {
        let meta = serde_json::to_vec(&json!({
            "subject": "From Bob",
            "to": [{ "address": team }],
            "messageId": kutup_id,
            "keyPackets": packets,
        }))
        .unwrap();
        bearer(c.post(format!("{base}/api/v1/mail/send")), &bob_user.token)
            .multipart(form(vec![
                ("meta", meta),
                ("data", split.data_packet.clone()),
            ]))
            .send()
            .unwrap()
    };
    // Carol's key packet missing: the browser's view of the members is stale.
    assert_eq!(
        code(send(
            json!({ "self": b64(&split.key_packets[0]), alice.address.clone(): b64(&split.key_packets[1]) })
        )),
        (409, "groupChanged".into())
    );
    let r = send(json!({
        "self": b64(&split.key_packets[0]),
        alice.address.clone(): b64(&split.key_packets[1]),
        carol.address.clone(): b64(&split.key_packets[2]),
    }));
    assert_eq!(r.status(), 200, "send to the list");
    assert_eq!(
        send_result(r)["recipients"],
        json!([{ "address": team, "status": "delivered" }])
    );
    for (user, address) in [(&alice_user, &alice), (&carol_user, &carol)] {
        let row = wait_for(&c, &base, user, &kutup_id);
        assert_eq!(row["protection"], "endToEnd");
        assert!(
            open_row(&c, &base, user, address, &row).contains(&format!("Bob to the team {tag}"))
        );
    }
    assert!(folder(&c, &base, &bob_user.token, "inbox")
        .iter()
        .all(|m| m["messageId"] != kutup_id.as_str()));

    // Full: the group's quota, not the members', refuses at RCPT.
    let quota = |bytes: i64| {
        let r = bearer(
            c.patch(format!("{base}/api/v1/admin/mail/groups/{id}")),
            &admin,
        )
        .json(&json!({ "storageQuotaBytes": bytes, "postPolicy": "anyone" }))
        .send()
        .unwrap();
        assert_eq!(r.status(), 200);
    };
    quota(1);
    assert_eq!(smtp_send(&smtp_address, &team, &message).0, 452);
    quota(10_000_000);

    // Once every member deleted their copies, the group's storage is free.
    for user in [&alice_user, &bob_user, &carol_user] {
        let ids: Vec<String> = messages(&c, &base, &user.token)
            .into_iter()
            .filter(|m| {
                m["messageId"] == message_id.as_str() || m["messageId"] == kutup_id.as_str()
            })
            .map(|m| m["id"].as_str().unwrap().to_string())
            .collect();
        if ids.is_empty() {
            continue;
        }
        let r = bearer(c.patch(format!("{base}/api/v1/mail/messages")), &user.token)
            .json(&json!({ "ids": ids, "folder": "trash" }))
            .send()
            .unwrap();
        assert!(r.status().is_success(), "to trash");
        let r = bearer(
            c.post(format!("{base}/api/v1/mail/messages/delete")),
            &user.token,
        )
        .json(&json!({ "ids": ids }))
        .send()
        .unwrap();
        assert!(r.status().is_success(), "delete");
    }
    assert_eq!(group_used(), 0);

    // A role group without members reaches every administrator; with a
    // member, only them.
    let r = bearer(
        c.put(format!("{base}/api/v1/admin/accounts/{}", dave_user.id)),
        &admin,
    )
    .json(&json!({ "role": "admin" }))
    .send()
    .unwrap();
    assert!(r.status().is_success());
    let all: Value = bearer(c.get(format!("{base}/api/v1/admin/mail/groups")), &admin)
        .send()
        .unwrap()
        .json()
        .unwrap();
    let abuse = all
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["systemRole"] == "abuse")
        .expect("abuse@ is a system group")
        .clone();
    assert_eq!(abuse["postPolicy"], "anyone");
    let abuse_id = abuse["id"].as_str().unwrap();
    let abuse_address = abuse["address"].as_str().unwrap();
    let r = bearer(
        c.put(format!("{base}/api/v1/mail/groups/{abuse_id}/members")),
        &admin,
    )
    .json(&json!({ "members": [] }))
    .send()
    .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.json::<Value>().unwrap()["goesToAdministrators"], true);
    let report = format!("abuse-{tag}@sender.test");
    let complaint = format!(
        "From: reporter@sender.test\r\nTo: {abuse_address}\r\nSubject: Spam\r\nMessage-ID: <{report}>\r\n\r\nspam report\r\n"
    );
    assert_eq!(
        smtp_send(&smtp_address, abuse_address, &complaint),
        (250, 250)
    );
    wait_for(&c, &base, &dave_user, &report);
    assert_eq!(
        bearer(
            c.delete(format!("{base}/api/v1/admin/mail/groups/{abuse_id}")),
            &admin
        )
        .send()
        .unwrap()
        .status(),
        400,
        "a role address stays"
    );
    let r = bearer(
        c.put(format!("{base}/api/v1/mail/groups/{abuse_id}/members")),
        &admin,
    )
    .json(&json!({ "members": [{ "accountId": carol_user.id, "role": "member" }] }))
    .send()
    .unwrap();
    assert_eq!(r.status(), 200);
    let second = format!("abuse2-{tag}@sender.test");
    let complaint = complaint.replace(&report, &second);
    assert_eq!(
        smtp_send(&smtp_address, abuse_address, &complaint),
        (250, 250)
    );
    wait_for(&c, &base, &carol_user, &second);
    std::thread::sleep(Duration::from_secs(2));
    assert!(messages(&c, &base, &dave_user.token)
        .iter()
        .all(|m| m["messageId"] != second.as_str()));
    // Leave the role group as it was, for the other tests.
    let r = bearer(
        c.put(format!("{base}/api/v1/mail/groups/{abuse_id}/members")),
        &admin,
    )
    .json(&json!({ "members": [] }))
    .send()
    .unwrap();
    assert_eq!(r.status(), 200);

    // security.txt names security@.
    let text = c
        .get(format!("{base}/.well-known/security.txt"))
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(
        text.contains(&format!("Contact: mailto:security@{domain}")),
        "{text}"
    );
    assert!(text.contains("Expires: "));

    // Deleting the list frees its name; members keep what they received.
    assert_eq!(
        bearer(
            c.delete(format!("{base}/api/v1/admin/mail/groups/{id}")),
            &admin
        )
        .send()
        .unwrap()
        .status(),
        204
    );
    assert_eq!(create(&name).status(), 200);
}

/// A shared mailbox's key list as a manager's browser signs it with the
/// group's signing key: `keys` (the new one primary), after `previous`.
fn group_list(
    signer: &kutup_crypto::mail_group::GroupSigningKey,
    address: &str,
    previous: Option<&mail_key::SignedMailKeyListV1>,
    keys: Vec<MailKeyEntryV1>,
) -> mail_key::SignedMailKeyListV1 {
    let hex32 = |value: String| -> [u8; 32] { hex::decode(value).unwrap().try_into().unwrap() };
    let mut keys = keys;
    keys.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
    MailKeyListV1 {
        incarnation_id: hex32(
            kutup_crypto::identity::incarnation_id_from_authority_public(&signer.public_key),
        ),
        authority_key_id: hex32(kutup_crypto::identity::authority_key_id_from_public(
            &signer.public_key,
        )),
        address: address.to_string(),
        sequence: previous.map_or(1, |list| list.list.sequence + 1),
        previous_hash: previous.map(mail_key::SignedMailKeyListV1::hash),
        issued_at: "2026-10-16T12:00:00Z".into(),
        keys,
    }
    .sign(&signer.signing_key())
    .unwrap()
}

/// A shared mailbox key share for `member`, as a browser makes it: sealed
/// to their account key, for the group `group_id`.
fn share_for(group_secret: &[u8], group_id: &str, member: &User) -> Value {
    let incarnation = member.identity.incarnation_id();
    json!({
        "accountId": member.id,
        "share": b64(&mail_key::seal_group_key_share(
            group_secret,
            group_id,
            &mail_key::GroupShareMember { account: &member.person, incarnation_id: &incarnation },
            &member.identity.drive_xwing_public_key(),
        )
        .unwrap()),
    })
}

#[test]
fn shared_mailboxes() {
    let (Ok(base), Ok(smtp_address), Ok(admin)) = (
        std::env::var("KUTUP_LIVE_SERVER"),
        std::env::var("KUTUP_LIVE_SMTP"),
        std::env::var("KUTUP_LIVE_ADMIN"),
    ) else {
        eprintln!("KUTUP_LIVE_SERVER / KUTUP_LIVE_SMTP / KUTUP_LIVE_ADMIN not set; skipping");
        return;
    };
    let c = client();
    let (username, password) = admin
        .split_once(':')
        .expect("KUTUP_LIVE_ADMIN is username:password");
    let admin = common::admin_token(&c, &base, password, username);
    let (alice_user, bob_user, carol_user) = (
        register(&c, &base),
        register(&c, &base),
        register(&c, &base),
    );
    let alice = set_up_address(&c, &base, &alice_user);
    // Bob's address gets its key (he receives the mailbox's mail); his share
    // of the mailbox's key is sealed to his account key, not to it.
    set_up_address(&c, &base, &bob_user);
    let carol = set_up_address(&c, &base, &carol_user);
    let domain = alice.address.split_once('@').unwrap().1.to_string();
    let tag = uuid::Uuid::new_v4().simple().to_string();
    let name = format!("hr-{}", &tag[..8]);
    let hr = format!("{name}@{domain}");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;

    // Made with its key, a share for its owner; without one it is refused.
    let first = mail_key::generate_address_key(&hr, now).unwrap();
    // The group's id is drawn by the browser: its key shares are bound to it.
    let id = uuid::Uuid::new_v4().to_string();
    let create = |group_key: Value| {
        bearer(c.post(format!("{base}/api/v1/admin/mail/groups")), &admin)
            .json(&json!({
                "id": id, "name": name, "displayName": "HR", "kind": "shared", "postPolicy": "anyone",
                "storageQuotaBytes": 10_000_000, "owners": [alice_user.id], "groupKey": group_key,
            }))
            .send()
            .unwrap()
    };
    assert_eq!(create(Value::Null).status(), 400);
    // Its key lists are signed by the group's own signing key, its owner's:
    // never by the server.
    let signer = kutup_crypto::mail_group::GroupSigningKey::generate();
    let first_entry = MailKeyEntryV1::v4(
        first.fingerprint,
        first.sha256_fingerprint,
        true,
        DEFAULT_FLAGS,
    );
    let list1 = group_list(&signer, &hr, None, vec![first_entry.clone()]);
    let incarnation = alice_user.identity.incarnation_id();
    let first_key = json!({
        "publicKey": b64(&first.public_key),
        "shares": [share_for(&first.secret_key, &id, &alice_user)],
        "keyList": { "data": b64(&list1.data), "signature": b64(&list1.signature) },
    });
    // Without its signer: refused.
    assert_eq!(create(first_key.clone()).status(), 400);
    let mut with_signer = first_key;
    with_signer["signer"] = json!({
        "publicKey": b64(&signer.public_key),
        "shares": [{
            "accountId": alice_user.id,
            "share": b64(&kutup_crypto::mail_group::seal_group_signing_share(
                &signer,
                &id,
                &mail_key::GroupShareMember { account: &alice_user.person, incarnation_id: &incarnation },
                &alice_user.identity.drive_xwing_public_key(),
            ).unwrap()),
        }],
    });
    let r = create(with_signer);
    assert_eq!(r.status(), 200, "create shared mailbox");
    assert_eq!(r.json::<Value>().unwrap()["group"]["id"], id.as_str());

    // Its key is published with the chain its signer signed.
    let lookup: Value = bearer(
        c.get(format!("{base}/api/v1/mail/keys?email={hr}")),
        &bob_user.token,
    )
    .send()
    .unwrap()
    .json()
    .unwrap();
    // A shared mailbox is no account: its chain names its signer.
    assert!(lookup.get("accountId").is_none(), "{lookup}");
    assert!(
        lookup.get("accountAuthorityPublicKey").is_none(),
        "{lookup}"
    );
    assert_eq!(lookup["groupId"], id.as_str());
    assert_eq!(lookup["firstSigner"], b64(&signer.public_key));
    assert_eq!(
        lookup["keys"][0]["fingerprint"],
        hex::encode(first.fingerprint)
    );
    let authority = signer.public_key;
    let list_data = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        lookup["keyLists"][0]["data"].as_str().unwrap(),
    )
    .unwrap();
    let list_signature = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        lookup["keyLists"][0]["signature"].as_str().unwrap(),
    )
    .unwrap();
    let list =
        mail_key::SignedMailKeyListV1::verify(&list_data, &list_signature, &authority).unwrap();
    assert_eq!(list.list.address, hr);

    // Mail from outside: one copy, owned by the mailbox.
    let message_id = format!("hr-{tag}@sender.test");
    let message = format!(
        "From: applicant@sender.test\r\nTo: {hr}\r\nSubject: Application\r\nMessage-ID: <{message_id}>\r\n\r\nMy CV {tag}\r\n"
    );
    assert_eq!(smtp_send(&smtp_address, &hr, &message), (250, 250));
    // Received mail may be filed under Spam (no SPF or DKIM in the gate).
    let in_group = |user: &User, folder_name: &str| -> Vec<Value> {
        let folders: &[&str] = if folder_name == "inbox" {
            &["inbox", "spam"]
        } else {
            &[folder_name]
        };
        folders
            .iter()
            .flat_map(|folder_name| {
                let page: Value = bearer(
                    c.get(format!(
                        "{base}/api/v1/mail/messages?folder={folder_name}&group={id}"
                    )),
                    &user.token,
                )
                .send()
                .unwrap()
                .json()
                .unwrap();
                page["messages"].as_array().cloned().unwrap_or_default()
            })
            .collect()
    };
    let deadline = Instant::now() + Duration::from_secs(90);
    let row = loop {
        if let Some(row) = in_group(&alice_user, "inbox")
            .into_iter()
            .find(|m| m["messageId"] == message_id.as_str())
        {
            break row;
        }
        assert!(Instant::now() < deadline, "the application never arrived");
        std::thread::sleep(Duration::from_secs(1));
    };
    let content = |user: &User, row: &Value| {
        bearer(
            c.get(format!(
                "{base}/api/v1/mail/messages/{}/content?group={id}",
                row["id"].as_str().unwrap()
            )),
            &user.token,
        )
        .send()
        .unwrap()
    };
    let stored = content(&alice_user, &row).bytes().unwrap();
    let opened = mail_key::decrypt(&first.secret_key, &stored, None).unwrap();
    assert!(String::from_utf8_lossy(&opened.data).contains(&format!("My CV {tag}")));
    // Not for a non-member, nor in anyone's own mailbox.
    assert_eq!(content(&bob_user, &row).status(), 404);
    assert!(messages(&c, &base, &alice_user.token)
        .iter()
        .all(|m| m["messageId"] != message_id.as_str()));

    // Bob joins with a share of the key; without one he is refused.
    let set_members = |members: Value, extra: Value| {
        let mut body = json!({ "members": members });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        bearer(
            c.put(format!("{base}/api/v1/mail/groups/{id}/members")),
            &alice_user.token,
        )
        .json(&body)
        .send()
        .unwrap()
    };
    let both = json!([
        { "accountId": alice_user.id, "role": "owner", "canSendAs": true },
        { "accountId": bob_user.id, "role": "member" },
    ]);
    assert_eq!(code(set_members(both.clone(), json!({}))).1, "sharesNeeded");
    let bob_share = json!({ "groupFingerprint": hex::encode(first.fingerprint) });
    let mut bob_share = bob_share.as_object().unwrap().clone();
    bob_share.extend(
        share_for(&first.secret_key, &id, &bob_user)
            .as_object()
            .unwrap()
            .clone(),
    );
    assert_eq!(
        set_members(both.clone(), json!({ "keyShares": [bob_share] })).status(),
        200
    );
    let keys: Value = bearer(
        c.get(format!("{base}/api/v1/mail/groups/{id}/keys")),
        &bob_user.token,
    )
    .send()
    .unwrap()
    .json()
    .unwrap();
    let share = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        keys["keys"][0]["share"].as_str().unwrap(),
    )
    .unwrap();
    let bobs_key = mail_key::open_group_key_share(
        &share,
        &id,
        &first.fingerprint,
        &bob_user.person,
        bob_user.identity.drive_xwing_private_key(),
    )
    .unwrap();
    assert!(mail_key::decrypt(&bobs_key, &content(&bob_user, &row).bytes().unwrap(), None).is_ok());

    // Bob renames: his share is sealed to his account, not to an address, so
    // he still opens the mailbox (docs/plans/account-ids.md).
    let renamed =
        common::rename_account(&c, &base, &bob_user, &format!("bobby-{}", &tag[..8]), false);
    assert!(
        renamed.status.is_success(),
        "Bob's rename: {}",
        renamed.body
    );
    let keys: Value = bearer(
        c.get(format!("{base}/api/v1/mail/groups/{id}/keys")),
        &bob_user.token,
    )
    .send()
    .unwrap()
    .json()
    .unwrap();
    let share = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        keys["keys"][0]["share"]
            .as_str()
            .expect("Bob keeps his share after renaming"),
    )
    .unwrap();
    let after_rename = mail_key::open_group_key_share(
        &share,
        &id,
        &first.fingerprint,
        &bob_user.person,
        bob_user.identity.drive_xwing_private_key(),
    )
    .unwrap();
    assert!(mail_key::decrypt(
        &after_rename,
        &content(&bob_user, &row).bytes().unwrap(),
        None
    )
    .is_ok());

    // Shared state: Bob reads it, Alice sees it read.
    let r = bearer(
        c.patch(format!("{base}/api/v1/mail/messages")),
        &bob_user.token,
    )
    .json(&json!({ "ids": [row["id"]], "seen": true, "group": id }))
    .send()
    .unwrap();
    assert_eq!(r.json::<Value>().unwrap()["updated"], 1);
    let seen = in_group(&alice_user, "inbox")
        .into_iter()
        .find(|m| m["messageId"] == message_id.as_str())
        .unwrap();
    assert_eq!(seen["seen"], true);

    // Writing as the mailbox needs the right; Carol gets it From hr@.
    let reply_id = format!("reply-{tag}@{domain}");
    let reply = format!(
        "From: HR <{hr}>\r\nTo: {}\r\nSubject: Re: Application\r\nMessage-ID: <{reply_id}>\r\n\r\nThank you {tag}\r\n",
        carol.address
    );
    let split = mail_key::encrypt_split(
        &[&first.public_key, &carol.public_key],
        &bobs_key,
        reply.as_bytes(),
    )
    .unwrap();
    let send_as = |user: &User| {
        let meta = serde_json::to_vec(&json!({
            "subject": "Re: Application",
            "fromName": "HR",
            "to": [{ "address": carol.address }],
            "messageId": reply_id,
            "fromGroup": id,
            "keyPackets": { "self": b64(&split.key_packets[0]), carol.address.clone(): b64(&split.key_packets[1]) },
        }))
        .unwrap();
        bearer(c.post(format!("{base}/api/v1/mail/send")), &user.token)
            .multipart(form(vec![
                ("meta", meta),
                ("data", split.data_packet.clone()),
            ]))
            .send()
            .unwrap()
    };
    assert_eq!(code(send_as(&bob_user)), (403, "notAllowedToSendAs".into()));
    let with_right = json!([
        { "accountId": alice_user.id, "role": "owner", "canSendAs": true },
        { "accountId": bob_user.id, "role": "member", "canSendAs": true },
    ]);
    assert_eq!(set_members(with_right.clone(), json!({})).status(), 200);
    let r = send_as(&bob_user);
    assert_eq!(r.status(), 200, "send as the mailbox");
    let sent = send_result(r);
    assert_eq!(sent["message"]["folder"], "sent");
    assert!(in_group(&alice_user, "sent")
        .iter()
        .any(|m| m["messageId"] == reply_id.as_str()));
    let carols = wait_for(&c, &base, &carol_user, &reply_id);
    assert_eq!(carols["from"]["address"], hr.as_str());
    assert!(open_row(&c, &base, &carol_user, &carol, &carols).contains(&format!("Thank you {tag}")));

    // Carol writes to the mailbox, end to end with its key.
    let carol_id = format!("carol-{tag}@{domain}");
    let to_hr = format!(
        "From: {}\r\nTo: {hr}\r\nSubject: Thanks\r\nMessage-ID: <{carol_id}>\r\n\r\nThanks back {tag}\r\n",
        carol.address
    );
    let split = mail_key::encrypt_split(
        &[&carol.public_key, &first.public_key],
        &carol.secret_key,
        to_hr.as_bytes(),
    )
    .unwrap();
    let meta = serde_json::to_vec(&json!({
        "subject": "Thanks",
        "to": [{ "address": hr }],
        "messageId": carol_id,
        "keyPackets": { "self": b64(&split.key_packets[0]), hr.clone(): b64(&split.key_packets[1]) },
    }))
    .unwrap();
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/send")),
        &carol_user.token,
    )
    .multipart(form(vec![
        ("meta", meta),
        ("data", split.data_packet.clone()),
    ]))
    .send()
    .unwrap();
    assert_eq!(r.status(), 200, "send to the mailbox");
    let thanks = in_group(&alice_user, "inbox")
        .into_iter()
        .find(|m| m["messageId"] == carol_id.as_str())
        .expect("Carol's mail in the mailbox");
    assert_eq!(thanks["protection"], "endToEnd");

    // Bob leaves: only with a new key, which he never gets.
    let alice_only = json!([{ "accountId": alice_user.id, "role": "owner", "canSendAs": true }]);
    assert_eq!(
        code(set_members(alice_only.clone(), json!({}))).1,
        "newKeyNeeded"
    );
    // Newer than the first key, but never ahead of the clock: a key dated
    // after its own self-signatures (made at the real time) is unusable to
    // GnuPG ("public key is 1 second newer than the signature").
    let later = loop {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        if secs > now {
            break secs;
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    let second = mail_key::generate_address_key(&hr, later).unwrap();
    let list2 = group_list(
        &signer,
        &hr,
        Some(&list),
        vec![
            MailKeyEntryV1 {
                primary: false,
                flags: DEFAULT_FLAGS & !mail_key::FLAG_NOT_OBSOLETE,
                ..first_entry
            },
            MailKeyEntryV1::v4(
                second.fingerprint,
                second.sha256_fingerprint,
                true,
                DEFAULT_FLAGS,
            ),
        ],
    );
    let r = set_members(
        alice_only,
        json!({ "newKey": {
            "publicKey": b64(&second.public_key),
            "shares": [share_for(&second.secret_key, &id, &alice_user)],
            "keyList": { "data": b64(&list2.data), "signature": b64(&list2.signature) },
        } }),
    );
    assert_eq!(r.status(), 200, "remove with a new key");
    assert_eq!(
        bearer(
            c.get(format!("{base}/api/v1/mail/groups/{id}/keys")),
            &bob_user.token
        )
        .send()
        .unwrap()
        .status(),
        404
    );
    let new_id = format!("hr2-{tag}@sender.test");
    let later = message.replace(&message_id, &new_id);
    assert_eq!(smtp_send(&smtp_address, &hr, &later), (250, 250));
    let deadline = Instant::now() + Duration::from_secs(90);
    let row = loop {
        if let Some(row) = in_group(&alice_user, "inbox")
            .into_iter()
            .find(|m| m["messageId"] == new_id.as_str())
        {
            break row;
        }
        assert!(
            Instant::now() < deadline,
            "the second application never arrived"
        );
        std::thread::sleep(Duration::from_secs(1));
    };
    let stored = content(&alice_user, &row).bytes().unwrap();
    assert!(mail_key::decrypt(&second.secret_key, &stored, None).is_ok());
    assert!(
        mail_key::decrypt(&first.secret_key, &stored, None).is_err(),
        "the old key cannot read new mail"
    );

    // An OpenPGP user outside finds the mailbox's key through WKD and
    // writes to it end to end; its members open it with the group key.
    if let Ok(home) = std::env::var("KUTUP_LIVE_GPG_HOME") {
        let local = hr.split_once('@').unwrap().0;
        let wkd = c
            .get(format!(
                "{base}/.well-known/openpgpkey/hu/{}?l={local}",
                wkd_hash(local)
            ))
            .send()
            .unwrap();
        assert_eq!(wkd.status(), 200, "WKD serves the mailbox's key");
        let published = wkd.bytes().unwrap();
        assert!(
            published
                .windows(second.public_key.len())
                .any(|w| w == second.public_key.as_slice()),
            "the current key is published"
        );
        let (ok, _, err) = gpg(&home, &["--import"], &published);
        assert!(ok, "import the mailbox's key: {err}");
        let (ok, encrypted, err) = gpg(
            &home,
            &["--armor", "--encrypt", "-r", &hr],
            format!("Content-Type: text/plain; charset=utf-8\r\n\r\nFrom GnuPG {tag}\r\n")
                .as_bytes(),
        );
        assert!(ok, "GnuPG encrypts to the mailbox: {err}");
        let pgp_id = format!("gpg-hr-{tag}@outside.test");
        let message = pgp_mime(
            &format!("From: dave@outside.test\r\nTo: {hr}\r\nSubject: PGP to HR\r\nMessage-ID: <{pgp_id}>\r\n"),
            &String::from_utf8(encrypted).unwrap(),
        );
        assert_eq!(
            smtp_send(&smtp_address, &hr, &String::from_utf8(message).unwrap()),
            (250, 250)
        );
        let deadline = Instant::now() + Duration::from_secs(90);
        let row = loop {
            if let Some(row) = in_group(&alice_user, "inbox")
                .into_iter()
                .find(|m| m["messageId"] == pgp_id.as_str())
            {
                break row;
            }
            assert!(Instant::now() < deadline, "the PGP message never arrived");
            std::thread::sleep(Duration::from_secs(1));
        };
        assert_eq!(row["protection"], "endToEnd");
        let outer = mail_key::decrypt(
            &second.secret_key,
            &content(&alice_user, &row).bytes().unwrap(),
            None,
        )
        .unwrap();
        let outer = String::from_utf8(outer.data.to_vec()).unwrap();
        let start = outer.find("-----BEGIN PGP MESSAGE-----").unwrap();
        let end =
            outer.find("-----END PGP MESSAGE-----").unwrap() + "-----END PGP MESSAGE-----".len();
        let inner =
            mail_key::decrypt(&second.secret_key, &outer.as_bytes()[start..end], None).unwrap();
        assert!(String::from_utf8_lossy(&inner.data).contains(&format!("From GnuPG {tag}")));
    }

    // Deleting the mailbox takes its mail with it.
    assert_eq!(
        bearer(
            c.delete(format!("{base}/api/v1/admin/mail/groups/{id}")),
            &admin
        )
        .send()
        .unwrap()
        .status(),
        204
    );
    assert_eq!(content(&alice_user, &row).status(), 404);
}

/// The WKD hash of a local part: z-base-32 of its SHA-1.
fn wkd_hash(local: &str) -> String {
    use sha1::Digest as _;
    const ALPHABET: &[u8; 32] = b"ybndrfg8ejkmcpqxot1uwisza345h769";
    let digest = sha1::Sha1::digest(local.to_lowercase().as_bytes());
    let (mut out, mut buffer, mut bits) = (String::new(), 0u32, 0u32);
    for byte in digest {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

#[test]
fn mail_settings_all_mail_and_emptying() {
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        eprintln!("KUTUP_LIVE_SERVER not set; skipping");
        return;
    };
    let c = client();
    let user = register(&c, &base);
    let address = set_up_address(&c, &base, &user);
    let me = vec![address.address.clone()];
    // The defaults, as Proton's: no auto-delete, All mail with Spam and Trash.
    let settings: Value = bearer(c.get(format!("{base}/api/v1/mail/settings")), &user.token)
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(
        settings,
        json!({ "autoDeleteDays": 0, "almostAllMail": false, "viewLayout": "column", "density": "comfortable", "composerMode": "popup", "viewMode": "conversation", "signOutside": true, "attachPublicKey": false, "pgpScheme": "pgpMime", "confirmLink": true, "pageSize": 50, "spamAction": "ask", "remoteImages": "ask", "imageProxy": true, "embeddedImages": true, "removeImageMetadata": true, "delaySendSeconds": 10, "draftType": "html", "textDirection": "ltr", "fontFace": "arial", "fontSize": 14, "unreadFavicon": false, "keepMovedSent": false })
    );
    // Proton's page sizes only.
    let r = bearer(c.patch(format!("{base}/api/v1/mail/settings")), &user.token)
        .json(&json!({ "spamAction": "always" }))
        .send()
        .unwrap();
    assert_eq!(r.status(), 400);
    for (size, status) in [(100, 200), (75, 400)] {
        let r = bearer(c.patch(format!("{base}/api/v1/mail/settings")), &user.token)
            .json(&json!({ "pageSize": size }))
            .send()
            .unwrap();
        assert_eq!(r.status(), status, "page size {size}");
    }
    let r = bearer(c.patch(format!("{base}/api/v1/mail/settings")), &user.token)
        .json(&json!({ "autoDeleteDays": 7 }))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);
    let r = bearer(c.patch(format!("{base}/api/v1/mail/settings")), &user.token)
        .json(&json!({ "density": "tiny" }))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);

    // Two messages to self (two copies each); one received copy into the Trash.
    for body in ["one", "two"] {
        assert!(send_plain(&c, &base, &user, &address, &me, body)
            .status()
            .is_success());
    }
    // Keep messages in Sent (Proton's ShowMoved): sent mail filed in the
    // Archive leaves Sent, and comes back to it with the setting on.
    let sent = folder(&c, &base, &user.token, "sent");
    assert_eq!(sent.len(), 2);
    let archived = sent[0]["id"].as_str().unwrap().to_string();
    let r = bearer(c.patch(format!("{base}/api/v1/mail/messages")), &user.token)
        .json(&json!({ "ids": [archived], "folder": "archive" }))
        .send()
        .unwrap();
    assert!(r.status().is_success());
    assert_eq!(folder(&c, &base, &user.token, "sent").len(), 1);
    let r = bearer(c.patch(format!("{base}/api/v1/mail/settings")), &user.token)
        .json(&json!({ "keepMovedSent": true }))
        .send()
        .unwrap();
    assert_eq!(r.json::<Value>().unwrap()["keepMovedSent"], true);
    let sent = folder(&c, &base, &user.token, "sent");
    assert_eq!(sent.len(), 2, "the archived sent message shows in Sent");
    assert!(sent
        .iter()
        .any(|m| m["id"] == archived.as_str() && m["folder"] == "archive"));
    // Received copies never show there.
    assert!(sent.iter().all(|m| m["direction"] == "outbound"));

    let inbox = folder(&c, &base, &user.token, "inbox");
    let trashed = inbox[0]["id"].as_str().unwrap().to_string();
    let r = bearer(c.patch(format!("{base}/api/v1/mail/messages")), &user.token)
        .json(&json!({ "ids": [trashed], "folder": "trash" }))
        .send()
        .unwrap();
    assert!(r.status().is_success());
    let all = |c: &Client| folder(c, &base, &user.token, "all");
    assert!(
        all(&c).iter().any(|m| m["id"] == trashed.as_str()),
        "All mail has the Trash by default"
    );
    let r = bearer(c.patch(format!("{base}/api/v1/mail/settings")), &user.token)
        .json(&json!({ "almostAllMail": true, "autoDeleteDays": 30, "viewLayout": "row", "density": "compact", "composerMode": "maximized", "viewMode": "message", "signOutside": false, "attachPublicKey": true, "pgpScheme": "inline", "confirmLink": false, "pageSize": 200, "spamAction": "spamAndUnsubscribe", "remoteImages": "always", "delaySendSeconds": 20, "draftType": "plain", "textDirection": "rtl", "fontFace": "georgia", "fontSize": 18, "unreadFavicon": true }))
        .send()
        .unwrap();
    assert_eq!(
        r.json::<Value>().unwrap(),
        json!({ "autoDeleteDays": 30, "almostAllMail": true, "viewLayout": "row", "density": "compact", "composerMode": "maximized", "viewMode": "message", "signOutside": false, "attachPublicKey": true, "pgpScheme": "inline", "confirmLink": false, "pageSize": 200, "spamAction": "spamAndUnsubscribe", "remoteImages": "always", "imageProxy": true, "embeddedImages": true, "removeImageMetadata": true, "delaySendSeconds": 20, "draftType": "plain", "textDirection": "rtl", "fontFace": "georgia", "fontSize": 18, "unreadFavicon": true, "keepMovedSent": true })
    );
    assert!(
        all(&c).iter().all(|m| m["id"] != trashed.as_str()),
        "Almost all mail leaves the Trash out"
    );

    // Empty the Trash: the message is gone for good and its storage freed.
    let used = common::used(&c, &base, &user.token);
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/messages/empty")),
        &user.token,
    )
    .json(&json!({ "folder": "trash" }))
    .send()
    .unwrap();
    assert_eq!(r.json::<Value>().unwrap()["updated"], 1);
    assert!(folder(&c, &base, &user.token, "trash").is_empty());
    assert!(common::used(&c, &base, &user.token) < used);
    // Only Trash and Spam are emptied.
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/messages/empty")),
        &user.token,
    )
    .json(&json!({ "folder": "inbox" }))
    .send()
    .unwrap();
    assert_eq!(r.status().as_u16(), 400);
    assert_eq!(folder(&c, &base, &user.token, "inbox").len(), 1);
}

#[test]
fn block_spam_and_allow_lists() {
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        eprintln!("KUTUP_LIVE_SERVER not set; skipping");
        return;
    };
    let c = client();
    let alice = register(&c, &base);
    let alice_address = set_up_address(&c, &base, &alice);
    let bob = register(&c, &base);
    let bob_address = set_up_address(&c, &base, &bob);
    let domain = bob_address.address.split_once('@').unwrap().1.to_string();
    let rules = |patterns: &[&str], kind: &str| {
        let r = bearer(
            c.post(format!("{base}/api/v1/mail/sender-rules")),
            &alice.token,
        )
        .json(&json!({ "patterns": patterns, "kind": kind }))
        .send()
        .unwrap();
        assert!(r.status().is_success(), "rules: {}", r.status());
        r.json::<Value>().unwrap()
    };
    let subjects = |folder_name: &str| -> Vec<String> {
        folder(&c, &base, &alice.token, folder_name)
            .iter()
            .filter(|m| m["from"]["address"] == bob_address.address.as_str())
            .map(|m| m["subject"].as_str().unwrap_or_default().to_string())
            .collect()
    };
    // Bob writes to Alice, encrypted to her key and his own, as Mail does.
    let send = |body: &str| {
        let message_id = format!("{}@{domain}", uuid::Uuid::new_v4().simple());
        let mime = format!(
            "From: {}\r\nTo: {}\r\nSubject: lists\r\nMessage-ID: <{message_id}>\r\n\r\n{body}\r\n",
            bob_address.address, alice_address.address
        );
        let split = mail_key::encrypt_split(
            &[&alice_address.public_key, &bob_address.public_key],
            &bob_address.secret_key,
            mime.as_bytes(),
        )
        .unwrap();
        let meta = json!({
            "to": [{ "address": alice_address.address }],
            "subject": "lists",
            "messageId": message_id,
            "keyPackets": { "self": b64(&split.key_packets[1]), alice_address.address.clone(): b64(&split.key_packets[0]) },
        });
        let r = bearer(c.post(format!("{base}/api/v1/mail/send")), &bob.token)
            .multipart(form(vec![
                ("meta", serde_json::to_vec(&meta).unwrap()),
                ("data", split.data_packet),
            ]))
            .send()
            .unwrap();
        assert!(r.status().is_success(), "send: {}", r.status());
        // The sender is told it was delivered, blocked or not (as Proton).
        let result = send_result(r);
        assert_eq!(result["recipients"][0]["status"], "delivered", "{result}");
    };

    // Blocked: accepted and not stored, nothing charged.
    let used_before = common::used(&c, &base, &alice.token);
    let blocked = rules(&[&bob_address.address.to_uppercase()], "block");
    assert_eq!(blocked[0]["pattern"], bob_address.address.as_str());
    send("blocked");
    assert!(
        subjects("inbox").is_empty() && subjects("spam").is_empty() && subjects("trash").is_empty()
    );
    assert_eq!(common::used(&c, &base, &alice.token), used_before);

    // Moved to spam (one entry per address: the block becomes spam).
    let spam = rules(&[&bob_address.address], "spam");
    assert_eq!(spam[0]["id"], blocked[0]["id"]);
    send("spam");
    assert_eq!(subjects("spam").len(), 1);
    assert!(subjects("inbox").is_empty());

    // The whole domain blocked, but Bob's address allowed: the address wins.
    rules(&[&format!("@{domain}")], "block");
    rules(&[&bob_address.address], "allow");
    send("allowed");
    assert_eq!(subjects("inbox").len(), 1);

    // Unblock (delete the entries): mail arrives as usual.
    let list: Value = bearer(
        c.get(format!("{base}/api/v1/mail/sender-rules")),
        &alice.token,
    )
    .send()
    .unwrap()
    .json()
    .unwrap();
    assert_eq!(list.as_array().unwrap().len(), 2);
    let ids: Vec<Value> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].clone())
        .collect();
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/sender-rules/delete")),
        &alice.token,
    )
    .json(&json!({ "ids": ids }))
    .send()
    .unwrap();
    assert_eq!(r.status().as_u16(), 204);
    send("after");
    assert_eq!(subjects("inbox").len(), 2);
    // Not an address or domain: refused.
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/sender-rules")),
        &alice.token,
    )
    .json(&json!({ "patterns": ["not a domain"], "kind": "block" }))
    .send()
    .unwrap();
    assert_eq!(r.status().as_u16(), 400);
}

/// Encrypt off, Sign on (docs/plans/mail-encrypt-sign.md): Bob sends Alice a
/// readable, signed message; the server encrypts it to her on arrival
/// (zero-access), and the signature checks against Bob's key.
#[test]
fn encrypt_off_sign_on_between_kutup_users() {
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        eprintln!("KUTUP_LIVE_SERVER not set; skipping");
        return;
    };
    let c = client();
    let alice = register(&c, &base);
    let alice_address = set_up_address(&c, &base, &alice);
    let bob = register(&c, &base);
    let bob_address = set_up_address(&c, &base, &bob);
    let domain = bob_address.address.split_once('@').unwrap().1.to_string();
    let message_id = format!("{}@{domain}", uuid::Uuid::new_v4().simple());
    // The signed part and its detached signature, as the composer builds them.
    let part = "Content-Type: text/plain; charset=utf-8\r\n\r\nSifresiz ama imzali.\r\n";
    let signature = mail_key::sign_detached(&bob_address.secret_key, part.as_bytes()).unwrap();
    let mime = format!(
        "From: {}\r\nTo: {}\r\nSubject: readable\r\nMessage-ID: <{message_id}>\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/signed; micalg=pgp-sha512; protocol=\"application/pgp-signature\"; boundary=\"s\"\r\n\r\n\
         --s\r\n{part}\r\n--s\r\nContent-Type: application/pgp-signature; name=\"signature.asc\"\r\n\r\n{signature}\r\n--s--\r\n",
        bob_address.address, alice_address.address
    );
    // Bob's own copy stays end to end: encrypted to his key only.
    let split = mail_key::encrypt_split(
        &[&bob_address.public_key],
        &bob_address.secret_key,
        mime.as_bytes(),
    )
    .unwrap();
    let meta = json!({
        "to": [{ "address": alice_address.address }],
        "subject": "readable",
        "messageId": message_id,
        "keyPackets": { "self": b64(&split.key_packets[0]) },
        "readable": [alice_address.address.to_uppercase()],
    });
    let r = bearer(c.post(format!("{base}/api/v1/mail/send")), &bob.token)
        .multipart(form(vec![
            ("meta", serde_json::to_vec(&meta).unwrap()),
            ("data", split.data_packet),
            ("mime", mime.clone().into_bytes()),
        ]))
        .send()
        .unwrap();
    assert!(
        r.status().is_success(),
        "send: {} {}",
        r.status(),
        r.text().unwrap_or_default()
    );

    let inbox = folder(&c, &base, &alice.token, "inbox");
    let message = inbox
        .iter()
        .find(|m| m["subject"] == "readable")
        .expect("delivered");
    assert_eq!(message["protection"], "zeroAccess");
    let stored = bearer(
        c.get(format!(
            "{base}/api/v1/mail/messages/{}/content",
            message["id"].as_str().unwrap()
        )),
        &alice.token,
    )
    .send()
    .unwrap()
    .bytes()
    .unwrap();
    let opened = mail_key::decrypt(&alice_address.secret_key, &stored, None).unwrap();
    assert_eq!(
        &opened.data[..],
        mime.as_bytes(),
        "stored exactly as sent, encrypted on arrival"
    );
    assert!(mail_key::verify_detached(
        signature.as_bytes(),
        part.as_bytes(),
        &bob_address.public_key
    )
    .unwrap());
    // Bob's Sent copy is end to end.
    let sent = folder(&c, &base, &bob.token, "sent");
    assert_eq!(
        sent.iter().find(|m| m["subject"] == "readable").unwrap()["protection"],
        "endToEnd"
    );

    // Readable without the readable message: refused.
    let split =
        mail_key::encrypt_split(&[&bob_address.public_key], &bob_address.secret_key, b"x").unwrap();
    let meta = json!({
        "to": [{ "address": alice_address.address }],
        "subject": "readable",
        "messageId": format!("{}@{domain}", uuid::Uuid::new_v4().simple()),
        "keyPackets": { "self": b64(&split.key_packets[0]) },
        "readable": [alice_address.address],
    });
    let r = bearer(c.post(format!("{base}/api/v1/mail/send")), &bob.token)
        .multipart(form(vec![
            ("meta", serde_json::to_vec(&meta).unwrap()),
            ("data", split.data_packet),
        ]))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);
}

#[test]
fn display_name_and_signature() {
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        eprintln!("KUTUP_LIVE_SERVER not set; skipping");
        return;
    };
    let c = client();
    let user = register(&c, &base);
    let address = set_up_address(&c, &base, &user);
    let identity: Value = bearer(c.get(format!("{base}/api/v1/mail/identity")), &user.token)
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(identity["address"], address.address.as_str());
    assert_eq!(
        identity["displayName"],
        address.address.split('@').next().unwrap(),
        "the username until a name is set"
    );
    assert_eq!(identity["signature"], "");
    let r = bearer(c.patch(format!("{base}/api/v1/mail/identity")), &user.token)
        .json(&json!({ "displayName": "  Ayşe Yılmaz ", "signature": "<p><strong>Ayşe</strong><br>Kutup</p>" }))
        .send()
        .unwrap();
    let saved: Value = r.json().unwrap();
    assert_eq!(saved["displayName"], "Ayşe Yılmaz");
    assert_eq!(saved["signature"], "<p><strong>Ayşe</strong><br>Kutup</p>");
    for bad in [
        json!({ "displayName": "x".repeat(101) }),
        json!({ "displayName": "a\nb" }),
        json!({ "signature": "x".repeat(10_001) }),
    ] {
        let r = bearer(c.patch(format!("{base}/api/v1/mail/identity")), &user.token)
            .json(&bad)
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 400, "{bad}");
    }
    // Only the name: the signature stays.
    let r = bearer(c.patch(format!("{base}/api/v1/mail/identity")), &user.token)
        .json(&json!({ "displayName": "" }))
        .send()
        .unwrap();
    let saved: Value = r.json().unwrap();
    assert_eq!(
        saved["displayName"],
        address.address.split('@').next().unwrap()
    );
    assert_eq!(saved["signature"], "<p><strong>Ayşe</strong><br>Kutup</p>");
}

#[test]
fn auto_reply_answers_once_per_sender() {
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        eprintln!("KUTUP_LIVE_SERVER not set; skipping");
        return;
    };
    let c = client();
    let alice = register(&c, &base);
    let alice_address = set_up_address(&c, &base, &alice);
    let bob = register(&c, &base);
    let bob_address = set_up_address(&c, &base, &bob);
    let domain = bob_address.address.split_once('@').unwrap().1.to_string();
    let put = |body: Value| {
        bearer(
            c.put(format!("{base}/api/v1/mail/auto-reply")),
            &alice.token,
        )
        .json(&body)
        .send()
        .unwrap()
    };
    let settings = |repeat: &str| {
        json!({
            "enabled": true, "repeat": repeat, "zone": "Europe/Istanbul",
            "messageHtml": "<p>Dışarıdayım.</p>", "messageText": "Dışarıdayım.",
        })
    };

    // Nothing saved yet.
    let none: Value = bearer(
        c.get(format!("{base}/api/v1/mail/auto-reply")),
        &alice.token,
    )
    .send()
    .unwrap()
    .json()
    .unwrap();
    assert_eq!(none, json!({ "settings": null, "active": false }));
    // Refused: an unknown zone, an end before the start, an empty message.
    let mut bad = settings("permanent");
    bad["zone"] = json!("Mars/Olympus");
    assert_eq!(put(bad).status(), 400);
    let mut bad = settings("fixed");
    bad["start"] = json!("2026-10-12T09:00");
    bad["end"] = json!("2026-10-12T08:00");
    assert_eq!(put(bad).status(), 400);
    let mut bad = settings("permanent");
    bad["messageText"] = json!(" ");
    assert_eq!(put(bad).status(), 400);
    let mut bad = settings("daily");
    bad["days"] = json!([7]);
    bad["startMinute"] = json!(0);
    bad["endMinute"] = json!(0);
    assert_eq!(put(bad).status(), 400);

    // On until turned off.
    let saved: Value = put(settings("permanent")).json().unwrap();
    assert_eq!(saved["active"], true, "{saved}");
    assert_eq!(saved["settings"]["repeat"], "permanent");

    // Bob writes to Alice, as Mail does.
    let send = |subject: &str| -> String {
        let message_id = format!("{}@{domain}", uuid::Uuid::new_v4().simple());
        let mime = format!(
            "From: {}\r\nTo: {}\r\nSubject: {subject}\r\nMessage-ID: <{message_id}>\r\n\r\nmerhaba\r\n",
            bob_address.address, alice_address.address
        );
        let split = mail_key::encrypt_split(
            &[&alice_address.public_key, &bob_address.public_key],
            &bob_address.secret_key,
            mime.as_bytes(),
        )
        .unwrap();
        let meta = json!({
            "to": [{ "address": alice_address.address }],
            "subject": subject,
            "messageId": message_id,
            "keyPackets": { "self": b64(&split.key_packets[1]), alice_address.address.clone(): b64(&split.key_packets[0]) },
        });
        let r = bearer(c.post(format!("{base}/api/v1/mail/send")), &bob.token)
            .multipart(form(vec![
                ("meta", serde_json::to_vec(&meta).unwrap()),
                ("data", split.data_packet),
            ]))
            .send()
            .unwrap();
        assert!(r.status().is_success(), "send: {}", r.status());
        message_id
    };
    let answers = |user: &User, name: &str| -> Vec<Value> {
        folder(&c, &base, &user.token, name)
            .into_iter()
            .filter(|m| {
                m["subject"]
                    .as_str()
                    .unwrap_or_default()
                    .starts_with("Auto: ")
            })
            .collect()
    };
    let wait_answers = |user: &User, name: &str, count: usize| -> Vec<Value> {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let found = answers(user, name);
            if found.len() >= count {
                return found;
            }
            assert!(
                Instant::now() < deadline,
                "{count} answers never reached {name}"
            );
            std::thread::sleep(Duration::from_millis(500));
        }
    };

    let first = send("Toplantı");
    let reply = wait_answers(&bob, "inbox", 1).remove(0);
    assert_eq!(reply["subject"], "Auto: Toplantı");
    assert_eq!(reply["inReplyTo"], first.as_str());
    assert_eq!(reply["protection"], "zeroAccess");
    assert_eq!(reply["from"]["address"], alice_address.address.as_str());
    let content = open_row(&c, &base, &bob, &bob_address, &reply);
    assert!(
        content.contains("Auto-Submitted: auto-replied"),
        "{content}"
    );
    // Alice keeps it in Sent, in the same thread as Bob's message.
    let kept = wait_answers(&alice, "sent", 1).remove(0);
    let original = wait_for(&c, &base, &alice, &first);
    assert_eq!(kept["threadId"], original["threadId"]);

    // Once per sender: a second message gets no answer.
    send("Yine ben");
    std::thread::sleep(Duration::from_secs(5));
    assert_eq!(answers(&bob, "inbox").len(), 1);
    // Bob's own auto-reply does not answer Alice's automatic one.
    let bob_put = bearer(c.put(format!("{base}/api/v1/mail/auto-reply")), &bob.token)
        .json(&settings("permanent"))
        .send()
        .unwrap();
    assert!(bob_put.status().is_success());

    // Saving starts it over; outside its period, nothing is sent.
    let mut past = settings("fixed");
    past["start"] = json!("2020-01-01T00:00");
    past["end"] = json!("2020-01-08T00:00");
    let saved: Value = put(past).json().unwrap();
    assert_eq!(saved["active"], false);
    assert_eq!(saved["settings"]["start"], "2020-01-01T00:00");
    send("Geçmiş");
    std::thread::sleep(Duration::from_secs(5));
    assert_eq!(answers(&bob, "inbox").len(), 1);
    // Back on: Bob is answered again, and Bob's auto-reply stays quiet.
    put(settings("permanent"));
    send("Yeniden");
    wait_answers(&bob, "inbox", 2);
    std::thread::sleep(Duration::from_secs(3));
    assert!(answers(&alice, "inbox").is_empty());

    // Mail a Kutup user sent with Encrypt off (readable on the way) is
    // answered too.
    let carol = register(&c, &base);
    let carol_address = set_up_address(&c, &base, &carol);
    let message_id = format!("{}@{domain}", uuid::Uuid::new_v4().simple());
    let mime = format!(
        "From: {}\r\nTo: {}\r\nSubject: Okunur\r\nMessage-ID: <{message_id}>\r\n\r\nmerhaba\r\n",
        carol_address.address, alice_address.address
    );
    let split = mail_key::encrypt_split(
        &[&carol_address.public_key],
        &carol_address.secret_key,
        mime.as_bytes(),
    )
    .unwrap();
    let meta = json!({
        "to": [{ "address": alice_address.address }],
        "subject": "Okunur",
        "messageId": message_id,
        "keyPackets": { "self": b64(&split.key_packets[0]) },
        "readable": [alice_address.address],
    });
    let r = bearer(c.post(format!("{base}/api/v1/mail/send")), &carol.token)
        .multipart(form(vec![
            ("meta", serde_json::to_vec(&meta).unwrap()),
            ("data", split.data_packet),
            ("mime", mime.into_bytes()),
        ]))
        .send()
        .unwrap();
    assert!(r.status().is_success(), "send: {}", r.status());
    let reply = wait_answers(&carol, "inbox", 1).remove(0);
    assert_eq!(reply["subject"], "Auto: Okunur");
}

#[test]
fn conversations_group_a_thread_in_one_row() {
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        eprintln!("KUTUP_LIVE_SERVER not set; skipping");
        return;
    };
    let c = client();
    let alice = register(&c, &base);
    let alice_address = set_up_address(&c, &base, &alice);
    let bob = register(&c, &base);
    let bob_address = set_up_address(&c, &base, &bob);
    let domain = bob_address.address.split_once('@').unwrap().1.to_string();
    // Bob writes to Alice; `parent` makes it a reply in that thread.
    let send = |subject: &str, parent: Option<&str>| -> String {
        let message_id = format!("{}@{domain}", uuid::Uuid::new_v4().simple());
        let mime = format!(
            "From: {}\r\nTo: {}\r\nSubject: {subject}\r\nMessage-ID: <{message_id}>\r\n\r\nbody\r\n",
            bob_address.address, alice_address.address
        );
        let split = mail_key::encrypt_split(
            &[&alice_address.public_key, &bob_address.public_key],
            &bob_address.secret_key,
            mime.as_bytes(),
        )
        .unwrap();
        let mut meta = json!({
            "to": [{ "address": alice_address.address }],
            "subject": subject,
            "messageId": message_id,
            "keyPackets": { "self": b64(&split.key_packets[1]), alice_address.address.clone(): b64(&split.key_packets[0]) },
        });
        if let Some(parent) = parent {
            meta["inReplyTo"] = json!(parent);
            meta["references"] = json!([parent]);
        }
        let r = bearer(c.post(format!("{base}/api/v1/mail/send")), &bob.token)
            .multipart(form(vec![
                ("meta", serde_json::to_vec(&meta).unwrap()),
                ("data", split.data_packet),
            ]))
            .send()
            .unwrap();
        assert!(r.status().is_success(), "send: {}", r.status());
        message_id
    };
    let list = |query: &str| -> Value {
        bearer(
            c.get(format!("{base}/api/v1/mail/messages?folder=inbox{query}")),
            &alice.token,
        )
        .send()
        .unwrap()
        .json()
        .unwrap()
    };

    let first = send("Konu", None);
    let second = send("Re: Konu", Some(&first));
    let other = send("Başka", None);
    wait_for(&c, &base, &alice, &other);
    wait_for(&c, &base, &alice, &second);

    // By message: three rows, no conversation block.
    let messages = list("");
    assert_eq!(messages["messages"].as_array().unwrap().len(), 3);
    assert!(messages["messages"][0].get("conversation").is_none());
    // By conversation: two rows, newest conversation first.
    let page = list("&conversations=true");
    let rows = page["messages"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{page}");
    assert_eq!(rows[0]["messageId"], other.as_str());
    let thread = &rows[1];
    assert_eq!(
        thread["messageId"],
        second.as_str(),
        "the newest of the thread"
    );
    let conversation = &thread["conversation"];
    assert_eq!(conversation["members"].as_array().unwrap().len(), 2);
    assert_eq!(conversation["unread"], 2);
    assert_eq!(conversation["starred"], false);
    assert_eq!(
        conversation["senders"],
        json!([{ "address": bob_address.address, "name": "" }])
    );
    // Reading one leaves one unread.
    let first_id = conversation["members"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let r = bearer(
        c.patch(format!("{base}/api/v1/mail/messages")),
        &alice.token,
    )
    .json(&json!({ "ids": [first_id], "seen": true }))
    .send()
    .unwrap();
    assert!(r.status().is_success());
    assert_eq!(
        list("&conversations=true")["messages"][1]["conversation"]["unread"],
        1
    );
    // Pages count conversations.
    let one = list("&conversations=true&limit=1");
    assert_eq!(one["messages"].as_array().unwrap().len(), 1);
    let next = one["next"].as_str().unwrap().to_string();
    let rest = list(&format!("&conversations=true&limit=1&before={next}"));
    assert_eq!(rest["messages"][0]["messageId"], second.as_str());
    assert!(rest["next"].is_null());
    // The counts follow: two unread messages, one unread conversation.
    let counts = |query: &str| -> Value {
        let all: Value = bearer(
            c.get(format!("{base}/api/v1/mail/counts{query}")),
            &alice.token,
        )
        .send()
        .unwrap()
        .json()
        .unwrap();
        all.as_array()
            .unwrap()
            .iter()
            .find(|f| f["folder"] == "inbox")
            .cloned()
            .unwrap()
    };
    assert_eq!(counts("")["unread"], 2);
    assert_eq!(counts("")["total"], 3);
    assert_eq!(counts("?conversations=true")["unread"], 2);
    assert_eq!(counts("?conversations=true")["total"], 2);
}

#[test]
fn outside_sending_is_set_by_administrators() {
    let (Ok(base), Ok(admin)) = (
        std::env::var("KUTUP_LIVE_SERVER"),
        std::env::var("KUTUP_LIVE_ADMIN"),
    ) else {
        eprintln!("KUTUP_LIVE_SERVER / KUTUP_LIVE_ADMIN not set; skipping");
        return;
    };
    let c = client();
    let (username, password) = admin
        .split_once(':')
        .expect("KUTUP_LIVE_ADMIN is username:password");
    let admin = common::admin_token(&c, &base, password, username);
    let user = register(&c, &base);
    let address = set_up_address(&c, &base, &user);
    let policy = |token: &str| -> (u16, Value) {
        let r = bearer(
            c.get(format!("{base}/api/v1/admin/mail/outside-sending")),
            token,
        )
        .send()
        .unwrap();
        let status = r.status().as_u16();
        (status, r.json().unwrap_or(Value::Null))
    };
    let set = |token: &str, value: &str| -> u16 {
        bearer(
            c.put(format!("{base}/api/v1/admin/mail/outside-sending")),
            token,
        )
        .json(&json!({ "outsideSending": value }))
        .send()
        .unwrap()
        .status()
        .as_u16()
    };
    let allowed = |token: &str| -> bool {
        let status: Value = bearer(c.get(format!("{base}/api/v1/mail/sending")), token)
            .send()
            .unwrap()
            .json()
            .unwrap();
        status["outsideAllowed"].as_bool().unwrap()
    };

    // The gate starts from MAIL_OUTSIDE_SENDING=on, seeded at start.
    assert_eq!(policy(&admin), (200, json!({ "outsideSending": "on" })));
    // Administrators only.
    assert_eq!(policy(&user.token).0, 403);
    assert_eq!(set(&user.token, "off"), 403);
    assert_eq!(set(&admin, "sometimes"), 400);

    // Admins: at once, without a restart, people are told and refused.
    assert_eq!(set(&admin, "admins"), 200);
    assert!(!allowed(&user.token));
    assert!(allowed(&admin));
    let (status, body) = code(send_plain(
        &c,
        &base,
        &user,
        &address,
        &["someone@example.org".to_string()],
        "dışarı",
    ));
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("outsideSendingOff"), "{body}");
    // Off: administrators too.
    assert_eq!(set(&admin, "off"), 200);
    assert!(!allowed(&admin));
    assert_eq!(policy(&admin).1, json!({ "outsideSending": "off" }));

    // Each change is in the audit log, from and to.
    let activity: Value = bearer(
        c.get(format!("{base}/api/v1/admin/activity?limit=20")),
        &admin,
    )
    .send()
    .unwrap()
    .json()
    .unwrap();
    let changes: Vec<&Value> = activity["entries"]
        .as_array()
        .or_else(|| activity.as_array())
        .unwrap()
        .iter()
        .filter(|e| e["action"] == "mail.updateOutsideSending")
        .collect();
    assert!(
        changes
            .iter()
            .any(|e| e["payload"]["from"] == "admins" && e["payload"]["to"] == "off"),
        "{activity}"
    );

    // Back as the gate had it.
    assert_eq!(set(&admin, "on"), 200);
    assert!(allowed(&user.token));
}

#[test]
fn list_filters_and_sorts() {
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        eprintln!("KUTUP_LIVE_SERVER not set; skipping");
        return;
    };
    let c = client();
    let alice = register(&c, &base);
    let alice_address = set_up_address(&c, &base, &alice);
    let bob = register(&c, &base);
    let bob_address = set_up_address(&c, &base, &bob);
    let domain = bob_address.address.split_once('@').unwrap().1.to_string();
    // Bob writes to Alice: `body` sets the size, `attachments` the count.
    let send = |subject: &str, body: &str, attachments: i32| -> String {
        let message_id = format!("{}@{domain}", uuid::Uuid::new_v4().simple());
        let mime = format!(
            "From: {}\r\nTo: {}\r\nSubject: {subject}\r\nMessage-ID: <{message_id}>\r\n\r\n{body}\r\n",
            bob_address.address, alice_address.address
        );
        let split = mail_key::encrypt_split(
            &[&alice_address.public_key, &bob_address.public_key],
            &bob_address.secret_key,
            mime.as_bytes(),
        )
        .unwrap();
        let meta = json!({
            "to": [{ "address": alice_address.address }],
            "subject": subject,
            "messageId": message_id,
            "attachmentCount": attachments,
            "attachments": (0..attachments)
                .map(|i| json!({ "name": format!("ek{i}.pdf"), "type": "application/pdf", "size": 100 + i }))
                .collect::<Vec<_>>(),
            "keyPackets": { "self": b64(&split.key_packets[1]), alice_address.address.clone(): b64(&split.key_packets[0]) },
        });
        let r = bearer(c.post(format!("{base}/api/v1/mail/send")), &bob.token)
            .multipart(form(vec![
                ("meta", serde_json::to_vec(&meta).unwrap()),
                ("data", split.data_packet),
            ]))
            .send()
            .unwrap();
        assert!(r.status().is_success(), "send: {}", r.status());
        message_id
    };
    let subjects = |query: &str| -> (Vec<String>, Option<String>) {
        let page: Value = bearer(
            c.get(format!("{base}/api/v1/mail/messages?folder=inbox{query}")),
            &alice.token,
        )
        .send()
        .unwrap()
        .json()
        .unwrap();
        (
            page["messages"]
                .as_array()
                .unwrap()
                .iter()
                .map(|m| m["subject"].as_str().unwrap().to_string())
                .collect(),
            page["next"].as_str().map(str::to_string),
        )
    };

    let small = send("küçük", "a", 0);
    std::thread::sleep(Duration::from_millis(20));
    let large = send("büyük", &"b".repeat(20_000), 2);
    std::thread::sleep(Duration::from_millis(20));
    let middle = send("orta", &"c".repeat(5_000), 0);
    wait_for(&c, &base, &alice, &small);
    wait_for(&c, &base, &alice, &large);
    let middle_row = wait_for(&c, &base, &alice, &middle);
    for conversations in ["", "&conversations=true"] {
        assert_eq!(subjects(conversations).0, ["orta", "büyük", "küçük"]);
        assert_eq!(
            subjects(&format!("&sort=oldest{conversations}")).0,
            ["küçük", "büyük", "orta"]
        );
        assert_eq!(
            subjects(&format!("&sort=largest{conversations}")).0,
            ["büyük", "orta", "küçük"]
        );
        assert_eq!(
            subjects(&format!("&sort=smallest{conversations}")).0,
            ["küçük", "orta", "büyük"]
        );
        assert_eq!(
            subjects(&format!("&attachments=true{conversations}")).0,
            ["büyük"]
        );
        // Pages follow the sort.
        let (first, next) = subjects(&format!("&sort=largest&limit=2{conversations}"));
        assert_eq!(first, ["büyük", "orta"]);
        let next = next.expect("a next page");
        assert_eq!(
            subjects(&format!(
                "&sort=largest&limit=2&before={next}{conversations}"
            ))
            .0,
            ["küçük"]
        );
        // Numbered pages (Proton's paging) carry the total.
        let numbered = |query: &str| -> (Vec<String>, Value) {
            let page: Value = bearer(
                c.get(format!(
                    "{base}/api/v1/mail/messages?folder=inbox&sort=largest&limit=2{query}{conversations}"
                )),
                &alice.token,
            )
            .send()
            .unwrap()
            .json()
            .unwrap();
            let names = page["messages"]
                .as_array()
                .unwrap()
                .iter()
                .map(|m| m["subject"].as_str().unwrap().to_string())
                .collect();
            (names, page["total"].clone())
        };
        assert_eq!(
            numbered("&page=0"),
            (vec!["büyük".into(), "orta".into()], json!(3))
        );
        assert_eq!(numbered("&page=1"), (vec!["küçük".into()], json!(3)));
        assert_eq!(numbered("&page=5"), (vec![], json!(3)));
        assert_eq!(numbered("&page=0&attachments=true").1, json!(1));
        assert_eq!(numbered("").1, Value::Null);
    }
    let r = bearer(
        c.get(format!(
            "{base}/api/v1/mail/messages?folder=inbox&page=0&before=1_{}",
            uuid::Uuid::nil()
        )),
        &alice.token,
    )
    .send()
    .unwrap();
    assert_eq!(r.status(), 400);
    // The files, readable for the list (Proton's AttachmentsMetadata); a
    // conversation row names each one's message.
    let rows = |query: &str| -> Vec<Value> {
        let page: Value = bearer(
            c.get(format!("{base}/api/v1/mail/messages?folder=inbox{query}")),
            &alice.token,
        )
        .send()
        .unwrap()
        .json()
        .unwrap();
        page["messages"].as_array().unwrap().clone()
    };
    let large_row = rows("")
        .into_iter()
        .find(|m| m["subject"] == "büyük")
        .unwrap();
    assert_eq!(
        large_row["attachments"],
        json!([
            { "name": "ek0.pdf", "type": "application/pdf", "size": 100 },
            { "name": "ek1.pdf", "type": "application/pdf", "size": 101 }
        ])
    );
    let conversation = rows("&conversations=true")
        .into_iter()
        .find(|m| m["subject"] == "büyük")
        .unwrap();
    let files = conversation["conversation"]["attachments"]
        .as_array()
        .unwrap();
    assert_eq!(files.len(), 2);
    assert!(files.iter().all(|f| f["message"] == large_row["id"]));
    assert_eq!(
        rows("")
            .into_iter()
            .find(|m| m["subject"] == "küçük")
            .unwrap()["attachments"],
        json!([])
    );
    // Read and unread.
    let r = bearer(
        c.patch(format!("{base}/api/v1/mail/messages")),
        &alice.token,
    )
    .json(&json!({ "ids": [middle_row["id"]], "seen": true }))
    .send()
    .unwrap();
    assert!(r.status().is_success());
    assert_eq!(subjects("&unread=true").0, ["büyük", "küçük"]);
    assert_eq!(subjects("&unread=false").0, ["orta"]);
    assert_eq!(
        subjects("&unread=true&conversations=true").0,
        ["büyük", "küçük"]
    );
    let r = bearer(
        c.get(format!(
            "{base}/api/v1/mail/messages?folder=inbox&sort=random"
        )),
        &alice.token,
    )
    .send()
    .unwrap();
    assert_eq!(r.status(), 400);
}

#[test]
fn one_click_unsubscribe_goes_through_the_server() {
    let (Ok(base), Ok(smtp_address), Ok(keys)) = (
        std::env::var("KUTUP_LIVE_SERVER"),
        std::env::var("KUTUP_LIVE_SMTP"),
        std::env::var("KUTUP_LIVE_KEYS"),
    ) else {
        eprintln!("KUTUP_LIVE_SERVER / KUTUP_LIVE_SMTP / KUTUP_LIVE_KEYS not set; skipping");
        return;
    };
    let c = client();
    let alice = register(&c, &base);
    let alice_address = set_up_address(&c, &base, &alice);
    let tag = uuid::Uuid::new_v4().simple().to_string();
    let message_id = format!("list-{tag}@lists.outside.test");
    let message = format!(
        "From: News <news@lists.outside.test>\r\nTo: {}\r\nSubject: Bülten\r\nMessage-ID: <{message_id}>\r\n\
         List-Unsubscribe: <https://lists.outside.test/u?id={tag}>, <mailto:leave@lists.outside.test>\r\n\
         List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=b\r\n\r\n\
         --b\r\nContent-Type: text/html\r\n\r\n<p>Haberler.</p><img src=cid:logo>\r\n\
         --b\r\nContent-Type: image/png\r\nContent-Disposition: inline; filename=logo.png\r\nContent-ID: <logo>\r\n\r\nPNG\r\n\
         --b\r\nContent-Type: application/pdf; name=bulten.pdf\r\nContent-Disposition: attachment; filename=bulten.pdf\r\n\r\nPDF-1\r\n\
         --b--\r\n",
        alice_address.address
    );
    let (rcpt, data) = smtp_send(&smtp_address, &alice_address.address, &message);
    assert_eq!((rcpt, data), (250, 250));
    let row = wait_for(&c, &base, &alice, &message_id);
    assert_eq!(row["unsubscribed"], false);
    // Noted on arrival: list mail (Proton's SpamAction asks on Spam).
    assert_eq!(row["unsubscribable"], true);
    // Its files, not the inline image, for the list.
    assert_eq!(
        row["attachments"],
        json!([{ "name": "bulten.pdf", "type": "application/pdf", "size": 5 }])
    );
    let id = row["id"].as_str().unwrap().to_string();

    // Someone else's message: not found.
    let eve = register(&c, &base);
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/messages/{id}/receipt")),
        &eve.token,
    )
    .json(&json!({}))
    .send()
    .unwrap();
    assert_eq!(r.status(), 404, "a read receipt for someone else's message");
    // The reader's read receipt is noted on the message (Proton's "Read receipt sent").
    assert_eq!(row["receiptSent"], false);
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/messages/{id}/receipt")),
        &alice.token,
    )
    .json(&json!({}))
    .send()
    .unwrap();
    assert_eq!(r.status(), 204);
    assert_eq!(
        wait_for(&c, &base, &alice, &message_id)["receiptSent"],
        true
    );
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/messages/{id}/unsubscribe")),
        &eve.token,
    )
    .json(&json!({}))
    .send()
    .unwrap();
    assert_eq!(r.status(), 404);

    // One click: the server POSTs RFC 8058's body to the list's URL.
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/messages/{id}/unsubscribe")),
        &alice.token,
    )
    .json(&json!({ "oneClickUrl": format!("https://lists.outside.test/u?id={tag}") }))
    .send()
    .unwrap();
    assert_eq!(r.status(), 204, "{}", r.text().unwrap_or_default());
    let posts: Value = c
        .get(format!("{keys}/__posts"))
        .send()
        .unwrap()
        .json()
        .unwrap();
    let post = posts
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["path"] == format!("/lists.outside.test/u?id={tag}"))
        .expect("the one-click POST");
    assert_eq!(post["body"], "List-Unsubscribe=One-Click");
    assert_eq!(post["contentType"], "application/x-www-form-urlencoded");
    let row = wait_for(&c, &base, &alice, &message_id);
    assert_eq!(row["unsubscribed"], true);
}

#[test]
fn select_all_changes_a_whole_place() {
    use kutup_crypto::mail_names::MailNameKind::Label;
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        eprintln!("KUTUP_LIVE_SERVER not set; skipping");
        return;
    };
    let c = client();
    let user = register(&c, &base);
    let address = set_up_address(&c, &base, &user);
    for subject in ["Bir", "İki", "Üç"] {
        send_to_self(&c, &base, &user, &address, subject);
    }
    let inbox = |c: &Client| folder(c, &base, &user.token, "inbox");
    for _ in 0..100 {
        if inbox(&c).len() == 3 {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(inbox(&c).len(), 3);
    let batch = |body: Value| {
        bearer(
            c.post(format!("{base}/api/v1/mail/messages/batch")),
            &user.token,
        )
        .json(&body)
        .send()
        .unwrap()
    };
    let updated = |r: reqwest::blocking::Response| -> u64 {
        assert!(r.status().is_success(), "batch: {}", r.status());
        r.json::<Value>().unwrap()["updated"].as_u64().unwrap()
    };

    // Read, then unread: every message of the Inbox, past any page.
    assert_eq!(updated(batch(json!({ "place": "inbox", "seen": true }))), 3);
    assert!(inbox(&c).iter().all(|m| m["seen"] == true));
    // Into the Archive; the copies in Sent stay.
    assert_eq!(
        updated(batch(json!({ "place": "inbox", "folder": "archive" }))),
        3
    );
    assert!(inbox(&c).is_empty());
    assert_eq!(folder(&c, &base, &user.token, "archive").len(), 3);
    assert_eq!(folder(&c, &base, &user.token, "sent").len(), 3);
    // A label on everything archived, then off.
    let label = uuid::Uuid::new_v4().to_string();
    let r = bearer(c.post(format!("{base}/api/v1/mail/labels")), &user.token)
        .json(&json!({ "id": label, "name": sealed_name(&user, Label, &label, "Hepsi"), "color": "#22aa55" }))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201);
    assert_eq!(
        updated(batch(json!({ "place": "archive", "addLabels": [label] }))),
        3
    );
    assert_eq!(
        folder(&c, &base, &user.token, &format!("label:{label}")).len(),
        3
    );
    assert_eq!(
        updated(batch(
            json!({ "place": format!("label:{label}"), "removeLabels": [label] })
        )),
        3
    );
    assert!(folder(&c, &base, &user.token, &format!("label:{label}")).is_empty());
    // Someone else's mail is out of reach: Eve's batch changes her own
    // (empty) Inbox, a mailbox she is not a member of is not found, and
    // Alice's label is not hers to use.
    let eve = register(&c, &base);
    let as_eve = |body: Value| {
        bearer(
            c.post(format!("{base}/api/v1/mail/messages/batch")),
            &eve.token,
        )
        .json(&body)
        .send()
        .unwrap()
    };
    assert_eq!(
        updated(as_eve(json!({ "place": "archive", "seen": false }))),
        0
    );
    assert!(folder(&c, &base, &user.token, "archive")
        .iter()
        .all(|m| m["seen"] == true));
    let r = as_eve(
        json!({ "place": "archive", "seen": false, "group": uuid::Uuid::new_v4().to_string() }),
    );
    assert_eq!(r.status(), 404);
    let r = as_eve(json!({ "place": "archive", "addLabels": [label] }));
    assert_eq!(r.status(), 400);
    let r = as_eve(json!({ "place": format!("label:{label}"), "seen": false }));
    assert_eq!(updated(r), 0);
    // All mail, an unknown place and an empty change are refused.
    for body in [
        json!({ "place": "all", "seen": true }),
        json!({ "place": "elsewhere", "seen": true }),
        json!({ "place": "archive" }),
    ] {
        assert_eq!(batch(body.clone()).status(), 400, "{body}");
    }
}

#[test]
fn advanced_search_by_sender_recipient_dates_and_address() {
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        eprintln!("KUTUP_LIVE_SERVER not set; skipping");
        return;
    };
    let c = client();
    let alice = register(&c, &base);
    let alice_address = set_up_address(&c, &base, &alice);
    let bob = register(&c, &base);
    let bob_address = set_up_address(&c, &base, &bob);
    let carol = register(&c, &base);
    let carol_address = set_up_address(&c, &base, &carol);
    let domain = bob_address.address.split_once('@').unwrap().1.to_string();
    let send = |from: &User, from_address: &Address, to: &Address, subject: &str| -> String {
        let message_id = format!("{}@{domain}", uuid::Uuid::new_v4().simple());
        let mime = format!(
            "From: {}\r\nTo: {}\r\nSubject: {subject}\r\nMessage-ID: <{message_id}>\r\n\r\nbody\r\n",
            from_address.address, to.address
        );
        let split = mail_key::encrypt_split(
            &[&to.public_key, &from_address.public_key],
            &from_address.secret_key,
            mime.as_bytes(),
        )
        .unwrap();
        let meta = json!({
            "to": [{ "address": to.address }],
            "subject": subject,
            "messageId": message_id,
            "keyPackets": { "self": b64(&split.key_packets[1]), to.address.clone(): b64(&split.key_packets[0]) },
        });
        let r = bearer(c.post(format!("{base}/api/v1/mail/send")), &from.token)
            .multipart(form(vec![
                ("meta", serde_json::to_vec(&meta).unwrap()),
                ("data", split.data_packet),
            ]))
            .send()
            .unwrap();
        assert!(r.status().is_success(), "send: {}", r.status());
        message_id
    };
    let from_bob = send(&bob, &bob_address, &alice_address, "bob'tan");
    let from_carol = send(&carol, &carol_address, &alice_address, "carol'dan");
    let to_carol = send(&alice, &alice_address, &carol_address, "carol'a");
    wait_for(&c, &base, &alice, &from_bob);
    wait_for(&c, &base, &alice, &from_carol);
    // Alice's own copy is in Sent once Carol has hers.
    wait_for(&c, &base, &carol, &to_carol);
    let found = |folder: &str, query: &[(&str, &str)]| -> Vec<String> {
        let mut params = vec![("folder", folder)];
        params.extend_from_slice(query);
        let page: Value = bearer(c.get(format!("{base}/api/v1/mail/messages")), &alice.token)
            .query(&params)
            .send()
            .unwrap()
            .json()
            .unwrap();
        let mut subjects: Vec<String> = page["messages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["subject"].as_str().unwrap().to_string())
            .collect();
        subjects.sort();
        subjects
    };
    let bob_local = bob_address.address.split_once('@').unwrap().0;
    let carol_local = carol_address.address.split_once('@').unwrap().0;
    // Sender and recipient, by part of the address, in a place or in all mail.
    assert_eq!(found("inbox", &[("from", bob_local)]), ["bob'tan"]);
    assert_eq!(found("all", &[("to", carol_local)]), ["carol'a"]);
    assert_eq!(found("inbox", &[("to", carol_local)]), Vec::<String>::new());
    assert_eq!(
        found("all", &[("from", &alice_address.address.to_uppercase())]),
        ["carol'a"]
    );
    // Dates: the end is open, the start closed.
    let hour = time::Duration::hours(1);
    let now = time::OffsetDateTime::now_utc();
    let at = |t: time::OffsetDateTime| {
        t.format(&time::format_description::well_known::Rfc3339)
            .unwrap()
    };
    let (past, future) = (at(now - hour), at(now + hour));
    assert_eq!(
        found("all", &[("since", &past), ("until", &future)]),
        ["bob'tan", "carol'a", "carol'dan"]
    );
    assert!(found("all", &[("since", &future)]).is_empty());
    assert!(found("all", &[("until", &past)]).is_empty());
    // Address: Alice's own; anyone else's finds nothing of hers.
    assert_eq!(
        found("all", &[("address", &alice_address.address.to_uppercase())]),
        ["bob'tan", "carol'a", "carol'dan"]
    );
    assert!(found("all", &[("address", &bob_address.address)]).is_empty());
    // Together, and by conversation.
    assert_eq!(
        found(
            "inbox",
            &[
                ("from", carol_local),
                ("since", &past),
                ("conversations", "true")
            ]
        ),
        ["carol'dan"]
    );
    // What Address offers: her own address (she is in no list).
    let offered: Value = bearer(
        c.get(format!("{base}/api/v1/mail/search-addresses")),
        &alice.token,
    )
    .send()
    .unwrap()
    .json()
    .unwrap();
    assert_eq!(offered, json!([alice_address.address]));
    // Times that are not times, or the wrong way round.
    for query in [
        vec![("since", "yesterday")],
        vec![("since", future.as_str()), ("until", past.as_str())],
    ] {
        let mut params = vec![("folder", "all")];
        params.extend(query);
        let r = bearer(c.get(format!("{base}/api/v1/mail/messages")), &alice.token)
            .query(&params)
            .send()
            .unwrap();
        assert_eq!(r.status(), 400);
    }
}

#[test]
fn new_mail_notifications_list_unread_inbox_mail() {
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        eprintln!("KUTUP_LIVE_SERVER not set; skipping");
        return;
    };
    let c = client();
    let alice = register(&c, &base);
    let alice_address = set_up_address(&c, &base, &alice);
    let bob = register(&c, &base);
    let bob_address = set_up_address(&c, &base, &bob);
    let domain = bob_address.address.split_once('@').unwrap().1.to_string();
    let new_mail = |after: Option<&str>| -> Value {
        let mut request = bearer(
            c.get(format!("{base}/api/v1/mail/notifications")),
            &alice.token,
        );
        if let Some(after) = after {
            request = request.query(&[("after", after)]);
        }
        let r = request.send().unwrap();
        assert_eq!(r.status(), 200);
        r.json().unwrap()
    };
    // Without `after`: only where to start.
    let start = new_mail(None);
    assert_eq!(start["messages"], json!([]));
    let start = start["now"].as_str().unwrap().to_string();

    let message_id = format!("{}@{domain}", uuid::Uuid::new_v4().simple());
    let mime = format!(
        "From: {}\r\nTo: {}\r\nSubject: haber\r\nMessage-ID: <{message_id}>\r\n\r\nbody\r\n",
        bob_address.address, alice_address.address
    );
    let split = mail_key::encrypt_split(
        &[&alice_address.public_key, &bob_address.public_key],
        &bob_address.secret_key,
        mime.as_bytes(),
    )
    .unwrap();
    let meta = json!({
        "to": [{ "address": alice_address.address }],
        "subject": "haber",
        "messageId": message_id,
        "keyPackets": { "self": b64(&split.key_packets[1]), alice_address.address.clone(): b64(&split.key_packets[0]) },
    });
    let r = bearer(c.post(format!("{base}/api/v1/mail/send")), &bob.token)
        .multipart(form(vec![
            ("meta", serde_json::to_vec(&meta).unwrap()),
            ("data", split.data_packet),
        ]))
        .send()
        .unwrap();
    assert!(r.status().is_success(), "send: {}", r.status());
    let row = wait_for(&c, &base, &alice, &message_id);
    let id = row["id"].as_str().unwrap().to_string();

    // Arrived unread in the Inbox: told, with its sender and subject.
    let page = new_mail(Some(&start));
    let listed = page["messages"].as_array().unwrap();
    assert_eq!(listed.len(), 1, "{page}");
    assert_eq!(listed[0]["id"], id.as_str());
    assert_eq!(listed[0]["subject"], "haber");
    assert_eq!(listed[0]["folder"], "inbox");
    assert_eq!(listed[0]["fromAddress"], bob_address.address.as_str());
    // Bob's own copy (sent) is not news to him.
    let bobs: Value = bearer(
        c.get(format!("{base}/api/v1/mail/notifications")),
        &bob.token,
    )
    .query(&[("after", start.as_str())])
    .send()
    .unwrap()
    .json()
    .unwrap();
    assert_eq!(bobs["messages"], json!([]));
    // Read, or filed away: no longer.
    let patch = |body: Value| {
        let r = bearer(
            c.patch(format!("{base}/api/v1/mail/messages")),
            &alice.token,
        )
        .json(&body)
        .send()
        .unwrap();
        assert_eq!(r.status(), 200);
    };
    patch(json!({ "ids": [id], "folder": "archive" }));
    assert_eq!(new_mail(Some(&start))["messages"], json!([]));
    patch(json!({ "ids": [id], "starred": true }));
    assert_eq!(
        new_mail(Some(&start))["messages"].as_array().unwrap().len(),
        1
    );
    patch(json!({ "ids": [id], "seen": true }));
    assert_eq!(new_mail(Some(&start))["messages"], json!([]));
    // A bad `after` is refused.
    let r = bearer(
        c.get(format!("{base}/api/v1/mail/notifications")),
        &alice.token,
    )
    .query(&[("after", "yesterday")])
    .send()
    .unwrap();
    assert_eq!(r.status(), 400);
}

#[test]
fn body_search_lists_what_to_index_and_follows_changes() {
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        eprintln!("KUTUP_LIVE_SERVER not set; skipping");
        return;
    };
    let c = client();
    let alice = register(&c, &base);
    let alice_address = set_up_address(&c, &base, &alice);
    let bob = register(&c, &base);
    let bob_address = set_up_address(&c, &base, &bob);
    let domain = bob_address.address.split_once('@').unwrap().1.to_string();
    let send = |subject: &str| -> String {
        let message_id = format!("{}@{domain}", uuid::Uuid::new_v4().simple());
        let mime = format!(
            "From: {}\r\nTo: {}\r\nSubject: {subject}\r\nMessage-ID: <{message_id}>\r\n\r\nbody\r\n",
            bob_address.address, alice_address.address
        );
        let split = mail_key::encrypt_split(
            &[&alice_address.public_key, &bob_address.public_key],
            &bob_address.secret_key,
            mime.as_bytes(),
        )
        .unwrap();
        let meta = json!({
            "to": [{ "address": alice_address.address }],
            "subject": subject,
            "messageId": message_id,
            "keyPackets": { "self": b64(&split.key_packets[1]), alice_address.address.clone(): b64(&split.key_packets[0]) },
        });
        let r = bearer(c.post(format!("{base}/api/v1/mail/send")), &bob.token)
            .multipart(form(vec![
                ("meta", serde_json::to_vec(&meta).unwrap()),
                ("data", split.data_packet),
            ]))
            .send()
            .unwrap();
        assert!(r.status().is_success(), "send: {}", r.status());
        message_id
    };
    let start: Value = bearer(
        c.get(format!("{base}/api/v1/mail/search-index/changes")),
        &alice.token,
    )
    .send()
    .unwrap()
    .json()
    .unwrap();
    assert_eq!(start["changed"], json!([]));
    let start = start["next"].as_str().unwrap().to_string();
    let first = send("bir");
    std::thread::sleep(Duration::from_millis(20));
    let second = send("iki");
    let first = wait_for(&c, &base, &alice, &first)["id"]
        .as_str()
        .unwrap()
        .to_string();
    let second = wait_for(&c, &base, &alice, &second)["id"]
        .as_str()
        .unwrap()
        .to_string();

    // What to index: everything but Drafts, newest first, in pages.
    let page = |before: Option<&str>| -> Value {
        let mut request = bearer(
            c.get(format!("{base}/api/v1/mail/search-index")),
            &alice.token,
        )
        .query(&[("limit", "1")]);
        if let Some(before) = before {
            request = request.query(&[("before", before)]);
        }
        request.send().unwrap().json().unwrap()
    };
    let one = page(None);
    assert_eq!(one["total"], 2);
    assert_eq!(one["messages"][0]["id"], second.as_str());
    let two = page(one["next"].as_str());
    assert_eq!(two["messages"][0]["id"], first.as_str());
    assert!(two["next"].is_null());

    // The change feed (Proton's event loop for local search): from where it
    // was before the mail came, the two new messages; then a move, a label
    // and a star; then a deletion, as a tombstone with its time. Changes of
    // transactions still running wait, so each check polls a little.
    let changes = |token: &str, since: Option<&str>| -> Value {
        let mut request = bearer(
            c.get(format!("{base}/api/v1/mail/search-index/changes")),
            token,
        );
        if let Some(since) = since {
            request = request.query(&[("since", since)]);
        }
        let r = request.send().unwrap();
        assert_eq!(r.status().as_u16(), 200);
        r.json().unwrap()
    };
    // Everything up to now, followed page by page (one change a page).
    let follow = |since: &str,
                  until: &dyn Fn(&[Value], &[Value]) -> bool|
     -> (Vec<Value>, Vec<Value>, String) {
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        let (mut changed, mut gone, mut cursor) = (Vec::new(), Vec::new(), since.to_string());
        loop {
            let page: Value = bearer(
                c.get(format!("{base}/api/v1/mail/search-index/changes")),
                &alice.token,
            )
            .query(&[("since", cursor.as_str()), ("limit", "1")])
            .send()
            .unwrap()
            .json()
            .unwrap();
            assert_eq!(page["resync"], false);
            changed.extend(page["changed"].as_array().unwrap().iter().cloned());
            gone.extend(page["gone"].as_array().unwrap().iter().cloned());
            cursor = page["next"].as_str().unwrap().to_string();
            if page["more"] == true {
                continue;
            }
            if until(&changed, &gone) {
                return (changed, gone, cursor);
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the feed did not catch up: {changed:?} {gone:?}"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    };
    let ids_of = |rows: &[Value]| -> Vec<String> {
        rows.iter()
            .map(|m| m["id"].as_str().unwrap().to_string())
            .collect()
    };
    let (changed, gone, cursor) = follow(&start, &|changed, _| {
        let ids = ids_of(changed);
        ids.contains(&first) && ids.contains(&second)
    });
    assert!(gone.is_empty());
    assert!(changed.iter().all(|m| m["folder"] == "inbox"));

    let patch = |body: Value| {
        let r = bearer(
            c.patch(format!("{base}/api/v1/mail/messages")),
            &alice.token,
        )
        .json(&body)
        .send()
        .unwrap();
        assert_eq!(r.json::<Value>().unwrap()["updated"], 1);
    };
    patch(json!({ "ids": [first], "folder": "archive" }));
    let (changed, _, cursor) = follow(&cursor, &|changed, _| {
        changed
            .iter()
            .any(|m| m["id"] == first.as_str() && m["folder"] == "archive")
    });
    assert!(
        !ids_of(&changed).contains(&second),
        "only what changed: {changed:?}"
    );
    let label = uuid::Uuid::new_v4().to_string();
    let name = sealed_name(
        &alice,
        kutup_crypto::mail_names::MailNameKind::Label,
        &label,
        "Faturalar",
    );
    let r = bearer(c.post(format!("{base}/api/v1/mail/labels")), &alice.token)
        .json(&json!({ "id": label, "name": name, "color": "#22aa55" }))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201);
    patch(json!({ "ids": [second], "addLabels": [label] }));
    let (_, _, cursor) = follow(&cursor, &|changed, _| {
        changed
            .iter()
            .any(|m| m["id"] == second.as_str() && m["labels"] == json!([label]))
    });
    patch(json!({ "ids": [second], "starred": true }));
    let (_, _, cursor) = follow(&cursor, &|changed, _| {
        changed
            .iter()
            .any(|m| m["id"] == second.as_str() && m["starred"] == true)
    });
    patch(json!({ "ids": [second], "folder": "trash" }));
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/messages/delete")),
        &alice.token,
    )
    .json(&json!({ "ids": [second] }))
    .send()
    .unwrap();
    assert_eq!(r.json::<Value>().unwrap()["updated"], 1);
    let (_, gone, _) = follow(&cursor, &|_, gone| ids_of(gone).contains(&second));
    let tombstone = gone.iter().find(|g| g["id"] == second.as_str()).unwrap();
    assert!(tombstone["receivedAt"].is_string());

    // A cursor ahead of the server (a restored database) asks for a rebuild.
    let ahead = changes(
        &alice.token,
        Some("999999999999.00000000-0000-0000-0000-000000000000"),
    );
    assert_eq!(ahead["resync"], true);

    // Another account's feed holds none of it; a cursor must be one.
    let theirs = changes(&bob.token, None);
    let theirs = changes(&bob.token, theirs["next"].as_str());
    assert!(!ids_of(theirs["changed"].as_array().unwrap()).contains(&first));
    for bad in [
        "nope",
        "-1.00000000-0000-0000-0000-000000000000",
        "1.notauuid",
    ] {
        let r = bearer(
            c.get(format!("{base}/api/v1/mail/search-index/changes")),
            &alice.token,
        )
        .query(&[("since", bad)])
        .send()
        .unwrap();
        assert_eq!(r.status().as_u16(), 400, "{bad}");
    }
}

#[test]
fn senders_whose_images_always_load() {
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        eprintln!("KUTUP_LIVE_SERVER not set; skipping");
        return;
    };
    let c = client();
    let alice = register(&c, &base);
    let eve = register(&c, &base);
    let list = |token: &str| -> Vec<String> {
        let rows: Value = bearer(c.get(format!("{base}/api/v1/mail/image-senders")), token)
            .send()
            .unwrap()
            .json()
            .unwrap();
        rows.as_array()
            .unwrap()
            .iter()
            .map(|r| r["address"].as_str().unwrap().to_string())
            .collect()
    };
    let post = |path: &str, token: &str, body: Value| {
        bearer(c.post(format!("{base}{path}")), token)
            .json(&body)
            .send()
            .unwrap()
            .status()
            .as_u16()
    };
    // Kept lowercase, once; a domain or nonsense is not a sender.
    assert_eq!(
        post(
            "/api/v1/mail/image-senders",
            &alice.token,
            json!({ "address": "News@Example.org" })
        ),
        204
    );
    assert_eq!(
        post(
            "/api/v1/mail/image-senders",
            &alice.token,
            json!({ "address": "news@example.org" })
        ),
        204
    );
    assert_eq!(list(&alice.token), ["news@example.org"]);
    assert_eq!(
        post(
            "/api/v1/mail/image-senders",
            &alice.token,
            json!({ "address": "example.org" })
        ),
        400
    );
    assert_eq!(
        post(
            "/api/v1/mail/image-senders",
            &alice.token,
            json!({ "address": "not an address" })
        ),
        400
    );
    // Each account's own.
    assert!(list(&eve.token).is_empty());
    assert_eq!(
        post(
            "/api/v1/mail/image-senders/delete",
            &eve.token,
            json!({ "address": "news@example.org" })
        ),
        204
    );
    assert_eq!(list(&alice.token), ["news@example.org"]);
    assert_eq!(
        post(
            "/api/v1/mail/image-senders/delete",
            &alice.token,
            json!({ "address": "NEWS@example.org" })
        ),
        204
    );
    assert!(list(&alice.token).is_empty());
}

#[test]
fn the_image_proxy_blocks_trackers_and_private_addresses() {
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        eprintln!("KUTUP_LIVE_SERVER not set; skipping");
        return;
    };
    let c = client();
    let user = register(&c, &base);
    // On by default, and saved when turned off.
    let settings: Value = bearer(c.get(format!("{base}/api/v1/mail/settings")), &user.token)
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(settings["imageProxy"], true);
    assert_eq!(settings["embeddedImages"], true);
    assert_eq!(settings["removeImageMetadata"], true);
    let saved: Value = bearer(c.patch(format!("{base}/api/v1/mail/settings")), &user.token)
        .json(&json!({ "embeddedImages": false, "removeImageMetadata": false }))
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(saved["embeddedImages"], false);
    assert_eq!(saved["removeImageMetadata"], false);
    assert_eq!(saved["imageProxy"], true);
    let saved: Value = bearer(c.patch(format!("{base}/api/v1/mail/settings")), &user.token)
        .json(&json!({ "imageProxy": false }))
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(saved["imageProxy"], false);
    let tracker = "https://x.us1.list-manage.com/track/open.php?u=1";
    // The address goes in the body, never in a URL a log would keep.
    let image = |url: &str| {
        bearer(c.post(format!("{base}/api/v1/mail/images")), &user.token)
            .json(&json!({ "url": url }))
            .send()
            .unwrap()
    };
    let r = image(tracker);
    assert_eq!(r.status(), 204);
    assert_eq!(r.headers()["x-kutup-tracker"], "Mailchimp");
    // Never the server's own network, other ports or schemes.
    for url in [
        "http://127.0.0.1/a.png",
        "http://169.254.169.254/latest/meta-data",
        "http://10.0.0.1/a.png",
        "https://[::1]/a.png",
        "https://example.org:8443/a.png",
        "file:///etc/passwd",
    ] {
        assert_eq!(image(url).status(), 400, "{url}");
    }
    // Signed in only.
    let r = c
        .post(format!("{base}/api/v1/mail/images"))
        .json(&json!({ "url": "https://example.org/a.png" }))
        .send()
        .unwrap();
    assert_eq!(r.status(), 401);
}

#[test]
fn undo_send_holds_a_draft_then_sends_it() {
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        eprintln!("KUTUP_LIVE_SERVER not set; skipping");
        return;
    };
    let c = client();
    let user = register(&c, &base);
    let address = set_up_address(&c, &base, &user);
    let domain = address.address.split_once('@').unwrap().1.to_string();
    let settings = |body: Value| {
        let r = bearer(c.patch(format!("{base}/api/v1/mail/settings")), &user.token)
            .json(&body)
            .send()
            .unwrap();
        assert!(r.status().is_success(), "settings: {}", r.status());
    };
    // A draft to herself, and its send (end to end, her own key packet).
    let make_draft = |subject: &str| -> (String, String) {
        let message_id = format!("{}@{domain}", uuid::Uuid::new_v4().simple());
        let own =
            mail_key::encrypt_split(&[&address.public_key], &address.secret_key, b"draft").unwrap();
        let r = bearer(c.post(format!("{base}/api/v1/mail/drafts")), &user.token)
            .multipart(form(vec![
                ("meta", serde_json::to_vec(&json!({ "subject": subject, "to": [{ "address": address.address }], "messageId": message_id })).unwrap()),
                ("body", [own.key_packets[0].as_slice(), &own.data_packet].concat()),
            ]))
            .send()
            .unwrap();
        assert_eq!(r.status(), 200);
        let id = r.json::<Value>().unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        (id, message_id)
    };
    let send = |draft: &str, message_id: &str, subject: &str| {
        let mime = format!("From: {0}\r\nTo: {0}\r\nSubject: {subject}\r\nMessage-ID: <{message_id}>\r\n\r\nbody\r\n", address.address);
        let split =
            mail_key::encrypt_split(&[&address.public_key], &address.secret_key, mime.as_bytes())
                .unwrap();
        let packet = b64(&split.key_packets[0]);
        let meta = json!({
            "to": [{ "address": address.address }],
            "subject": subject,
            "messageId": message_id,
            "draftId": draft,
            "keyPackets": { "self": packet, address.address.clone(): packet },
        });
        bearer(c.post(format!("{base}/api/v1/mail/send")), &user.token)
            .multipart(form(vec![
                ("meta", serde_json::to_vec(&meta).unwrap()),
                ("data", split.data_packet),
            ]))
            .send()
            .unwrap()
    };
    let status = |id: &str, token: &str| {
        bearer(c.get(format!("{base}/api/v1/mail/outbox/{id}")), token)
            .send()
            .unwrap()
    };
    let cancel = |id: &str| {
        bearer(
            c.post(format!("{base}/api/v1/mail/outbox/{id}/cancel")),
            &user.token,
        )
        .send()
        .unwrap()
        .status()
        .as_u16()
    };
    let in_drafts = |id: &str| {
        folder(&c, &base, &user.token, "drafts")
            .iter()
            .any(|m| m["id"] == id)
    };
    settings(json!({ "delaySendSeconds": 5 }));
    // Made before anything is held: registering runs the client's key
    // derivation, which in a debug build on a busy machine can outlast the
    // 5 s hold, and the send would go before the cancel below.
    let eve = register(&c, &base);

    // Held: the draft stays, cannot change, and Undo keeps it a draft.
    let (draft, message_id) = make_draft("Geri al");
    let r = send(&draft, &message_id, "Geri al");
    assert_eq!(r.status(), 202, "{}", r.text().unwrap_or_default());
    let held: Value = r.json().unwrap();
    let outbox = held["outboxId"].as_str().unwrap().to_string();
    assert!(in_drafts(&draft));
    let r = bearer(
        c.put(format!("{base}/api/v1/mail/drafts/{draft}")),
        &user.token,
    )
    .multipart(form(vec![("meta", b"{}".to_vec())]))
    .send()
    .unwrap();
    assert_eq!(r.status(), 409, "a held draft does not change");
    // A second send of the same draft while one waits is refused.
    assert_eq!(send(&draft, &message_id, "Geri al").status(), 409);
    // Someone else's: not found.
    assert_eq!(status(&outbox, &eve.token).status(), 404);
    assert_eq!(cancel(&outbox), 204);
    assert_eq!(cancel(&outbox), 409, "taken back once");
    assert_eq!(
        status(&outbox, &user.token).json::<Value>().unwrap()["state"],
        "cancelled"
    );
    std::thread::sleep(Duration::from_secs(6));
    assert!(in_drafts(&draft), "a taken-back send leaves its draft");
    assert!(!folder(&c, &base, &user.token, "inbox")
        .iter()
        .any(|m| m["subject"] == "Geri al"));

    // Sent again and left alone: it goes when the delay is up.
    let r = send(&draft, &message_id, "Geri al");
    assert_eq!(r.status(), 202);
    let outbox = r.json::<Value>().unwrap()["outboxId"]
        .as_str()
        .unwrap()
        .to_string();
    let mut sent = Value::Null;
    for _ in 0..40 {
        sent = status(&outbox, &user.token).json().unwrap();
        if sent["state"] == "sent" || sent["state"] == "failed" {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    assert_eq!(sent["state"], "sent", "{sent}");
    assert_eq!(sent["result"]["recipients"][0]["status"], "delivered");
    assert!(!in_drafts(&draft), "the draft became the sent message");
    assert!(folder(&c, &base, &user.token, "inbox")
        .iter()
        .any(|m| m["subject"] == "Geri al"));
    assert_eq!(cancel(&outbox), 409);

    // Undo send off: sent at once.
    settings(json!({ "delaySendSeconds": 0 }));
    let (draft, message_id) = make_draft("Hemen");
    assert_eq!(send(&draft, &message_id, "Hemen").status(), 200);
    let r = bearer(c.patch(format!("{base}/api/v1/mail/settings")), &user.token)
        .json(&json!({ "delaySendSeconds": 7 }))
        .send()
        .unwrap();
    assert_eq!(r.status(), 400);
}

#[test]
fn scheduled_send_waits_in_scheduled_then_goes() {
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        eprintln!("KUTUP_LIVE_SERVER not set; skipping");
        return;
    };
    let c = client();
    let user = register(&c, &base);
    let address = set_up_address(&c, &base, &user);
    let domain = address.address.split_once('@').unwrap().1.to_string();
    let make_draft = |subject: &str| -> (String, String) {
        let message_id = format!("{}@{domain}", uuid::Uuid::new_v4().simple());
        let own =
            mail_key::encrypt_split(&[&address.public_key], &address.secret_key, b"draft").unwrap();
        let r = bearer(c.post(format!("{base}/api/v1/mail/drafts")), &user.token)
            .multipart(form(vec![
                ("meta", serde_json::to_vec(&json!({ "subject": subject, "to": [{ "address": address.address }], "messageId": message_id })).unwrap()),
                ("body", [own.key_packets[0].as_slice(), &own.data_packet].concat()),
            ]))
            .send()
            .unwrap();
        assert_eq!(r.status(), 200);
        (
            r.json::<Value>().unwrap()["id"]
                .as_str()
                .unwrap()
                .to_string(),
            message_id,
        )
    };
    let send = |draft: &str, message_id: &str, subject: &str, at: time::OffsetDateTime| {
        let mime = format!("From: {0}\r\nTo: {0}\r\nSubject: {subject}\r\nMessage-ID: <{message_id}>\r\n\r\nbody\r\n", address.address);
        let split =
            mail_key::encrypt_split(&[&address.public_key], &address.secret_key, mime.as_bytes())
                .unwrap();
        let packet = b64(&split.key_packets[0]);
        let meta = json!({
            "to": [{ "address": address.address }],
            "subject": subject,
            "messageId": message_id,
            "draftId": draft,
            "scheduleAt": at.format(&time::format_description::well_known::Rfc3339).unwrap(),
            "keyPackets": { "self": packet, address.address.clone(): packet },
        });
        bearer(c.post(format!("{base}/api/v1/mail/send")), &user.token)
            .multipart(form(vec![
                ("meta", serde_json::to_vec(&meta).unwrap()),
                ("data", split.data_packet),
            ]))
            .send()
            .unwrap()
    };
    let now = time::OffsetDateTime::now_utc;
    let in_folder = |name: &str, id: &str| {
        folder(&c, &base, &user.token, name)
            .iter()
            .any(|m| m["id"] == id)
    };

    // Too soon or too far: refused.
    let (draft, message_id) = make_draft("Sonra");
    assert_eq!(
        send(
            &draft,
            &message_id,
            "Sonra",
            now() + time::Duration::seconds(10)
        )
        .status(),
        400
    );
    assert_eq!(
        send(
            &draft,
            &message_id,
            "Sonra",
            now() + time::Duration::days(91)
        )
        .status(),
        400
    );

    // Scheduled: in Scheduled with its time; Edit takes it back to Drafts.
    let r = send(
        &draft,
        &message_id,
        "Sonra",
        now() + time::Duration::hours(2),
    );
    assert_eq!(r.status(), 202, "{}", r.text().unwrap_or_default());
    let outbox = r.json::<Value>().unwrap()["outboxId"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(in_folder("scheduled", &draft) && !in_folder("drafts", &draft));
    let row = folder(&c, &base, &user.token, "scheduled")
        .into_iter()
        .find(|m| m["id"] == draft.as_str())
        .unwrap();
    assert_eq!(row["outboxId"], outbox.as_str());
    assert!(row["scheduledAt"].is_string());
    // A scheduled message is not moved away meanwhile.
    let moved = bearer(c.patch(format!("{base}/api/v1/mail/messages")), &user.token)
        .json(&json!({ "ids": [draft], "folder": "trash" }))
        .send()
        .unwrap();
    assert_eq!(moved.json::<Value>().unwrap()["updated"], 0);
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/outbox/{outbox}/cancel")),
        &user.token,
    )
    .send()
    .unwrap();
    assert_eq!(r.status(), 204);
    assert!(in_folder("drafts", &draft) && !in_folder("scheduled", &draft));

    // Scheduled a minute ahead and left alone: it goes then.
    let r = send(
        &draft,
        &message_id,
        "Sonra",
        now() + time::Duration::seconds(62),
    );
    assert_eq!(r.status(), 202);
    let outbox = r.json::<Value>().unwrap()["outboxId"]
        .as_str()
        .unwrap()
        .to_string();
    let mut state = Value::Null;
    for _ in 0..100 {
        state = bearer(
            c.get(format!("{base}/api/v1/mail/outbox/{outbox}")),
            &user.token,
        )
        .send()
        .unwrap()
        .json::<Value>()
        .unwrap()["state"]
            .clone();
        if state == "sent" || state == "failed" {
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    assert_eq!(state, "sent");
    assert!(!in_folder("scheduled", &draft) && !in_folder("drafts", &draft));
    assert!(folder(&c, &base, &user.token, "inbox")
        .iter()
        .any(|m| m["subject"] == "Sonra"));
}

#[test]
fn snoozed_mail_comes_back_unread() {
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        eprintln!("KUTUP_LIVE_SERVER not set; skipping");
        return;
    };
    let c = client();
    let user = register(&c, &base);
    let address = set_up_address(&c, &base, &user);
    send_to_self(&c, &base, &user, &address, "Sonra bak");
    let find = |name: &str| -> Option<Value> {
        folder(&c, &base, &user.token, name)
            .into_iter()
            .find(|m| m["subject"] == "Sonra bak" && m["direction"] == "inbound")
    };
    let mut row = None;
    for _ in 0..100 {
        row = find("inbox");
        if row.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let id = row.expect("delivered")["id"].as_str().unwrap().to_string();
    let r = bearer(c.patch(format!("{base}/api/v1/mail/messages")), &user.token)
        .json(&json!({ "ids": [id], "seen": true }))
        .send()
        .unwrap();
    assert!(r.status().is_success());
    let snooze = |token: &str, until: Option<time::OffsetDateTime>| {
        let until = until.map(|at| {
            at.format(&time::format_description::well_known::Rfc3339)
                .unwrap()
        });
        bearer(c.post(format!("{base}/api/v1/mail/messages/snooze")), token)
            .json(&json!({ "ids": [id], "until": until }))
            .send()
            .unwrap()
    };
    let updated = |r: reqwest::blocking::Response| -> u64 {
        assert!(r.status().is_success(), "{}", r.status());
        r.json::<Value>().unwrap()["updated"].as_u64().unwrap()
    };
    let now = time::OffsetDateTime::now_utc;
    // Too soon or too far: refused; someone else's: untouched.
    assert_eq!(
        snooze(&user.token, Some(now() + time::Duration::seconds(5))).status(),
        400
    );
    assert_eq!(
        snooze(&user.token, Some(now() + time::Duration::days(400))).status(),
        400
    );
    let eve = register(&c, &base);
    assert_eq!(
        updated(snooze(&eve.token, Some(now() + time::Duration::hours(1)))),
        0
    );

    // Snoozed: out of the Inbox, in Snoozed with its time; Unsnooze brings it back.
    assert_eq!(
        updated(snooze(&user.token, Some(now() + time::Duration::hours(3)))),
        1
    );
    assert!(find("inbox").is_none());
    assert!(find("snoozed").expect("snoozed")["snoozedUntil"].is_string());
    assert_eq!(updated(snooze(&user.token, None)), 1);
    assert!(find("inbox").is_some() && find("snoozed").is_none());

    // Left alone: back in the Inbox at its time, unread.
    assert_eq!(
        updated(snooze(
            &user.token,
            Some(now() + time::Duration::seconds(61))
        )),
        1
    );
    let mut back = None;
    for _ in 0..120 {
        back = find("inbox");
        if back.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    let back = back.expect("back in the Inbox");
    assert_eq!(back["seen"], false);
    assert!(back["snoozedUntil"].is_null());

    // Moved away while snoozed: no longer waiting.
    assert_eq!(
        updated(snooze(&user.token, Some(now() + time::Duration::hours(1)))),
        1
    );
    let r = bearer(c.patch(format!("{base}/api/v1/mail/messages")), &user.token)
        .json(&json!({ "ids": [id], "folder": "archive" }))
        .send()
        .unwrap();
    assert_eq!(r.json::<Value>().unwrap()["updated"], 1);
    assert!(find("archive").expect("archived")["snoozedUntil"].is_null());
}

#[test]
fn expiring_messages_are_deleted_everywhere() {
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        eprintln!("KUTUP_LIVE_SERVER not set; skipping");
        return;
    };
    let c = client();
    let user = register(&c, &base);
    let address = set_up_address(&c, &base, &user);
    let domain = address.address.split_once('@').unwrap().1.to_string();
    let send = |to: &str, expires: time::OffsetDateTime, subject: &str| {
        let message_id = format!("{}@{domain}", uuid::Uuid::new_v4().simple());
        let mime = format!("From: {0}\r\nTo: {to}\r\nSubject: {subject}\r\nMessage-ID: <{message_id}>\r\n\r\nbody\r\n", address.address);
        let split =
            mail_key::encrypt_split(&[&address.public_key], &address.secret_key, mime.as_bytes())
                .unwrap();
        let packet = b64(&split.key_packets[0]);
        let local = to.ends_with(&format!("@{domain}"));
        let meta = json!({
            "to": [{ "address": to }],
            "subject": subject,
            "messageId": message_id,
            "expiresAt": expires.format(&time::format_description::well_known::Rfc3339).unwrap(),
            "keyPackets": if local { json!({ "self": packet, to: packet }) } else { json!({ "self": packet }) },
        });
        let mut parts = vec![
            ("meta", serde_json::to_vec(&meta).unwrap()),
            ("data", split.data_packet),
        ];
        if !local {
            parts.push(("mime", mime.into_bytes()));
        }
        bearer(c.post(format!("{base}/api/v1/mail/send")), &user.token)
            .multipart(form(parts))
            .send()
            .unwrap()
    };
    let now = time::OffsetDateTime::now_utc;
    // Too far, or to someone outside (whose copy cannot be deleted later): refused.
    assert_eq!(
        send(&address.address, now() + time::Duration::weeks(5), "Uzak").status(),
        400
    );
    let r = send(
        "someone@outside.test",
        now() + time::Duration::hours(1),
        "Dışarı",
    );
    assert_eq!(r.status(), 400);
    assert_eq!(r.json::<Value>().unwrap()["code"], "expiringOutside");

    // To herself, expiring in a minute: both copies say so, then both go.
    let r = send(
        &address.address,
        now() + time::Duration::seconds(65),
        "Geçici",
    );
    assert!(r.status().is_success(), "{}", r.status());
    let copies = |name: &str| {
        folder(&c, &base, &user.token, name)
            .into_iter()
            .filter(|m| m["subject"] == "Geçici")
            .collect::<Vec<_>>()
    };
    let mut inbox = Vec::new();
    for _ in 0..50 {
        inbox = copies("inbox");
        if !inbox.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(inbox[0]["expiresAt"].is_string());
    assert!(copies("sent")[0]["expiresAt"].is_string());
    let used = common::used(&c, &base, &user.token);
    let mut gone = false;
    for _ in 0..140 {
        if copies("inbox").is_empty() && copies("sent").is_empty() {
            gone = true;
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    assert!(gone, "expired copies deleted");
    assert!(
        common::used(&c, &base, &user.token) < used,
        "their storage freed"
    );
}

/// An old address after a rename is still the account's to manage
/// (docs/plans/account-ids.md): its key list is authorized by the address's
/// row, not by the account's current name, so its key can be marked
/// compromised once it was renamed away from.
#[test]
fn an_old_addresss_keys_stay_its_accounts_to_manage() {
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        eprintln!("KUTUP_LIVE_SERVER not set; skipping");
        return;
    };
    let c = client();
    let alice = register(&c, &base);
    let old = set_up_address(&c, &base, &alice);
    let (old_id, list) = current_list(&c, &base, &alice);
    let renamed = common::rename_account(
        &c,
        &base,
        &alice,
        &format!(
            "moved{}",
            kutup_crypto::primitives::random_below(1_000_000_000)
        ),
        false,
    );
    assert!(renamed.status.is_success(), "rename: {}", renamed.body);

    // After the rename, the old address gets a new key and its first key is
    // marked compromised: the account's to do, by the address's row.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    let new = mail_key::generate_address_key(&old.address, now).unwrap();
    let envelope = mail_key::seal_address_key(
        &alice.master_key,
        kutup_crypto::account_record::MasterKeyGeneration::FIRST,
        &alice.binding,
        &old.address,
        &new.secret_key,
    )
    .unwrap();
    let new_entry =
        MailKeyEntryV1::v4(new.fingerprint, new.sha256_fingerprint, true, DEFAULT_FLAGS);
    let compromised = MailKeyEntryV1 {
        primary: false,
        flags: mail_key::FLAG_NOT_OBSOLETE,
        ..list.list.keys[0].clone()
    };
    let key_list = next_list(&alice, &list, vec![compromised, new_entry]);
    let add = |token: &str| {
        bearer(
            c.post(format!("{base}/api/v1/mail/addresses/{old_id}/keys")),
            token,
        )
        .json(&json!({ "publicKey": b64(&new.public_key), "privateKeyEnvelope": b64(&envelope), "keyList": key_list }))
        .send()
        .unwrap()
    };
    // Someone else's account may not touch it.
    let bob = register(&c, &base);
    assert!(add(&bob.token).status().is_client_error());
    let r = add(&alice.token);
    assert_eq!(r.status(), 200, "the old address's new key");
    let lookup: Value = bearer(
        c.get(format!("{base}/api/v1/mail/keys?email={}", old.address)),
        &alice.token,
    )
    .send()
    .unwrap()
    .json()
    .unwrap();
    assert_eq!(
        lookup["keys"][0]["fingerprint"],
        hex::encode(new.fingerprint),
        "{lookup}"
    );
    let first_key = lookup["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|key| key["fingerprint"] == hex::encode(&list.list.keys[0].fingerprint))
        .expect("the first key stays to open older mail");
    assert_eq!(
        first_key["flags"],
        mail_key::FLAG_NOT_OBSOLETE as i64,
        "{lookup}"
    );
    common::purge_accounts(&c, &base, &[&alice, &bob]);
}

/// An account's old address after a rename (docs/plans/username-renames.md):
/// it receives, never sends (an auto-reply goes from the current address),
/// bounces once closed, and once freed is someone else's, while what it
/// received stays its old owner's.
#[test]
fn a_renamed_address_receives_only_then_bounces_and_is_reused() {
    let (Ok(base), Ok(smtp_address), Ok(admin)) = (
        std::env::var("KUTUP_LIVE_SERVER"),
        std::env::var("KUTUP_LIVE_SMTP"),
        std::env::var("KUTUP_LIVE_ADMIN"),
    ) else {
        eprintln!("KUTUP_LIVE_SERVER / KUTUP_LIVE_SMTP / KUTUP_LIVE_ADMIN not set; skipping");
        return;
    };
    let c = client();
    let (admin_name, admin_password) = admin.split_once(':').unwrap();
    let token = common::admin_token(&c, &base, admin_password, admin_name);
    let mut alice = register(&c, &base);
    let old = set_up_address(&c, &base, &alice);
    let old_name = alice.username.clone();
    let bob = register(&c, &base);
    let bob_address = set_up_address(&c, &base, &bob);
    let domain = old.address.split_once('@').unwrap().1.to_string();
    let r = bearer(
        c.put(format!("{base}/api/v1/mail/auto-reply")),
        &alice.token,
    )
    .json(&json!({
        "enabled": true, "repeat": "permanent", "zone": "Europe/Istanbul",
        "messageHtml": "<p>Taşındım.</p>", "messageText": "Taşındım.",
    }))
    .send()
    .unwrap();
    assert!(r.status().is_success(), "auto-reply: {}", r.status());

    let new_name = format!("moved_{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    let renamed = common::rename_account(&c, &base, &alice, &new_name, false);
    assert!(renamed.status.is_success(), "rename: {}", renamed.body);
    let first = renamed.key.unwrap();
    let new = Address {
        address: format!("{new_name}@{domain}"),
        secret_key: first.key.secret_key.to_vec(),
        public_key: first.key.public_key.clone(),
    };
    alice.username = new_name.clone();
    let outside = |to: &str, id: &str| {
        format!(
            "From: writer@sender.test\r\nTo: {to}\r\nSubject: moved\r\nMessage-ID: <{id}>\r\n\r\nmerhaba\r\n"
        )
    };

    // During the window the old address receives, sealed to its own key; a
    // spelling of the new one without its `_` reaches the new address.
    let to_old = format!("{}@sender.test", uuid::Uuid::new_v4().simple());
    assert_eq!(
        smtp_send(&smtp_address, &old.address, &outside(&old.address, &to_old)),
        (250, 250)
    );
    let row = wait_for(&c, &base, &alice, &to_old);
    assert!(open_row(&c, &base, &alice, &old, &row).contains("merhaba"));
    let variant = format!("{}@{domain}", new_name.replace('_', ""));
    let to_variant = format!("{}@sender.test", uuid::Uuid::new_v4().simple());
    assert_eq!(
        smtp_send(&smtp_address, &variant, &outside(&variant, &to_variant)),
        (250, 250)
    );
    let row = wait_for(&c, &base, &alice, &to_variant);
    assert!(open_row(&c, &base, &alice, &new, &row).contains("merhaba"));

    // Bob writes to the old address; the auto-reply comes from the new one.
    let message_id = format!("{}@{domain}", uuid::Uuid::new_v4().simple());
    let mime = format!(
        "From: {}\r\nTo: {}\r\nSubject: Eski adres\r\nMessage-ID: <{message_id}>\r\n\r\nmerhaba\r\n",
        bob_address.address, old.address
    );
    let split = mail_key::encrypt_split(
        &[&old.public_key, &bob_address.public_key],
        &bob_address.secret_key,
        mime.as_bytes(),
    )
    .unwrap();
    let meta = json!({
        "to": [{ "address": old.address }],
        "subject": "Eski adres",
        "messageId": message_id,
        "keyPackets": { "self": b64(&split.key_packets[1]), old.address.clone(): b64(&split.key_packets[0]) },
    });
    let r = bearer(c.post(format!("{base}/api/v1/mail/send")), &bob.token)
        .multipart(form(vec![
            ("meta", serde_json::to_vec(&meta).unwrap()),
            ("data", split.data_packet),
        ]))
        .send()
        .unwrap();
    assert!(r.status().is_success(), "send: {}", r.status());
    let deadline = Instant::now() + Duration::from_secs(30);
    let reply = loop {
        if let Some(reply) = folder(&c, &base, &bob.token, "inbox")
            .into_iter()
            .find(|m| m["subject"] == "Auto: Eski adres")
        {
            break reply;
        }
        assert!(Instant::now() < deadline, "no auto-reply");
        std::thread::sleep(Duration::from_millis(500));
    };
    assert_eq!(reply["from"]["address"], new.address.as_str(), "{reply}");

    // Alice's own mail goes from the new address.
    send_to_self(&c, &base, &alice, &new, "Yeni adres");
    let sent = folder(&c, &base, &alice.token, "sent")
        .into_iter()
        .find(|m| m["subject"] == "Yeni adres")
        .expect("in Sent");
    assert_eq!(sent["from"]["address"], new.address.as_str(), "{sent}");

    // The keys of each, checked as the apps check them (mail-core keys.ts):
    // the answer is the address asked (folded) and the account it belongs to
    // (by id: both addresses are Alice's), and the newest signed list names
    // its address, never a username.
    for (asked, stored) in [
        (old.address.clone(), old.address.clone()),
        (variant.clone(), new.address.clone()),
        (new.address.clone(), new.address.clone()),
    ] {
        let lookup: Value = bearer(
            c.get(format!("{base}/api/v1/mail/keys?email={asked}")),
            &bob.token,
        )
        .send()
        .unwrap()
        .json()
        .unwrap();
        assert_eq!(lookup["address"], stored.as_str(), "{asked}: {lookup}");
        assert_eq!(lookup["accountId"], alice.id.as_str(), "{asked}: {lookup}");
        assert_eq!(
            lookup["server"],
            alice.person.server.as_str(),
            "{asked}: {lookup}"
        );
        assert_eq!(
            kutup_crypto::names::fold_address(lookup["address"].as_str().unwrap()),
            kutup_crypto::names::fold_address(&asked)
        );
        let authority: [u8; 32] =
            common::b64_decode(lookup["accountAuthorityPublicKey"].as_str().unwrap())
                .try_into()
                .unwrap();
        let newest = lookup["keyLists"]
            .as_array()
            .unwrap()
            .iter()
            .map(|list| {
                mail_key::SignedMailKeyListV1::verify(
                    &common::b64_decode(list["data"].as_str().unwrap()),
                    &common::b64_decode(list["signature"].as_str().unwrap()),
                    &authority,
                )
                .unwrap()
            })
            .collect::<Vec<_>>()
            .pop()
            .unwrap();
        assert_eq!(newest.list.address, stored, "{asked}");
    }

    // A message written as the old address (sealed to its own key for the
    // sender's copy: one scheduled before the rename) is not sent from it.
    let message_id = format!("{}@{domain}", uuid::Uuid::new_v4().simple());
    let mime = format!(
        "From: {0}\r\nTo: {1}\r\nSubject: Eskiden\r\nMessage-ID: <{message_id}>\r\n\r\nmerhaba\r\n",
        old.address, bob_address.address
    );
    let split = mail_key::encrypt_split(
        &[&bob_address.public_key, &old.public_key],
        &old.secret_key,
        mime.as_bytes(),
    )
    .unwrap();
    let meta = json!({
        "to": [{ "address": bob_address.address }],
        "subject": "Eskiden",
        "messageId": message_id,
        "keyPackets": { "self": b64(&split.key_packets[1]), bob_address.address.clone(): b64(&split.key_packets[0]) },
    });
    let r = bearer(c.post(format!("{base}/api/v1/mail/send")), &alice.token)
        .multipart(form(vec![
            ("meta", serde_json::to_vec(&meta).unwrap()),
            ("data", split.data_packet),
        ]))
        .send()
        .unwrap();
    assert_eq!(r.status(), 403);
    assert_eq!(r.json::<Value>().unwrap()["code"], "addressReceiveOnly");

    // Closed: mail to the old address bounces, and it publishes no key.
    let r = bearer(
        c.post(format!("{base}/api/v1/admin/names/{old_name}/close")),
        &token,
    )
    .send()
    .unwrap();
    assert_eq!(r.status(), 204);
    let bounced = format!("{}@sender.test", uuid::Uuid::new_v4().simple());
    let (rcpt, _) = smtp_send(
        &smtp_address,
        &old.address,
        &outside(&old.address, &bounced),
    );
    assert_ne!(rcpt, 250, "a closed address takes no mail");
    let keys = bearer(
        c.get(format!("{base}/api/v1/mail/keys?email={}", old.address)),
        &bob.token,
    )
    .send()
    .unwrap();
    let published: Value = keys.json().unwrap_or(Value::Null);
    assert!(
        published["keys"].as_array().is_none_or(|k| k.is_empty()),
        "{published}"
    );

    // Freed and taken: the name is Carol's now, mail to it hers, a group
    // would enrol her; what Alice received there stays Alice's.
    let r = bearer(
        c.post(format!("{base}/api/v1/admin/names/{old_name}/free")),
        &token,
    )
    .send()
    .unwrap();
    assert_eq!(r.status(), 204);
    let carol = common::register_as(&c, &base, &old_name).unwrap();
    let carols = set_up_address(&c, &base, &carol);
    assert_eq!(carols.address, old.address);
    let to_carol = format!("{}@sender.test", uuid::Uuid::new_v4().simple());
    assert_eq!(
        smtp_send(
            &smtp_address,
            &old.address,
            &outside(&old.address, &to_carol)
        ),
        (250, 250)
    );
    let row = wait_for(&c, &base, &carol, &to_carol);
    assert!(open_row(&c, &base, &carol, &carols, &row).contains("merhaba"));
    assert!(
        messages(&c, &base, &alice.token)
            .iter()
            .any(|m| m["messageId"] == to_old.as_str()),
        "Alice keeps what her old address received"
    );
    assert!(
        !messages(&c, &base, &alice.token)
            .iter()
            .any(|m| m["messageId"] == to_carol.as_str()),
        "Carol's mail is not Alice's"
    );
    let enrolled: Value = bearer(
        c.get(format!(
            "{base}/api/v1/mail/accounts?address={}",
            old.address
        )),
        &bob.token,
    )
    .send()
    .unwrap()
    .json()
    .unwrap();
    assert_eq!(enrolled["accountId"], json!(carol.id), "{enrolled}");
    common::purge_accounts(&c, &base, &[&alice, &bob, &carol]);
}

/// A send held (undo send, as a scheduled one is) from before a rename is
/// not sent from the old address when its time comes: it fails as
/// `addressReceiveOnly`, and its draft is back in Drafts to write again.
#[test]
fn a_send_held_from_before_a_rename_fails_as_receive_only() {
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        eprintln!("KUTUP_LIVE_SERVER not set; skipping");
        return;
    };
    let c = client();
    let mut user = register(&c, &base);
    let address = set_up_address(&c, &base, &user);
    let domain = address.address.split_once('@').unwrap().1.to_string();
    let r = bearer(c.patch(format!("{base}/api/v1/mail/settings")), &user.token)
        .json(&json!({ "delaySendSeconds": 20 }))
        .send()
        .unwrap();
    assert!(r.status().is_success(), "settings: {}", r.status());
    // A draft to herself, written as the address she has now, and its send.
    let message_id = format!("{}@{domain}", uuid::Uuid::new_v4().simple());
    let own =
        mail_key::encrypt_split(&[&address.public_key], &address.secret_key, b"draft").unwrap();
    let r = bearer(c.post(format!("{base}/api/v1/mail/drafts")), &user.token)
        .multipart(form(vec![
            ("meta", serde_json::to_vec(&json!({ "subject": "Eski", "to": [{ "address": address.address }], "messageId": message_id })).unwrap()),
            ("body", [own.key_packets[0].as_slice(), &own.data_packet].concat()),
        ]))
        .send()
        .unwrap();
    assert_eq!(r.status(), 200);
    let draft = r.json::<Value>().unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let mime = format!(
        "From: {0}\r\nTo: {0}\r\nSubject: Eski\r\nMessage-ID: <{message_id}>\r\n\r\nbody\r\n",
        address.address
    );
    let split =
        mail_key::encrypt_split(&[&address.public_key], &address.secret_key, mime.as_bytes())
            .unwrap();
    let packet = b64(&split.key_packets[0]);
    let meta = json!({
        "to": [{ "address": address.address }],
        "subject": "Eski",
        "messageId": message_id,
        "draftId": draft,
        "keyPackets": { "self": packet, address.address.clone(): packet },
    });
    let r = bearer(c.post(format!("{base}/api/v1/mail/send")), &user.token)
        .multipart(form(vec![
            ("meta", serde_json::to_vec(&meta).unwrap()),
            ("data", split.data_packet),
        ]))
        .send()
        .unwrap();
    assert_eq!(r.status(), 202, "{}", r.text().unwrap_or_default());
    let outbox = r.json::<Value>().unwrap()["outboxId"]
        .as_str()
        .unwrap()
        .to_string();

    // Renamed while it waits.
    let new = format!("held_{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    let renamed = common::rename_account(&c, &base, &user, &new, false);
    assert!(renamed.status.is_success(), "rename: {}", renamed.body);
    user.username = new;

    let deadline = Instant::now() + Duration::from_secs(60);
    let done = loop {
        let done: Value = bearer(
            c.get(format!("{base}/api/v1/mail/outbox/{outbox}")),
            &user.token,
        )
        .send()
        .unwrap()
        .json()
        .unwrap();
        if done["state"] == "sent" || done["state"] == "failed" {
            break done;
        }
        assert!(Instant::now() < deadline, "never dispatched: {done}");
        std::thread::sleep(Duration::from_millis(500));
    };
    assert_eq!(done["state"], "failed", "{done}");
    assert_eq!(done["result"]["code"], "addressReceiveOnly", "{done}");
    assert!(
        folder(&c, &base, &user.token, "drafts")
            .iter()
            .any(|m| m["id"] == draft.as_str()),
        "the draft is back in Drafts"
    );
    common::purge_accounts(&c, &base, &[&user]);
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// What a forwarder's client sends to set a forwarding up, and the key it
/// made for the forwardee.
fn forwarding_request(
    forwarder: &Address,
    forwarder_address_id: &str,
    forwardee: &Address,
    rule: &str,
    conditions: Value,
) -> (String, Value, mail_forwarding::ActivationTerms) {
    forwarding_request_for(
        &uuid::Uuid::new_v4().to_string(),
        forwarder,
        forwarder_address_id,
        forwardee,
        rule,
        conditions,
    )
}

/// [`forwarding_request`] for the forwarding `id` (renewing one).
fn forwarding_request_for(
    id: &str,
    forwarder: &Address,
    forwarder_address_id: &str,
    forwardee: &Address,
    rule: &str,
    conditions: Value,
) -> (String, Value, mail_forwarding::ActivationTerms) {
    let id = id.to_owned();
    let material = mail_forwarding::generate_material(
        &forwarder.secret_key,
        &forwardee.address,
        now_secs() as u32,
    )
    .unwrap();
    let terms = mail_forwarding::ActivationTerms {
        forwarding_id: id.clone(),
        forwarder_address: forwarder.address.clone(),
        forwardee_address: forwardee.address.clone(),
        expires_at_secs: now_secs() + 7 * 86_400,
    };
    let activation = mail_forwarding::seal_activation(
        &forwardee.public_key,
        &forwarder.secret_key,
        &terms,
        &material,
    )
    .unwrap();
    let instances: Vec<Value> = material
        .instances
        .iter()
        .map(|instance| {
            json!({
                "forwarderFingerprint": hex::encode(instance.forwarder_fingerprint),
                "forwardeeFingerprint": hex::encode(instance.forwardee_fingerprint),
                "proxyParameter": b64(instance.proxy_parameter.as_slice()),
            })
        })
        .collect();
    let body = json!({
        "id": id,
        "forwarderAddressId": forwarder_address_id,
        "forwardeeEmail": forwardee.address,
        "match": rule,
        "conditions": conditions,
        "endToEnd": {
            "forwardeePublicKey": b64(&material.forwardee_public_key),
            "instances": instances,
            "activation": activation,
        },
    });
    (id, body, terms)
}

/// The verification codes mailed to `address` (a Kutup forwarding
/// destination) for forwardings from `forwarder_address`, newest first.
fn mailed_codes(
    c: &Client,
    base: &str,
    user: &User,
    address: &Address,
    forwarder_address: &str,
) -> Vec<String> {
    let subject = format!("Verification code for forwarding from {forwarder_address}");
    let mut rows: Vec<Value> = messages(c, base, &user.token)
        .into_iter()
        .filter(|m| m["subject"] == subject.as_str())
        .collect();
    rows.sort_by(|x, y| {
        y["receivedAt"]
            .as_str()
            .unwrap_or_default()
            .cmp(x["receivedAt"].as_str().unwrap_or_default())
    });
    rows.iter()
        .map(|row| {
            let text = open_row(c, base, user, address, row);
            let at =
                text.find("Verification code: ").expect("a code") + "Verification code: ".len();
            text[at..at + 6].to_owned()
        })
        .collect()
}

/// Waits until `count` codes from `forwarder_address` reached `address`;
/// the newest.
fn newest_code(
    c: &Client,
    base: &str,
    user: &User,
    address: &Address,
    forwarder_address: &str,
    count: usize,
) -> String {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let codes = mailed_codes(c, base, user, address, forwarder_address);
        if codes.len() >= count {
            return codes[0].clone();
        }
        assert!(
            Instant::now() < deadline,
            "no verification code reached {}",
            address.address
        );
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// The forwarder enters a code: `(status, body)`.
fn enter_code(c: &Client, base: &str, forwarder: &User, id: &str, code: &str) -> (u16, Value) {
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/forwardings/{id}/verify")),
        &forwarder.token,
    )
    .json(&json!({ "code": code }))
    .send()
    .unwrap();
    let status = r.status().as_u16();
    (status, r.json().unwrap_or(Value::Null))
}

/// The forwarder enters the newest code mailed to the Kutup destination:
/// the forwarding is verified, and its forwardee sees it.
fn verify_forwarding(
    c: &Client,
    base: &str,
    forwarder: &User,
    forwarder_address: &str,
    forwardee: &User,
    forwardee_address: &Address,
    id: &str,
) {
    let code = newest_code(c, base, forwardee, forwardee_address, forwarder_address, 1);
    let (status, body) = enter_code(c, base, forwarder, id, &code);
    assert_eq!(status, 200, "verify: {body}");
    assert_eq!(body["verified"], true);
}

/// The forwardee's client accepts: opens and checks the activation, keeps
/// the key as an address key of theirs. The forwarding key, unlocked.
fn accept_forwarding(
    c: &Client,
    base: &str,
    forwardee: &User,
    forwardee_address: &Address,
    forwarder_public_key: &[u8],
    terms: &mail_forwarding::ActivationTerms,
) -> Vec<u8> {
    let id = &terms.forwarding_id;
    let found: Value = bearer(
        c.get(format!("{base}/api/v1/mail/forwardings/{id}/activation")),
        &forwardee.token,
    )
    .send()
    .unwrap()
    .json()
    .unwrap();
    let key = mail_forwarding::open_activation(
        &forwardee_address.secret_key,
        forwarder_public_key,
        terms,
        now_secs(),
        found["activation"].as_str().unwrap().as_bytes(),
    )
    .unwrap();
    let public = mail_forwarding::forwardee_fingerprints(&key).unwrap();
    assert!(!public.is_empty());
    let public_key = mail_forwarding::forwarding_public_key(&key).unwrap();
    let envelope = mail_key::seal_address_key(
        &forwardee.master_key,
        kutup_crypto::account_record::MasterKeyGeneration::FIRST,
        &forwardee.binding,
        &forwardee_address.address,
        &key,
    )
    .unwrap();
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/forwardings/{id}/accept")),
        &forwardee.token,
    )
    .json(&json!({ "publicKey": b64(&public_key), "privateKeyEnvelope": b64(&envelope) }))
    .send()
    .unwrap();
    assert!(r.status().is_success(), "accept: {}", r.text().unwrap());
    key.to_vec()
}

fn address_id(c: &Client, base: &str, user: &User) -> String {
    let addresses: Value = bearer(c.get(format!("{base}/api/v1/mail/addresses")), &user.token)
        .send()
        .unwrap()
        .json()
        .unwrap();
    addresses[0]["id"].as_str().unwrap().to_string()
}

fn content(c: &Client, base: &str, user: &User, row: &Value) -> Vec<u8> {
    bearer(
        c.get(format!(
            "{base}/api/v1/mail/messages/{}/content",
            row["id"].as_str().unwrap()
        )),
        &user.token,
    )
    .send()
    .unwrap()
    .bytes()
    .unwrap()
    .to_vec()
}

/// Kutup mail from `from` to `to`, end to end.
fn send_between(
    c: &Client,
    base: &str,
    sender: &User,
    from: &Address,
    to: &Address,
    subject: &str,
) -> String {
    let domain = from.address.split_once('@').unwrap().1;
    let message_id = format!("{}@{domain}", uuid::Uuid::new_v4().simple());
    let mime = format!(
        "From: {}\r\nTo: {}\r\nSubject: {subject}\r\nMessage-ID: <{message_id}>\r\n\r\nfrom {}\r\n",
        from.address, to.address, from.address
    );
    let split = mail_key::encrypt_split(
        &[&from.public_key, &to.public_key],
        &from.secret_key,
        mime.as_bytes(),
    )
    .unwrap();
    let meta = json!({
        "to": [{ "address": to.address }],
        "subject": subject,
        "messageId": message_id,
        "keyPackets": {
            "self": b64(&split.key_packets[0]),
            to.address.clone(): b64(&split.key_packets[1]),
        },
    });
    let r = bearer(c.post(format!("{base}/api/v1/mail/send")), &sender.token)
        .multipart(form(vec![
            ("meta", serde_json::to_vec(&meta).unwrap()),
            ("data", split.data_packet),
        ]))
        .send()
        .unwrap();
    assert!(r.status().is_success(), "send: {}", r.status());
    message_id
}

/// Kutup mail sent readable (Encrypt off for the recipient, as the
/// composer does for an address that forwards outside Kutup).
fn send_readable(
    c: &Client,
    base: &str,
    sender: &User,
    from: &Address,
    to: &str,
    subject: &str,
) -> String {
    let domain = from.address.split_once('@').unwrap().1;
    let message_id = format!("{}@{domain}", uuid::Uuid::new_v4().simple());
    let mime = format!(
        "From: {}\r\nTo: {to}\r\nSubject: {subject}\r\nMessage-ID: <{message_id}>\r\n\r\nreadable for {to}\r\n",
        from.address
    );
    let split =
        mail_key::encrypt_split(&[&from.public_key], &from.secret_key, mime.as_bytes()).unwrap();
    let meta = json!({
        "to": [{ "address": to }],
        "subject": subject,
        "messageId": message_id,
        "keyPackets": { "self": b64(&split.key_packets[0]) },
        "readable": [to],
    });
    let r = bearer(c.post(format!("{base}/api/v1/mail/send")), &sender.token)
        .multipart(form(vec![
            ("meta", serde_json::to_vec(&meta).unwrap()),
            ("data", split.data_packet),
            ("mime", mime.into_bytes()),
        ]))
        .send()
        .unwrap();
    assert!(
        r.status().is_success(),
        "send readable: {}",
        r.text().unwrap()
    );
    message_id
}

/// The loop marker one of our forwardings sets: the forwarding id and an
/// HMAC under the gate's `MAIL_FORWARDING_KEYS` key
/// (`KUTUP_LIVE_FORWARDING_KEY`, its base64), as `mail::forwarding` makes
/// it. Without the key, a forged one, which must not count.
fn our_marker(forwarding: &str) -> String {
    let forwarding = uuid::Uuid::parse_str(forwarding).unwrap();
    let key = std::env::var("KUTUP_LIVE_FORWARDING_KEY")
        .expect("the mail gate sets KUTUP_LIVE_FORWARDING_KEY");
    let key = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, key).unwrap();
    let tag = kutup_crypto::primitives::mac(
        kutup_crypto::primitives::Suite::V1,
        &key,
        &[b"kutup/mail-forwarding/marker/v1\0", forwarding.as_bytes()],
    );
    format!(
        "X-Kutup-Forwarded: {}-{}\r\n",
        forwarding.simple(),
        hex::encode(&tag.as_bytes()[..8])
    )
}

/// Waits a moment, then checks that `message_id` never reached `user`.
fn never_arrives(c: &Client, base: &str, user: &User, message_id: &str) {
    std::thread::sleep(Duration::from_secs(5));
    assert!(
        !messages(c, base, &user.token)
            .iter()
            .any(|m| m["messageId"] == message_id),
        "{message_id} was forwarded"
    );
}

/// End-to-end forwarding (docs/plans/mail-forwarding.md): Alice forwards to
/// Bob, who accepts. Mail from outside and Carol's end-to-end mail both reach
/// Bob, opened only with his forwarding key; Carol's copy is the same data
/// packet with a transformed key packet. Pause, conditions, no chains, and a
/// new primary key all stop it; the proxy factor is never returned.
#[test]
fn end_to_end_forwarding() {
    let (Ok(base), Ok(smtp_address)) = (
        std::env::var("KUTUP_LIVE_SERVER"),
        std::env::var("KUTUP_LIVE_SMTP"),
    ) else {
        eprintln!("KUTUP_LIVE_SERVER / KUTUP_LIVE_SMTP not set; skipping");
        return;
    };
    let c = client();
    let (alice, bob, carol) = (
        register(&c, &base),
        register(&c, &base),
        register(&c, &base),
    );
    let (a, b, cc) = (
        set_up_address(&c, &base, &alice),
        set_up_address(&c, &base, &bob),
        set_up_address(&c, &base, &carol),
    );
    let alice_address_id = address_id(&c, &base, &alice);

    // Set up: pending until Bob accepts; no answer carries k.
    let (id, request, terms) = forwarding_request(&a, &alice_address_id, &b, "all", json!([]));
    let create = |user: &User, body: &Value| {
        bearer(
            c.post(format!("{base}/api/v1/mail/forwardings")),
            &user.token,
        )
        .json(body)
        .send()
        .unwrap()
    };
    let r = create(&alice, &request);
    assert_eq!(r.status(), reqwest::StatusCode::CREATED);
    let created = r.text().unwrap();
    let k = request["endToEnd"]["instances"][0]["proxyParameter"]
        .as_str()
        .unwrap();
    assert!(!created.contains(k));
    assert_eq!(
        serde_json::from_str::<Value>(&created).unwrap()["state"],
        "pending"
    );
    // The same forwarding again, or to oneself: refused.
    assert_eq!(
        create(&alice, &request).status(),
        reqwest::StatusCode::CONFLICT
    );
    let (_, to_self, _) = forwarding_request(&a, &alice_address_id, &a, "all", json!([]));
    assert_eq!(
        create(&alice, &to_self).status(),
        reqwest::StatusCode::BAD_REQUEST
    );
    // Material for another key: refused.
    let (_, mut wrong, _) = forwarding_request(&a, &alice_address_id, &cc, "all", json!([]));
    wrong["endToEnd"]["instances"][0]["forwarderFingerprint"] = json!("0".repeat(40));
    assert_eq!(
        create(&alice, &wrong).status(),
        reqwest::StatusCode::BAD_REQUEST
    );

    let listed = |user: &User| -> Value {
        bearer(
            c.get(format!("{base}/api/v1/mail/forwardings")),
            &user.token,
        )
        .send()
        .unwrap()
        .json()
        .unwrap()
    };
    // Unverified: Bob isn't shown it, and can't fetch its activation.
    assert_eq!(listed(&bob)["incoming"], json!([]));
    assert_eq!(
        bearer(
            c.get(format!("{base}/api/v1/mail/forwardings/{id}/activation")),
            &bob.token
        )
        .send()
        .unwrap()
        .status(),
        reqwest::StatusCode::NOT_FOUND
    );
    verify_forwarding(&c, &base, &alice, &a.address, &bob, &b, &id);
    let bob_sees = listed(&bob);
    assert_eq!(bob_sees["incoming"][0]["id"], id);
    assert!(!bob_sees.to_string().contains(k));
    // Not Carol's to fetch.
    assert_eq!(
        bearer(
            c.get(format!("{base}/api/v1/mail/forwardings/{id}/activation")),
            &carol.token
        )
        .send()
        .unwrap()
        .status(),
        reqwest::StatusCode::NOT_FOUND
    );
    let forwarding_key = accept_forwarding(&c, &base, &bob, &b, &a.public_key, &terms);
    assert_eq!(listed(&alice)["outgoing"][0]["state"], "active");

    // Mail from outside to Alice reaches Bob, opened only as forwarded.
    let tag = uuid::Uuid::new_v4().simple().to_string();
    let outside = format!(
        "From: writer@sender.test\r\nTo: {}\r\nSubject: forward me\r\n\
Date: Mon, 19 Oct 2026 10:00:00 +0000\r\nMessage-ID: <fw-{tag}@sender.test>\r\n\
MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nfor alice and bob\r\n",
        a.address
    );
    assert_eq!(smtp_send(&smtp_address, &a.address, &outside), (250, 250));
    let message_id = format!("fw-{tag}@sender.test");
    let alice_copy = wait_for(&c, &base, &alice, &message_id);
    // The gate's Stalwart takes test mail as ham (tests/mail/plan.ndjson).
    assert_eq!(alice_copy["folder"], "inbox");
    let forwarded = wait_for(&c, &base, &bob, &message_id);
    assert_eq!(forwarded["forwardedFrom"], json!(a.address));
    // Sealed once on arrival for Alice; Bob's copy is the same data packet
    // under a transformed key packet: the server didn't seal it again.
    let (alice_stored, bob_stored) = (
        content(&c, &base, &alice, &alice_copy),
        content(&c, &base, &bob, &forwarded),
    );
    let split_first = |message: &[u8]| -> usize {
        assert_eq!(message[0], 0xc1, "a new-format key packet");
        2 + message[1] as usize
    };
    assert_eq!(
        alice_stored[split_first(&alice_stored)..],
        bob_stored[split_first(&bob_stored)..],
        "the data packet is Alice's, byte for byte"
    );
    let opened = mail_forwarding::decrypt_forwarded(&forwarding_key, &bob_stored, None).unwrap();
    assert!(String::from_utf8_lossy(&opened.data).contains("for alice and bob"));
    assert!(mail_key::decrypt(&b.secret_key, &bob_stored, None).is_err());

    // Spam isn't forwarded: Alice files this sender's mail as spam.
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/sender-rules")),
        &alice.token,
    )
    .json(&json!({ "patterns": ["spammer@sender.test"], "kind": "spam" }))
    .send()
    .unwrap();
    assert!(r.status().is_success(), "spam rule: {}", r.status());
    let spam = format!(
        "From: spammer@sender.test\r\nTo: {}\r\nSubject: forward me too\r\n\
Date: Mon, 19 Oct 2026 10:00:00 +0000\r\nMessage-ID: <spam-{tag}@sender.test>\r\n\r\nno\r\n",
        a.address
    );
    assert_eq!(smtp_send(&smtp_address, &a.address, &spam), (250, 250));
    let spam_id = format!("spam-{tag}@sender.test");
    assert_eq!(wait_for(&c, &base, &alice, &spam_id)["folder"], "spam");
    never_arrives(&c, &base, &bob, &spam_id);

    // A loop: mail that already went through one of our forwardings (our
    // marker, its HMAC checked) or through too many hops is delivered but
    // not forwarded. A forged marker counts for nothing.
    let looped = format!(
        "{}From: writer@sender.test\r\nTo: {}\r\n\
Subject: forward me again\r\nDate: Mon, 19 Oct 2026 10:00:00 +0000\r\n\
Message-ID: <loop-{tag}@sender.test>\r\n\r\nround and round\r\n",
        our_marker(&id),
        a.address
    );
    let forged = format!(
        "X-Kutup-Forwarded: {}-0123456789abcdef\r\nFrom: writer@sender.test\r\nTo: {}\r\n\
Subject: forward me, forged\r\nDate: Mon, 19 Oct 2026 10:00:00 +0000\r\n\
Message-ID: <forged-{tag}@sender.test>\r\n\r\nnot a loop\r\n",
        uuid::Uuid::parse_str(&id).unwrap().simple(),
        a.address
    );
    assert_eq!(smtp_send(&smtp_address, &a.address, &forged), (250, 250));
    wait_for(&c, &base, &bob, &format!("forged-{tag}@sender.test"));
    assert_eq!(smtp_send(&smtp_address, &a.address, &looped), (250, 250));
    let loop_id = format!("loop-{tag}@sender.test");
    wait_for(&c, &base, &alice, &loop_id);
    never_arrives(&c, &base, &bob, &loop_id);
    let hops: String = (0..21)
        .map(|n| format!("Received: from hop{n}.test by hop{}.test\r\n", n + 1))
        .collect();
    let far = format!(
        "{hops}From: writer@sender.test\r\nTo: {}\r\nSubject: forward me from afar\r\n\
Date: Mon, 19 Oct 2026 10:00:00 +0000\r\nMessage-ID: <far-{tag}@sender.test>\r\n\r\nfar\r\n",
        a.address
    );
    assert_eq!(smtp_send(&smtp_address, &a.address, &far), (250, 250));
    let far_id = format!("far-{tag}@sender.test");
    wait_for(&c, &base, &alice, &far_id);
    never_arrives(&c, &base, &bob, &far_id);

    // The forwarded copy goes through Bob's own rules: a sender he blocks
    // isn't stored for him, and Alice sees it counted as not forwarded.
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/sender-rules")),
        &bob.token,
    )
    .json(&json!({ "patterns": ["blocked@sender.test"], "kind": "block" }))
    .send()
    .unwrap();
    assert!(r.status().is_success(), "block rule: {}", r.status());
    let blocked = format!(
        "From: blocked@sender.test\r\nTo: {}\r\nSubject: forward me\r\n\
Date: Mon, 19 Oct 2026 10:00:00 +0000\r\nMessage-ID: <blocked-{tag}@sender.test>\r\n\r\nno\r\n",
        a.address
    );
    assert_eq!(smtp_send(&smtp_address, &a.address, &blocked), (250, 250));
    let blocked_id = format!("blocked-{tag}@sender.test");
    assert_eq!(wait_for(&c, &base, &alice, &blocked_id)["folder"], "inbox");
    never_arrives(&c, &base, &bob, &blocked_id);
    let skipped: Value = bearer(
        c.get(format!("{base}/api/v1/mail/forwardings")),
        &alice.token,
    )
    .send()
    .unwrap()
    .json()
    .unwrap();
    assert_eq!(skipped["outgoing"][0]["skipped"], 1);

    // Sealed on arrival by the server (Kutup mail sent readable, sealed as
    // mail from outside is): always reaches Bob, opened only as forwarded.
    let readable = send_readable(&c, &base, &carol, &cc, &a.address, "readable for alice");
    wait_for(&c, &base, &alice, &readable);
    let forwarded = wait_for(&c, &base, &bob, &readable);
    assert_eq!(forwarded["forwardedFrom"], json!(a.address));
    let stored = content(&c, &base, &bob, &forwarded);
    let opened = mail_forwarding::decrypt_forwarded(&forwarding_key, &stored, None).unwrap();
    assert!(String::from_utf8_lossy(&opened.data).contains("readable for"));
    assert!(mail_key::decrypt(&b.secret_key, &stored, None).is_err());

    // Carol's end-to-end mail: the same data packet, a transformed key packet.
    let from_carol = send_between(&c, &base, &carol, &cc, &a, "hello alice");
    let alice_row = wait_for(&c, &base, &alice, &from_carol);
    let bob_row = wait_for(&c, &base, &bob, &from_carol);
    let (alice_copy, bob_copy) = (
        content(&c, &base, &alice, &alice_row),
        content(&c, &base, &bob, &bob_row),
    );
    let key_packet_len = |message: &[u8]| {
        // A new-format v3 PKESK for X25519: one length octet.
        assert_eq!(message[0], 0xc1);
        2 + message[1] as usize
    };
    let (alice_key, alice_data) = alice_copy.split_at(key_packet_len(&alice_copy));
    let (bob_key, bob_data) = bob_copy.split_at(key_packet_len(&bob_copy));
    assert_eq!(alice_data, bob_data, "the data packet is left as it is");
    assert_ne!(alice_key, bob_key);
    let opened =
        mail_forwarding::decrypt_forwarded(&forwarding_key, &bob_copy, Some(&cc.public_key))
            .unwrap();
    assert!(opened.verified);

    // Paused: nothing reaches Bob; resumed, it does again.
    let act = |action: &str| {
        bearer(
            c.put(format!("{base}/api/v1/mail/forwardings/{id}/{action}")),
            &alice.token,
        )
        .send()
        .unwrap()
        .status()
    };
    assert!(act("pause").is_success());
    let while_paused = send_between(&c, &base, &carol, &cc, &a, "while paused");
    wait_for(&c, &base, &alice, &while_paused);
    never_arrives(&c, &base, &bob, &while_paused);
    assert!(act("resume").is_success());

    // Conditions: only what they match.
    let r = bearer(
        c.put(format!("{base}/api/v1/mail/forwardings/{id}/conditions")),
        &alice.token,
    )
    .json(&json!({ "match": "all", "conditions": [
            { "field": "subject", "op": "contains", "value": "forward me" }
        ] }))
    .send()
    .unwrap();
    assert!(r.status().is_success());
    let unmatched = send_between(&c, &base, &carol, &cc, &a, "not this one");
    wait_for(&c, &base, &alice, &unmatched);
    never_arrives(&c, &base, &bob, &unmatched);
    let matched = send_between(&c, &base, &carol, &cc, &a, "please forward me");
    wait_for(&c, &base, &bob, &matched);

    // No chains: Bob forwards to Carol, and what Alice's forwarding brought
    // him goes no further.
    let bob_address_id = address_id(&c, &base, &bob);
    let (onward, onward_request, onward_terms) =
        forwarding_request(&b, &bob_address_id, &cc, "all", json!([]));
    assert_eq!(
        create(&bob, &onward_request).status(),
        reqwest::StatusCode::CREATED
    );
    verify_forwarding(&c, &base, &bob, &b.address, &carol, &cc, &onward);
    accept_forwarding(&c, &base, &carol, &cc, &b.public_key, &onward_terms);
    let chained = send_between(&c, &base, &carol, &cc, &a, "forward me twice");
    wait_for(&c, &base, &bob, &chained);
    never_arrives(&c, &base, &carol, &chained);
    // Bob's own mail does go on to Carol.
    let bobs_own = send_between(&c, &base, &alice, &a, &b, "forward me, bob");
    let carols = wait_for(&c, &base, &carol, &bobs_own);
    assert_eq!(carols["forwardedFrom"], json!(b.address));

    // A new primary key for Alice: Outdated, and nothing reaches Bob.
    let (_, list) = current_list(&c, &base, &alice);
    let old = list.list.keys[0].clone();
    let new = mail_key::generate_address_key(&a.address, now_secs() as u32).unwrap();
    let envelope = mail_key::seal_address_key(
        &alice.master_key,
        kutup_crypto::account_record::MasterKeyGeneration::FIRST,
        &alice.binding,
        &a.address,
        &new.secret_key,
    )
    .unwrap();
    let rotated = next_list(
        &alice,
        &list,
        vec![
            MailKeyEntryV1 {
                primary: false,
                ..old
            },
            MailKeyEntryV1::v4(new.fingerprint, new.sha256_fingerprint, true, DEFAULT_FLAGS),
        ],
    );
    let r = bearer(
        c.post(format!(
            "{base}/api/v1/mail/addresses/{alice_address_id}/keys"
        )),
        &alice.token,
    )
    .json(&json!({
        "publicKey": b64(&new.public_key),
        "privateKeyEnvelope": b64(&envelope),
        "keyList": rotated,
    }))
    .send()
    .unwrap();
    assert!(r.status().is_success(), "rotate: {}", r.status());
    let outgoing = listed(&alice)["outgoing"].clone();
    let state = outgoing
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == id)
        .unwrap()["state"]
        .clone();
    assert_eq!(state, "outdated");
    let new_a = Address {
        address: a.address.clone(),
        secret_key: new.secret_key.to_vec(),
        public_key: new.public_key.clone(),
    };
    let after_rotation = send_between(
        &c,
        &base,
        &carol,
        &cc,
        &new_a,
        "forward me after the change",
    );
    wait_for(&c, &base, &alice, &after_rotation);
    never_arrives(&c, &base, &bob, &after_rotation);

    // Bob deletes his forwarding key for Carol's forwarding: it ends.
    let keys: Value = bearer(c.get(format!("{base}/api/v1/mail/addresses")), &carol.token)
        .send()
        .unwrap()
        .json()
        .unwrap();
    let carol_key = keys[0]["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|key| key["forwarding"] == true)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let carol_address_id = keys[0]["id"].as_str().unwrap();
    let r = bearer(
        c.delete(format!(
            "{base}/api/v1/mail/addresses/{carol_address_id}/forwarding-keys/{carol_key}"
        )),
        &carol.token,
    )
    .send()
    .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::NO_CONTENT);
    assert!(listed(&bob)["outgoing"]
        .as_array()
        .unwrap()
        .iter()
        .all(|f| f["id"] != onward));

    // Declining: a new forwarding to Carol, declined, is rejected for Alice.
    let (declined, declined_request, _) =
        forwarding_request(&new_a, &alice_address_id, &cc, "all", json!([]));
    assert_eq!(
        create(&alice, &declined_request).status(),
        reqwest::StatusCode::CREATED
    );
    verify_forwarding(&c, &base, &alice, &new_a.address, &carol, &cc, &declined);
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/forwardings/{declined}/decline")),
        &carol.token,
    )
    .send()
    .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::NO_CONTENT);
    assert!(listed(&alice)["outgoing"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["id"] == declined && f["state"] == "rejected"));
    assert!(listed(&carol)["incoming"]
        .as_array()
        .unwrap()
        .iter()
        .all(|f| f["id"] != declined));
}

/// Verifying a forwarding's destination (docs/plans/mail-forwarding.md,
/// "Verification"): the code mailed to a Kutup address, entered by the
/// forwarder. Wrong codes count down and void it; a void or expired code
/// needs a new one, at most one a minute; the forwardee sees nothing before;
/// renewing a declined forwarding makes it unverified again.
#[test]
fn forwarding_codes() {
    let (Ok(base), Ok(admin)) = (
        std::env::var("KUTUP_LIVE_SERVER"),
        std::env::var("KUTUP_LIVE_ADMIN"),
    ) else {
        eprintln!("KUTUP_LIVE_SERVER / KUTUP_LIVE_ADMIN not set; skipping");
        return;
    };
    let c = client();
    let admin_token = admin_token(&c, &base, &admin);
    let set_limit = |key: &str, value: u64| {
        let r = bearer(
            c.put(format!("{base}/api/v1/admin/rate-limits/{key}")),
            &admin_token,
        )
        .json(&json!({ "value": value }))
        .send()
        .unwrap();
        assert!(r.status().is_success(), "{key}: {}", r.status());
    };
    let (alice, bob, carol) = (
        register(&c, &base),
        register(&c, &base),
        register(&c, &base),
    );
    let (a, b, cc) = (
        set_up_address(&c, &base, &alice),
        set_up_address(&c, &base, &bob),
        set_up_address(&c, &base, &carol),
    );
    let alice_address_id = address_id(&c, &base, &alice);
    let create = |body: &Value| {
        let r = bearer(
            c.post(format!("{base}/api/v1/mail/forwardings")),
            &alice.token,
        )
        .json(body)
        .send()
        .unwrap();
        assert_eq!(r.status().as_u16(), 201, "{}", r.text().unwrap_or_default());
        r.json::<Value>().unwrap()
    };
    let listed = |user: &User| -> Value {
        bearer(
            c.get(format!("{base}/api/v1/mail/forwardings")),
            &user.token,
        )
        .send()
        .unwrap()
        .json()
        .unwrap()
    };
    let send_code = |id: &str| {
        let r = bearer(
            c.post(format!("{base}/api/v1/mail/forwardings/{id}/code")),
            &alice.token,
        )
        .send()
        .unwrap();
        let status = r.status().as_u16();
        (status, r.json::<Value>().unwrap_or(Value::Null))
    };

    // To Carol, with codes that last a minute (the limit applies when a
    // code is made).
    set_limit("mail.rate.forwarding_code_minutes", 1);
    let (to_carol, request, _) = forwarding_request(&a, &alice_address_id, &cc, "all", json!([]));
    create(&request);
    set_limit("mail.rate.forwarding_code_minutes", 15);
    // To Bob: unverified, a code live, Bob shown nothing.
    let (id, request, _) = forwarding_request(&a, &alice_address_id, &b, "all", json!([]));
    let made = create(&request);
    assert_eq!(made["verified"], false);
    assert_eq!(made["codeAttemptsLeft"], 5);
    assert!(made["codeExpiresAt"].is_string());
    assert_eq!(listed(&bob)["incoming"], json!([]));
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/forwardings/{id}/decline")),
        &bob.token,
    )
    .send()
    .unwrap();
    assert_eq!(
        r.status().as_u16(),
        404,
        "Bob can't decline what he isn't shown"
    );
    let first = newest_code(&c, &base, &bob, &b, &a.address, 1);

    // Only Alice enters it; not six digits counts no try.
    let (status, _) = enter_code(&c, &base, &bob, &id, &first);
    assert_eq!(status, 404);
    let (status, _) = enter_code(&c, &base, &alice, &id, "12a456");
    assert_eq!(status, 400);
    // A new code at most once a minute.
    let (status, body) = send_code(&id);
    assert_eq!((status, &body["code"]), (429, &json!("rateLimited")));
    // Wrong codes count down, the last voids the code: then even the right
    // one is refused.
    let wrong = if first == "000000" {
        "111111"
    } else {
        "000000"
    };
    for left in (1..=4).rev() {
        let (status, body) = enter_code(&c, &base, &alice, &id, wrong);
        assert_eq!(
            (status, &body["code"]),
            (400, &json!("codeWrong")),
            "{body}"
        );
        assert_eq!(body["attemptsLeft"], left);
    }
    let (status, body) = enter_code(&c, &base, &alice, &id, wrong);
    assert_eq!((status, &body["code"]), (409, &json!("codeVoid")));
    let (status, body) = enter_code(&c, &base, &alice, &id, &first);
    assert_eq!((status, &body["code"]), (409, &json!("codeVoid")));

    // A minute on: Carol's code has expired, and Bob gets a new one.
    std::thread::sleep(Duration::from_secs(62));
    let carol_code = newest_code(&c, &base, &carol, &cc, &a.address, 1);
    let (status, body) = enter_code(&c, &base, &alice, &to_carol, &carol_code);
    assert_eq!(
        (status, &body["code"]),
        (409, &json!("codeExpired")),
        "{body}"
    );
    let (status, body) = send_code(&id);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["codeAttemptsLeft"], 5);
    let second = newest_code(&c, &base, &bob, &b, &a.address, 2);
    let (status, body) = enter_code(&c, &base, &alice, &id, &second);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["verified"], true);
    assert!(body["codeExpiresAt"].is_null());
    // Again: answered unchanged; and no new code for a verified one.
    assert_eq!(enter_code(&c, &base, &alice, &id, &second).0, 200);
    let (status, body) = send_code(&id);
    assert_eq!((status, &body["code"]), (409, &json!("forwardingVerified")));

    // Now Bob sees it, and declines; Alice renews it: unverified again, a
    // new code to Bob, and Bob shown nothing until it is entered.
    assert_eq!(listed(&bob)["incoming"][0]["id"], id);
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/forwardings/{id}/decline")),
        &bob.token,
    )
    .send()
    .unwrap();
    assert_eq!(r.status().as_u16(), 204);
    // Renewing sends a code: a minute after the last, as any code.
    std::thread::sleep(Duration::from_secs(62));
    let (_, renewal, terms_again) =
        forwarding_request_for(&id, &a, &alice_address_id, &b, "all", json!([]));
    let r = bearer(
        c.put(format!("{base}/api/v1/mail/forwardings/{id}")),
        &alice.token,
    )
    .json(&json!({ "endToEnd": renewal["endToEnd"] }))
    .send()
    .unwrap();
    assert_eq!(r.status().as_u16(), 200, "{}", r.text().unwrap_or_default());
    let renewed: Value = r.json().unwrap();
    assert_eq!(renewed["state"], "pending");
    assert_eq!(renewed["verified"], false);
    assert_eq!(listed(&bob)["incoming"], json!([]));
    let third = newest_code(&c, &base, &bob, &b, &a.address, 3);
    assert_eq!(enter_code(&c, &base, &alice, &id, &third).0, 200);
    accept_forwarding(&c, &base, &bob, &b, &a.public_key, &terms_again);
    assert_eq!(
        listed(&alice)["outgoing"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["id"] == id.as_str())
            .unwrap()["state"],
        "active"
    );

    // Forwardings waiting for their code: at most so many per account
    // (Carol's is still waiting; one more fits under 2, then no more).
    set_limit("mail.rate.forwarding_unverified_pending", 2);
    let (dave, erin) = (register(&c, &base), register(&c, &base));
    let (d, e) = (
        set_up_address(&c, &base, &dave),
        set_up_address(&c, &base, &erin),
    );
    let (_, to_dave, _) = forwarding_request(&a, &alice_address_id, &d, "all", json!([]));
    create(&to_dave);
    let (_, to_erin, _) = forwarding_request(&a, &alice_address_id, &e, "all", json!([]));
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/forwardings")),
        &alice.token,
    )
    .json(&to_erin)
    .send()
    .unwrap();
    assert_eq!(r.status().as_u16(), 409);
    assert_eq!(r.json::<Value>().unwrap()["code"], "forwardingLimit");
    set_limit("mail.rate.forwarding_unverified_pending", 5);

    // Codes to one destination a day, from every account: Dave had his.
    set_limit("mail.rate.forwarding_codes_per_destination", 1);
    let bob_address_id = address_id(&c, &base, &bob);
    let (_, bob_to_dave, _) = forwarding_request(&b, &bob_address_id, &d, "all", json!([]));
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/forwardings")),
        &bob.token,
    )
    .json(&bob_to_dave)
    .send()
    .unwrap();
    assert_eq!(r.status().as_u16(), 429, "{}", r.text().unwrap_or_default());
    set_limit("mail.rate.forwarding_codes_per_destination", 10);
}

/// What the phases of [`outside_forwarding`] hand on.
#[derive(serde::Serialize, serde::Deserialize)]
struct ForwardState {
    account_id: String,
    username: String,
    password: String,
    master_key: String,
    /// The account's identity root (its authority signs the key lists).
    identity_root: String,
    binding: String,
    address: String,
    address_id: String,
    forwarding_id: String,
    secret_key: String,
    public_key: String,
}

/// Forwarding outside Kutup (docs/plans/mail-forwarding.md), in phases the
/// mail gate drives (`KUTUP_LIVE_FORWARD_PHASE`): the verification code and
/// the stop link reach the sink, and the gate hands both back.
/// - `setup`: the first outside forwarding needs the next key list with
///   EMAIL_NO_ENCRYPT on every key; WKD stops offering the key; a list
///   clearing the flag is refused while it lasts.
/// - `confirm`: nothing goes out before the code is entered; a wrong code
///   counts, the right one makes it active (the stop link only reads and
///   stops); mail from outside and readable Kutup mail go out (the gate
///   checks the sink), end-to-end Kutup mail is skipped and counted.
/// - `end`: deleting it leaves the address owing a list without the flag,
///   which settles it, and WKD offers the key again.
#[test]
fn outside_forwarding() {
    let (Ok(phase), Ok(base), Ok(state_path)) = (
        std::env::var("KUTUP_LIVE_FORWARD_PHASE"),
        std::env::var("KUTUP_LIVE_SERVER"),
        std::env::var("KUTUP_LIVE_FORWARD_STATE"),
    ) else {
        eprintln!("KUTUP_LIVE_FORWARD_PHASE not set; skipping");
        return;
    };
    let c = client();
    let decode = |value: &str| -> Vec<u8> {
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, value).unwrap()
    };
    let wkd_status = |address: &str| {
        let local = address.split_once('@').unwrap().0;
        c.get(format!(
            "{base}/.well-known/openpgpkey/hu/{}?l={local}",
            wkd_hash(local)
        ))
        .send()
        .unwrap()
        .status()
    };
    let admin = std::env::var("KUTUP_LIVE_ADMIN").expect("the mail gate sets KUTUP_LIVE_ADMIN");
    let (admin_name, admin_password) = admin.split_once(':').unwrap();
    let admin = common::admin_token(&c, &base, admin_password, admin_name);
    let outside_sending = |value: &str| {
        let r = bearer(
            c.put(format!("{base}/api/v1/admin/mail/outside-sending")),
            &admin,
        )
        .json(&json!({ "outsideSending": value }))
        .send()
        .unwrap();
        assert!(
            r.status().is_success(),
            "outside sending {value}: {}",
            r.status()
        );
    };
    let paused = |user_id: &str, paused: bool| {
        let r = bearer(
            c.put(format!(
                "{base}/api/v1/admin/accounts/{user_id}/mail-sending"
            )),
            &admin,
        )
        .json(&json!({ "paused": paused }))
        .send()
        .unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::NO_CONTENT,
            "pause {paused}"
        );
    };
    match phase.as_str() {
        "setup" => {
            // Mail's own rules hold for forwarding outside: not while the
            // server lets only administrators send outside, not while the
            // account's sending is paused.
            let dave = register(&c, &base);
            set_up_address(&c, &base, &dave);
            let dave_address_id = address_id(&c, &base, &dave);
            let dave_create = || {
                bearer(
                    c.post(format!("{base}/api/v1/mail/forwardings")),
                    &dave.token,
                )
                .json(&json!({
                    "id": uuid::Uuid::new_v4().to_string(),
                    "forwarderAddressId": dave_address_id, "forwardeeEmail": "dave@outside.test",
                    "match": "all", "conditions": [],
                }))
                .send()
                .unwrap()
            };
            outside_sending("admins");
            let r = dave_create();
            assert_eq!(r.status(), reqwest::StatusCode::FORBIDDEN);
            assert_eq!(r.json::<Value>().unwrap()["code"], "outsideSendingOff");
            outside_sending("on");
            paused(&dave.id, true);
            let r = dave_create();
            assert_eq!(r.status(), reqwest::StatusCode::FORBIDDEN);
            assert_eq!(r.json::<Value>().unwrap()["code"], "sendingPaused");
            paused(&dave.id, false);

            // Eve tries to smuggle SMTP commands in, and to send endless
            // confirmation mail by making and deleting forwardings.
            let eve = register(&c, &base);
            set_up_address(&c, &base, &eve);
            let eve_address_id = address_id(&c, &base, &eve);
            let eve_create = |to: &str, key_list: Value| {
                bearer(
                    c.post(format!("{base}/api/v1/mail/forwardings")),
                    &eve.token,
                )
                .json(&json!({
                    "id": uuid::Uuid::new_v4().to_string(),
                    "forwarderAddressId": eve_address_id, "forwardeeEmail": to,
                    "match": "all", "conditions": [], "keyList": key_list,
                }))
                .send()
                .unwrap()
            };
            for injected in [
                "x@outside.test>\r\nRCPT TO:<victim@outside.test",
                "x@outside.test\r\nBcc: victim@outside.test",
                "x@outside.test> NOTIFY=NEVER",
            ] {
                assert_eq!(
                    eve_create(injected, Value::Null).status(),
                    reqwest::StatusCode::BAD_REQUEST,
                    "{injected:?}"
                );
            }
            let (_, list) = current_list(&c, &base, &eve);
            let flagged: Vec<MailKeyEntryV1> = list
                .list
                .keys
                .iter()
                .map(|key| MailKeyEntryV1 {
                    flags: key.flags | mail_key::FLAG_EMAIL_NO_ENCRYPT,
                    ..key.clone()
                })
                .collect();
            let mut key_list = next_list(&eve, &list, flagged);
            // The allowance is per clock hour: don't start the loop where the
            // hour could turn in the middle of it.
            let into_hour = now_secs() % 3600;
            if into_hour > 3480 {
                std::thread::sleep(Duration::from_secs(3600 - into_hour + 2));
            }
            let mut refused = None;
            for n in 0..15 {
                let r = eve_create(&format!("loop{n}@outside.test"), key_list.clone());
                if r.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
                    refused = Some(n);
                    break;
                }
                assert_eq!(r.status(), reqwest::StatusCode::CREATED);
                let id = r.json::<Value>().unwrap()["id"]
                    .as_str()
                    .unwrap()
                    .to_string();
                let r = bearer(
                    c.delete(format!("{base}/api/v1/mail/forwardings/{id}")),
                    &eve.token,
                )
                .send()
                .unwrap();
                assert_eq!(r.status(), reqwest::StatusCode::NO_CONTENT);
                // The flag stays until Eve's client settles it: no list now.
                key_list = Value::Null;
            }
            assert_eq!(refused, Some(10), "deleting gives no allowance back");

            let alice = register(&c, &base);
            let a = set_up_address(&c, &base, &alice);
            let alice_address_id = address_id(&c, &base, &alice);
            assert!(wkd_status(&a.address).is_success());
            let tag = uuid::Uuid::new_v4().simple().to_string();
            let to = format!("fwd-{}@outside.test", &tag[..12]);
            let id = uuid::Uuid::new_v4().to_string();
            let create = |body: Value| {
                bearer(
                    c.post(format!("{base}/api/v1/mail/forwardings")),
                    &alice.token,
                )
                .json(&body)
                .send()
                .unwrap()
            };
            let body = |key_list: Value| {
                json!({
                    "id": id, "forwarderAddressId": alice_address_id, "forwardeeEmail": to,
                    "match": "all", "conditions": [], "keyList": key_list,
                })
            };
            // The first outside forwarding brings the key list, and only one
            // that adds EMAIL_NO_ENCRYPT to every key.
            let r = create(body(Value::Null));
            assert_eq!(r.status(), reqwest::StatusCode::BAD_REQUEST);
            assert_eq!(r.json::<Value>().unwrap()["code"], "keyListRequired");
            let (_, list) = current_list(&c, &base, &alice);
            let unchanged = next_list(&alice, &list, list.list.keys.clone());
            let r = create(body(unchanged));
            assert_eq!(r.json::<Value>().unwrap()["code"], "keyListMismatch");
            let (_, list) = current_list(&c, &base, &alice);
            let flagged: Vec<MailKeyEntryV1> = list
                .list
                .keys
                .iter()
                .map(|key| MailKeyEntryV1 {
                    flags: key.flags | mail_key::FLAG_EMAIL_NO_ENCRYPT,
                    ..key.clone()
                })
                .collect();
            let r = create(body(next_list(&alice, &list, flagged)));
            assert_eq!(
                r.status(),
                reqwest::StatusCode::CREATED,
                "{}",
                r.text().unwrap()
            );
            let listed: Value = bearer(
                c.get(format!("{base}/api/v1/mail/forwardings")),
                &alice.token,
            )
            .send()
            .unwrap()
            .json()
            .unwrap();
            assert_eq!(listed["outgoing"][0]["kind"], "outside");
            assert_eq!(listed["outgoing"][0]["state"], "pending");
            // Outside senders find no key to encrypt to now.
            assert_eq!(wkd_status(&a.address), reqwest::StatusCode::NOT_FOUND);
            // And the flag can't go while the forwarding lasts.
            let (_, list) = current_list(&c, &base, &alice);
            let cleared: Vec<MailKeyEntryV1> = list
                .list
                .keys
                .iter()
                .map(|key| MailKeyEntryV1 {
                    flags: key.flags & !mail_key::FLAG_EMAIL_NO_ENCRYPT,
                    ..key.clone()
                })
                .collect();
            let r = bearer(
                c.put(format!(
                    "{base}/api/v1/mail/addresses/{alice_address_id}/key-list"
                )),
                &alice.token,
            )
            .json(&json!({ "keyList": next_list(&alice, &list, cleared) }))
            .send()
            .unwrap();
            assert_eq!(r.status(), reqwest::StatusCode::CONFLICT);
            assert_eq!(
                r.json::<Value>().unwrap()["code"],
                "forwardingKeepsNoEncrypt"
            );
            let state = ForwardState {
                account_id: alice.id.clone(),
                username: alice.username.clone(),
                password: alice.password.clone(),
                master_key: b64(&alice.master_key),
                identity_root: b64(alice.roots.identity.as_bytes()),
                binding: alice.binding.clone(),
                address: a.address.clone(),
                address_id: alice_address_id,
                forwarding_id: id,
                secret_key: b64(&a.secret_key),
                public_key: b64(&a.public_key),
            };
            std::fs::write(&state_path, serde_json::to_vec(&state).unwrap()).unwrap();
            println!("FORWARD-OUTSIDE-TO {to}");
        }
        "confirm" => {
            let token = std::env::var("KUTUP_LIVE_FORWARD_TOKEN").unwrap();
            let code = std::env::var("KUTUP_LIVE_FORWARD_CODE").unwrap();
            let smtp_address = std::env::var("KUTUP_LIVE_SMTP").unwrap();
            let state: ForwardState =
                serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
            let external = |path: &str, token: &str| {
                c.post(format!("{base}/api/v1/mail/forwardings/external{path}"))
                    .json(&json!({ "token": token }))
                    .send()
                    .unwrap()
            };
            assert_eq!(
                external("", "AAAA").status(),
                reqwest::StatusCode::NOT_FOUND
            );
            let found: Value = external("", &token).json().unwrap();
            assert_eq!(found["state"], "pending");
            assert_eq!(found["forwarderEmail"], json!(state.address));
            let token_of = |user: &str, password: &str| {
                common::sign_in(&c, &base, user, password)["accessToken"]
                    .as_str()
                    .unwrap()
                    .to_string()
            };
            let alice_token = token_of(&state.username, &state.password);
            // Unverified: what arrives meanwhile isn't forwarded.
            let early_tag = uuid::Uuid::new_v4().simple().to_string();
            let early_id = format!("oearly-{early_tag}@sender.test");
            let early = format!(
                "From: writer@sender.test\r\nTo: {}\r\nSubject: before the code\r\n\
Date: Mon, 19 Oct 2026 10:00:00 +0000\r\nMessage-ID: <{early_id}>\r\n\r\nearly\r\n",
                state.address
            );
            assert_eq!(smtp_send(&smtp_address, &state.address, &early), (250, 250));
            let deadline = Instant::now() + Duration::from_secs(90);
            while !messages(&c, &base, &alice_token)
                .iter()
                .any(|m| m["messageId"] == early_id.as_str())
            {
                assert!(Instant::now() < deadline, "{early_id} never arrived");
                std::thread::sleep(Duration::from_secs(1));
            }
            println!("FORWARD-NOT {early_id}");
            // The forwarder enters the code: a wrong one counts, the right
            // one makes it active.
            let verify = |code: &str| {
                let r = bearer(
                    c.post(format!(
                        "{base}/api/v1/mail/forwardings/{}/verify",
                        state.forwarding_id
                    )),
                    &alice_token,
                )
                .json(&json!({ "code": code }))
                .send()
                .unwrap();
                let status = r.status().as_u16();
                (status, r.json::<Value>().unwrap_or(Value::Null))
            };
            let wrong = if code == "000000" { "111111" } else { "000000" };
            let (status, body) = verify(wrong);
            assert_eq!((status, &body["code"]), (400, &json!("codeWrong")));
            let (status, body) = verify(&code);
            assert_eq!(status, 200, "{body}");
            assert_eq!(
                (&body["state"], &body["verified"]),
                (&json!("active"), &json!(true))
            );
            // The stop link still reads it (it could stop it, never start it).
            let found: Value = external("", &token).json().unwrap();
            assert_eq!(found["state"], "active");
            let listed = |token: &str| -> Value {
                bearer(c.get(format!("{base}/api/v1/mail/forwardings")), token)
                    .send()
                    .unwrap()
                    .json()
                    .unwrap()
            };
            assert_eq!(listed(&alice_token)["outgoing"][0]["state"], "active");
            let a = Address {
                address: state.address.clone(),
                secret_key: decode(&state.secret_key),
                public_key: decode(&state.public_key),
            };
            // From outside: re-sent.
            let tag = uuid::Uuid::new_v4().simple().to_string();
            let outside = format!(
                "From: writer@sender.test\r\nTo: {}\r\nSubject: outside forward\r\n\
Date: Mon, 19 Oct 2026 10:00:00 +0000\r\nMessage-ID: <ofw-{tag}@sender.test>\r\n\
MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nto alice and onward\r\n",
                a.address
            );
            assert_eq!(smtp_send(&smtp_address, &a.address, &outside), (250, 250));
            let outside_id = format!("ofw-{tag}@sender.test");
            let arrived = |id: &str| {
                let deadline = Instant::now() + Duration::from_secs(90);
                loop {
                    if let Some(row) = messages(&c, &base, &alice_token)
                        .into_iter()
                        .find(|m| m["messageId"] == id)
                    {
                        break row;
                    }
                    assert!(Instant::now() < deadline, "{id} never arrived");
                    std::thread::sleep(Duration::from_secs(1));
                }
            };
            // The gate's Stalwart takes test mail as ham: this one goes on.
            assert_eq!(arrived(&outside_id)["folder"], "inbox");
            println!("FORWARD-EXPECT {outside_id}");
            // One carrying our marker came back through a loop: it stays.
            let looped = format!(
                "{}From: writer@sender.test\r\nTo: {}\r\n\
Subject: outside loop\r\nDate: Mon, 19 Oct 2026 10:00:00 +0000\r\n\
Message-ID: <oloop-{tag}@sender.test>\r\n\r\nround\r\n",
                our_marker(&state.forwarding_id),
                a.address
            );
            assert_eq!(smtp_send(&smtp_address, &a.address, &looped), (250, 250));
            let loop_id = format!("oloop-{tag}@sender.test");
            arrived(&loop_id);
            println!("FORWARD-NOT {loop_id}");
            // While Alice's sending is paused, nothing of hers goes outside.
            let alice_id = state.account_id.clone();
            paused(&alice_id, true);
            let while_paused = format!(
                "From: writer@sender.test\r\nTo: {}\r\nSubject: while paused\r\n\
Date: Mon, 19 Oct 2026 10:00:00 +0000\r\nMessage-ID: <opause-{tag}@sender.test>\r\n\r\nheld\r\n",
                a.address
            );
            assert_eq!(
                smtp_send(&smtp_address, &a.address, &while_paused),
                (250, 250)
            );
            let paused_id = format!("opause-{tag}@sender.test");
            arrived(&paused_id);
            println!("FORWARD-NOT {paused_id}");
            let deadline = Instant::now() + Duration::from_secs(60);
            while listed(&alice_token)["outgoing"][0]["skipped"]
                .as_i64()
                .unwrap()
                < 1
            {
                assert!(
                    Instant::now() < deadline,
                    "the paused forward was not counted"
                );
                std::thread::sleep(Duration::from_secs(1));
            }
            paused(&alice_id, false);
            // Readable Kutup mail: re-sent; end-to-end Kutup mail: skipped.
            let carol = register(&c, &base);
            let cc = set_up_address(&c, &base, &carol);
            let readable = send_readable(&c, &base, &carol, &cc, &a.address, "readable onward");
            println!("FORWARD-EXPECT {readable}");
            let sealed = send_between(&c, &base, &carol, &cc, &a, "sealed, not onward");
            println!("FORWARD-NOT {sealed}");
            let deadline = Instant::now() + Duration::from_secs(60);
            loop {
                let skipped = listed(&alice_token)["outgoing"][0]["skipped"]
                    .as_i64()
                    .unwrap();
                // The paused one, then the sealed one.
                if skipped >= 2 {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "the sealed message was not counted"
                );
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        "end" => {
            let state: ForwardState =
                serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
            let token = common::sign_in(&c, &base, &state.username, &state.password)["accessToken"]
                .as_str()
                .unwrap()
                .to_string();
            let r = bearer(
                c.delete(format!(
                    "{base}/api/v1/mail/forwardings/{}",
                    state.forwarding_id
                )),
                &token,
            )
            .send()
            .unwrap();
            assert_eq!(r.status(), reqwest::StatusCode::NO_CONTENT);
            let addresses: Value = bearer(c.get(format!("{base}/api/v1/mail/addresses")), &token)
                .send()
                .unwrap()
                .json()
                .unwrap();
            assert_eq!(addresses[0]["keyListOwed"], true);
            // The owner's client settles it: the next list without the flag.
            let identity_root = kutup_crypto::account_roots::IdentityRoot::from_slice(&decode(
                &state.identity_root,
            ))
            .unwrap();
            let identity =
                kutup_crypto::identity::AccountIdentityKeysV1::derive(&identity_root).unwrap();
            let signed = mail_key::SignedMailKeyListV1::verify(
                &decode(addresses[0]["keyList"]["data"].as_str().unwrap()),
                &decode(addresses[0]["keyList"]["signature"].as_str().unwrap()),
                &identity.authority_public_key(),
            )
            .unwrap();
            let mut keys = signed.list.keys.clone();
            for key in &mut keys {
                key.flags &= !mail_key::FLAG_EMAIL_NO_ENCRYPT;
            }
            keys.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
            let list = MailKeyListV1 {
                sequence: signed.list.sequence + 1,
                previous_hash: Some(signed.hash()),
                issued_at: "2026-10-19T13:00:00Z".into(),
                keys,
                ..signed.list.clone()
            }
            .sign(identity.authority_signing_key())
            .unwrap();
            let r = bearer(
                c.put(format!("{base}/api/v1/mail/addresses/{}/key-list", state.address_id)),
                &token,
            )
            .json(&json!({ "keyList": { "data": b64(&list.data), "signature": b64(&list.signature) } }))
            .send()
            .unwrap();
            assert!(r.status().is_success(), "settle: {}", r.status());
            let addresses: Value = bearer(c.get(format!("{base}/api/v1/mail/addresses")), &token)
                .send()
                .unwrap()
                .json()
                .unwrap();
            assert_eq!(addresses[0]["keyListOwed"], false);
            assert!(wkd_status(&state.address).is_success());
        }
        other => panic!("unknown phase {other}"),
    }
}

/// Publishes `records` as the zone `origin` for the gate's DNS server
/// (CoreDNS's `auto` plugin rereads the directory every second).
///
/// CoreDNS loads a zone again only when its SOA serial grows, so every
/// write takes a serial above the last one: two writes in the same second
/// with the clock's seconds as serial kept serving the first (the DKIM TXT
/// never seen, docs/research/24).
fn write_zone(dir: &str, origin: &str, records: &[String]) {
    static LAST: std::sync::Mutex<u64> = std::sync::Mutex::new(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let serial = {
        let mut last = LAST.lock().unwrap();
        *last = now.max(*last + 1);
        *last
    };
    let mut zone = format!(
        "$ORIGIN {origin}.\n$TTL 1\n@ IN SOA ns.{origin}. admin.{origin}. {serial} 1 1 1 1\n@ IN NS ns.{origin}.\nns IN A 127.0.0.1\n"
    );
    for record in records {
        zone.push_str(record);
        zone.push('\n');
    }
    std::fs::write(format!("{dir}/{origin}.zone"), zone).unwrap();
}

/// A TXT value as zone-file strings of at most 255 bytes each.
fn txt(value: &str) -> String {
    value
        .as_bytes()
        .chunks(255)
        .map(|chunk| format!("\"{}\"", String::from_utf8_lossy(chunk)))
        .collect::<Vec<_>>()
        .join(" ")
}

/// A key for the address `id` of `user`, uploaded with its first key list.
fn add_address_key(c: &Client, base: &str, user: &User, id: &str, address: &str) -> Address {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    let key = mail_key::generate_address_key(address, now).unwrap();
    let envelope = mail_key::seal_address_key(
        &user.master_key,
        kutup_crypto::account_record::MasterKeyGeneration::FIRST,
        &user.binding,
        address,
        &key.secret_key,
    )
    .unwrap();
    let hex32 = |value: String| -> [u8; 32] { hex::decode(value).unwrap().try_into().unwrap() };
    // The address's keys already there (an address reopened after an
    // account reset keeps its old, obsolete ones), listed as they are, as a
    // client lists them; the new key first.
    let listed: Value = bearer(c.get(format!("{base}/api/v1/mail/addresses")), &user.token)
        .send()
        .unwrap()
        .json()
        .unwrap();
    let mut keys = vec![MailKeyEntryV1::v4(
        key.fingerprint,
        key.sha256_fingerprint,
        true,
        DEFAULT_FLAGS,
    )];
    if let Some(row) = listed.as_array().unwrap().iter().find(|a| a["id"] == id) {
        for old in row["keys"].as_array().unwrap() {
            keys.push(MailKeyEntryV1 {
                key_version: mail_key::KEY_VERSION_V4,
                fingerprint: hex::decode(old["fingerprint"].as_str().unwrap()).unwrap(),
                sha256_fingerprint: hex32(old["sha256Fingerprint"].as_str().unwrap().to_owned()),
                primary: false,
                flags: old["flags"].as_u64().unwrap() as u32,
            });
        }
    }
    // The format orders a list's keys by fingerprint.
    keys.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
    let list = MailKeyListV1 {
        incarnation_id: hex32(user.identity.incarnation_id()),
        authority_key_id: hex32(user.identity.authority_key_id()),
        address: address.to_owned(),
        sequence: 1,
        previous_hash: None,
        issued_at: "2026-10-10T12:00:00Z".into(),
        keys,
    }
    .sign(user.identity.authority_signing_key())
    .unwrap();
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/addresses/{id}/keys")),
        &user.token,
    )
    .json(&json!({
        "publicKey": b64(&key.public_key),
        "privateKeyEnvelope": b64(&envelope),
        "keyList": { "data": b64(&list.data), "signature": b64(&list.signature) },
    }))
    .send()
    .unwrap();
    assert!(r.status().is_success(), "add key: {}", r.status());
    Address {
        address: address.to_owned(),
        secret_key: key.secret_key.to_vec(),
        public_key: key.public_key,
    }
}

fn admin_token(c: &Client, base: &str, admin: &str) -> String {
    let (name, password) = admin.split_once(':').unwrap();
    common::sign_in(c, base, name, password)["accessToken"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn domain(c: &Client, base: &str, user: &User, id: &str, refresh: bool) -> Value {
    let query = if refresh { "?refresh=1" } else { "" };
    let r = bearer(
        c.get(format!("{base}/api/v1/mail/domains/{id}{query}")),
        &user.token,
    )
    .send()
    .unwrap();
    assert!(r.status().is_success(), "domain: {}", r.status());
    r.json().unwrap()
}

/// Waits until `check` holds for what `read` gives, or fails with `what`.
fn eventually<T>(
    what: &str,
    seconds: u64,
    mut read: impl FnMut() -> T,
    check: impl Fn(&T) -> bool,
) -> T {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    loop {
        let value = read();
        if check(&value) {
            return value;
        }
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Custom domains end to end (docs/plans/mail-custom-domains.md), against
/// the gate's DNS server, Stalwart and the sink, on the test stack's clock
/// (`MAIL_DOMAINS_TIME_SCALE`): the shared DKIM key published and made
/// active; a domain added, proved and checked as Proton checks it; an
/// address on it that receives through Stalwart; the catch-all; mail sent
/// from it, signed for the domain (the gate checks the sink); and another
/// account taking the domain over, which frees the first one's address.
#[test]
fn custom_domains() {
    let (Ok(base), Ok(smtp), Ok(admin), Ok(zones)) = (
        std::env::var("KUTUP_LIVE_SERVER"),
        std::env::var("KUTUP_LIVE_SMTP"),
        std::env::var("KUTUP_LIVE_ADMIN"),
        std::env::var("KUTUP_LIVE_DNS_DIR"),
    ) else {
        eprintln!("KUTUP_LIVE_DNS_DIR not set; skipping custom domains");
        return;
    };
    let c = common::client();
    let server = "kutup.test";
    let customer = "customer.test";
    let spf = format!("_spf IN TXT {}", txt("v=spf1 ip4:0.0.0.0/0 -all"));
    write_zone(&zones, server, std::slice::from_ref(&spf));

    // The shared key: made pending, published by "the operator", active.
    let admin_token = admin_token(&c, &base, &admin);
    let admin_view = |c: &Client| -> Value {
        bearer(
            c.get(format!("{base}/api/v1/admin/mail/domains")),
            &admin_token,
        )
        .send()
        .unwrap()
        .json()
        .unwrap()
    };
    let view = eventually(
        "no DKIM key was made",
        60,
        || admin_view(&c),
        |v| {
            v["dkimKeys"]
                .as_array()
                .is_some_and(|keys| !keys.is_empty())
        },
    );
    assert_eq!(view["configured"], true);
    let key = &view["dkimKeys"][0];
    let selector = key["selector"].as_str().unwrap().to_owned();
    write_zone(
        &zones,
        server,
        &[
            spf.clone(),
            format!(
                "*.{selector}._dk IN TXT {}",
                txt(key["txt"].as_str().unwrap())
            ),
        ],
    );
    eventually(
        "the DKIM key never became active",
        120,
        || admin_view(&c),
        |v| v["dkimKeys"][0]["state"] == "active",
    );

    // Alice adds the domain and publishes what it lists. Her own address
    // has its key, as a client makes at sign-up: the server's notices to
    // her arrive there.
    let alice = register(&c, &base);
    set_up_address(&c, &base, &alice);
    let r = bearer(c.post(format!("{base}/api/v1/mail/domains")), &alice.token)
        .json(&json!({ "name": "Customer.TEST." }))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201, "{}", r.text().unwrap_or_default());
    let added: Value = r.json().unwrap();
    assert_eq!(added["name"], customer);
    let id = added["id"].as_str().unwrap().to_owned();
    let records = &added["records"];
    // Pending: no address on it, and Stalwart takes no mail for it.
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/domains/addresses")),
        &alice.token,
    )
    .json(&json!({ "local": "early", "domainId": id }))
    .send()
    .unwrap();
    assert_eq!(r.status().as_u16(), 409);
    assert_eq!(r.json::<Value>().unwrap()["code"], "domainNotVerified");
    let (rcpt, _) = smtp_send(
        &smtp,
        "early@customer.test",
        "From: writer@sender.test\r\nTo: early@customer.test\r\nSubject: early\r\n\r\nearly\r\n",
    );
    assert!(rcpt >= 500, "a pending domain takes no mail: {rcpt}");
    let zone_for = |code: &str| -> Vec<String> {
        let mut zone = vec![
            format!("@ IN TXT {}", txt(code)),
            format!(
                "@ IN MX 10 {}.",
                records["mx"][0]["value"].as_str().unwrap()
            ),
            format!(
                "@ IN TXT {}",
                txt(records["spf"]["value"].as_str().unwrap())
            ),
            format!(
                "_dmarc IN TXT {}",
                txt(records["dmarc"]["value"].as_str().unwrap())
            ),
        ];
        for cname in records["dkim"].as_array().unwrap() {
            zone.push(format!(
                "{} IN CNAME {}",
                cname["host"].as_str().unwrap(),
                cname["value"].as_str().unwrap()
            ));
        }
        zone
    };
    write_zone(
        &zones,
        customer,
        &zone_for(records["verify"]["value"].as_str().unwrap()),
    );
    let checked = eventually(
        "the domain never verified",
        30,
        || domain(&c, &base, &alice, &id, true),
        |d| d["state"] == 1,
    );
    assert_eq!(
        [
            &checked["verifyState"],
            &checked["mxState"],
            &checked["spfState"],
            &checked["dkimState"],
            &checked["dmarcState"]
        ],
        [&json!(2), &json!(3), &json!(3), &json!(4), &json!(4)],
        "{checked}"
    );

    // An address on it, with its key; mail to it arrives through Stalwart.
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/domains/addresses")),
        &alice.token,
    )
    .json(&json!({ "local": "Info", "domainId": id }))
    .send()
    .unwrap();
    assert_eq!(r.status().as_u16(), 201, "{}", r.text().unwrap_or_default());
    let created: Value = r.json().unwrap();
    assert_eq!(created["address"], "info@customer.test");
    let address_id = created["id"].as_str().unwrap().to_owned();
    let info = add_address_key(&c, &base, &alice, &address_id, "info@customer.test");
    let message = |to: &str, id: &str| {
        format!(
            "From: Writer <writer@sender.test>\r\nTo: {to}\r\nSubject: domain\r\nMessage-ID: <{id}>\r\n\r\nfor {to}\r\n"
        )
    };
    let first = format!("{}@sender.test", uuid::Uuid::new_v4().simple());
    eventually(
        "Stalwart never took mail for the domain",
        180,
        || {
            smtp_send(
                &smtp,
                "info@customer.test",
                &message("info@customer.test", &first),
            )
        },
        |(rcpt, data)| *rcpt == 250 && *data == 250,
    );
    let row = wait_for(&c, &base, &alice, &first);
    assert!(open_row(&c, &base, &alice, &info, &row).contains("for info@customer.test"));

    // The catch-all takes unknown names on the domain, tags stripped.
    let r = bearer(
        c.put(format!("{base}/api/v1/mail/domains/{id}/catch-all")),
        &alice.token,
    )
    .json(&json!({ "addressId": address_id }))
    .send()
    .unwrap();
    assert_eq!(r.status().as_u16(), 204);
    let caught = format!("{}@sender.test", uuid::Uuid::new_v4().simple());
    let (rcpt, data) = smtp_send(
        &smtp,
        "nobody+tag@customer.test",
        &message("nobody+tag@customer.test", &caught),
    );
    assert_eq!((rcpt, data), (250, 250));
    wait_for(&c, &base, &alice, &caught);

    // info@ forwards to Carol: mail to it reaches her, caught mail never
    // does (a catch-all can't relay mail for any name to anywhere).
    let carol = register(&c, &base);
    let carol_address = set_up_address(&c, &base, &carol);
    let (_, request, terms) =
        forwarding_request(&info, &address_id, &carol_address, "all", json!([]));
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/forwardings")),
        &alice.token,
    )
    .json(&request)
    .send()
    .unwrap();
    assert_eq!(r.status().as_u16(), 201, "{}", r.text().unwrap_or_default());
    let forwarding_id = request["id"].as_str().unwrap().to_owned();
    verify_forwarding(
        &c,
        &base,
        &alice,
        "info@customer.test",
        &carol,
        &carol_address,
        &forwarding_id,
    );
    accept_forwarding(&c, &base, &carol, &carol_address, &info.public_key, &terms);
    let direct = format!("{}@sender.test", uuid::Uuid::new_v4().simple());
    assert_eq!(
        smtp_send(
            &smtp,
            "info@customer.test",
            &message("info@customer.test", &direct)
        ),
        (250, 250)
    );
    wait_for(&c, &base, &carol, &direct);
    let caught_again = format!("{}@sender.test", uuid::Uuid::new_v4().simple());
    assert_eq!(
        smtp_send(
            &smtp,
            "someone@customer.test",
            &message("someone@customer.test", &caught_again)
        ),
        (250, 250)
    );
    wait_for(&c, &base, &alice, &caught_again);
    std::thread::sleep(Duration::from_secs(5));
    assert!(
        !messages(&c, &base, &carol.token)
            .iter()
            .any(|m| m["messageId"] == caught_again),
        "caught mail was forwarded"
    );

    // The catch-all's daily cap, counted once per message in the database:
    // two caught so far, so a cap of 3 takes one more, then answers 452.
    let put_settings = |body: Value| {
        let r = bearer(
            c.put(format!("{base}/api/v1/admin/mail/domains/settings")),
            &admin_token,
        )
        .json(&body)
        .send()
        .unwrap();
        assert!(r.status().is_success(), "settings: {}", r.status());
    };
    put_settings(json!({ "mail.domains.catch_all_per_day": "3" }));
    let third = format!("{}@sender.test", uuid::Uuid::new_v4().simple());
    assert_eq!(
        smtp_send(
            &smtp,
            "third@customer.test",
            &message("third@customer.test", &third)
        ),
        (250, 250)
    );
    wait_for(&c, &base, &alice, &third);
    let (rcpt, _) = smtp_send(
        &smtp,
        "fourth@customer.test",
        &message("fourth@customer.test", "fourth@sender.test"),
    );
    assert_eq!(rcpt, 452, "the catch-all's day is full");
    put_settings(json!({ "mail.domains.catch_all_per_day": "500" }));

    // Mail from the address to the outside: the gate checks the sink for
    // the domain's own DKIM signature.
    let outside_id = format!("{}@customer.test", uuid::Uuid::new_v4().simple());
    let mime = format!(
        "From: info@customer.test\r\nTo: dave@outside.test\r\nSubject: from the domain\r\nMessage-ID: <{outside_id}>\r\n\r\nhello\r\n"
    );
    let split =
        mail_key::encrypt_split(&[&info.public_key], &info.secret_key, mime.as_bytes()).unwrap();
    let meta = json!({
        "to": [{ "address": "dave@outside.test" }],
        "subject": "from the domain",
        "messageId": outside_id,
        "keyPackets": { "self": b64(&split.key_packets[0]) },
        "readable": ["dave@outside.test"],
        "fromAddress": address_id,
    });
    let r = bearer(c.post(format!("{base}/api/v1/mail/send")), &alice.token)
        .multipart(form(vec![
            ("meta", serde_json::to_vec(&meta).unwrap()),
            ("data", split.data_packet),
            ("mime", mime.into_bytes()),
        ]))
        .send()
        .unwrap();
    assert!(
        r.status().is_success(),
        "send from the domain: {}",
        r.text().unwrap_or_default()
    );
    println!("DOMAIN-OUTSIDE-ID {outside_id}");

    // Sending as an address that isn't Alice's, or with another From in the
    // MIME, is refused.
    let send_as = |user: &User, from_address: &str, from_header: &str| {
        let message_id = format!("{}@customer.test", uuid::Uuid::new_v4().simple());
        let mime = format!(
            "From: {from_header}\r\nTo: dave@outside.test\r\nSubject: as\r\nMessage-ID: <{message_id}>\r\n\r\nhello\r\n"
        );
        let split = mail_key::encrypt_split(&[&info.public_key], &info.secret_key, mime.as_bytes())
            .unwrap();
        let meta = json!({
            "to": [{ "address": "dave@outside.test" }],
            "subject": "as",
            "messageId": message_id,
            "keyPackets": { "self": b64(&split.key_packets[0]) },
            "readable": ["dave@outside.test"],
            "fromAddress": from_address,
        });
        let r = bearer(c.post(format!("{base}/api/v1/mail/send")), &user.token)
            .multipart(form(vec![
                ("meta", serde_json::to_vec(&meta).unwrap()),
                ("data", split.data_packet),
                ("mime", mime.into_bytes()),
            ]))
            .send()
            .unwrap();
        let status = r.status().as_u16();
        (status, r.json::<Value>().unwrap_or(Value::Null))
    };
    let bob = register(&c, &base);
    let bob_key = set_up_address(&c, &base, &bob);
    let bobs_own = self::address_id(&c, &base, &bob);
    let (status, body) = send_as(&alice, &bobs_own, "info@customer.test");
    assert_eq!(
        (status, &body["code"]),
        (404, &json!("notYourAddress")),
        "{body}"
    );
    let (status, body) = send_as(&alice, &address_id, "boss@customer.test");
    assert_eq!(
        (status, &body["code"]),
        (400, &json!("mimeMismatch")),
        "another From in the MIME: {body}"
    );
    let alices_key: Value = bearer(
        c.get(format!("{base}/api/v1/mail/keys?email=info@customer.test")),
        &alice.token,
    )
    .send()
    .unwrap()
    .json()
    .unwrap();
    let alices_fingerprint = alices_key["keys"][0]["fingerprint"].clone();

    // Identity and addresses (Proton's): a second address, the order whose
    // first enabled address is the default, and disabling, enabling and
    // deleting it.
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/domains/addresses")),
        &alice.token,
    )
    .json(&json!({ "local": "sales", "domainId": id }))
    .send()
    .unwrap();
    assert_eq!(r.status().as_u16(), 201, "{}", r.text().unwrap_or_default());
    let sales_id = r.json::<Value>().unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let sales = add_address_key(&c, &base, &alice, &sales_id, "sales@customer.test");
    let rows = || -> Vec<Value> {
        let all: Value = bearer(c.get(format!("{base}/api/v1/mail/addresses")), &alice.token)
            .send()
            .unwrap()
            .json()
            .unwrap();
        all.as_array()
            .unwrap()
            .iter()
            .filter(|row| row["state"] == "active")
            .cloned()
            .collect()
    };
    let ids = || -> Vec<String> {
        rows()
            .iter()
            .map(|row| row["id"].as_str().unwrap().to_owned())
            .collect()
    };
    // A new address goes last; the account's own one stays first.
    let first_order = ids();
    assert_eq!(first_order.last(), Some(&sales_id));
    let own_id = first_order[0].clone();
    let order = |ids: &[&str]| {
        let r = bearer(
            c.put(format!("{base}/api/v1/mail/addresses/order")),
            &alice.token,
        )
        .json(&json!({ "ids": ids }))
        .send()
        .unwrap();
        let status = r.status().as_u16();
        (status, r.json::<Value>().unwrap_or(Value::Null))
    };
    let (status, body) = order(&[&sales_id, &own_id]);
    assert_eq!(
        (status, &body["code"]),
        (409, &json!("addressSetChanged")),
        "an order missing an address: {body}"
    );
    let identity = |address: Option<&str>| -> Value {
        let query = address
            .map(|a| format!("?addressId={a}"))
            .unwrap_or_default();
        bearer(
            c.get(format!("{base}/api/v1/mail/identity{query}")),
            &alice.token,
        )
        .send()
        .unwrap()
        .json()
        .unwrap()
    };
    // "Set as default": sales@ first, and it is what names no From.
    assert_eq!(order(&[&sales_id, &own_id, &address_id]).0, 204);
    assert_eq!(
        ids(),
        [sales_id.clone(), own_id.clone(), address_id.clone()]
    );
    assert_eq!(identity(None)["address"], "sales@customer.test");
    // The server says which is the default, and which send.
    let listed = rows();
    assert_eq!(
        listed
            .iter()
            .map(|row| (row["isDefault"].as_bool(), row["usable"].as_bool()))
            .collect::<Vec<_>>(),
        [
            (Some(true), Some(true)),
            (Some(false), Some(true)),
            (Some(false), Some(true))
        ]
    );
    // Each address has its own display name and signature.
    let r = bearer(
        c.patch(format!("{base}/api/v1/mail/identity?addressId={sales_id}")),
        &alice.token,
    )
    .json(&json!({ "displayName": "Sales", "signature": "<p>Sales team</p>" }))
    .send()
    .unwrap();
    assert!(r.status().is_success(), "{}", r.status());
    assert_eq!(identity(Some(&sales_id))["displayName"], "Sales");
    assert_eq!(identity(Some(&address_id))["signature"], "");
    assert_eq!(identity(None)["signature"], "<p>Sales team</p>");

    // Disabling: the default first moves down; then the next key list,
    // with no key to be encrypted to.
    let disable_list = |list: &mail_key::SignedMailKeyListV1| {
        let keys = list
            .list
            .keys
            .iter()
            .map(|key| MailKeyEntryV1 {
                flags: key.flags & !mail_key::FLAG_NOT_OBSOLETE,
                ..key.clone()
            })
            .collect();
        next_list(&alice, list, keys)
    };
    let enable_list = |list: &mail_key::SignedMailKeyListV1| {
        let keys = list
            .list
            .keys
            .iter()
            .map(|key| MailKeyEntryV1 {
                flags: if key.primary {
                    key.flags | mail_key::FLAG_NOT_OBSOLETE
                } else {
                    key.flags
                },
                ..key.clone()
            })
            .collect();
        next_list(&alice, list, keys)
    };
    let put_list = |action: &str, key_list: Value| {
        let r = bearer(
            c.put(format!("{base}/api/v1/mail/addresses/{sales_id}/{action}")),
            &alice.token,
        )
        .json(&json!({ "keyList": key_list }))
        .send()
        .unwrap();
        let status = r.status().as_u16();
        (status, r.json::<Value>().unwrap_or(Value::Null))
    };
    let (status, body) = put_list(
        "disable",
        disable_list(&list_for(&c, &base, &alice, &sales_id)),
    );
    assert_eq!(
        (status, &body["code"]),
        (409, &json!("defaultAddress")),
        "{body}"
    );
    assert_eq!(order(&[&own_id, &address_id, &sales_id]).0, 204);
    let still_encrypted = list_for(&c, &base, &alice, &sales_id);
    let keys = still_encrypted.list.keys.clone();
    let (status, _) = put_list("disable", next_list(&alice, &still_encrypted, keys));
    assert_eq!(status, 400, "a disabled address's keys aren't encrypted to");
    // The catch-all moves to sales@, and disabling it ends that.
    let catch_all = |address: &str| {
        let r = bearer(
            c.put(format!("{base}/api/v1/mail/domains/{id}/catch-all")),
            &alice.token,
        )
        .json(&json!({ "addressId": address }))
        .send()
        .unwrap();
        assert_eq!(r.status().as_u16(), 204, "catch-all");
    };
    catch_all(&sales_id);
    let (status, body) = put_list(
        "disable",
        disable_list(&list_for(&c, &base, &alice, &sales_id)),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["disabled"], true);
    assert_eq!(
        (body["usable"].as_bool(), body["isDefault"].as_bool()),
        (Some(false), Some(false))
    );
    // Nobody sets a forwarding up to it (it would receive that way).
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/forwardings")),
        &bob.token,
    )
    .json(&json!({
        "id": uuid::Uuid::new_v4().to_string(),
        "forwarderAddressId": uuid::Uuid::new_v4().to_string(),
        "forwardeeEmail": "Sales@Customer.test",
    }))
    .send()
    .unwrap();
    assert_eq!(r.status().as_u16(), 422);
    assert_eq!(r.json::<Value>().unwrap()["code"], "addressDisabled");
    assert!(
        domain(&c, &base, &alice, &id, false)["catchAllAddressId"].is_null(),
        "a disabled address catches nothing"
    );
    catch_all(&address_id);
    // Disabled: no keys served, its mail refused (never caught by info@'s
    // catch-all), nothing sent from it, and never the default.
    let lookup = |email: &str| {
        let r = bearer(
            c.get(format!("{base}/api/v1/mail/keys?email={email}")),
            &bob.token,
        )
        .send()
        .unwrap();
        let status = r.status().as_u16();
        (status, r.json::<Value>().unwrap_or(Value::Null))
    };
    let (status, body) = lookup("sales@customer.test");
    assert_eq!((status, &body["code"]), (404, &json!("addressDisabled")));
    let (rcpt, _) = smtp_send(
        &smtp,
        "sales@customer.test",
        &message("sales@customer.test", "disabled@sender.test"),
    );
    assert!(rcpt >= 500, "a disabled address takes no mail: {rcpt}");
    let sales_mime = |message_id: &str| {
        format!(
            "From: sales@customer.test\r\nTo: dave@outside.test\r\nSubject: sales\r\nMessage-ID: <{message_id}>\r\n\r\nhello\r\n"
        )
    };
    let send_sales = || {
        let message_id = format!("{}@customer.test", uuid::Uuid::new_v4().simple());
        let mime = sales_mime(&message_id);
        let split =
            mail_key::encrypt_split(&[&sales.public_key], &sales.secret_key, mime.as_bytes())
                .unwrap();
        let meta = json!({
            "to": [{ "address": "dave@outside.test" }],
            "subject": "sales",
            "messageId": message_id,
            "keyPackets": { "self": b64(&split.key_packets[0]) },
            "readable": ["dave@outside.test"],
            "fromAddress": sales_id,
        });
        let r = bearer(c.post(format!("{base}/api/v1/mail/send")), &alice.token)
            .multipart(form(vec![
                ("meta", serde_json::to_vec(&meta).unwrap()),
                ("data", split.data_packet),
                ("mime", mime.into_bytes()),
            ]))
            .send()
            .unwrap();
        let status = r.status().as_u16();
        (status, r.json::<Value>().unwrap_or(Value::Null))
    };
    let (status, body) = send_sales();
    assert_eq!((status, &body["code"]), (403, &json!("addressDisabled")));
    let (status, body) = order(&[&sales_id, &own_id, &address_id]);
    assert_eq!((status, &body["code"]), (400, &json!("disabledDefault")));

    // Enabled again: served, and it sends.
    let (status, body) = put_list(
        "enable",
        enable_list(&list_for(&c, &base, &alice, &sales_id)),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["disabled"], false);
    assert_eq!(lookup("sales@customer.test").0, 200);
    let (status, body) = send_sales();
    assert!(status < 300, "send from sales@ again: {status} {body}");
    // A forwarding from it, to end with it.
    let (forwarding_id, request, _) =
        forwarding_request(&sales, &sales_id, &bob_key, "all", json!([]));
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/forwardings")),
        &alice.token,
    )
    .json(&request)
    .send()
    .unwrap();
    assert_eq!(r.status().as_u16(), 201, "{}", r.text().unwrap_or_default());
    // Its code entered: Bob sees it too.
    verify_forwarding(
        &c,
        &base,
        &alice,
        &sales.address,
        &bob,
        &bob_key,
        &forwarding_id,
    );
    let forwards = |user: &User| -> bool {
        let listed: Value = bearer(
            c.get(format!("{base}/api/v1/mail/forwardings")),
            &user.token,
        )
        .send()
        .unwrap()
        .json()
        .unwrap();
        listed.to_string().contains(&forwarding_id)
    };
    assert!(forwards(&alice) && forwards(&bob));

    // Deleting: only once disabled; the name is gone, its keys stay to
    // open what it received.
    let delete = || {
        bearer(
            c.put(format!("{base}/api/v1/mail/addresses/{sales_id}/delete")),
            &alice.token,
        )
        .send()
        .unwrap()
    };
    let r = delete();
    assert_eq!(r.status().as_u16(), 409);
    assert_eq!(r.json::<Value>().unwrap()["code"], "addressEnabled");
    let (status, _) = put_list(
        "disable",
        disable_list(&list_for(&c, &base, &alice, &sales_id)),
    );
    assert_eq!(status, 200);
    assert_eq!(delete().status().as_u16(), 204);
    assert_eq!(ids(), [own_id.clone(), address_id.clone()]);
    assert_eq!(lookup("sales@customer.test").0, 404);
    let held: i64 = {
        let all: Value = bearer(c.get(format!("{base}/api/v1/mail/addresses")), &alice.token)
            .send()
            .unwrap()
            .json()
            .unwrap();
        all.as_array()
            .unwrap()
            .iter()
            .filter(|row| row["id"] == sales_id.as_str())
            .map(|row| row["keys"].as_array().unwrap().len() as i64)
            .sum()
    };
    assert_eq!(held, 1, "a deleted address's key stays with the account");
    // Its forwardings ended with it, for both sides.
    assert!(
        !forwards(&alice) && !forwards(&bob),
        "a deleted address's forwardings end"
    );
    // Taken back: the same row, its keys and its chain, disabled until the
    // chain's next list enables it (devices that saw the old chain never see
    // it start over).
    let add = |local: &str| {
        let r = bearer(
            c.post(format!("{base}/api/v1/mail/domains/addresses")),
            &alice.token,
        )
        .json(&json!({ "local": local, "domainId": id }))
        .send()
        .unwrap();
        let status = r.status().as_u16();
        (status, r.json::<Value>().unwrap_or(Value::Null))
    };
    let before = list_for(&c, &base, &alice, &sales_id).list.sequence;
    let (status, body) = add("sales");
    assert_eq!(status, 201, "{body}");
    assert_eq!(
        (&body["id"], &body["continues"]),
        (&json!(sales_id), &json!(true))
    );
    let row = rows()
        .into_iter()
        .find(|row| row["id"] == sales_id.as_str())
        .unwrap();
    assert_eq!(row["disabled"], true);
    assert_eq!(enable_again(&c, &base, &alice, &sales_id), before + 1);
    // Taken back, it has none: they never come back with it.
    assert!(!forwards(&alice) && !forwards(&bob));
    assert_eq!(lookup("sales@customer.test").0, 200);
    // Deleted again, for what follows.
    let (status, _) = put_list(
        "disable",
        disable_list(&list_for(&c, &base, &alice, &sales_id)),
    );
    assert_eq!(status, 200);
    assert_eq!(delete().status().as_u16(), 204);
    // One that never had a key (nothing to disable) is deleted at once.
    let (status, body) = add("temp");
    assert_eq!(status, 201, "{body}");
    let r = bearer(
        c.put(format!(
            "{base}/api/v1/mail/addresses/{}/delete",
            body["id"].as_str().unwrap()
        )),
        &alice.token,
    )
    .send()
    .unwrap();
    assert_eq!(r.status().as_u16(), 204);
    assert_eq!(ids(), [own_id.clone(), address_id.clone()]);

    // Bob proves the domain too: refused while Alice holds it.
    let r = bearer(c.post(format!("{base}/api/v1/mail/domains")), &bob.token)
        .json(&json!({ "name": customer }))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201);
    let bobs: Value = r.json().unwrap();
    let bob_id = bobs["id"].as_str().unwrap().to_owned();
    let bob_code = bobs["records"]["verify"]["value"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        domain(&c, &base, &bob, &bob_id, true)["state"],
        0,
        "Alice holds it"
    );
    // Both codes published: no transfer, however far apart the checks.
    let alice_code = records["verify"]["value"].as_str().unwrap().to_owned();
    let mut both = zone_for(&alice_code);
    both.push(format!("@ IN TXT {}", txt(&bob_code)));
    write_zone(&zones, customer, &both);
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(domain(&c, &base, &bob, &bob_id, true)["state"], 0);
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(
        domain(&c, &base, &bob, &bob_id, true)["state"],
        0,
        "while Alice's code is published too"
    );
    // Only Bob's code: one check never moves it (the sweep leaves Bob's row
    // alone for 15 minutes after his own checks). The clock is stepped by
    // hand, each step two seconds (two scaled hours, past the one-hour
    // confirmation).
    let bob_state = || domain(&c, &base, &bob, &bob_id, true)["state"].clone();
    let step = || std::thread::sleep(Duration::from_secs(2));
    write_zone(&zones, customer, &zone_for(&bob_code));
    step();
    assert_eq!(bob_state(), 0, "a single check never transfers");
    // A check that misses Bob's code clears that first sighting...
    write_zone(&zones, customer, &zone_for(&alice_code));
    step();
    assert_eq!(bob_state(), 0);
    // ... so the next one to find it is a first sighting again.
    write_zone(&zones, customer, &zone_for(&bob_code));
    step();
    assert_eq!(bob_state(), 0, "the sighting before the gap was cleared");
    // A first sighting older than 48 (scaled) hours pairs with nothing.
    std::thread::sleep(Duration::from_secs(50));
    assert_eq!(bob_state(), 0, "an expired sighting starts over");
    assert_eq!(domain(&c, &base, &alice, &id, false)["state"], 1);
    step();
    assert_eq!(bob_state(), 1);
    assert_eq!(
        domain(&c, &base, &alice, &id, false)["state"],
        0,
        "Alice lost it"
    );
    let addresses: Value = bearer(c.get(format!("{base}/api/v1/mail/addresses")), &alice.token)
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert!(
        !addresses
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["address"] == "info@customer.test" && a["state"] == "active"),
        "Alice's address on the domain is freed: {addresses}"
    );
    let events: Value = bearer(
        c.get(format!("{base}/api/v1/account/security-events")),
        &alice.token,
    )
    .send()
    .unwrap()
    .json()
    .unwrap();
    assert!(events.to_string().contains("domainLost"), "{events}");
    // ... and a notice in her inbox.
    eventually(
        "Alice was never told in her inbox",
        30,
        || messages(&c, &base, &alice.token),
        |rows| {
            rows.iter()
                .any(|m| m["subject"] == "You no longer hold customer.test")
        },
    );
    // She can't send from it any more.
    let (status, body) = send_as(&alice, &address_id, "info@customer.test");
    assert!(
        status >= 400
            && ["notYourAddress", "domainNotVerified"]
                .contains(&body["code"].as_str().unwrap_or("")),
        "Alice still sends from the domain: {status} {body}"
    );
    // Bob makes the same name, and its key is the only one served.
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/domains/addresses")),
        &bob.token,
    )
    .json(&json!({ "local": "info", "domainId": bob_id }))
    .send()
    .unwrap();
    assert_eq!(r.status().as_u16(), 201, "{}", r.text().unwrap_or_default());
    let bobs_address: Value = r.json().unwrap();
    add_address_key(
        &c,
        &base,
        &bob,
        bobs_address["id"].as_str().unwrap(),
        "info@customer.test",
    );
    let served: Value = bearer(
        c.get(format!("{base}/api/v1/mail/keys?email=info@customer.test")),
        &alice.token,
    )
    .send()
    .unwrap()
    .json()
    .unwrap();
    let keys = served["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1, "{served}");
    assert_ne!(keys[0]["fingerprint"], alices_fingerprint, "{served}");

    // Bob's ownership TXT goes, his MX stays: warn after two failing
    // checks (12 scaled hours apart), inactive after the warn grace (set to
    // a day: 24 seconds here), and then RCPT refuses.
    put_settings(json!({ "mail.domains.grace_warn_days": "1" }));
    write_zone(&zones, customer, &zone_for(&bob_code)[1..]);
    eventually(
        "Bob's domain never warned",
        60,
        || domain(&c, &base, &bob, &bob_id, true),
        |d| d["state"] == 2,
    );
    eventually(
        "Bob's domain never went inactive",
        90,
        || domain(&c, &base, &bob, &bob_id, true),
        |d| d["state"] == 0,
    );
    eventually(
        "RCPT still takes mail for an inactive domain",
        60,
        || {
            smtp_send(
                &smtp,
                "info@customer.test",
                &message("info@customer.test", "late@sender.test"),
            )
            .0
        },
        |rcpt| *rcpt >= 500,
    );
    put_settings(json!({ "mail.domains.grace_warn_days": "14" }));
    // Bob is told in his inbox that the domain lapsed.
    eventually(
        "Bob was never told the domain lapsed",
        30,
        || messages(&c, &base, &bob.token),
        |rows| {
            rows.iter()
                .any(|m| m["subject"] == "You no longer hold customer.test")
        },
    );

    // Bob proves it again, and makes info@ again with a new key.
    write_zone(&zones, customer, &zone_for(&bob_code));
    eventually(
        "Bob's domain never came back",
        30,
        || domain(&c, &base, &bob, &bob_id, true),
        |d| d["state"] == 1,
    );
    // An address the user held before continues its chain (`None`: no new
    // key); a new one gets its first key.
    let make_info = |user: &User| -> (String, Option<Address>) {
        let r = bearer(
            c.post(format!("{base}/api/v1/mail/domains/addresses")),
            &user.token,
        )
        .json(&json!({ "local": "info", "domainId": bob_id }))
        .send()
        .unwrap();
        assert_eq!(r.status().as_u16(), 201, "{}", r.text().unwrap_or_default());
        let body: Value = r.json().unwrap();
        let id = body["id"].as_str().unwrap().to_owned();
        if body["continues"] == true {
            enable_again(&c, &base, user, &id);
            (id, None)
        } else {
            let key = add_address_key(&c, &base, user, &id, "info@customer.test");
            (id, Some(key))
        }
    };
    let (bob_info_id, _) = make_info(&bob);
    let lookup = |token: &str| {
        bearer(
            c.get(format!("{base}/api/v1/mail/keys?email=info@customer.test")),
            token,
        )
        .send()
        .unwrap()
        .status()
        .as_u16()
    };
    assert_eq!(lookup(&alice.token), 200);
    let rcpt_to_info = || {
        smtp_send(
            &smtp,
            "info@customer.test",
            &message(
                "info@customer.test",
                &format!("{}@sender.test", uuid::Uuid::new_v4().simple()),
            ),
        )
        .0
    };
    eventually(
        "Stalwart never took mail for the domain again",
        60,
        rcpt_to_info,
        |rcpt| *rcpt == 250,
    );

    // Custom domains turned off: no keys served, mail refused at RCPT (the
    // reconcile drops the domain from Stalwart); turned on, all comes back.
    put_settings(json!({ "mail.domains.mode": "off" }));
    assert_eq!(lookup(&alice.token), 404, "no keys while off");
    eventually(
        "RCPT still took mail with custom domains off",
        60,
        rcpt_to_info,
        |rcpt| *rcpt >= 500,
    );
    put_settings(json!({ "mail.domains.mode": "everyone" }));
    assert_eq!(lookup(&alice.token), 200);
    eventually(
        "RCPT never took mail again once custom domains were on",
        60,
        rcpt_to_info,
        |rcpt| *rcpt == 250,
    );

    // An administrator wipes Bob's account: info@ closes (its keys were
    // sealed under the old master key), then Bob, set up again, makes it
    // again with a new key, and it receives.
    let (admin_name, admin_password) = admin.split_once(':').unwrap();
    let grant =
        common::admin_reset_grant(&c, &base, &admin_token, admin_name, admin_password, &bob.id);
    let mut setup = common::temp_registration(
        &c,
        &base,
        "Temporary*Password123",
        &admin_token,
        Some(&grant),
    );
    setup["grant"] = json!(grant);
    let r = bearer(
        c.post(format!(
            "{base}/api/v1/admin/accounts/{}/reset-keys",
            bob.id
        )),
        &admin_token,
    )
    .json(&setup)
    .send()
    .unwrap();
    assert!(r.status().is_success(), "wipe: {}", r.status());
    let first = common::sign_in(&c, &base, &bob.username, "Temporary*Password123");
    let bob = common::set_up_again(&c, &base, &first, &bob, "Another*Password456");
    assert_eq!(lookup(&alice.token), 404, "a closed address serves no keys");
    eventually(
        "RCPT still took mail for a closed address",
        30,
        rcpt_to_info,
        |rcpt| *rcpt >= 500,
    );
    let (reopened_id, new_key) = make_info(&bob);
    let new_key = new_key.expect("after a reset, a new first key");
    assert_eq!(reopened_id, bob_info_id, "the same address, reopened");
    let after_reset = format!("{}@sender.test", uuid::Uuid::new_v4().simple());
    assert_eq!(
        smtp_send(
            &smtp,
            "info@customer.test",
            &message("info@customer.test", &after_reset)
        ),
        (250, 250)
    );
    let row = wait_for(&c, &base, &bob, &after_reset);
    assert!(open_row(&c, &base, &bob, &new_key, &row).contains("for info@customer.test"));

    // An administrator deactivates the domain: its name and the names under
    // it are blocked until lifted, whatever DNS says.
    let r = bearer(
        c.post(format!(
            "{base}/api/v1/admin/mail/domains/{bob_id}/deactivate"
        )),
        &admin_token,
    )
    .send()
    .unwrap();
    assert_eq!(r.status().as_u16(), 204);
    assert_eq!(
        domain(&c, &base, &bob, &bob_id, true)["state"],
        0,
        "blocked"
    );
    let blocks: Value = bearer(
        c.get(format!("{base}/api/v1/admin/mail/domains/blocks")),
        &admin_token,
    )
    .send()
    .unwrap()
    .json()
    .unwrap();
    assert_eq!(blocks[0]["name"], customer, "{blocks}");
    let r = bearer(c.post(format!("{base}/api/v1/mail/domains")), &alice.token)
        .json(&json!({ "name": "mail.customer.test" }))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 409);
    assert_eq!(r.json::<Value>().unwrap()["code"], "domainBlocked");
    let r = bearer(
        c.delete(format!(
            "{base}/api/v1/admin/mail/domains/blocks/{customer}"
        )),
        &admin_token,
    )
    .send()
    .unwrap();
    assert_eq!(r.status().as_u16(), 204);
    assert_eq!(
        domain(&c, &base, &bob, &bob_id, true)["state"],
        1,
        "lifted: proven again"
    );
}
