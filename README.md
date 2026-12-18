<h1 align="center">
    <img width="99" alt="Rust logo" src="https://raw.githubusercontent.com/jamesgober/rust-collection/72baabd71f00e14aa9184efcb16fa3deddda3a0a/assets/rust-logo.svg">
    <br>
    <b>smtp-net</b>
    <br>
    <sub><sup>OUTGOING EMAIL</sup></sub>
</h1>

<div align="center">
    <a href="https://crates.io/crates/smtp-net"><img alt="Crates.io" src="https://img.shields.io/crates/v/smtp-net"></a>
    <a href="https://crates.io/crates/smtp-net"><img alt="Downloads" src="https://img.shields.io/crates/d/smtp-net?color=%230099ff"></a>
    <a href="https://docs.rs/smtp-net"><img alt="docs.rs" src="https://img.shields.io/docsrs/smtp-net"></a>
    <a href="https://github.com/jamesgober/smtp-net/actions"><img alt="CI" src="https://github.com/jamesgober/smtp-net/actions/workflows/ci.yml/badge.svg"></a>
    <a href="https://github.com/rust-lang/rfcs/blob/master/text/2495-min-rust-version.md"><img alt="MSRV" src="https://img.shields.io/badge/MSRV-1.85%2B-blue"></a>
</div>

<br>

<div align="left">
    <p>
        <strong>smtp-net</strong> sends email: account verification, password resets, alerts, and anything else a service needs to deliver. It builds standards-compliant MIME messages, signs them with DKIM so receiving servers trust them, and submits them over TLS.
    </p>
    <p>
        The protocol core is sans-IO, like http-net: the SMTP conversation is a state machine fed by bytes, so it is testable without a mail server. The transport runs over net-io and tls-net.
    </p>
    <br>
    <hr>
    <p>
        <strong>MSRV is 1.85+</strong> (Rust 2024 edition). <code>#![forbid(unsafe_code)]</code>.
    </p>
    <blockquote>
        <strong>Status: alpha (<code>0.9.0</code>): feature complete, tuned, hardened, and with the API simplified for the field test.</strong> Message building, the sans-IO session, submission to the local mail server, STARTTLS and implicit TLS relays, AUTH (SCRAM-SHA-256, PLAIN, LOGIN, XOAUTH2), DKIM signing with Ed25519 and RSA, job payloads, pacing, a connection pool, CHUNKING, and DSN work and are tested. Measured performance against lettre, mail-builder, mail-send, and mail-auth is in <a href="./docs/PERFORMANCE.md"><code>docs/PERFORMANCE.md</code></a>; every threat, its defence, and the test that proves it are in <a href="./docs/SECURITY.md"><code>docs/SECURITY.md</code></a>; what differs between Linux, macOS, and Windows is in <a href="./docs/PLATFORM-NOTES.md"><code>docs/PLATFORM-NOTES.md</code></a>. Coming from 0.7: the renames are listed in <a href="./docs/release/v0.8.0.md"><code>docs/release/v0.8.0.md</code></a>. The full API is in <a href="./docs/API.md"><code>docs/API.md</code></a>, the design and every decision in <a href="./dev/PLAN.md"><code>dev/PLAN.md</code></a>, the schedule in <a href="./dev/ROADMAP.md"><code>dev/ROADMAP.md</code></a>.
    </blockquote>
</div>

<hr>
<br>

## Install

```toml
[dependencies]
smtp-net = "0.8"
```

The default features include TLS through tls-net (rustls). For submission to a mail server on the same machine only, without building rustls:

```toml
smtp-net = { version = "0.9", default-features = false, features = ["client"] }
```

With DKIM signing and SCRAM-SHA-256:

```toml
smtp-net = { version = "0.9", features = ["dkim", "scram"] }
```

## Quick start

Send a plain-text email through the mail server on this machine (for example cPanel's Exim on `127.0.0.1:25`):

```rust,no_run
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let msg = smtp_net::Message::text(
        "Example <no-reply@example.com>",
        "user@example.org",
        "Confirm your email address",
        "Open this link to confirm: https://example.com/confirm/abc123",
    )?;
    smtp_net::send_local(&msg)?;
    Ok(())
}
```

Or through a relay, with STARTTLS on port 587 and a password (certificate verification is always on):

```rust,no_run
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let msg = smtp_net::Message::text("no-reply@example.com", "user@example.org", "Hello", "Sent through a relay.")?;
    let relay = smtp_net::Server::starttls("smtp.example.com").login("no-reply@example.com", "app-password");
    smtp_net::send(&relay, &msg)?;
    Ok(())
}
```

`Server::implicit_tls(host)` is the same on port 465. Text plus HTML is `Message::html(from, to, subject, html, text)`.

Every error says whether it is **temporary** (retry later) or **permanent** (do not retry), and whether the message was **possibly delivered** (the connection was lost after the end of the data), so a job system can retry, dead-letter, or flag a possible duplicate without reading SMTP reply codes:

```rust,no_run
# let msg = smtp_net::Message::text("no-reply@example.com", "user@example.org", "Hi", "Hello")?;
match smtp_net::send_local(&msg) {
    Ok(report) => println!("accepted as {}", report.message_id()),
    Err(e) if e.possibly_delivered() => eprintln!("the server may have it; do not resend blindly: {e}"),
    Err(e) if e.is_temporary() => eprintln!("retry later: {e}"),
    Err(e) => eprintln!("do not retry: {e}"),
}
# Ok::<(), smtp_net::Error>(())
```

## More

Attachments, inline images, Cc, Bcc, and custom headers use the builder; every setter refuses CR, LF, and other control characters instead of stripping them:

```rust,no_run
# let pdf_bytes: Vec<u8> = Vec::new();
let msg = smtp_net::Message::builder()
    .from("Billing <billing@example.com>")?
    .to("customer@example.org")?
    .bcc("archive@example.com")?            // envelope only, never written into the message
    .subject("Your receipt")?
    .text("Thank you for your order.")?
    .html("<p>Thank you for your order.</p>")?
    .attachment(smtp_net::Attachment::new("receipt.pdf", "application/pdf", pdf_bytes)?)?
    .build()?;
# Ok::<(), smtp_net::Error>(())
```

DKIM: sign every message a server sends, with Ed25519 and RSA under two selectors; `DkimKey::dns_record()` gives the TXT record to publish (see [`docs/DELIVERABILITY.md`](./docs/DELIVERABILITY.md) for SPF, DKIM, and DMARC):

```rust,no_run
# fn main() -> Result<(), Box<dyn std::error::Error>> {
let rsa = smtp_net::DkimKey::rsa_from_pem(&std::fs::read_to_string("dkim-rsa.pem")?)?;
let ed = smtp_net::DkimKey::ed25519_from_pkcs8_pem(&std::fs::read_to_string("dkim-ed25519.pem")?)?;
let server = smtp_net::Server::builder("smtp.example.com", smtp_net::Security::StartTls)
    .credentials(smtp_net::Credentials::password("no-reply@example.com", "app-password"))
    .dkim(smtp_net::DkimSigner::new("example.com", "rsa2026", rsa)?)
    .dkim(smtp_net::DkimSigner::new("example.com", "ed2026", ed)?)
    .build()?;
# let _ = server; Ok(()) }
```

OAuth 2.0 (Gmail, Microsoft 365): pass the access token; getting and refreshing it is the caller's job, and `Error::auth_detail()` gives the server's status (`"401"` for an expired token):

```rust,no_run
# let access_token = String::new();
# let msg = smtp_net::Message::text("no-reply@example.com", "user@example.org", "Hi", "Hello.")?;
let gmail = smtp_net::Server::starttls("smtp.gmail.com").oauth2("no-reply@example.com", access_token);
smtp_net::send(&gmail, &msg)?;
# Ok::<(), smtp_net::Error>(())
```

Many threads, a few connections: `Pool` reuses connections and replaces ones that failed or sat idle:

```rust,no_run
# let msg = smtp_net::Message::text("no-reply@example.com", "user@example.org", "Hi", "Hello")?;
let relay = smtp_net::Server::starttls("smtp.example.com").login("no-reply@example.com", "app-password");
let pool = std::sync::Arc::new(smtp_net::Pool::new(relay, 4)?);
pool.send(&msg)?;                                   // from any thread
# Ok::<(), smtp_net::Error>(())
```

For a job system, build (and sign) once in the request handler and send the stored payload from the worker; retries send the same bytes and `Message-ID`. One `Pool` serves every worker thread, and `Timeouts::total` keeps a send inside the job's lease:

```rust,no_run
# let msg = smtp_net::Message::text("no-reply@example.com", "user@example.org", "Hi", "Hello")?;
let payload = msg.prepare()?.encode();                        // stored with the job

// Once per process:
let mut timeouts = smtp_net::Timeouts::local();
timeouts.total = Some(std::time::Duration::from_secs(55));    // under a 60 s lease
let pool = smtp_net::Pool::new(smtp_net::Server::local().to_builder().timeouts(timeouts).build()?, 4)?;

// In the job handler, on any worker thread:
let prepared = smtp_net::PreparedMessage::decode(&payload)?;  // a damaged payload is refused
match pool.send_prepared(&prepared) {
    Ok(_) => {}                                               // done
    Err(e) if e.possibly_delivered() => {}                    // the server may have it
    Err(e) if e.is_temporary() => { let _ = e.retry_after(); } // retry, after this if given
    Err(_) => {}                                              // dead-letter
}
# Ok::<(), smtp_net::Error>(())
```

`examples/prepared_job.rs` runs the whole path against the test server.

Stay under a host's hourly cap (cPanel accepts mail over its cap, then queues or drops it):

```rust,no_run
let server = smtp_net::Server::builder("127.0.0.1", smtp_net::Security::PlaintextLoopback)
    .gate((smtp_net::HourlyLimit::recipients(450), smtp_net::DomainLimit::recipients(100)))
    .build()?;
# let _ = server;
# Ok::<(), smtp_net::Error>(())
```

Below the crate root, `smtp_net::protocol` is the sans-IO `Session` (bytes in, bytes out, events and deadlines out) for a driver over any transport (see [`examples/sans_io_driver.rs`](./examples/sans_io_driver.rs)); `smtp_net::mime` holds MIME parts, the encoders, and the serialization sinks; `smtp_net::testing` is the test server. Every public item, with examples, is in [`docs/API.md`](./docs/API.md).

## Features

| Feature | Default | What it adds |
|---|---|---|
| `std` | yes | OS random source, system clock, `std::error::Error`, `IoSink` |
| `client` | yes | the blocking driver over net-io: `send`, `send_local`, `send_prepared`, `Client`, `Server` |
| `tls` | yes | STARTTLS and implicit TLS with tls-net (rustls, Mozilla roots or a private CA) |
| `dkim` | no | DKIM signing with Ed25519-SHA256 and RSA-SHA256 through crypt-io (AWS-LC; needs a C compiler) |
| `scram` | no | SCRAM-SHA-256 (pure Rust, `no_std`); first in the default mechanism list when on |
| `testing` | no | `smtp_net::testing`: `TestServer` (loopback SMTP server with fault injection, AUTH, BDAT, TLS), `ScriptedServer`, `Transcript` |
| `prebuilt-nasm` | no | aws-lc's prebuilt NASM objects, so a Windows x86-64 build with `tls` or `dkim` doesn't need NASM installed |

Without default features the core (addresses, messages, the session, the DKIM canonicalizers) is `no_std` with `alloc`.

How the crate fits together is in [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md).

## Scope

SMTP submission (RFC 6409) with STARTTLS or implicit TLS (RFC 8314); AUTH PLAIN, LOGIN, XOAUTH2, and SCRAM-SHA-256; PIPELINING, CHUNKING, SIZE, 8BITMIME, SMTPUTF8, DSN, and enhanced status codes; MIME building (text, HTML, attachments, inline images, quoted-printable and base64, RFC 2047 and RFC 2231 encoding) with header injection refused, never stripped; DKIM signing (Ed25519 and RSA-SHA256); a versioned, checksummed job payload; a pacing gate for host limits; and a test server with fault injection. It does not receive mail, run a queue, or spawn a `sendmail` binary.

See [`dev/PLAN.md`](./dev/PLAN.md) for the full scope, what is deliberately left to other crates, and the decision log.

<hr>
<br>

## Contributing

See <a href="./dev/DIRECTIVES.md"><code>dev/DIRECTIVES.md</code></a> for engineering standards and the definition of done. Before a PR: `cargo fmt --all`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test --all-features` must be clean.

<br>

<div id="license">
    <h2>License</h2>
    <p>Licensed under either of</p>
    <ul>
        <li><b>Apache License, Version 2.0</b> &mdash; <a href="./LICENSE-APACHE">LICENSE-APACHE</a></li>
        <li><b>MIT License</b> &mdash; <a href="./LICENSE-MIT">LICENSE-MIT</a></li>
    </ul>
    <p>at your option.</p>
</div>

<div align="center">
  <h2></h2>
  <sup>COPYRIGHT <small>&copy;</small> 2026 <strong>James Gober.</strong></sup>
</div>
