//! Sending mail from job workers: build and encode once in the request
//! handler, store the payload with the job, and send it from any worker
//! thread through one shared `Pool`. Each outcome maps to what the job
//! runner should do next. Runs against the crate's `TestServer`.
//!
//! ```text
//! cargo run --example prepared_job --features testing
//! ```

use std::sync::Arc;
use std::time::Duration;

use smtp_net::testing::{Fault, TestServer};
use smtp_net::{Message, Pool, PreparedMessage, Server, Stage, Timeouts};

/// What the job runner should do with the job.
#[derive(Debug, PartialEq)]
enum Outcome {
    /// The server accepted the message.
    Done,
    /// Try again later; the gate or the server may say when.
    Retry(Option<Duration>),
    /// The connection was lost after the end of the data: the server may
    /// have the message. A retry sends the same bytes and Message-ID.
    PossiblyDelivered,
    /// Do not retry (a damaged payload, a refused recipient, a bad login).
    DeadLetter,
}

/// The job handler: decode the stored payload and send it.
fn send_job(pool: &Pool, payload: &[u8]) -> Outcome {
    let Ok(prepared) = PreparedMessage::decode(payload) else {
        return Outcome::DeadLetter;
    };
    match pool.send_prepared(&prepared) {
        Ok(_) => Outcome::Done,
        Err(e) if e.possibly_delivered() => Outcome::PossiblyDelivered,
        Err(e) if e.is_temporary() => Outcome::Retry(e.retry_after()),
        Err(_) => Outcome::DeadLetter,
    }
}

/// One pool for the process. `Timeouts::total` stays under the job lease,
/// so a slow server fails the send before the runner hands the job to
/// another worker.
fn pool_for(server: Server, lease: Duration) -> Result<Pool, smtp_net::Error> {
    let mut timeouts = Timeouts::local();
    timeouts.total = Some(lease - Duration::from_secs(5));
    Pool::new(server.to_builder().timeouts(timeouts).build()?, 4)
}

fn main() -> Result<(), smtp_net::Error> {
    // In the request handler.
    let payload = Message::text(
        "Example <no-reply@example.com>",
        "user@example.org",
        "Confirm your email address",
        "Open this link to confirm: https://example.com/confirm/abc123",
    )?
    .prepare()?
    .encode();

    // Workers on several threads share one pool.
    let server = TestServer::start()?;
    let pool = Arc::new(pool_for(server.server(), Duration::from_secs(60))?);
    std::thread::scope(|s| {
        for _ in 0..8 {
            let (pool, payload) = (Arc::clone(&pool), &payload);
            s.spawn(move || assert_eq!(send_job(&pool, payload), Outcome::Done));
        }
    });
    println!("8 jobs sent over {} connection(s)", server.connections());

    // What the other outcomes look like.
    let busy = TestServer::builder()
        .fault(Fault::ReplyAt {
            stage: Stage::Mail,
            reply: "451 4.3.0 try later",
        })
        .start()?;
    let lost = TestServer::builder()
        .fault(Fault::CloseAfterDataEnd)
        .start()?;
    let refused = TestServer::builder()
        .fault(Fault::RejectRecipient(0))
        .start()?;
    let lease = Duration::from_secs(60);
    for (what, server) in [("busy", &busy), ("lost", &lost), ("refused", &refused)] {
        let outcome = send_job(&pool_for(server.server(), lease)?, &payload);
        println!("{what}: {outcome:?}");
    }
    let mut damaged = payload.clone();
    damaged[12] ^= 1;
    println!("damaged: {:?}", send_job(&pool, &damaged));
    Ok(())
}
