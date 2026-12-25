//! Overlapping, order-preserving admin API reads.

use std::collections::VecDeque;
use std::future::{poll_fn, Future};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;

use tokio::sync::{Semaphore, SemaphorePermit};

use super::RawResponse;
use crate::error::Result;

/// Most reads in flight, or answered and waiting for their turn, at once.
///
/// Small on purpose: every one of them can hold a connection to the gateway
/// and a whole response body
/// ([`MAX_RESPONSE_BODY_BYTES`](super::MAX_RESPONSE_BODY_BYTES)).
const READ_WINDOW: u32 = 4;

/// How many of one client's read attempts may be on the wire together:
/// [`READ_WINDOW`], until the gateway shows strain, then one for the rest of
/// the client's life.
///
/// A turn covers one attempt, not the wait before a retry, so a read that is
/// backing off never holds up another one.
pub(super) struct ReadTurns {
    slots: Semaphore,
    one_at_a_time: AtomicBool,
}

impl ReadTurns {
    pub(super) fn new() -> Self {
        Self {
            slots: Semaphore::new(READ_WINDOW as usize),
            one_at_a_time: AtomicBool::new(false),
        }
    }

    /// Stop overlapping reads. Attempts already on the wire finish and count;
    /// the next one, a retry included, waits for them.
    pub(super) fn stop_overlapping(&self) {
        self.one_at_a_time.store(true, Ordering::Relaxed);
    }

    fn limit(&self) -> usize {
        if self.one_at_a_time.load(Ordering::Relaxed) {
            1
        } else {
            READ_WINDOW as usize
        }
    }

    /// Wait until one more attempt may be sent. The turn ends when the result
    /// is dropped. The semaphore is never closed, so this is always `Some`.
    pub(super) async fn next(&self) -> Option<SemaphorePermit<'_>> {
        // Taking every slot is what makes an attempt the only one.
        let slots = if self.limit() == 1 { READ_WINDOW } else { 1 };
        self.slots.acquire_many(slots).await.ok()
    }
}

/// A read that is still in flight, or its answer waiting for its turn.
enum Slot<F: Future> {
    InFlight(Pin<Box<F>>),
    Answered(F::Output),
}

/// Run `read` once for every item, overlapping as far as `turns` allows, and
/// hand each answer to `accept` in the order of `items`.
///
/// `accept` runs for one answer at a time and never ahead of an earlier item,
/// so its effects and the error returned do not depend on which answer arrived
/// first. The first error in item order ends the reads: the futures still in
/// flight are dropped, which cancels their requests, and nothing more is sent.
///
/// An answer is final. `read` retries within its own budget
/// (`AdminClient::send_with_retry`); nothing is read again here, so evidence
/// that arrived is always judged, whatever happens to the reads around it.
pub(super) async fn read_in_order<'i, F>(
    turns: &ReadTurns,
    items: &[&'i str],
    read: impl Fn(&'i str) -> F,
    mut accept: impl FnMut(&'i str, RawResponse) -> Result<()>,
) -> Result<()>
where
    F: Future<Output = Result<RawResponse>>,
{
    let mut window: VecDeque<Slot<F>> = VecDeque::new();
    let mut accepted = 0;
    while accepted < items.len() {
        let sent = accepted + window.len();
        let room = turns.limit().saturating_sub(window.len());
        for &item in items[sent..].iter().take(room) {
            window.push_back(Slot::InFlight(Box::pin(read(item))));
        }
        poll_fn(|context| {
            for slot in &mut window {
                if let Slot::InFlight(read) = slot {
                    if let Poll::Ready(answer) = read.as_mut().poll(context) {
                        *slot = Slot::Answered(answer);
                    }
                }
            }
            match window.front() {
                Some(Slot::InFlight(_)) => Poll::Pending,
                Some(Slot::Answered(_)) | None => Poll::Ready(()),
            }
        })
        .await;
        if let Some(Slot::Answered(answer)) = window.pop_front() {
            accept(items[accepted], answer?)?;
            accepted += 1;
        }
    }
    Ok(())
}
