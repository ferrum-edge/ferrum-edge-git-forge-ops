//! Overlapping, order-preserving admin API reads.

use std::collections::VecDeque;
use std::future::{poll_fn, Future};
use std::pin::Pin;
use std::task::Poll;

use super::RawResponse;
use crate::error::Result;

/// Most reads in flight, or answered and waiting for their turn, at once.
///
/// Small on purpose: every one of them can hold a connection to the gateway
/// and a whole response body
/// ([`MAX_RESPONSE_BODY_BYTES`](super::MAX_RESPONSE_BODY_BYTES)).
pub(super) const READ_WINDOW: usize = 4;

/// A read that is still in flight, or its answer waiting for its turn.
enum Slot<F: Future> {
    InFlight(Pin<Box<F>>),
    Answered(F::Output),
}

/// Send `read` for every item, up to [`READ_WINDOW`] at a time, and hand each
/// answer to `accept` in the order of `items`.
///
/// `accept` runs for one answer at a time and never ahead of an earlier item,
/// so its effects and the error returned do not depend on which answer arrived
/// first. The first error in item order ends the reads: the futures still in
/// flight are dropped, which cancels their requests, and nothing more is sent.
///
/// Overlap must not cost a read that would have worked alone, for example on
/// a gateway or proxy that limits the connections or requests of one client.
/// So an answer that overlap may have caused ([`overlap_may_have_caused`]) is
/// never accepted while reads overlap: the rest of the window is dropped, and
/// that item and every later one are read again one at a time. `read` must
/// therefore be safe to repeat.
pub(super) async fn read_in_order<'i, F>(
    items: &[&'i str],
    read: impl Fn(&'i str) -> F,
    mut accept: impl FnMut(&'i str, RawResponse) -> Result<()>,
) -> Result<()>
where
    F: Future<Output = Result<RawResponse>>,
{
    let mut limit = READ_WINDOW.min(items.len());
    let mut window: VecDeque<Slot<F>> = VecDeque::with_capacity(limit);
    let mut accepted = 0;
    while accepted < items.len() {
        let sent = accepted + window.len();
        for &item in items[sent..].iter().take(limit - window.len()) {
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
        let Some(Slot::Answered(answer)) = window.pop_front() else {
            continue;
        };
        if limit > 1 && overlap_may_have_caused(&answer) {
            limit = 1;
            window.clear();
            continue;
        }
        accept(items[accepted], answer?)?;
        accepted += 1;
    }
    Ok(())
}

/// No usable answer, a rate limit, or a server-side failure: what a peer that
/// limits one client's connections or requests can return to the reads beyond
/// its limit.
fn overlap_may_have_caused(answer: &Result<RawResponse>) -> bool {
    match answer {
        Err(_) => true,
        Ok(response) => !response.body_utf8 || response.status == 429 || response.status >= 500,
    }
}
