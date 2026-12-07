// Copyright (c) 2024 RBB S.r.l
// opensource@mintlayer.org
// SPDX-License-Identifier: MIT
// Licensed under the MIT License;
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// https://github.com/mintlayer/mintlayer-core/blob/master/LICENSE
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Publish-subscribe mechanism for RPC (WebSocket only) using
//! [Ethereum pubsub spec](https://geth.ethereum.org/docs/interacting-with-geth/rpc/pubsub).

use jsonrpsee::{PendingSubscriptionAcceptError, SubscriptionMessage};

use logging::log;
use tokio::sync::mpsc;

use utils_networking::broadcaster;

/// Pending subscription. Use [accept] to get subscription sink.
pub type Pending = jsonrpsee::PendingSubscriptionSink;

/// Subscription identifier
pub type SubscriptionId = jsonrpsee::types::SubscriptionId<'static>;

/// The maximum number of concurrently served event subscriptions that go through the bounded
/// connector (see [`connect_bounded_broadcast_filter_map`]). A subscription beyond the cap is
/// rejected instead of being served: without a cap, a client could hold an unbounded number
/// of live subscriptions, and the node would forward every event to each of them forever.
pub const MAX_RPC_EVENT_SUBSCRIPTIONS: usize = 8;

/// The number of events buffered for one subscriber of the bounded connector. The buffer is
/// what a client that reads slower than the events are produced may hold; a subscriber that
/// falls behind by a full buffer loses its subscription instead of making the node buffer
/// the events without bound.
const SUBSCRIPTION_QUEUE_CAPACITY: usize = 1024;

/// The number of live bounded event subscriptions.
static LIVE_EVENT_SUBSCRIPTIONS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// A reservation of one event-subscription slot; the reservation is released when the guard
/// is dropped, i.e. when the subscription it covers ends.
struct EventSubscriptionSlot;

impl Drop for EventSubscriptionSlot {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering;

        let previous = LIVE_EVENT_SUBSCRIPTIONS.fetch_sub(1, Ordering::SeqCst);
        debug_assert!(previous > 0);
    }
}

/// Reserve a slot for a new event subscription, unless
/// [`MAX_RPC_EVENT_SUBSCRIPTIONS`] subscriptions are already being served.
fn try_acquire_event_subscription_slot() -> Option<EventSubscriptionSlot> {
    use std::sync::atomic::Ordering;

    LIVE_EVENT_SUBSCRIPTIONS
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |live| {
            (live < MAX_RPC_EVENT_SUBSCRIPTIONS).then_some(live + 1)
        })
        .ok()
        .map(|_| EventSubscriptionSlot)
}

/// Subscription sink. Used to send events to the client.
pub struct Sink<T> {
    sink: jsonrpsee::SubscriptionSink,
    _phantom: std::marker::PhantomData<T>,
}

impl<T> Sink<T> {
    fn new(sink: jsonrpsee::SubscriptionSink) -> Self {
        let _phantom = std::marker::PhantomData;
        Self { sink, _phantom }
    }

    async fn accept(pending: Pending) -> Result<Self, Error> {
        Ok(Self::new(pending.accept().await?))
    }
}

impl<T: serde::Serialize> Sink<T> {
    fn message(&self, msg: &T) -> Result<SubscriptionMessage, Error> {
        let method = self.sink.method_name();
        let subscription = self.sink.subscription_id();

        Ok(SubscriptionMessage::new(method, subscription, msg)?)
    }

    /// Send an event to the client
    pub async fn send(&self, msg: &T) -> Result<(), Error> {
        let msg = self.message(msg)?;
        self.sink.send(msg).await.map_err(|_| Error::ConnectionClosed)
    }

    /// Complete when the client closed the subscription or went away.
    ///
    /// Use it to stop a forwarder that would otherwise wait for the next event of a quiet
    /// stream forever; the call is cancel-safe, so it can be awaited in a `select!` with the
    /// next event.
    pub async fn closed(&self) {
        self.sink.closed().await
    }

    /// Get subscription ID.
    pub fn subscription_id(&self) -> SubscriptionId {
        self.sink.subscription_id()
    }

    /// Get subscription method name.
    pub fn method_name(&self) -> &str {
        self.sink.method_name()
    }
}

/// Accept subscription request
pub async fn accept<T>(pending: Pending) -> Result<Sink<T>, Error> {
    Sink::accept(pending).await
}

/// Reject a subscription request with an invalid-parameters error delivered to the client,
/// e.g. when the subscription parameters fail validation.
///
/// Note that returning an error from a subscription method does not reach the client; the
/// request must be rejected explicitly. For a failure that is not the client's fault (a
/// server-side or capacity problem), use [`reject_internal`], so that the client does not
/// classify the failure as a mistake of its own.
pub async fn reject(pending: Pending, message: impl std::fmt::Display) {
    pending
        .reject(jsonrpsee::types::error::ErrorObjectOwned::owned(
            jsonrpsee::types::error::INVALID_PARAMS_CODE,
            message.to_string(),
            None::<Box<serde_json::value::RawValue>>,
        ))
        .await;
}

/// Reject a subscription request with an internal-error code delivered to the client, e.g.
/// when the node cannot serve the subscription for a reason that is not a client mistake
/// (a failing handle call, the node shutting down).
///
/// As with [`reject`], returning an error from a subscription method does not reach the
/// client; the request must be rejected explicitly.
pub async fn reject_internal(pending: Pending, message: impl std::fmt::Display) {
    pending
        .reject(jsonrpsee::types::error::ErrorObjectOwned::owned(
            jsonrpsee::types::error::INTERNAL_ERROR_CODE,
            message.to_string(),
            None::<Box<serde_json::value::RawValue>>,
        ))
        .await;
}

/// A source of events for a subscription that ends when it yields `None`.
trait EventQueue<T> {
    async fn next_event(&mut self) -> Option<T>;
}

impl<T> EventQueue<T> for broadcaster::Receiver<T> {
    async fn next_event(&mut self) -> Option<T> {
        self.recv().await
    }
}

impl<T> EventQueue<T> for mpsc::Receiver<T> {
    async fn next_event(&mut self) -> Option<T> {
        self.recv().await
    }
}

impl<T: Clone> EventQueue<T> for tokio::sync::broadcast::Receiver<T> {
    async fn next_event(&mut self) -> Option<T> {
        // Lagged and closed both end the subscription. The caller must resync
        // after lag rather than silently continuing across a gap.
        self.recv().await.ok()
    }
}

/// Why the forwarding of the events of a queue to a subscription stopped.
#[derive(Debug, PartialEq, Eq)]
enum ForwardingEnd {
    /// The client closed the subscription or went away.
    ClientGone,
    /// The queue ended: its producer closed it.
    QueueEnded,
}

/// Accept the subscription and forward the events of the queue to the client until the client
/// goes away or the queue ends. The subscription is watched for closing while waiting for an
/// event, so that a client that went away releases its queue promptly.
async fn forward_queue<T, U: serde::Serialize, Q: EventQueue<T>>(
    mut queue: Q,
    pending: Pending,
    mut filter_map_fn: impl FnMut(T) -> Option<U>,
) -> Result<ForwardingEnd, Error> {
    let subscription = accept::<U>(pending).await?;

    loop {
        let event = tokio::select! {
            event = queue.next_event() => event,
            // the client is gone: nothing left to forward
            () = subscription.closed() => return Ok(ForwardingEnd::ClientGone),
        };
        let Some(event) = event else {
            return Ok(ForwardingEnd::QueueEnded);
        };
        if let Some(event) = filter_map_fn(event) {
            // a send failure means the client connection is gone: end the forwarder through the
            // same ClientGone result as the subscription-closed path, instead of surfacing the
            // transport error, so both close paths report the same server-side outcome; the
            // failure is logged, so even a close that turns out to have another cause (e.g. a
            // serialization failure of a future event type) leaves a trace
            if let Err(err) = subscription.send(&event).await {
                log::debug!(
                    "The subscription forwarder could not send an event to the client: {err}; \
                     ending the subscription as a client disconnect"
                );
                return Ok(ForwardingEnd::ClientGone);
            }
        }
    }
}

/// Connect a broadcaster to event sink, transforming and filtering the events on the go
pub async fn connect_broadcast_filter_map<T, U: serde::Serialize>(
    event_receiver: broadcaster::Receiver<T>,
    pending: Pending,
    filter_map_fn: impl FnMut(T) -> Option<U>,
) -> Reply {
    forward_queue(event_receiver, pending, filter_map_fn).await?;
    Ok(())
}

/// Connect a broadcaster to event sink, transforming and filtering the events on the go
pub async fn connect_broadcast_map<T, U: serde::Serialize>(
    event_receiver: broadcaster::Receiver<T>,
    pending: Pending,
    mut map_fn: impl FnMut(T) -> U,
) -> Reply {
    connect_broadcast_filter_map(event_receiver, pending, |x| Some(map_fn(x))).await
}

/// The error sent to the client when the node ended a subscription because the producer closed
/// its event queue: the subscriber fell behind, or the stream stopped.
pub const CLOSED_BY_NODE: &str =
    "subscription closed by the node: the subscriber fell behind or the stream ended";

/// Connect a bounded queue of events to the subscription sink, transforming and filtering the
/// events on the go. The queue is fed by the producer of the events with `try_send`.
///
/// Closing the queue ends the subscription with the [`CLOSED_BY_NODE`] error, so that the client
/// sees the end of the stream rather than waiting for the next event forever. When the client
/// goes away, the queue is dropped at once, so that the producer sees its receiver as closed.
async fn connect_mpsc_filter_map<T, U: serde::Serialize>(
    event_receiver: mpsc::Receiver<T>,
    pending: Pending,
    filter_map_fn: impl FnMut(T) -> Option<U>,
) -> Reply {
    match forward_queue(event_receiver, pending, filter_map_fn).await? {
        // the producer closed the queue: tell the client that the subscription is over. Unlike
        // an error returned by a subscription method before `accept()` (see [`reject`]), this one
        // does reach the client: jsonrpsee-core maps it to a closing error notification
        // (`IntoSubscriptionCloseResponse for Result<(), SubscriptionError>` gives `NotifErr`,
        // which `rpc_module` sends on the subscription sink). The end-to-end behavior is covered
        // by `subscription_termination_is_observable` in rpc/tests/basic; the jsonrpsee Rust
        // client itself only surfaces the end of the stream.
        ForwardingEnd::QueueEnded => Err(CLOSED_BY_NODE.into()),
        ForwardingEnd::ClientGone => Ok(()),
    }
}

/// Connect a bounded queue of events to the subscription sink, transforming the events on the go
pub async fn connect_mpsc_map<T, U: serde::Serialize>(
    event_receiver: mpsc::Receiver<T>,
    pending: Pending,
    mut map_fn: impl FnMut(T) -> U,
) -> Reply {
    connect_mpsc_filter_map(event_receiver, pending, |x| Some(map_fn(x))).await
}

/// Connect a bounded queue of events to the subscription sink
pub async fn connect_mpsc<T: serde::Serialize>(
    event_receiver: mpsc::Receiver<T>,
    pending: Pending,
) -> Reply {
    connect_mpsc_filter_map(event_receiver, pending, Some).await
}

/// Connect a bounded broadcast ring to an RPC subscriber. End the stream on lag.
pub async fn connect_broadcast_ring<T: Clone + serde::Serialize>(
    event_receiver: tokio::sync::broadcast::Receiver<T>,
    pending: Pending,
) -> Reply {
    let Some(_subscription_slot) = try_acquire_event_subscription_slot() else {
        reject_internal(pending, "too many event subscriptions; try again later").await;
        return Ok(());
    };
    match forward_queue(event_receiver, pending, Some).await? {
        ForwardingEnd::QueueEnded => Err(CLOSED_BY_NODE.into()),
        ForwardingEnd::ClientGone => Ok(()),
    }
}

/// Connect a broadcaster to event sink
pub async fn connect_broadcast<T: serde::Serialize>(
    event_receiver: broadcaster::Receiver<T>,
    pending: Pending,
) -> Reply {
    connect_broadcast_filter_map(event_receiver, pending, Some).await
}

/// Accept the subscription and forward the events of the broadcaster queue to the client
/// through a bounded per-subscriber buffer.
///
/// This is the resource-bounded variant of [`connect_broadcast_filter_map`], for the event
/// streams a (possibly hostile) credential holder can subscribe to:
///
/// - at most [`MAX_RPC_EVENT_SUBSCRIPTIONS`] subscriptions are served at a time; a further
///   one is rejected with an internal error (retry later),
/// - at most [`SUBSCRIPTION_QUEUE_CAPACITY`] events are buffered per subscriber; the
///   buffer is drained eagerly from the (unbounded) broadcaster queue, so the memory a
///   subscriber can make the node hold is bounded by it,
/// - a subscriber that falls behind by a full buffer loses its subscription: it is closed
///   with the [`CLOSED_BY_NODE`] error, the same way the DEX trades subscriptions report a
///   subscriber that cannot keep up, and the client re-subscribes and re-derives what it
///   missed. This replaces the unbounded buffering of [`connect_broadcast_filter_map`],
///   which would otherwise accumulate every event for a client that stopped reading (the
///   forwarder awaits the jsonrpsee sink, whose backpressure is the client's TCP).
pub async fn connect_bounded_broadcast_filter_map<T, U: serde::Serialize>(
    event_receiver: broadcaster::Receiver<T>,
    pending: Pending,
    filter_map_fn: impl FnMut(T) -> Option<U>,
) -> Reply
where
    T: Send + 'static,
{
    let Some(_subscription_slot) = try_acquire_event_subscription_slot() else {
        reject_internal(pending, "too many event subscriptions; try again later").await;
        return Ok(());
    };

    // Note: the slot is held by this frame for the whole forwarding, so the reservation is
    // released exactly when the subscription ends, on every end path below.
    let (queue_tx, queue_rx) = mpsc::channel(SUBSCRIPTION_QUEUE_CAPACITY);

    // The pump drains the broadcaster queue into the bounded queue and owns the (unbounded)
    // broadcaster receiver: when the pump ends, the receiver is dropped and the broadcaster
    // reclaims the subscriber on its next purge.
    tokio::spawn(pump_queue(event_receiver, queue_tx));

    match forward_queue(queue_rx, pending, filter_map_fn).await? {
        // The queue ended because its producer closed it or because the subscriber fell
        // behind a full buffer (see the pump): tell the client, as with the mpsc connector.
        ForwardingEnd::QueueEnded => Err(CLOSED_BY_NODE.into()),
        ForwardingEnd::ClientGone => Ok(()),
    }
}

/// Connect a bounded broadcaster subscription to event sink, transforming the events on the go
pub async fn connect_bounded_broadcast_map<T, U: serde::Serialize>(
    event_receiver: broadcaster::Receiver<T>,
    pending: Pending,
    mut map_fn: impl FnMut(T) -> U,
) -> Reply
where
    T: Send + 'static,
{
    connect_bounded_broadcast_filter_map(event_receiver, pending, |event| Some(map_fn(event))).await
}

/// Drain the source queue of events into the bounded sink queue.
///
/// The pump ends when the source ends (the producer closed it), when the sink's reader goes
/// away (the subscription forwarder finished), or when the sink is full (the subscriber fell
/// behind): in the last case the pump drops the source receiver at once, so the events the
/// node still buffers for the slow subscriber are bounded by the sink queue, and the
/// forwarder closes the subscription with the [`CLOSED_BY_NODE`] error once it has drained
/// the buffer.
async fn pump_queue<T>(mut source: impl EventQueue<T>, sink: mpsc::Sender<T>)
where
    T: Send + 'static,
{
    loop {
        tokio::select! {
            event = source.next_event() => match event {
                Some(event) => {
                    // A failed send means the queue is full (the client cannot keep up) or
                    // closed (the client went away); both end the pump.
                    if sink.try_send(event).is_err() {
                        return;
                    }
                }
                // The producer closed the source queue: the forwarder sees its end.
                None => return,
            },
            // The forwarder is gone (the client disconnected): nothing left to buffer.
            () = sink.closed() => return,
        }
    }
}

/// Subscription processing error
#[derive(thiserror::Error, Debug)]
pub enum Error {
    #[error("RPC connection closed")]
    ConnectionClosed,

    #[error("Failed to encode RPC message: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("Cannot accept RPC subscription: {0}")]
    Accept(#[from] PendingSubscriptionAcceptError),
}

/// Subscription method reply type
pub type Reply = Result<(), jsonrpsee::core::SubscriptionError>;

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn broadcast_ring_ends_lagged_subscriber_without_losing_active_one() {
        use super::EventQueue as _;

        let sender = tokio::sync::broadcast::Sender::new(2);
        let mut slow = sender.subscribe();
        let mut active = sender.subscribe();
        for event in 0..3 {
            sender.send(event).unwrap();
            assert_eq!(active.next_event().await, Some(event));
        }
        assert_eq!(slow.next_event().await, None);
    }
    use super::*;

    /// The subscription slot cap is enforced and the slots are released when dropped.
    /// Note this test owns the only uses of the slots in the test binary, so it can rely
    /// on the process-global counter starting (and ending) at zero.
    #[test]
    fn subscription_slots_are_bounded_and_released() {
        let mut slots = Vec::new();
        for _ in 0..MAX_RPC_EVENT_SUBSCRIPTIONS {
            slots.push(try_acquire_event_subscription_slot().expect("the cap is not reached yet"));
        }
        assert!(try_acquire_event_subscription_slot().is_none());

        // Dropping a reservation releases its slot.
        drop(slots.pop());
        slots.push(try_acquire_event_subscription_slot().expect("the slot was released"));

        drop(slots);
        assert!(try_acquire_event_subscription_slot().is_some());
    }

    /// A subscriber that stops reading must not make the node buffer events without
    /// bound: the pump fills the bounded queue, then drops the source, and the subscriber
    /// receives exactly the buffered events before the queue closes.
    #[tokio::test]
    async fn pump_drops_a_subscriber_that_falls_behind() {
        const QUEUE_CAPACITY: usize = 8;

        let mut broadcaster = broadcaster::Broadcaster::new();
        let source_rx = broadcaster.subscribe();
        for event in 0..(QUEUE_CAPACITY as u32 * 2) {
            broadcaster.broadcast(&event);
        }
        let (queue_tx, mut queue_rx) = mpsc::channel(QUEUE_CAPACITY);

        // Note: the pump must end on its own (the queue cannot hold all the events), so
        // the await is deterministic and does not hang on a regression.
        tokio::spawn(pump_queue(source_rx, queue_tx))
            .await
            .expect("the pump must not panic");

        let mut received = Vec::new();
        while let Some(event) = queue_rx.recv().await {
            received.push(event);
        }
        assert_eq!(received, (0..QUEUE_CAPACITY as u32).collect::<Vec<_>>());
    }

    /// When the subscription forwarder goes away, the pump ends and stops draining the
    /// source, so the broadcaster reclaims the subscriber.
    #[tokio::test]
    async fn pump_ends_when_the_client_goes_away() {
        let mut broadcaster = broadcaster::Broadcaster::new();
        let source_rx = broadcaster.subscribe();
        let (queue_tx, queue_rx) = mpsc::channel::<u32>(8);

        drop(queue_rx);
        broadcaster.broadcast(&1);

        // Either the closed-queue branch or the failed send ends the pump.
        tokio::spawn(pump_queue(source_rx, queue_tx))
            .await
            .expect("the pump must not panic");
    }

    /// The end of the source queue ends the pump after the buffered events, so the
    /// forwarder reports the end of the stream to the client.
    #[tokio::test]
    async fn pump_ends_when_the_source_ends() {
        let mut broadcaster = broadcaster::Broadcaster::new();
        let source_rx = broadcaster.subscribe();
        broadcaster.broadcast(&1);
        // The receiver of a broadcaster ends when the broadcaster (holding the senders)
        // is dropped.
        drop(broadcaster);

        let (queue_tx, mut queue_rx) = mpsc::channel(8);
        tokio::spawn(pump_queue(source_rx, queue_tx))
            .await
            .expect("the pump must not panic");

        assert_eq!(queue_rx.recv().await, Some(1));
        assert_eq!(queue_rx.recv().await, None);
    }
}
