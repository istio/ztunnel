// Copyright Istio Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
use tracing::Instrument;

use std::time::Duration;
use tokio::sync::watch;
use tracing::{debug, info, warn};

pub use internal::DrainMode;
pub use internal::ReleaseShutdown as DrainBlocker;
pub use internal::Signal as DrainTrigger;
pub use internal::Watch as DrainWatcher;

/// New constructs a new pair for draining
/// * DrainTrigger can be used to start a draining sequence and wait for it to complete.
/// * DrainWatcher should be held by anything that wants to participate in the draining. This can be cloned,
///   and a drain will not complete until all outstanding DrainWatchers are dropped.
pub fn new() -> (DrainTrigger, DrainWatcher) {
    let (tx, rx) = internal::channel();
    (tx, rx)
}

/// run_with_drain provides a wrapper to run a future with graceful shutdown/draining support.
/// A caller should construct a future with takes two arguments:
/// * drain: while holding onto this, the future is marked as active, which will block the server from shutting down.
///   Additionally, it can be watched (with drain.signaled()) to see when to start a graceful shutdown.
/// * force_shutdown: when this is triggered, the future must forcefully shutdown any ongoing work ASAP.
///   This means the graceful drain exceeded the hard deadline, and all work must terminate now.
///   This is only required for spawned() tasks; otherwise, the future is dropped entirely, canceling all work.
pub async fn run_with_drain<F, O>(
    component: String,
    drain: DrainWatcher,
    deadline: Duration,
    make_future: F,
) where
    F: AsyncFnOnce(DrainWatcher, watch::Receiver<()>) -> O,
    O: Send + 'static,
{
    let (sub_drain_signal, sub_drain) = new();
    let (trigger_force_shutdown, force_shutdown) = watch::channel(());
    // Stop accepting once we drain.
    // We will then allow connections up to `deadline` to terminate on their own.
    // After that, they will be forcefully terminated.
    let fut = make_future(sub_drain, force_shutdown).in_current_span();
    let mut connection_drain = drain.connection_drain();
    let forward_connection_drain = async {
        connection_drain.wait().await;
        sub_drain_signal.drain_connections();
        std::future::pending::<()>().await
    };
    tokio::select! {
        _res = fut => {}
        _ = forward_connection_drain => {}
        res = drain.wait_for_drain() => {
            if res.mode() == DrainMode::Graceful {
                debug!(component, "drain started, waiting {:?} for any connections to complete", deadline);
                if tokio::time::timeout(deadline, sub_drain_signal.start_drain_and_wait(DrainMode::Graceful)).await.is_err() {
                    // Not all connections completed within time, we will force shut them down
                    warn!(component, "drain duration expired with pending connections, forcefully shutting down");
                }
            } else {
                debug!(component, "terminating");
            }
            // Trigger force shutdown. In theory, this is only needed in the timeout case. However,
            // it doesn't hurt to always trigger it.
            let _ = trigger_force_shutdown.send(());

            info!(component, "shutdown complete");
            drop(res);
        }
    };
}

mod internal {
    use tokio::sync::{mpsc, watch};

    /// Creates a drain channel.
    ///
    /// The `Signal` is used to start a drain, and the `Watch` will be notified
    /// when a drain is signaled.
    pub fn channel() -> (Signal, Watch) {
        let (signal_tx, signal_rx) = watch::channel(State::Running);
        let (drained_tx, drained_rx) = mpsc::channel(1);

        let signal = Signal {
            drained_rx,
            signal_tx,
        };
        let watch = Watch {
            drained_tx,
            signal_rx,
        };
        (signal, watch)
    }

    enum Never {}

    #[derive(Debug, Clone, Copy, PartialEq)]
    pub enum DrainMode {
        Immediate,
        Graceful,
    }

    /// Only moves forward: a drain overrides a connection drain.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum State {
        Running,
        /// Connections send a GOAWAY, but nothing shuts down.
        ConnectionsDraining,
        Draining(DrainMode),
    }

    impl State {
        /// Only a connection drain: once a full drain starts, `wait_for_drain` covers connections,
        /// and a ztunnel shutdown is not a workload drain.
        fn is_connection_drain(&self) -> bool {
            *self == State::ConnectionsDraining
        }
    }

    /// Send a drain command to all watchers.
    pub struct Signal {
        drained_rx: mpsc::Receiver<Never>,
        signal_tx: watch::Sender<State>,
    }

    /// Watch for a drain command.
    ///
    /// All `Watch` instances must be dropped for a `Signal::signal` call to
    /// complete.
    #[derive(Clone)]
    pub struct Watch {
        drained_tx: mpsc::Sender<Never>,
        signal_rx: watch::Receiver<State>,
    }

    /// Fires on a connection drain only, not on a full drain.
    #[derive(Clone, Debug)]
    pub struct ConnectionDrainWatch(watch::Receiver<State>);

    impl ConnectionDrainWatch {
        pub fn signaled(&self) -> bool {
            self.0.borrow().is_connection_drain()
        }

        /// Never resolves if the signal is dropped or a full drain starts first.
        pub async fn wait(&mut self) {
            if self.0.wait_for(State::is_connection_drain).await.is_err() {
                std::future::pending().await
            }
        }
    }

    #[must_use = "ReleaseShutdown should be dropped explicitly to release the runtime"]
    #[derive(Clone)]
    #[allow(dead_code)]
    pub struct ReleaseShutdown(mpsc::Sender<Never>, DrainMode);

    impl ReleaseShutdown {
        pub fn mode(&self) -> DrainMode {
            self.1
        }
    }

    impl Signal {
        /// Waits for all [`Watch`] instances to be dropped.
        pub async fn closed(&mut self) {
            self.signal_tx.closed().await;
        }

        /// No-op once a drain has started.
        pub fn drain_connections(&self) {
            self.signal_tx.send_if_modified(|state| {
                let running = *state == State::Running;
                if running {
                    *state = State::ConnectionsDraining;
                }
                running
            });
        }

        #[cfg(test)]
        pub fn connections_draining(&self) -> bool {
            self.signal_tx.borrow().is_connection_drain()
        }

        /// Asynchronously signals all watchers to begin draining gracefully and waits for all
        /// handles to be dropped.
        pub async fn start_drain_and_wait(mut self, mode: DrainMode) {
            // Update the state of the signal watch so that all watchers are observe
            // the change.
            let _ = self.signal_tx.send(State::Draining(mode));

            // Wait for all watchers to release their drain handle.
            match self.drained_rx.recv().await {
                None => {}
                Some(n) => match n {},
            }
        }
    }

    impl Watch {
        /// Returns a `ReleaseShutdown` handle after the drain has been signaled. The
        /// handle must be dropped when a shutdown action has been completed to
        /// unblock graceful shutdown.
        pub async fn wait_for_drain(mut self) -> ReleaseShutdown {
            // This future completes once `Signal::signal` has been invoked so that
            // the channel's state is updated.
            let mode = self
                .signal_rx
                .wait_for(|state| matches!(state, State::Draining(_)))
                .await
                .map(|state| match *state {
                    State::Draining(mode) => mode,
                    _ => unreachable!("already asserted it is Draining"),
                })
                // If we got an error, then the signal was dropped entirely. Presumably this means a graceful shutdown is not required.
                .unwrap_or(DrainMode::Immediate);

            // Return a handle that holds the drain channel, so that the signal task
            // is only notified when all handles have been dropped.
            ReleaseShutdown(self.drained_tx, mode)
        }

        /// Unlike `self`, does not hold up a drain.
        pub fn connection_drain(&self) -> ConnectionDrainWatch {
            ConnectionDrainWatch(self.signal_rx.clone())
        }
    }

    impl std::fmt::Debug for Signal {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Signal").finish_non_exhaustive()
        }
    }

    impl std::fmt::Debug for Watch {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Watch").finish_non_exhaustive()
        }
    }

    impl std::fmt::Debug for ReleaseShutdown {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("ReleaseShutdown").finish_non_exhaustive()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;

    #[tokio::test]
    async fn connection_drain_reaches_watchers_created_after_it() {
        let (trigger, watcher) = new();
        let mut before = watcher.connection_drain();
        assert!(!before.signaled());

        trigger.drain_connections();
        before.wait().await;
        let mut later = watcher.clone().connection_drain();
        assert!(later.signaled());
        later.wait().await;
    }

    #[tokio::test]
    async fn connection_drain_does_not_drain() {
        let (trigger, watcher) = new();
        trigger.drain_connections();
        assert!(watcher.clone().wait_for_drain().now_or_never().is_none());

        let drained = tokio::spawn(trigger.start_drain_and_wait(DrainMode::Graceful));
        let release = watcher.wait_for_drain().await;
        assert_eq!(release.mode(), DrainMode::Graceful);
        assert!(!drained.is_finished());
        drop(release);
        drained.await.unwrap();
    }

    #[tokio::test]
    async fn drain_is_not_a_connection_drain() {
        let (trigger, watcher) = new();
        let mut connection_drain = watcher.connection_drain();
        trigger.drain_connections();
        assert!(connection_drain.signaled());
        let drained = tokio::spawn(trigger.start_drain_and_wait(DrainMode::Graceful));
        let release = watcher.clone().wait_for_drain().await;
        assert!(!connection_drain.signaled());
        assert!(connection_drain.wait().now_or_never().is_none());
        drop(release);
        drop(watcher);
        drained.await.unwrap();
    }

    #[tokio::test]
    async fn run_with_drain_forwards_connection_drain() {
        let (trigger, watcher) = new();
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let run = tokio::spawn(run_with_drain(
            "test".to_string(),
            watcher,
            Duration::from_secs(1),
            async move |sub_drain: DrainWatcher, _force_shutdown| {
                sub_drain.connection_drain().wait().await;
                let _ = seen_tx.send(());
                std::future::pending::<()>().await
            },
        ));
        trigger.drain_connections();
        seen_rx.await.unwrap();
        assert!(!run.is_finished());

        trigger.start_drain_and_wait(DrainMode::Graceful).await;
        run.await.unwrap();
    }
}
