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

use crate::baggage::{Baggage, parse_baggage_header};
use crate::config;
use crate::identity::Identity;
use crate::proxy::h2::{Teardown, TeardownCause};
use crate::proxy::{BAGGAGE_HEADER, DRAINING_HEADER, Error};
use crate::tls::revocation::{self, RevocationHandle};
use bytes::{Buf, Bytes};
use h2::SendStream;
use h2::client::{Connection, SendRequest};
use http::Request;
use std::fmt;
use std::fmt::{Display, Formatter};
use std::net::IpAddr;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::oneshot;
use tokio::sync::watch::Receiver;
use tracing::{Instrument, debug, error, trace, warn};

#[derive(Debug, Clone)]
// H2ConnectClient is a wrapper abstracting h2
pub struct H2ConnectClient {
    sender: SendRequest<Bytes>,
    pub max_allowed_streams: u16,
    stream_count: Arc<AtomicU16>,
    wl_key: WorkloadKey,
    /// Set by the connection driver before it tears the connection down, for its streams to report.
    teardown: TeardownCause,
    on_draining: Option<OnDraining>,
}

/// Called when a CONNECT response says the peer workload is draining.
#[derive(Clone)]
pub struct OnDraining(Arc<dyn Fn() + Send + Sync>);

impl OnDraining {
    pub fn new(f: impl Fn() + Send + Sync + 'static) -> Self {
        Self(Arc::new(f))
    }
}

impl fmt::Debug for OnDraining {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("OnDraining")
    }
}

#[derive(PartialEq, Eq, Hash, Clone, Debug)]
pub struct WorkloadKey {
    pub src_id: Identity,
    pub dst_id: Vec<Identity>,
    // In theory we can just use src,dst,node. However, the dst has a check that
    // the L3 destination IP matches the HBONE IP. This could be loosened to just assert they are the same identity maybe.
    pub dst: SocketAddr,
    // Because we spoof the source IP, we need to key on this as well. Note: for in-pod its already per-pod
    // pools anyways.
    pub src: IpAddr,
}

impl Display for WorkloadKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}({})->{}[", self.src, self.src_id, self.dst,)?;
        for i in &self.dst_id {
            write!(f, "{i}")?;
        }
        write!(f, "]")
    }
}

impl H2ConnectClient {
    pub fn is_for_workload(&self, wl_key: &WorkloadKey) -> Result<(), crate::proxy::Error> {
        if !(self.wl_key == *wl_key) {
            Err(crate::proxy::Error::Generic(
                "connection does not match workload key!".into(),
            ))
        } else {
            Ok(())
        }
    }

    // will_be_at_max_streamcount checks if a stream will be maxed out if we send one more request on it
    pub fn will_be_at_max_streamcount(&self) -> bool {
        let future_count = self.stream_count.load(Ordering::Relaxed) + 1;
        trace!(
            "checking streamcount: {future_count} >= {}",
            self.max_allowed_streams
        );
        future_count >= self.max_allowed_streams
    }

    #[cfg(test)]
    pub fn stream_count(&self) -> u16 {
        self.stream_count.load(Ordering::SeqCst)
    }

    /// Errs with h2's reason, such as the peer's GOAWAY, when it has one.
    pub fn ready_to_use(&mut self) -> Result<(), Option<h2::Error>> {
        let cx = &mut Context::from_waker(futures::task::noop_waker_ref());
        match self.sender.poll_ready(cx) {
            Poll::Ready(Ok(_)) => Ok(()),
            // We may have gotten GoAway, etc
            Poll::Ready(Err(e)) => Err(Some(e)),
            Poll::Pending => {
                // Given our current usage, I am not sure this can ever be the case.
                // If it is, though, err on the safe side and do not use the connection
                warn!("checked out connection is Pending, skipping");
                Err(None)
            }
        }
    }

    pub async fn send_request(
        &mut self,
        req: http::Request<()>,
    ) -> Result<(crate::proxy::h2::H2Stream, Option<Baggage>), Error> {
        let (cur, dropped1, dropped2) = crate::proxy::h2::DropCounter::acquire(&self.stream_count);
        trace!(current_streams = cur, "sending request");
        let (send, recv, baggage) = self.internal_send(req).await?;

        let read = crate::proxy::h2::H2StreamReadHalf {
            recv_stream: recv,
            _dropped: dropped1,
            teardown: self.teardown.clone(),
        };
        let write = crate::proxy::h2::H2StreamWriteHalf {
            send_stream: send,
            _dropped: dropped2,
            teardown: self.teardown.clone(),
        };
        let h2 = crate::proxy::h2::H2Stream { read, write };
        Ok((h2, baggage))
    }

    // helper to allow us to handle errors once
    async fn internal_send(
        &mut self,
        req: Request<()>,
    ) -> Result<(SendStream<Bytes>, h2::RecvStream, Option<Baggage>), Error> {
        // "This function must return `Ready` before `send_request` is called"
        // We should always be ready though, because we make sure we don't go over the max stream limit out of band.
        futures::future::poll_fn(|cx| self.sender.poll_ready(cx)).await?;
        let (response, stream) = self.sender.send_request(req, false)?;
        let response = response.await?;
        // Checked before the status: a draining peer also marks its errors.
        let draining = response.headers().contains_key(DRAINING_HEADER);
        if draining && let Some(on_draining) = &self.on_draining {
            (on_draining.0)();
        }
        if response.status() != 200 {
            return Err(if draining {
                Error::DrainingHttpStatus(response.status())
            } else {
                Error::HttpStatus(response.status())
            });
        }
        let baggage = parse_baggage_header(response.headers().get_all(BAGGAGE_HEADER)).ok();
        Ok((stream, response.into_body(), baggage))
    }
}

pub async fn spawn_connection(
    cfg: Arc<config::Config>,
    s: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    driver_drain: Receiver<bool>,
    wl_key: WorkloadKey,
    revocation: Option<RevocationHandle>,
    teardown: TeardownCause,
    on_draining: Option<OnDraining>,
) -> Result<H2ConnectClient, Error> {
    let mut builder = h2::client::Builder::new();
    builder
        .initial_window_size(cfg.window_size)
        .initial_connection_window_size(cfg.connection_window_size)
        .max_frame_size(cfg.frame_size)
        .initial_max_send_streams(cfg.pool_max_streams_per_conn as usize)
        .max_header_list_size(1024 * 16)
        // 4mb. Aligned with window_size such that we can fill up the buffer, then flush it all in one go, without buffering up too much.
        .max_send_buffer_size(cfg.window_size as usize)
        .enable_push(false)
        .data_frame_budget(usize::MAX);

    let (send_req, connection) = builder
        .handshake::<_, Bytes>(s)
        .await
        .map_err(Error::Http2Handshake)?;

    // We store max as u16, so if they report above that max size we just cap at u16::MAX
    let max_allowed_streams = std::cmp::min(
        cfg.pool_max_streams_per_conn,
        connection
            .max_concurrent_send_streams()
            .try_into()
            .unwrap_or(u16::MAX),
    );
    // spawn a task to poll the connection and drive the HTTP state
    // if we got a drain for that connection, respect it in a race
    // it is important to have a drain here, or this connection will never terminate
    let driver_teardown = teardown.clone();
    tokio::spawn(
        async move {
            drive_connection(connection, driver_drain, revocation, driver_teardown).await;
        }
        .in_current_span(),
    );

    let c = H2ConnectClient {
        sender: send_req,
        stream_count: Arc::new(AtomicU16::new(0)),
        max_allowed_streams,
        wl_key,
        teardown,
        on_draining,
    };
    Ok(c)
}

async fn drive_connection<S, B>(
    mut conn: Connection<S, B>,
    mut driver_drain: Receiver<bool>,
    mut revocation: Option<RevocationHandle>,
    teardown: TeardownCause,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin,
    B: Buf,
{
    let ping_pong = conn
        .ping_pong()
        .expect("ping_pong should only be called once");
    // for ping to inform this fn to drop the connection
    let (ping_drop_tx, ping_drop_rx) = oneshot::channel::<Teardown>();
    // for this fn to inform ping to give up when it is already dropped
    let dropped = Arc::new(AtomicBool::new(false));
    tokio::task::spawn(
        super::do_ping_pong(ping_pong, ping_drop_tx, dropped.clone()).in_current_span(),
    );

    // `conn` is polled by reference so it outlives the select: the branch futures are dropped
    // before a branch body runs, and each teardown arm must record its cause before `conn` is
    // dropped below.
    tokio::select! {
        _ = driver_drain.changed() => {
            debug!("draining outer HBONE connection");
        }
        reason = ping_drop_rx => {
            let reason = reason.unwrap_or_else(|_| Teardown::PingError("ping task ended".to_string()));
            warn!("{reason}");
            teardown.set(reason);
        }
        // CRL update revoked a cert in this connection's upstream chain. Revocation is a security
        // event, so we tear the tunnel down abruptly (by dropping `conn` below) so any in-flight
        // streams multiplexed over it are reset.
        _ = revocation::wait_for_revocation(revocation.as_mut()) => {
            if let Some(rev) = revocation.as_ref() {
                debug!(
                    peer = %rev.peer(),
                    "terminating outbound connection: upstream certificate revoked by CRL update"
                );
            }
            teardown.set(Teardown::CertificateRevoked);
        }
        res = &mut conn => {
            match res {
                Err(e) => {
                    error!("Error in HBONE connection handshake: {:?}", e);
                    if let Some(reason) = Teardown::from_transport(&e) {
                        teardown.set(reason);
                    }
                }
                Ok(_) => {
                    debug!("done with HBONE connection handshake: {:?}", res);
                }
            }
        }
    }
    // With its cause recorded, the streams report it rather than the broken pipe they see once
    // `conn` is dropped.
    drop(conn);
    // Signal to the ping_pong it should also stop.
    dropped.store(true, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::copy::ResizeBufRead;
    use futures_util::future::poll_fn;
    use std::pin::Pin;

    fn wl_key() -> WorkloadKey {
        WorkloadKey {
            src_id: Identity::default(),
            dst_id: vec![Identity::default()],
            src: IpAddr::from([127, 0, 0, 1]),
            dst: SocketAddr::from(([127, 0, 0, 2], 15008)),
        }
    }

    fn connect_request() -> http::Request<()> {
        http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("http://example.com")
            .body(())
            .unwrap()
    }

    #[tokio::test]
    async fn draining_error_response_marks_and_is_refusal() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            while let Some(Ok((_req, mut respond))) = conn.accept().await {
                let resp = http::Response::builder()
                    .status(503)
                    .header(DRAINING_HEADER, "true")
                    .body(())
                    .unwrap();
                respond.send_response(resp, true).unwrap();
            }
        });
        let marked = Arc::new(AtomicBool::new(false));
        let (_drain_tx, drain_rx) = tokio::sync::watch::channel(false);
        let mut client = spawn_connection(
            Arc::new(crate::test_helpers::test_config()),
            client_io,
            drain_rx,
            wl_key(),
            None,
            TeardownCause::default(),
            Some(OnDraining::new({
                let marked = marked.clone();
                move || marked.store(true, Ordering::SeqCst)
            })),
        )
        .await
        .unwrap();
        let Err(err) = client.send_request(connect_request()).await else {
            panic!("the CONNECT should fail");
        };
        assert!(err.is_draining_refusal(), "{err:?}");
        assert!(marked.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn connect_after_goaway_is_unprocessed() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            conn.graceful_shutdown();
            while let Some(Ok(_)) = conn.accept().await {}
        });
        let (_drain_tx, drain_rx) = tokio::sync::watch::channel(false);
        let mut client = spawn_connection(
            Arc::new(crate::test_helpers::test_config()),
            client_io,
            drain_rx,
            wl_key(),
            None,
            TeardownCause::default(),
            None,
        )
        .await
        .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while client.ready_to_use().is_ok() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the client should see the GOAWAY");

        let Err(err) = client.send_request(connect_request()).await else {
            panic!("the CONNECT should fail");
        };
        assert!(err.is_unprocessed_goaway(), "{err:?}");
    }

    #[tokio::test]
    async fn processed_connect_is_not_unprocessed_after_error_goaway() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            let (_req, _respond) = conn.accept().await.unwrap().unwrap();
            conn.abrupt_shutdown(h2::Reason::INTERNAL_ERROR);
            while let Some(Ok(_)) = conn.accept().await {}
        });
        let (_drain_tx, drain_rx) = tokio::sync::watch::channel(false);
        let mut client = spawn_connection(
            Arc::new(crate::test_helpers::test_config()),
            client_io,
            drain_rx,
            wl_key(),
            None,
            TeardownCause::default(),
            None,
        )
        .await
        .unwrap();
        let Err(err) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.send_request(connect_request()),
        )
        .await
        .expect("the CONNECT should resolve once the peer closes") else {
            panic!("the CONNECT should fail");
        };
        assert!(!err.is_unprocessed_goaway(), "{err:?}");
        let Err(err) = client.send_request(connect_request()).await else {
            panic!("a CONNECT after the GOAWAY should fail");
        };
        assert!(err.is_unprocessed_goaway(), "{err:?}");
    }

    #[tokio::test]
    async fn transport_failure_is_not_an_unprocessed_goaway() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (client_io, fail) = crate::proxy::h2::tests::FailingTransport::new(client_io);
        tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            while let Some(Ok(_)) = conn.accept().await {}
        });
        let (_drain_tx, drain_rx) = tokio::sync::watch::channel(false);
        let mut client = spawn_connection(
            Arc::new(crate::test_helpers::test_config()),
            client_io,
            drain_rx,
            wl_key(),
            None,
            TeardownCause::default(),
            None,
        )
        .await
        .unwrap();
        crate::proxy::h2::tests::fail_transport(&fail, std::io::ErrorKind::BrokenPipe);
        let Err(err) = client.send_request(connect_request()).await else {
            panic!("the CONNECT should fail");
        };
        assert!(!err.is_unprocessed_goaway(), "{err:?}");
    }

    // A stream that is not doing I/O still learns of the transport failure.
    #[tokio::test]
    async fn transport_failure_is_recorded() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (client_io, fail) = crate::proxy::h2::tests::FailingTransport::new(client_io);
        tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            while let Some(Ok((_req, mut respond))) = conn.accept().await {
                let resp = http::Response::builder().status(200).body(()).unwrap();
                std::mem::forget(respond.send_response(resp, false).unwrap());
            }
        });
        let (_drain_tx, drain_rx) = tokio::sync::watch::channel(false);
        let mut client = spawn_connection(
            Arc::new(crate::test_helpers::test_config()),
            client_io,
            drain_rx,
            wl_key(),
            None,
            TeardownCause::default(),
            None,
        )
        .await
        .unwrap();
        let (stream, _) = client.send_request(connect_request()).await.unwrap();

        crate::proxy::h2::tests::fail_transport(&fail, std::io::ErrorKind::TimedOut);

        let teardown = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.teardown_cause().torn_down(),
        )
        .await
        .expect("the transport failure should be recorded");
        assert!(matches!(teardown, Teardown::Transport(_)), "{teardown:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn ping_timeout_is_reported_by_streams() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            let (_req, mut respond) = conn.accept().await.unwrap().unwrap();
            let resp = http::Response::builder().status(200).body(()).unwrap();
            let _stream = respond.send_response(resp, false).unwrap();
            // Drive the connection until told to stop, then hold it without polling it, so the
            // client's pings go unanswered.
            tokio::select! {
                _ = conn.accept() => {}
                _ = stop_rx => {}
            }
            std::future::pending::<()>().await;
        });

        let (_drain_tx, drain_rx) = tokio::sync::watch::channel(false);
        let mut client = spawn_connection(
            Arc::new(crate::test_helpers::test_config()),
            client_io,
            drain_rx,
            wl_key(),
            None,
            TeardownCause::default(),
            None,
        )
        .await
        .unwrap();
        let (mut stream, _) = client.send_request(connect_request()).await.unwrap();
        stop_tx.send(()).unwrap();

        let err = poll_fn(|cx| Pin::new(&mut stream.read).poll_bytes(cx))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionAborted);
        assert_eq!(err.to_string(), "HBONE ping timeout");
    }
}
