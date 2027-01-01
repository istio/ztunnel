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
use crate::proxy::h2::{StreamCounter, StreamPermit, Teardown, TeardownCause};
use crate::proxy::{BAGGAGE_HEADER, Error};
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
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch::Receiver;
use tokio::sync::{Notify, oneshot};
use tokio::time::Instant;
use tracing::{Instrument, debug, error, trace, warn};

#[derive(Debug, Clone)]
// H2ConnectClient is a wrapper abstracting h2
pub struct H2ConnectClient {
    sender: SendRequest<Bytes>,
    pub max_allowed_streams: u16,
    stream_count: Arc<StreamCounter>,
    /// Set by the connection driver before it tears the connection down, for its streams to report.
    teardown: TeardownCause,
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Debug)]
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

pub(crate) enum ConnReadiness {
    Busy,
    Dead,
}

pub(crate) struct ReservedClient {
    client: H2ConnectClient,
    permit: StreamPermit,
}

impl ReservedClient {
    pub(crate) async fn send_request(
        mut self,
        req: http::Request<()>,
    ) -> Result<(crate::proxy::h2::H2Stream, Option<Baggage>), Error> {
        self.client.send_request_with_permit(req, self.permit).await
    }

    #[cfg(test)]
    pub(crate) fn client(&self) -> &H2ConnectClient {
        &self.client
    }
}

impl H2ConnectClient {
    pub(crate) fn stream_count(&self) -> u16 {
        self.stream_count.count()
    }

    pub(crate) fn last_used_nanos(&self) -> u64 {
        self.stream_count.last_used_nanos()
    }

    pub(crate) fn is_closed(&self) -> bool {
        let mut probe = self.sender.clone();
        let cx = &mut Context::from_waker(futures::task::noop_waker_ref());
        matches!(probe.poll_ready(cx), Poll::Ready(Err(_)))
    }

    pub(crate) fn try_reserve_stream(&self) -> Result<ReservedClient, ConnReadiness> {
        if self.stream_count.count() >= self.max_allowed_streams {
            return Err(ConnReadiness::Busy);
        }

        // Clone for ReservedClient and check whether the connection has already closed.
        let mut candidate = self.clone();
        let cx = &mut Context::from_waker(futures::task::noop_waker_ref());
        if let Poll::Ready(Err(_)) = candidate.sender.poll_ready(cx) {
            return Err(ConnReadiness::Dead);
        }

        match self.stream_count.try_reserve(self.max_allowed_streams) {
            Some(permit) => Ok(ReservedClient {
                client: candidate,
                permit,
            }),
            None => Err(ConnReadiness::Busy),
        }
    }

    pub(crate) fn reserve_initial_stream(&self) -> ReservedClient {
        let (_prev, permit) = self.stream_count.acquire();
        ReservedClient {
            client: self.clone(),
            permit,
        }
    }

    pub async fn send_request(
        &mut self,
        req: http::Request<()>,
    ) -> Result<(crate::proxy::h2::H2Stream, Option<Baggage>), Error> {
        let (cur, permit) = self.stream_count.acquire();
        trace!(current_streams = cur, "sending request");
        self.send_request_with_permit(req, permit).await
    }

    async fn send_request_with_permit(
        &mut self,
        req: http::Request<()>,
        permit: StreamPermit,
    ) -> Result<(crate::proxy::h2::H2Stream, Option<Baggage>), Error> {
        let (send, recv, baggage) = self.internal_send(req).await?;
        let (dropped1, dropped2) = permit.into_drop_counters();

        let read = crate::proxy::h2::H2StreamReadHalf {
            recv_stream: recv,
            _dropped: Some(dropped1),
            teardown: self.teardown.clone(),
        };
        let write = crate::proxy::h2::H2StreamWriteHalf {
            send_stream: send,
            _dropped: Some(dropped2),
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
        if response.status() != 200 {
            return Err(Error::HttpStatus(response.status()));
        }
        let baggage = parse_baggage_header(response.headers().get_all(BAGGAGE_HEADER)).ok();
        Ok((stream, response.into_body(), baggage))
    }
}

pub async fn spawn_connection(
    cfg: Arc<config::Config>,
    s: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    driver_drain: Receiver<bool>,
    revocation: Option<RevocationHandle>,
    teardown: TeardownCause,
    pool_notify: Option<(Instant, Arc<Notify>)>,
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

    let (epoch, stream_freed) = match pool_notify {
        Some((epoch, notify)) => (epoch, Some(notify)),
        None => (Instant::now(), None),
    };
    let c = H2ConnectClient {
        sender: send_req,
        stream_count: Arc::new(StreamCounter::new(epoch, stream_freed)),
        max_allowed_streams,
        teardown,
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

    fn connect_request() -> http::Request<()> {
        http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("http://example.com")
            .body(())
            .unwrap()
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
