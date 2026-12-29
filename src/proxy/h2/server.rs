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

use crate::config;
use crate::drain::DrainWatcher;
use crate::proxy::Error;
use crate::proxy::h2::{Teardown, TeardownCause};
use crate::tls::revocation::{self, RevocationHandle};
use bytes::Bytes;
use futures_util::FutureExt;
use http::Response;
use http::request::Parts;
use prometheus_client::metrics::counter::Counter;
use std::fmt::Debug;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{oneshot, watch};
use tracing::{Instrument, debug};

pub struct H2Request {
    request: Parts,
    recv: h2::RecvStream,
    send: h2::server::SendResponse<Bytes>,
    teardown: TeardownCause,
}

impl Debug for H2Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H2Request")
            .field("request", &self.request)
            .finish()
    }
}

impl H2Request {
    pub fn send_error(mut self, resp: Response<()>) -> Result<(), Error> {
        let _ = self.send.send_response(resp, true)?;
        Ok(())
    }

    pub async fn send_response(
        self,
        resp: Response<()>,
    ) -> Result<crate::proxy::h2::H2Stream, Error> {
        let H2Request {
            recv,
            mut send,
            teardown,
            ..
        } = self;
        let send = send
            .send_response(resp, false)
            .map_err(|e| teardown.attribute(e))?;
        let read = crate::proxy::h2::H2StreamReadHalf {
            recv_stream: recv,
            _dropped: None, // We do not need to track on the server
            teardown: teardown.clone(),
        };
        let write = crate::proxy::h2::H2StreamWriteHalf {
            send_stream: send,
            _dropped: None, // We do not need to track on the server
            teardown,
        };
        let h2 = crate::proxy::h2::H2Stream { read, write };
        Ok(h2)
    }

    pub fn get_request(&self) -> &Parts {
        &self.request
    }

    pub fn headers(&self) -> &http::HeaderMap<http::HeaderValue> {
        self.request.headers()
    }
}

pub trait RequestParts {
    fn uri(&self) -> &http::Uri;
    fn method(&self) -> &http::Method;
    fn headers(&self) -> &http::HeaderMap<http::HeaderValue>;
}

impl RequestParts for Parts {
    fn uri(&self) -> &http::Uri {
        &self.uri
    }

    fn method(&self) -> &http::Method {
        &self.method
    }

    fn headers(&self) -> &http::HeaderMap<http::HeaderValue> {
        &self.headers
    }
}

pub async fn serve_connection<S, F, Fut>(
    cfg: Arc<config::Config>,
    s: S,
    drain: DrainWatcher,
    drained_connections: Counter,
    mut force_shutdown: watch::Receiver<()>,
    mut revocation: Option<RevocationHandle>,
    handler: F,
) -> Result<(), Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(H2Request) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    let mut builder = h2::server::Builder::new();
    let mut conn = builder
        .initial_window_size(cfg.window_size)
        .initial_connection_window_size(cfg.connection_window_size)
        .max_frame_size(cfg.frame_size)
        // 64KB max; default is 16MB driven from Golang's defaults
        // Since we know we are going to receive a bounded set of headers, more is overkill.
        .max_header_list_size(65536)
        // 400kb, default from hyper
        .max_send_buffer_size(1024 * 400)
        // default from hyper
        .max_concurrent_streams(200)
        .data_frame_budget(usize::MAX)
        .handshake(s)
        .await?;

    let ping_pong = conn
        .ping_pong()
        .expect("new connection should have ping_pong");
    // for ping to inform this fn to drop the connection
    let (ping_drop_tx, mut ping_drop_rx) = oneshot::channel::<Teardown>();
    // for this fn to inform ping to give up when it is already dropped
    let dropped = Arc::new(AtomicBool::new(false));
    tokio::task::spawn(crate::proxy::h2::do_ping_pong(
        ping_pong,
        ping_drop_tx,
        dropped.clone(),
    ));

    // Each teardown arm records its cause before shutting down, so the streams report it rather
    // than the GOAWAY, which they would otherwise read as a clean close.
    let teardown = TeardownCause::default();
    let handler = |req| handler(req).map(|_| ());
    let mut connection_drain = drain.connection_drain();
    // A connection opened after the drain started is not sent a GOAWAY.
    let mut goaway_sent = connection_drain.signaled();
    loop {
        let drain = drain.clone();
        tokio::select! {
            // Polled in order: drain first, so a stream ready alongside an already pending drain
            // still gets GOAWAY, and accept last, so a stream of requests cannot starve the other
            // branches.
            biased;
            _ = connection_drain.wait(), if !goaway_sent => {
                debug!("connection drain requested, sending GOAWAY");
                conn.graceful_shutdown();
                drained_connections.inc();
                goaway_sent = true;
            }
            reason = &mut ping_drop_rx => {
                // Ideally this would be a warning/error message. However, due to an issue during shutdown,
                // by the time pods with in-pod know to shut down, the network namespace is destroyed.
                // This blocks the ability to send a GOAWAY and gracefully shutdown.
                // See https://github.com/istio/ztunnel/issues/1191.
                let reason = reason.unwrap_or_else(|_| Teardown::PingError("ping task ended".to_string()));
                debug!("{reason}, peer may have shutdown");
                teardown.set(reason);
                conn.abrupt_shutdown(h2::Reason::NO_ERROR);
                break
            }
            _shutdown = drain.wait_for_drain() => {
                debug!("starting graceful drain...");
                conn.graceful_shutdown();
                break;
            }
            // CRL update: revocation is a security event, abruptly terminate (GOAWAY) rather than gracefully drain
            _ = revocation::wait_for_revocation(revocation.as_mut()) => {
                if let Some(rev) = revocation.as_ref() {
                    debug!(
                        peer = %rev.peer(),
                        "terminating inbound connection: peer certificate revoked by CRL update"
                    );
                    teardown.set(Teardown::CertificateRevoked);
                    conn.abrupt_shutdown(h2::Reason::NO_ERROR);
                    break;
                }
            }
            request = conn.accept() => {
                let Some(request) = request else {
                    // done!
                    // Signal to the ping_pong it should also stop.
                    dropped.store(true, Ordering::Relaxed);
                    return Ok(());
                };
                let (request, send) = request.inspect_err(|e| {
                    if let Some(reason) = Teardown::from_transport(e) {
                        teardown.set(reason);
                    }
                })?;
                let (request, recv) = request.into_parts();
                let req = H2Request {
                    request,
                    recv,
                    send,
                    teardown: teardown.clone(),
                };
                let handle = handler(req);
                // Serve the stream in a new task
                tokio::task::spawn(handle.in_current_span());
            }
        }
    }
    // Signal to the ping_pong it should also stop.
    dropped.store(true, Ordering::Relaxed);
    let poll_closed = futures_util::future::poll_fn(move |cx| conn.poll_closed(cx));
    tokio::select! {
        _ = force_shutdown.changed() => {
            return Err(Error::DrainTimeOut)
        }
        res = poll_closed => {
            if let Err(e) = res
                && let Some(reason) = Teardown::from_transport(&e)
            {
                teardown.set(reason);
            }
        }
    }
    // Mark we are done with the connection
    drop(drain);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drain;
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::io::{DuplexStream, ReadBuf};

    const DATA: u8 = 0x0;
    const HEADERS: u8 = 0x1;
    const SETTINGS: u8 = 0x4;
    const PING: u8 = 0x6;
    const GOAWAY: u8 = 0x7;
    const END_HEADERS: u8 = 0x4;
    const ACK: u8 = 0x1;

    fn frame(buf: &mut Vec<u8>, typ: u8, flags: u8, stream: u32, payload: &[u8]) {
        buf.extend_from_slice(&(payload.len() as u32).to_be_bytes()[1..]);
        buf.push(typ);
        buf.push(flags);
        buf.extend_from_slice(&stream.to_be_bytes());
        buf.extend_from_slice(payload);
    }

    /// Reads frames from the server until a PING ACK (Ok) or GOAWAY (Err with the error code).
    async fn read_until_ping_ack(r: &mut (impl AsyncRead + Unpin)) -> Result<(), u32> {
        loop {
            let mut hdr = [0u8; 9];
            r.read_exact(&mut hdr).await.expect("connection closed");
            let len = u32::from_be_bytes([0, hdr[0], hdr[1], hdr[2]]) as usize;
            let mut payload = vec![0u8; len];
            r.read_exact(&mut payload).await.unwrap();
            match (hdr[3], hdr[4]) {
                (PING, ACK) => return Ok(()),
                (GOAWAY, _) => {
                    return Err(u32::from_be_bytes(payload[4..8].try_into().unwrap()));
                }
                _ => {}
            }
        }
    }

    // A stream that is not doing I/O still learns of the transport failure.
    #[tokio::test]
    async fn transport_failure_is_recorded() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (server_io, fail) = crate::proxy::h2::tests::FailingTransport::new(server_io);
        let (_drain_trigger, drain) = drain::new();
        let (_force_tx, force_rx) = watch::channel(());
        let (req_tx, mut req_rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(serve_connection(
            Arc::new(crate::test_helpers::test_config()),
            server_io,
            drain,
            Counter::default(),
            force_rx,
            None,
            move |req: H2Request| {
                let _ = req_tx.send(req);
                async {}
            },
        ));
        let (mut send_req, conn) = h2::client::handshake(client_io).await.unwrap();
        tokio::spawn(conn);
        let req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("http://example.com")
            .body(())
            .unwrap();
        let (_resp, _send) = send_req.send_request(req, false).unwrap();
        let req = req_rx.recv().await.unwrap();

        crate::proxy::h2::tests::fail_transport(&fail, std::io::ErrorKind::TimedOut);

        let teardown =
            tokio::time::timeout(std::time::Duration::from_secs(5), req.teardown.torn_down())
                .await
                .expect("the transport failure should be recorded");
        assert!(matches!(teardown, Teardown::Transport(_)), "{teardown:?}");
    }

    /// A stream sending many small DATA frames that the application has not yet read should
    /// never the h2 data frame budget. A control flow error will occur first by depleting the
    /// connection window.
    #[tokio::test]
    async fn data_budget_disabled() {
        const FRAMES: usize = 67000;

        let mut config = crate::test_helpers::test_config();
        config.connection_window_size = (1 << 31) - 1; // max connection window size
        let cfg = Arc::new(config);
        let (client, server) = tokio::io::duplex(1024 * 1024);
        let (_drain_trigger, drain) = drain::new();
        let (_force_tx, force_rx) = watch::channel(());
        // Hold on to requests without reading their bodies, so all DATA frames stay buffered.
        let (req_tx, _req_rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(serve_connection(
            cfg,
            server,
            drain,
            Counter::default(),
            force_rx,
            None,
            move |req: H2Request| {
                let _ = req_tx.send(req);
                async {}
            },
        ));

        let mut buf = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        frame(&mut buf, SETTINGS, 0, 0, &[]);
        // HPACK literals without indexing: `:method: CONNECT`, `:authority: 127.0.0.1:8080`
        let mut block = vec![0x02, 7];
        block.extend_from_slice(b"CONNECT");
        block.extend_from_slice(&[0x01, 14]);
        block.extend_from_slice(b"127.0.0.1:8080");
        frame(&mut buf, HEADERS, END_HEADERS, 1, &block);
        for _ in 0..FRAMES {
            frame(&mut buf, DATA, 0, 1, b"x");
        }
        // Frames are processed in order, so a PING ACK means every DATA frame was accepted.
        frame(&mut buf, PING, 0, 0, &[0u8; 8]);

        let (mut r, mut w) = tokio::io::split(client);
        tokio::spawn(async move {
            // The server may close the connection before we finish writing.
            let _ = w.write_all(&buf).await;
            let _ = w.flush().await;
            // Keep the write half open so the connection stays up.
            std::future::pending::<()>().await;
        });

        let res = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            read_until_ping_ack(&mut r),
        )
        .await
        .expect("timed out waiting for server");
        assert_eq!(
            res,
            Err(h2::Reason::FLOW_CONTROL_ERROR.into()),
            "server did not send GOAWAY (FLOW CONTROL ERROR)",
        );
    }

    /// Delays client reads so a stream can be opened before the GOAWAY is seen.
    #[derive(Clone, Default)]
    struct ReadGate(Arc<std::sync::Mutex<(bool, Option<Waker>)>>);

    impl ReadGate {
        fn close(&self) {
            self.0.lock().unwrap().0 = true;
        }

        fn open(&self) {
            let mut gate = self.0.lock().unwrap();
            gate.0 = false;
            if let Some(waker) = gate.1.take() {
                waker.wake();
            }
        }
    }

    struct GatedIo {
        io: DuplexStream,
        gate: ReadGate,
    }

    impl AsyncRead for GatedIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            {
                let mut gate = self.gate.0.lock().unwrap();
                if gate.0 {
                    gate.1 = Some(cx.waker().clone());
                    return Poll::Pending;
                }
            }
            Pin::new(&mut self.io).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for GatedIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.io).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.io).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.io).poll_shutdown(cx)
        }
    }

    async fn echo(mut req: H2Request) {
        let mut send = req.send.send_response(Response::new(()), false).unwrap();
        while let Some(Ok(data)) = req.recv.data().await {
            let _ = req.recv.flow_control().release_capacity(data.len());
            send.send_data(data, false).unwrap();
        }
        let _ = send.send_data(Bytes::new(), true);
    }

    fn connect_req() -> http::Request<()> {
        http::Request::builder()
            .uri("127.0.0.1:8080")
            .method(http::Method::CONNECT)
            .version(http::Version::HTTP_2)
            .body(())
            .unwrap()
    }

    struct Conn {
        client: h2::client::SendRequest<Bytes>,
        gate: ReadGate,
        server: tokio::task::JoinHandle<Result<(), Error>>,
        drained: Counter,
    }

    async fn connect(drain: DrainWatcher) -> Conn {
        let (client_io, server_io) = tokio::io::duplex(1 << 16);
        let (force_tx, force_shutdown) = watch::channel(());
        let drained = Counter::default();
        let server = tokio::spawn(serve_connection(
            Arc::new(crate::test_helpers::test_config()),
            server_io,
            drain,
            drained.clone(),
            force_shutdown,
            None,
            echo,
        ));
        // Keep force shutdown from firing just because the sender went away.
        std::mem::forget(force_tx);
        let gate = ReadGate::default();
        let (client, conn) = h2::client::handshake(GatedIo {
            io: client_io,
            gate: gate.clone(),
        })
        .await
        .unwrap();
        tokio::spawn(conn);
        Conn {
            client,
            gate,
            server,
            drained,
        }
    }

    async fn open_stream(
        client: &mut h2::client::SendRequest<Bytes>,
    ) -> (h2::SendStream<Bytes>, h2::RecvStream) {
        let (resp, send) = client
            .clone()
            .ready()
            .await
            .unwrap()
            .send_request(connect_req(), false)
            .unwrap();
        let resp = resp.await.unwrap();
        assert_eq!(resp.status(), http::StatusCode::OK);
        (send, resp.into_body())
    }

    async fn assert_echoes(
        send: &mut h2::SendStream<Bytes>,
        recv: &mut h2::RecvStream,
        msg: &'static str,
    ) {
        send.send_data(Bytes::from_static(msg.as_bytes()), false)
            .unwrap();
        let data = recv.data().await.unwrap().unwrap();
        let _ = recv.flow_control().release_capacity(data.len());
        assert_eq!(data, msg.as_bytes());
    }

    /// With the clock paused, returns once all tasks are idle.
    async fn settle() {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    #[tokio::test(start_paused = true)]
    async fn connection_drain_sends_goaway_and_serves_streams_opened_before_it() {
        let (drain_trigger, drain) = crate::drain::new();
        let mut conn = connect(drain).await;
        let (mut send, mut recv) = open_stream(&mut conn.client).await;
        assert_echoes(&mut send, &mut recv, "before").await;

        conn.gate.close();
        drain_trigger.drain_connections();
        settle().await;
        let (raced, mut raced_send) = conn
            .client
            .clone()
            .ready()
            .await
            .unwrap()
            .send_request(connect_req(), false)
            .unwrap();
        settle().await;
        conn.gate.open();

        let raced = raced.await.unwrap();
        assert_eq!(raced.status(), http::StatusCode::OK);
        assert_eq!(conn.drained.get(), 1);
        let mut raced_recv = raced.into_body();
        assert_echoes(&mut raced_send, &mut raced_recv, "raced").await;
        raced_send.send_data(Bytes::new(), true).unwrap();
        while raced_recv.data().await.is_some() {}
        assert!(conn.client.clone().ready().await.is_err());

        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_echoes(&mut send, &mut recv, "after").await;
        assert!(!conn.server.is_finished());

        send.send_data(Bytes::new(), true).unwrap();
        while recv.data().await.is_some() {}
        conn.server.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn connection_drain_skips_connections_opened_after_it() {
        let (drain_trigger, drain) = crate::drain::new();
        drain_trigger.drain_connections();

        let mut conn = connect(drain).await;
        let (mut send, mut recv) = open_stream(&mut conn.client).await;
        assert_echoes(&mut send, &mut recv, "after drain").await;
        settle().await;
        let (mut send2, mut recv2) = open_stream(&mut conn.client).await;
        assert_echoes(&mut send2, &mut recv2, "second").await;
        assert!(!conn.server.is_finished());
        assert_eq!(conn.drained.get(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn global_drain_is_not_counted_as_a_workload_drain() {
        let (drain_trigger, drain) = crate::drain::new();
        let mut conn = connect(drain).await;
        let (mut send, mut recv) = open_stream(&mut conn.client).await;

        let drained =
            tokio::spawn(drain_trigger.start_drain_and_wait(crate::drain::DrainMode::Graceful));
        settle().await;
        assert!(conn.client.clone().ready().await.is_err());
        send.send_data(Bytes::new(), true).unwrap();
        while recv.data().await.is_some() {}
        conn.server.await.unwrap().unwrap();
        drained.await.unwrap();
        assert_eq!(conn.drained.get(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn global_drain_after_connection_drain_completes() {
        let (drain_trigger, drain) = crate::drain::new();
        let mut conn = connect(drain).await;
        let (mut send, mut recv) = open_stream(&mut conn.client).await;
        drain_trigger.drain_connections();
        settle().await;

        let drained =
            tokio::spawn(drain_trigger.start_drain_and_wait(crate::drain::DrainMode::Graceful));
        settle().await;
        assert!(!drained.is_finished());
        send.send_data(Bytes::new(), true).unwrap();
        while recv.data().await.is_some() {}
        conn.server.await.unwrap().unwrap();
        drained.await.unwrap();
    }
}
