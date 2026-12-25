use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, ResponseCode};
use log::{debug, warn};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;

use crate::dns::message::encode_udp_response;
use crate::dns::server::DNSBLServer;
use crate::replication::{
    build_replication_dns_error, build_replication_response, extract_replication_frame_from_wire,
    is_replication_query, ReplicationAction, ReplicationSession,
};

const MAX_UDP_QUERY_SIZE: usize = 4096;
const MAX_TCP_CONNECTIONS: usize = 512;
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const TCP_READ_TIMEOUT: Duration = Duration::from_secs(5);
const REPLICATION_TCP_IO_TIMEOUT: Duration = Duration::from_secs(10);
const REPLICATION_TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const REPLICATION_TCP_SESSION_TIMEOUT: Duration = Duration::from_secs(300);

pub async fn run_udp(server: Arc<DNSBLServer>, socket: UdpSocket, verbose: bool) -> io::Result<()> {
    let socket = Arc::new(socket);
    let task_limit = Arc::new(Semaphore::new(2048));
    let mut buf = vec![0u8; MAX_UDP_QUERY_SIZE];

    loop {
        let (size, src_addr) = match socket.recv_from(&mut buf).await {
            Ok(received) => received,
            Err(error) => {
                warn!("UDP receive error: {}", error);
                continue;
            }
        };

        let permit = match task_limit.clone().acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => continue,
        };
        let packet = buf[..size].to_vec();
        let server = server.clone();
        let socket = socket.clone();

        tokio::spawn(async move {
            let _permit = permit;
            let query = match Message::from_vec(&packet) {
                Ok(query) => query,
                Err(error) => {
                    server.record_malformed();
                    debug!("Malformed UDP query from {}: {}", src_addr, error);
                    return;
                }
            };

            if is_replication_query(&query) {
                if verbose {
                    debug!(
                        "Ignoring replication query over UDP from {} (TCP only)",
                        src_addr
                    );
                }
                return;
            }

            if verbose {
                debug!("UDP query from {}", src_addr);
            }

            if let Some(response) = server.handle_query_message(&query, src_addr).await {
                match encode_udp_response(&query, &response) {
                    Ok(bytes) => {
                        if let Err(error) = socket.send_to(&bytes, src_addr).await {
                            warn!("UDP send error to {}: {}", src_addr, error);
                        } else if verbose {
                            debug!("UDP response sent to {} ({} bytes)", src_addr, bytes.len());
                        }
                    }
                    Err(error) => warn!("Failed to encode response for {}: {}", src_addr, error),
                }
            }
        });
    }
}

pub async fn run_tcp(
    server: Arc<DNSBLServer>,
    listener: TcpListener,
    verbose: bool,
) -> io::Result<()> {
    let connection_limit = Arc::new(Semaphore::new(MAX_TCP_CONNECTIONS));

    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                warn!("TCP accept error: {}", error);
                continue;
            }
        };

        let permit = match connection_limit.clone().acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => continue,
        };
        let server = server.clone();

        tokio::spawn(async move {
            let _permit = permit;
            if verbose {
                debug!("TCP connection from {}", peer);
            }
            if let Err(error) = handle_tcp_connection(server, stream, peer, verbose).await {
                debug!("TCP connection {} closed: {}", peer, error);
            }
        });
    }
}

async fn handle_tcp_connection(
    server: Arc<DNSBLServer>,
    stream: TcpStream,
    peer: SocketAddr,
    verbose: bool,
) -> io::Result<()> {
    let (mut reader, mut writer) = stream.into_split();
    let mut replication_session: Option<Box<dyn ReplicationSession>> = None;
    let mut replication_started: Option<Instant> = None;

    loop {
        if let Some(started) = replication_started {
            if started.elapsed() >= REPLICATION_TCP_SESSION_TIMEOUT {
                debug!(
                    "Replication TCP session from {} reached maximum duration",
                    peer
                );
                return Ok(());
            }
        }

        let base_idle_timeout = if replication_session.is_some() {
            REPLICATION_TCP_IDLE_TIMEOUT
        } else {
            TCP_IDLE_TIMEOUT
        };
        let idle_timeout = match replication_started {
            Some(started) => {
                let remaining = REPLICATION_TCP_SESSION_TIMEOUT.saturating_sub(started.elapsed());
                if remaining.is_zero() {
                    return Ok(());
                }
                base_idle_timeout.min(remaining)
            }
            None => base_idle_timeout,
        };

        let mut len_buf = [0u8; 2];
        match tokio::time::timeout(idle_timeout, reader.read_exact(&mut len_buf)).await {
            Ok(Ok(_)) => {}
            Ok(Err(error)) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Ok(Err(error)) => return Err(error),
            Err(_) => return Ok(()),
        }

        let length = u16::from_be_bytes(len_buf) as usize;
        if length == 0 {
            return Ok(());
        }

        let body_timeout = if replication_session.is_some() {
            REPLICATION_TCP_IO_TIMEOUT
        } else {
            TCP_READ_TIMEOUT
        };
        let mut body = vec![0u8; length];
        tokio::time::timeout(body_timeout, reader.read_exact(&mut body))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP query read timeout"))??;

        let query = match Message::from_vec(&body) {
            Ok(query) => query,
            Err(error) => {
                if replication_session.is_some() {
                    debug!(
                        "Malformed DNS message on replication TCP connection from {}: {}",
                        peer, error
                    );
                    return Ok(());
                }
                server.record_malformed();
                debug!("Malformed TCP query from {}: {}", peer, error);
                return Ok(());
            }
        };

        let replication_query = is_replication_query(&query);
        if replication_query || replication_session.is_some() {
            if !replication_query {
                debug!(
                    "Closing replication TCP connection from {} after non-replication DNS message",
                    peer
                );
                return Ok(());
            }

            let frame = match extract_replication_frame_from_wire(&body, &query) {
                Ok(frame) => frame,
                Err(error) => {
                    debug!("Invalid replication DNS envelope from {}: {}", peer, error);
                    let response = build_replication_dns_error(&query, ResponseCode::FormErr);
                    write_tcp_message(
                        &mut writer,
                        &response,
                        REPLICATION_TCP_IO_TIMEOUT,
                        peer,
                        verbose,
                    )
                    .await?;
                    return Ok(());
                }
            };

            if replication_session.is_none() {
                match server.open_replication_session(peer) {
                    Some(session) => {
                        replication_session = Some(session);
                        replication_started = Some(Instant::now());
                    }
                    None => {
                        debug!(
                            "Replication is not enabled for peer {}; returning REFUSED",
                            peer
                        );
                        let response = build_replication_dns_error(&query, ResponseCode::Refused);
                        write_tcp_message(
                            &mut writer,
                            &response,
                            REPLICATION_TCP_IO_TIMEOUT,
                            peer,
                            verbose,
                        )
                        .await?;
                        return Ok(());
                    }
                }
            }

            let action = match replication_session.as_mut() {
                Some(session) => session.handle_frame(frame),
                None => return Ok(()),
            };
            match action {
                ReplicationAction::Reply(reply_frame) => {
                    let response = match build_replication_response(&query, &reply_frame) {
                        Ok(response) => response,
                        Err(error) => {
                            debug!(
                                "Failed to build replication response for {}: {}",
                                peer, error
                            );
                            return Ok(());
                        }
                    };
                    write_tcp_message(
                        &mut writer,
                        &response,
                        REPLICATION_TCP_IO_TIMEOUT,
                        peer,
                        verbose,
                    )
                    .await?;
                    continue;
                }
                ReplicationAction::ReplyAndClose(reply_frame) => {
                    match build_replication_response(&query, &reply_frame) {
                        Ok(response) => {
                            let _ = write_tcp_message(
                                &mut writer,
                                &response,
                                REPLICATION_TCP_IO_TIMEOUT,
                                peer,
                                verbose,
                            )
                            .await;
                        }
                        Err(error) => {
                            debug!(
                                "Failed to build final replication response for {}: {}",
                                peer, error
                            );
                        }
                    }
                    return Ok(());
                }
                ReplicationAction::Close => return Ok(()),
            }
        }

        if let Some(response) = server.handle_query_message(&query, peer).await {
            write_tcp_message(&mut writer, &response, TCP_READ_TIMEOUT, peer, verbose).await?;
        }
    }
}

async fn write_tcp_message(
    writer: &mut OwnedWriteHalf,
    response: &Message,
    timeout: Duration,
    peer: SocketAddr,
    verbose: bool,
) -> io::Result<()> {
    let bytes = response.to_vec().map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("encode error: {}", error),
        )
    })?;
    if bytes.len() > u16::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TCP response exceeds 65535 bytes",
        ));
    }
    let mut framed = Vec::with_capacity(2 + bytes.len());
    framed.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    framed.extend_from_slice(&bytes);
    tokio::time::timeout(timeout, writer.write_all(&framed))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP write timeout"))??;
    if verbose {
        debug!("TCP response sent to {} ({} bytes)", peer, bytes.len());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::server::DNSBLServer;
    use crate::logging::QueryLogger;
    use crate::replication::{
        build_replication_query, extract_replication_frame, ReplicationEndpoint,
        REPLICATION_EDNS_OPTION_CODE, REPLICATION_QNAME, REPLICATION_QTYPE,
    };
    use crate::security::access_control::AccessControl;
    use crate::security::whitelist::Whitelist;
    use hickory_proto::op::{MessageType, Query, ResponseCode};
    use hickory_proto::rr::rdata::opt::EdnsOption;
    use hickory_proto::rr::{Name, RecordType};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn test_server() -> Arc<DNSBLServer> {
        Arc::new(DNSBLServer::with_zones_and_access_control(
            HashMap::new(),
            AccessControl::new(0, Vec::new(), Vec::new()),
            QueryLogger::new(None).unwrap(),
            Whitelist::default(),
        ))
    }

    fn query_bytes(id: u16, name: &str) -> Vec<u8> {
        let mut msg = Message::new();
        msg.set_id(id)
            .set_message_type(MessageType::Query)
            .set_recursion_desired(true)
            .add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
        msg.to_vec().unwrap()
    }

    #[tokio::test]
    async fn udp_ignores_malformed_packet_and_keeps_serving() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let server = test_server();
        let server_for_runner = server.clone();
        let task = tokio::spawn(async move { run_udp(server_for_runner, socket, false).await });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(&[0xde, 0xad, 0xbe], addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let valid = query_bytes(0x4242, "external.test.");
        client.send_to(&valid, addr).await.unwrap();
        let mut buf = [0u8; 1024];
        let (size, _) = tokio::time::timeout(Duration::from_secs(3), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let response = Message::from_vec(&buf[..size]).unwrap();
        assert_eq!(response.id(), 0x4242);
        assert_eq!(response.response_code(), ResponseCode::Refused);
        assert!(server.stats_snapshot().malformed >= 1);
        task.abort();
    }

    #[tokio::test]
    async fn tcp_malformed_connection_does_not_break_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = test_server();
        let server_for_runner = server.clone();
        let task = tokio::spawn(async move { run_tcp(server_for_runner, listener, false).await });

        // Première connexion : message malformé, le serveur doit fermer proprement.
        let mut bad = TcpStream::connect(addr).await.unwrap();
        bad.write_all(&[0x00, 0x04, 0xde, 0xad, 0xbe, 0xef])
            .await
            .unwrap();
        let mut eof_buf = [0u8; 16];
        let _ = tokio::time::timeout(Duration::from_secs(3), bad.read(&mut eof_buf)).await;

        // Deuxième connexion : le listener doit toujours répondre.
        let mut good = TcpStream::connect(addr).await.unwrap();
        let valid = query_bytes(0x7777, "external.test.");
        let mut framed = Vec::new();
        framed.extend_from_slice(&(valid.len() as u16).to_be_bytes());
        framed.extend_from_slice(&valid);
        good.write_all(&framed).await.unwrap();

        let mut len_buf = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(3), good.read_exact(&mut len_buf))
            .await
            .unwrap()
            .unwrap();
        let len = u16::from_be_bytes(len_buf) as usize;
        let mut body = vec![0u8; len];
        good.read_exact(&mut body).await.unwrap();
        let response = Message::from_vec(&body).unwrap();
        assert_eq!(response.id(), 0x7777);
        assert_eq!(response.response_code(), ResponseCode::Refused);
        assert!(server.stats_snapshot().malformed >= 1);
        task.abort();
    }

    struct MockEndpoint {
        sessions_opened: Arc<AtomicUsize>,
    }

    impl ReplicationEndpoint for MockEndpoint {
        fn open_session(&self, _peer: SocketAddr) -> Box<dyn ReplicationSession> {
            self.sessions_opened.fetch_add(1, Ordering::SeqCst);
            Box::new(MockSession { count: 0 })
        }
    }

    struct MockSession {
        count: u32,
    }

    impl ReplicationSession for MockSession {
        fn handle_frame(&mut self, frame: Vec<u8>) -> ReplicationAction {
            self.count += 1;
            match frame.as_slice() {
                b"close" => ReplicationAction::Close,
                b"boom" => ReplicationAction::ReplyAndClose(b"error-frame".to_vec()),
                b"big" => ReplicationAction::Reply(vec![0xAB; 30_000]),
                _ => {
                    let mut reply = format!("reply:{}:", self.count).into_bytes();
                    reply.extend_from_slice(&frame);
                    ReplicationAction::Reply(reply)
                }
            }
        }
    }

    fn test_server_with_endpoint(endpoint: Arc<dyn ReplicationEndpoint>) -> Arc<DNSBLServer> {
        Arc::new(
            DNSBLServer::with_zones_and_access_control(
                HashMap::new(),
                AccessControl::new(0, Vec::new(), Vec::new()),
                QueryLogger::new(None).unwrap(),
                Whitelist::default(),
            )
            .with_replication_endpoint(endpoint),
        )
    }

    async fn spawn_tcp_server(server: Arc<DNSBLServer>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { run_tcp(server, listener, false).await });
        addr
    }

    async fn send_tcp_message(stream: &mut TcpStream, message: &Message) -> io::Result<()> {
        let bytes = message
            .to_vec()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
        let mut framed = Vec::with_capacity(2 + bytes.len());
        framed.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        framed.extend_from_slice(&bytes);
        stream.write_all(&framed).await
    }

    async fn read_tcp_message(stream: &mut TcpStream) -> io::Result<Message> {
        let mut len_buf = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut len_buf))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "read length timeout"))??;
        let length = u16::from_be_bytes(len_buf) as usize;
        let mut body = vec![0u8; length];
        tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut body))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "read body timeout"))??;
        Message::from_vec(&body)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))
    }

    async fn expect_tcp_eof(stream: &mut TcpStream) {
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut byte))
            .await
            .expect("timeout waiting for EOF")
            .expect("EOF read error");
        assert_eq!(read, 0, "expected connection to be closed");
    }

    #[tokio::test]
    async fn udp_ignores_replication_query_silently_without_normal_stats() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let server = test_server();
        let server_for_runner = server.clone();
        let task = tokio::spawn(async move { run_udp(server_for_runner, socket, false).await });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let replication = build_replication_query(0x1001, b"frame").unwrap();
        client
            .send_to(&replication.to_vec().unwrap(), addr)
            .await
            .unwrap();
        let mut buf = [0u8; 1024];
        let result =
            tokio::time::timeout(Duration::from_millis(150), client.recv_from(&mut buf)).await;
        assert!(
            result.is_err(),
            "UDP replication query must be silently ignored"
        );
        let stats = server.stats_snapshot();
        assert_eq!(stats.queries_total, 0);
        assert_eq!(stats.malformed, 0);
        assert_eq!(stats.refusals, 0);

        // Le serveur DNS UDP normal continue de fonctionner.
        let normal = query_bytes(0x2002, "external.test.");
        client.send_to(&normal, addr).await.unwrap();
        let (size, _) = tokio::time::timeout(Duration::from_secs(3), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let response = Message::from_vec(&buf[..size]).unwrap();
        assert_eq!(response.id(), 0x2002);
        assert_eq!(response.response_code(), ResponseCode::Refused);
        assert_eq!(server.stats_snapshot().queries_total, 1);
        task.abort();
    }

    #[tokio::test]
    async fn tcp_routes_replication_and_keeps_normal_dns_working() {
        let opened = Arc::new(AtomicUsize::new(0));
        let endpoint = Arc::new(MockEndpoint {
            sessions_opened: opened.clone(),
        });
        let server = test_server_with_endpoint(endpoint);
        let addr = spawn_tcp_server(server.clone()).await;

        let mut replication_stream = TcpStream::connect(addr).await.unwrap();

        let query = build_replication_query(0x1001, b"hello").unwrap();
        send_tcp_message(&mut replication_stream, &query)
            .await
            .unwrap();
        let response = read_tcp_message(&mut replication_stream).await.unwrap();
        assert_eq!(response.id(), 0x1001);
        assert_eq!(response.message_type(), MessageType::Response);
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert_eq!(response.queries(), query.queries());
        assert_eq!(
            extract_replication_frame(&response).unwrap(),
            b"reply:1:hello"
        );
        assert_eq!(opened.load(Ordering::SeqCst), 1);
        let stats = server.stats_snapshot();
        assert_eq!(stats.queries_total, 0);
        assert_eq!(stats.malformed, 0);
        assert_eq!(stats.refusals, 0);

        // Deuxième trame sur la même connexion : la session TCP est réutilisée.
        let query2 = build_replication_query(0x1002, b"world").unwrap();
        send_tcp_message(&mut replication_stream, &query2)
            .await
            .unwrap();
        let response2 = read_tcp_message(&mut replication_stream).await.unwrap();
        assert_eq!(
            extract_replication_frame(&response2).unwrap(),
            b"reply:2:world"
        );
        assert_eq!(opened.load(Ordering::SeqCst), 1);

        // Une requête DNS normale sur une autre connexion continue de marcher.
        let mut normal_stream = TcpStream::connect(addr).await.unwrap();
        let normal = query_bytes(0x2002, "external.test.");
        let mut framed = Vec::with_capacity(2 + normal.len());
        framed.extend_from_slice(&(normal.len() as u16).to_be_bytes());
        framed.extend_from_slice(&normal);
        normal_stream.write_all(&framed).await.unwrap();
        let normal_response = read_tcp_message(&mut normal_stream).await.unwrap();
        assert_eq!(normal_response.id(), 0x2002);
        assert_eq!(normal_response.response_code(), ResponseCode::Refused);
        assert_eq!(server.stats_snapshot().queries_total, 1);

        // Grande trame de réponse (~30 Ko) et grande trame de requête (~30 Ko)
        // sur TCP, pendant que la session de réplication reste ouverte.
        let big = build_replication_query(0x1003, b"big").unwrap();
        send_tcp_message(&mut replication_stream, &big)
            .await
            .unwrap();
        let big_response = read_tcp_message(&mut replication_stream).await.unwrap();
        let big_frame = extract_replication_frame(&big_response).unwrap();
        assert_eq!(big_frame.len(), 30_000);
        assert!(big_frame.iter().all(|byte| *byte == 0xAB));

        let large_request_frame = vec![0x5Au8; 30_000];
        let large = build_replication_query(0x1004, &large_request_frame).unwrap();
        send_tcp_message(&mut replication_stream, &large)
            .await
            .unwrap();
        let large_response = read_tcp_message(&mut replication_stream).await.unwrap();
        let large_reply = extract_replication_frame(&large_response).unwrap();
        assert_eq!(large_reply.len(), b"reply:4:".len() + 30_000);
        assert!(large_reply.starts_with(b"reply:4:"));
        assert!(large_reply[b"reply:4:".len()..]
            .iter()
            .all(|byte| *byte == 0x5A));
        assert_eq!(server.stats_snapshot().queries_total, 1);
    }

    #[tokio::test]
    async fn tcp_replication_without_endpoint_returns_refused_without_frame() {
        let server = test_server();
        let addr = spawn_tcp_server(server.clone()).await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let query = build_replication_query(0x3003, b"frame").unwrap();
        send_tcp_message(&mut stream, &query).await.unwrap();
        let response = read_tcp_message(&mut stream).await.unwrap();
        assert_eq!(response.id(), 0x3003);
        assert_eq!(response.response_code(), ResponseCode::Refused);
        assert!(extract_replication_frame(&response).is_err());
        let stats = server.stats_snapshot();
        assert_eq!(stats.queries_total, 0);
        assert_eq!(stats.refusals, 0);
        assert_eq!(stats.malformed, 0);
        expect_tcp_eof(&mut stream).await;
    }

    #[tokio::test]
    async fn tcp_invalid_replication_envelopes_return_formerr_and_close() {
        let server = test_server();
        let addr = spawn_tcp_server(server.clone()).await;

        // Requête avec le bon QNAME/QTYPE mais sans EDNS.
        let mut no_edns = Message::new();
        no_edns
            .set_id(0x4001)
            .set_message_type(MessageType::Query)
            .set_op_code(hickory_proto::op::OpCode::Query)
            .add_query(Query::query(
                Name::from_ascii(REPLICATION_QNAME).unwrap(),
                RecordType::Unknown(REPLICATION_QTYPE),
            ));
        assert!(is_replication_query(&no_edns));
        let mut stream = TcpStream::connect(addr).await.unwrap();
        send_tcp_message(&mut stream, &no_edns).await.unwrap();
        let response = read_tcp_message(&mut stream).await.unwrap();
        assert_eq!(response.id(), 0x4001);
        assert_eq!(response.response_code(), ResponseCode::FormErr);
        assert!(extract_replication_frame(&response).is_err());
        expect_tcp_eof(&mut stream).await;

        // Option EDNS supplémentaire (donc plus d'une option).
        let mut extra_option = build_replication_query(0x4002, b"x").unwrap();
        extra_option
            .extensions_mut()
            .as_mut()
            .unwrap()
            .options_mut()
            .insert(EdnsOption::Unknown(1234, vec![1, 2, 3]));
        let mut stream = TcpStream::connect(addr).await.unwrap();
        send_tcp_message(&mut stream, &extra_option).await.unwrap();
        let response = read_tcp_message(&mut stream).await.unwrap();
        assert_eq!(response.id(), 0x4002);
        assert_eq!(response.response_code(), ResponseCode::FormErr);
        assert!(extract_replication_frame(&response).is_err());
        expect_tcp_eof(&mut stream).await;

        // Option 65080 trop volumineuse (> 32768 octets).
        let mut oversized = build_replication_query(0x4003, b"x").unwrap();
        oversized
            .extensions_mut()
            .as_mut()
            .unwrap()
            .options_mut()
            .insert(EdnsOption::Unknown(
                REPLICATION_EDNS_OPTION_CODE,
                vec![0u8; crate::replication::MAX_FRAME_BYTES + 1],
            ));
        let mut stream = TcpStream::connect(addr).await.unwrap();
        send_tcp_message(&mut stream, &oversized).await.unwrap();
        let response = read_tcp_message(&mut stream).await.unwrap();
        assert_eq!(response.id(), 0x4003);
        assert_eq!(response.response_code(), ResponseCode::FormErr);
        assert!(extract_replication_frame(&response).is_err());
        expect_tcp_eof(&mut stream).await;

        let stats = server.stats_snapshot();
        assert_eq!(stats.queries_total, 0);
        assert_eq!(stats.malformed, 0);
        assert_eq!(stats.form_err, 0);
    }

    #[tokio::test]
    async fn tcp_replication_reply_and_close_actions_and_mixed_query() {
        let opened = Arc::new(AtomicUsize::new(0));
        let endpoint = Arc::new(MockEndpoint {
            sessions_opened: opened.clone(),
        });
        let server = test_server_with_endpoint(endpoint);
        let addr = spawn_tcp_server(server.clone()).await;

        // ReplyAndClose envoie la trame puis ferme.
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let boom = build_replication_query(0x5001, b"boom").unwrap();
        send_tcp_message(&mut stream, &boom).await.unwrap();
        let response = read_tcp_message(&mut stream).await.unwrap();
        assert_eq!(
            extract_replication_frame(&response).unwrap(),
            b"error-frame"
        );
        expect_tcp_eof(&mut stream).await;

        // Close ne renvoie rien et ferme.
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let close = build_replication_query(0x5002, b"close").unwrap();
        send_tcp_message(&mut stream, &close).await.unwrap();
        expect_tcp_eof(&mut stream).await;

        // Une session de réplication active refuse/ferme si on lui envoie
        // ensuite une requête DNS normale sur la même connexion.
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let hello = build_replication_query(0x5003, b"hello").unwrap();
        send_tcp_message(&mut stream, &hello).await.unwrap();
        let response = read_tcp_message(&mut stream).await.unwrap();
        assert_eq!(
            extract_replication_frame(&response).unwrap(),
            b"reply:1:hello"
        );
        let normal = query_bytes(0x5004, "external.test.");
        let mut framed = Vec::with_capacity(2 + normal.len());
        framed.extend_from_slice(&(normal.len() as u16).to_be_bytes());
        framed.extend_from_slice(&normal);
        stream.write_all(&framed).await.unwrap();
        expect_tcp_eof(&mut stream).await;
        assert_eq!(server.stats_snapshot().queries_total, 0);

        // Le listener reste sain : une nouvelle connexion DNS normale marche.
        let mut normal_stream = TcpStream::connect(addr).await.unwrap();
        let mut framed = Vec::with_capacity(2 + normal.len());
        framed.extend_from_slice(&(normal.len() as u16).to_be_bytes());
        framed.extend_from_slice(&normal);
        normal_stream.write_all(&framed).await.unwrap();
        let response = read_tcp_message(&mut normal_stream).await.unwrap();
        assert_eq!(response.response_code(), ResponseCode::Refused);
        assert_eq!(server.stats_snapshot().queries_total, 1);
    }
}
