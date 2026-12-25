use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Edns, Message, MessageType, ResponseCode};
use log::debug;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Semaphore;

use crate::dns::message::{error_response, SERVER_MAX_UDP_PAYLOAD};

#[derive(Debug, Clone)]
pub struct ForwarderConfig {
    pub servers: Vec<SocketAddr>,
    pub timeout: Duration,
    pub attempts: usize,
    pub max_concurrent: usize,
}

impl Default for ForwarderConfig {
    fn default() -> Self {
        ForwarderConfig {
            servers: Vec::new(),
            timeout: Duration::from_secs(2),
            attempts: 2,
            max_concurrent: 256,
        }
    }
}

pub struct Forwarder {
    config: ForwarderConfig,
    semaphore: Arc<Semaphore>,
    next_server: AtomicUsize,
}

impl Forwarder {
    pub fn new(config: ForwarderConfig) -> Self {
        let max_concurrent = config.max_concurrent.max(1);
        Forwarder {
            config,
            semaphore: Arc::new(Semaphore::new(max_concurrent)),
            next_server: AtomicUsize::new(0),
        }
    }

    pub fn has_servers(&self) -> bool {
        !self.config.servers.is_empty()
    }

    pub fn servers(&self) -> &[SocketAddr] {
        &self.config.servers
    }

    pub fn timeout(&self) -> Duration {
        self.config.timeout
    }

    pub fn attempts(&self) -> usize {
        self.config.attempts
    }

    pub async fn forward(&self, query: &Message) -> Message {
        if self.config.servers.is_empty() {
            return error_response(query, ResponseCode::ServFail);
        }

        let _permit = match self.semaphore.acquire().await {
            Ok(permit) => permit,
            Err(_) => return error_response(query, ResponseCode::ServFail),
        };

        let upstream_query = build_upstream_query(query);
        let upstream_id = upstream_query.id();
        let attempts = self.config.attempts.max(1);

        for _ in 0..attempts {
            let index =
                self.next_server.fetch_add(1, Ordering::Relaxed) % self.config.servers.len();
            let server = self.config.servers[index];

            match self.exchange(server, &upstream_query, upstream_id).await {
                Ok(mut response) => match response.response_code() {
                    // Un upstream en erreur ne doit pas empêcher d'essayer le suivant.
                    ResponseCode::ServFail | ResponseCode::Refused => {
                        debug!(
                            "Forwarder: {} returned {:?}, trying next",
                            server,
                            response.response_code()
                        );
                    }
                    _ => {
                        response.set_id(query.id());
                        *response.queries_mut() = query.queries().to_vec();
                        return response;
                    }
                },
                Err(error) => {
                    debug!("Forwarder: query to {} failed: {}", server, error);
                }
            }
        }

        error_response(query, ResponseCode::ServFail)
    }

    async fn exchange(
        &self,
        server: SocketAddr,
        query: &Message,
        _expected_id: u16,
    ) -> Result<Message, String> {
        exchange_dns(server, query, self.config.timeout).await
    }
}

/// Envoie une requête DNS à un serveur précis, en UDP puis en TCP si la
/// réponse est tronquée. Valide l'ID, le type de message et la question.
pub async fn exchange_dns(
    server: SocketAddr,
    query: &Message,
    timeout: Duration,
) -> Result<Message, String> {
    let bytes = query.to_vec().map_err(|e| format!("encode error: {}", e))?;
    match exchange_udp(server, &bytes, query, timeout).await? {
        Some(response) => Ok(response),
        None => exchange_tcp(server, &bytes, query, timeout).await,
    }
}

async fn exchange_udp(
    server: SocketAddr,
    query_bytes: &[u8],
    expected_query: &Message,
    timeout: Duration,
) -> Result<Option<Message>, String> {
    let bind_addr = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| format!("bind error: {}", e))?;
    socket
        .connect(server)
        .await
        .map_err(|e| format!("connect error: {}", e))?;
    socket
        .send(query_bytes)
        .await
        .map_err(|e| format!("send error: {}", e))?;

    let mut buf = vec![0u8; 4096];
    let size = tokio::time::timeout(timeout, socket.recv(&mut buf))
        .await
        .map_err(|_| "timeout".to_string())?
        .map_err(|e| format!("recv error: {}", e))?;

    let response = parse_and_validate(&buf[..size], expected_query.id(), expected_query)?;
    if response.truncated() {
        Ok(None)
    } else {
        Ok(Some(response))
    }
}

async fn exchange_tcp(
    server: SocketAddr,
    query_bytes: &[u8],
    expected_query: &Message,
    timeout: Duration,
) -> Result<Message, String> {
    let connect = TcpStream::connect(server);
    let mut stream = tokio::time::timeout(timeout, connect)
        .await
        .map_err(|_| "tcp connect timeout".to_string())?
        .map_err(|e| format!("tcp connect error: {}", e))?;

    let mut framed = Vec::with_capacity(2 + query_bytes.len());
    framed.extend_from_slice(&(query_bytes.len() as u16).to_be_bytes());
    framed.extend_from_slice(query_bytes);

    tokio::time::timeout(timeout, stream.write_all(&framed))
        .await
        .map_err(|_| "tcp write timeout".to_string())?
        .map_err(|e| format!("tcp write error: {}", e))?;

    let mut len_buf = [0u8; 2];
    tokio::time::timeout(timeout, stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| "tcp read timeout".to_string())?
        .map_err(|e| format!("tcp read length error: {}", e))?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Err("empty tcp response".to_string());
    }

    let mut buf = vec![0u8; len];
    tokio::time::timeout(timeout, stream.read_exact(&mut buf))
        .await
        .map_err(|_| "tcp read timeout".to_string())?
        .map_err(|e| format!("tcp read body error: {}", e))?;

    parse_and_validate(&buf, expected_query.id(), expected_query)
}

fn build_upstream_query(query: &Message) -> Message {
    let mut upstream = Message::new();
    upstream
        .set_id(rand::random::<u16>())
        .set_message_type(MessageType::Query)
        .set_op_code(query.op_code())
        .set_recursion_desired(true)
        .set_checking_disabled(query.checking_disabled());
    for q in query.queries() {
        upstream.add_query(q.clone());
    }

    let dnssec_ok = query
        .extensions()
        .as_ref()
        .map(|edns| edns.dnssec_ok())
        .unwrap_or(false);
    let mut edns = Edns::new();
    edns.set_version(0)
        .set_max_payload(SERVER_MAX_UDP_PAYLOAD)
        .set_dnssec_ok(dnssec_ok);
    upstream.set_edns(edns);
    upstream
}

fn parse_and_validate(
    bytes: &[u8],
    expected_id: u16,
    expected_query: &Message,
) -> Result<Message, String> {
    let response = Message::from_vec(bytes).map_err(|e| format!("decode error: {}", e))?;
    if response.id() != expected_id {
        return Err("transaction ID mismatch".to_string());
    }
    if response.message_type() != MessageType::Response {
        return Err("not a response".to_string());
    }
    if !questions_match(expected_query, &response) {
        return Err("response question mismatch".to_string());
    }
    Ok(response)
}

pub fn questions_match(query: &Message, response: &Message) -> bool {
    if query.queries().len() != response.queries().len() {
        return false;
    }
    query
        .queries()
        .iter()
        .zip(response.queries())
        .all(|(a, b)| {
            a.query_type() == b.query_type()
                && a.query_class() == b.query_class()
                && normalize_name(&a.name().to_ascii()) == normalize_name(&b.name().to_ascii())
        })
}

fn normalize_name(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::Query;
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use tokio::net::UdpSocket;

    fn query(name: &str) -> Message {
        let mut msg = Message::new();
        msg.set_id(42);
        msg.set_message_type(MessageType::Query);
        msg.set_recursion_desired(true);
        msg.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
        msg
    }

    async fn spawn_fake_upstream(mode: &'static str) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((size, peer)) = socket.recv_from(&mut buf).await else {
                    break;
                };
                if mode == "drop" {
                    continue;
                }
                let Ok(request) = Message::from_vec(&buf[..size]) else {
                    continue;
                };
                let mut response = Message::new();
                let mut response_id = request.id();
                let mut response_type = MessageType::Response;
                let mut response_question = request.queries()[0].clone();
                match mode {
                    "wrong_id" => response_id ^= 0x5555,
                    "wrong_question" => {
                        response_question.set_name(Name::from_ascii("spoofed.test.").unwrap());
                    }
                    "wrong_type" => response_type = MessageType::Query,
                    _ => {}
                }
                response
                    .set_id(response_id)
                    .set_message_type(response_type)
                    .set_recursion_available(true)
                    .add_query(response_question);
                if mode == "servfail" {
                    response.set_response_code(ResponseCode::ServFail);
                } else {
                    response.set_response_code(ResponseCode::NoError);
                    response.add_answer(Record::from_rdata(
                        request.queries()[0].name().clone(),
                        60,
                        RData::A(A(Ipv4Addr::new(192, 0, 2, 99))),
                    ));
                }
                let _ = socket.send_to(&response.to_vec().unwrap(), peer).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn forwards_and_validates_response() {
        let upstream = spawn_fake_upstream("ok").await;
        let forwarder = Forwarder::new(ForwarderConfig {
            servers: vec![upstream],
            timeout: Duration::from_millis(1000),
            attempts: 1,
            max_concurrent: 10,
        });
        let response = forwarder.forward(&query("example.test.")).await;
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert_eq!(response.id(), 42);
        assert_eq!(response.queries().len(), 1);
        let answer = &response.answers()[0];
        assert_eq!(
            answer.data(),
            Some(&RData::A(A(Ipv4Addr::new(192, 0, 2, 99))))
        );
    }

    #[tokio::test]
    async fn fails_over_to_second_server_and_returns_servfail_if_all_fail() {
        let dead = spawn_fake_upstream("servfail").await;
        let good = spawn_fake_upstream("ok").await;
        let forwarder = Arc::new(Forwarder::new(ForwarderConfig {
            servers: vec![dead, good],
            timeout: Duration::from_millis(1000),
            attempts: 2,
            max_concurrent: 10,
        }));
        let response = forwarder.forward(&query("example.test.")).await;
        assert_eq!(response.response_code(), ResponseCode::NoError);

        let failing = Forwarder::new(ForwarderConfig {
            servers: vec![dead],
            timeout: Duration::from_millis(150),
            attempts: 1,
            max_concurrent: 10,
        });
        let response = failing.forward(&query("example.test.")).await;
        assert_eq!(response.response_code(), ResponseCode::ServFail);
    }

    #[tokio::test]
    async fn rejects_spoofed_or_invalid_upstream_responses() {
        for mode in ["wrong_id", "wrong_question", "wrong_type", "drop"] {
            let upstream = spawn_fake_upstream(mode).await;
            let forwarder = Forwarder::new(ForwarderConfig {
                servers: vec![upstream],
                timeout: Duration::from_millis(80),
                attempts: 1,
                max_concurrent: 10,
            });
            let response = forwarder.forward(&query("example.test.")).await;
            assert_eq!(
                response.response_code(),
                ResponseCode::ServFail,
                "mode {} should be rejected",
                mode
            );
            assert!(response.answers().is_empty());
        }
    }
}
