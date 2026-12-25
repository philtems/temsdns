use hickory_proto::error::ProtoError;
use hickory_proto::op::{Edns, Message, MessageType, ResponseCode};
use hickory_proto::rr::RecordType;

pub const SERVER_MAX_UDP_PAYLOAD: u16 = 1232;

/// Construit une réponse vierge reprenant l'ID, l'opcode, la question,
/// le bit RD et l'EDNS de la requête cliente.
pub fn response_template(query: &Message) -> Message {
    let mut response = Message::new();
    response
        .set_id(query.id())
        .set_message_type(MessageType::Response)
        .set_op_code(query.op_code())
        .set_recursion_desired(query.recursion_desired())
        .set_checking_disabled(query.checking_disabled());
    *response.queries_mut() = query.queries().to_vec();

    if let Some(query_edns) = query.extensions() {
        let mut edns = Edns::new();
        edns.set_max_payload(SERVER_MAX_UDP_PAYLOAD)
            .set_version(0)
            .set_dnssec_ok(query_edns.dnssec_ok());
        response.set_edns(edns);
    }

    response
}

pub fn error_response(query: &Message, code: ResponseCode) -> Message {
    let mut response = response_template(query);
    response.set_response_code(code);
    response.set_recursion_available(true);
    response
}

/// Prépare une réponse issue d'un upstream pour le client d'origine :
/// ID et question d'origine, EDNS du serveur, RA positionné.
pub fn finalize_forwarded_response(query: &Message, upstream: &Message) -> Message {
    let mut response = response_template(query);
    response.set_response_code(upstream.response_code());
    response.set_recursion_available(true);
    response.set_authentic_data(upstream.authentic_data() && !query.checking_disabled());
    response.set_truncated(upstream.truncated());
    response.add_answers(upstream.answers().iter().cloned());
    response.add_name_servers(upstream.name_servers().iter().cloned());
    response.add_additionals(upstream.additionals().iter().cloned());
    response
}

/// Encode une réponse pour UDP en respectant la taille maximale négociée.
/// En cas de dépassement, renvoie une réponse tronquée avec `TC=1`.
pub fn encode_udp_response(query: &Message, response: &Message) -> Result<Vec<u8>, ProtoError> {
    let max_payload = query
        .extensions()
        .as_ref()
        .map(|edns| edns.max_payload().max(512).min(SERVER_MAX_UDP_PAYLOAD))
        .unwrap_or(512) as usize;

    let bytes = response.to_vec()?;
    if bytes.len() <= max_payload {
        return Ok(bytes);
    }

    let mut truncated = response.clone();
    truncated.set_truncated(true);
    truncated.answers_mut().clear();
    truncated.name_servers_mut().clear();
    truncated.additionals_mut().clear();
    truncated.to_vec()
}

pub fn qtype_name(qtype: RecordType) -> String {
    format!("{:?}", qtype)
}

pub fn response_code_u8(code: ResponseCode) -> u8 {
    match code {
        ResponseCode::NoError => 0,
        ResponseCode::FormErr => 1,
        ResponseCode::ServFail => 2,
        ResponseCode::NXDomain => 3,
        ResponseCode::NotImp => 4,
        ResponseCode::Refused => 5,
        _ => 2,
    }
}
