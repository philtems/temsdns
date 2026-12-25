//! Encapsulation des trames `TMR1` dans des messages DNS sur TCP/53
//! (`SPEC_REPLICATION.md` §4.2).

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_proto::rr::{DNSClass, Name, RecordType};

use crate::dns::message::response_template;

use super::frame::MAX_FRAME_BYTES;

pub const REPLICATION_QNAME: &str = "_temsdns-repl.invalid.";
pub const REPLICATION_QNAME_NORMALIZED: &str = "_temsdns-repl.invalid";
pub const REPLICATION_QTYPE: u16 = 65280;
pub const REPLICATION_EDNS_OPTION_CODE: u16 = 65080;

const REPLICATION_UDP_PAYLOAD: u16 = 4096;

/// Vrai si le message DNS est une requête de réplication valide au niveau
/// enveloppe (type Query, une question, QNAME/QTYPE/QCLASS réservés).
pub fn is_replication_query(message: &Message) -> bool {
    if message.message_type() != MessageType::Query || message.op_code() != OpCode::Query {
        return false;
    }
    let queries = message.queries();
    if queries.len() != 1 {
        return false;
    }
    let query = &queries[0];
    if query.query_class() != DNSClass::IN {
        return false;
    }
    let qtype: u16 = query.query_type().into();
    if qtype != REPLICATION_QTYPE {
        return false;
    }
    normalize_name(query.name()) == REPLICATION_QNAME_NORMALIZED
}

fn normalize_name(name: &Name) -> String {
    name.to_ascii().trim_end_matches('.').to_ascii_lowercase()
}

fn replication_edns(frame: &[u8]) -> Result<Edns, String> {
    if frame.is_empty() {
        return Err("Replication frame must not be empty".to_string());
    }
    if frame.len() > MAX_FRAME_BYTES {
        return Err(format!(
            "Replication frame exceeds {} bytes",
            MAX_FRAME_BYTES
        ));
    }
    let mut edns = Edns::new();
    edns.set_max_payload(REPLICATION_UDP_PAYLOAD).set_version(0);
    edns.options_mut().insert(EdnsOption::Unknown(
        REPLICATION_EDNS_OPTION_CODE,
        frame.to_vec(),
    ));
    Ok(edns)
}

/// Construit une requête DNS privée portant une trame `TMR1` dans l'option
/// EDNS 65080. QNAME=`_temsdns-repl.invalid.`, QTYPE=65280, QCLASS=IN.
pub fn build_replication_query(id: u16, frame: &[u8]) -> Result<Message, String> {
    let qname = Name::from_ascii(REPLICATION_QNAME)
        .map_err(|error| format!("Invalid replication QNAME: {}", error))?;
    let mut message = Message::new();
    message
        .set_id(id)
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(false)
        .add_query(Query::query(qname, RecordType::Unknown(REPLICATION_QTYPE)));
    message.set_edns(replication_edns(frame)?);
    Ok(message)
}

/// Construit la réponse DNS privée associée à une requête de réplication,
/// portant la trame `TMR1` de réponse dans l'option EDNS 65080.
pub fn build_replication_response(query: &Message, frame: &[u8]) -> Result<Message, String> {
    let mut response = response_template(query);
    response
        .set_message_type(MessageType::Response)
        .set_op_code(OpCode::Query)
        .set_response_code(ResponseCode::NoError)
        .set_recursion_desired(false)
        .set_recursion_available(false)
        .set_checking_disabled(false)
        .set_authentic_data(false)
        .set_authoritative(false)
        .set_truncated(false);
    response.set_edns(replication_edns(frame)?);
    Ok(response)
}

/// Extrait la trame `TMR1` de l'option EDNS privée d'un message déjà parsé.
///
/// Exige exactement une option EDNS de code 65080, une version EDNS 0 et une
/// taille de trame non vide ≤ 32 768 octets.
pub fn extract_replication_frame(message: &Message) -> Result<Vec<u8>, String> {
    let edns = message
        .extensions()
        .as_ref()
        .ok_or_else(|| "Missing EDNS OPT in replication query".to_string())?;
    if edns.version() != 0 {
        return Err(format!(
            "Unsupported EDNS version for replication: {}",
            edns.version()
        ));
    }
    let options = edns.options().as_ref();
    if options.len() != 1 {
        return Err(format!(
            "Replication EDNS must contain exactly one option (got {})",
            options.len()
        ));
    }
    let option = options
        .get(&EdnsCode::Unknown(REPLICATION_EDNS_OPTION_CODE))
        .ok_or_else(|| "Missing replication EDNS option 65080".to_string())?;
    match option {
        EdnsOption::Unknown(code, data) if *code == REPLICATION_EDNS_OPTION_CODE => {
            if data.is_empty() {
                return Err("Replication EDNS option is empty".to_string());
            }
            if data.len() > MAX_FRAME_BYTES {
                return Err(format!(
                    "Replication frame exceeds {} bytes",
                    MAX_FRAME_BYTES
                ));
            }
            Ok(data.clone())
        }
        _ => Err("Invalid replication EDNS option".to_string()),
    }
}

/// Variante stricte pour le transport TCP : vérifie sur les octets DNS bruts
/// qu'il y a exactement un enregistrement OPT dans la section additional et
/// exactement une occurrence de l'option 65080, puis extrait la trame.
pub fn extract_replication_frame_from_wire(
    raw: &[u8],
    message: &Message,
) -> Result<Vec<u8>, String> {
    validate_replication_edns_wire(raw)?;
    extract_replication_frame(message)
}

fn validate_replication_edns_wire(raw: &[u8]) -> Result<(), String> {
    if raw.len() < 12 {
        return Err("Truncated DNS header".to_string());
    }
    let qdcount = u16::from_be_bytes([raw[4], raw[5]]) as usize;
    let ancount = u16::from_be_bytes([raw[6], raw[7]]) as usize;
    let nscount = u16::from_be_bytes([raw[8], raw[9]]) as usize;
    let arcount = u16::from_be_bytes([raw[10], raw[11]]) as usize;
    let mut position = 12usize;

    for _ in 0..qdcount {
        skip_wire_name(raw, &mut position)?;
        position = position
            .checked_add(4)
            .filter(|end| *end <= raw.len())
            .ok_or_else(|| "Truncated DNS question".to_string())?;
    }

    let mut opt_records = 0usize;
    let mut replication_options = 0usize;
    for section_index in 0..(ancount + nscount + arcount) {
        let is_additional = section_index >= ancount + nscount;
        skip_wire_name(raw, &mut position)?;
        if position + 10 > raw.len() {
            return Err("Truncated DNS resource record header".to_string());
        }
        let rrtype = u16::from_be_bytes([raw[position], raw[position + 1]]);
        let rdlength = u16::from_be_bytes([raw[position + 8], raw[position + 9]]) as usize;
        position += 10;
        let rdata_end = position
            .checked_add(rdlength)
            .filter(|end| *end <= raw.len())
            .ok_or_else(|| "Truncated DNS resource record data".to_string())?;
        if rrtype == 41 {
            if !is_additional {
                return Err("OPT record outside additional section".to_string());
            }
            opt_records += 1;
            let mut offset = position;
            while offset < rdata_end {
                if offset + 4 > rdata_end {
                    return Err("Truncated EDNS option header".to_string());
                }
                let code = u16::from_be_bytes([raw[offset], raw[offset + 1]]);
                let length = u16::from_be_bytes([raw[offset + 2], raw[offset + 3]]) as usize;
                offset += 4;
                if offset + length > rdata_end {
                    return Err("Truncated EDNS option data".to_string());
                }
                if code == REPLICATION_EDNS_OPTION_CODE {
                    replication_options += 1;
                }
                offset += length;
            }
        }
        position = rdata_end;
    }

    if position != raw.len() {
        return Err(format!(
            "Trailing bytes after DNS message: {}",
            raw.len() - position
        ));
    }
    if opt_records != 1 {
        return Err(format!(
            "Replication query must contain exactly one OPT record (got {})",
            opt_records
        ));
    }
    if replication_options != 1 {
        return Err(format!(
            "Replication query must contain exactly one option {} (got {})",
            REPLICATION_EDNS_OPTION_CODE, replication_options
        ));
    }
    Ok(())
}

fn skip_wire_name(raw: &[u8], position: &mut usize) -> Result<(), String> {
    let start = *position;
    loop {
        if *position >= raw.len() {
            return Err("Truncated DNS name".to_string());
        }
        let length = raw[*position];
        if length == 0 {
            *position += 1;
            return Ok(());
        }
        if length & 0xC0 == 0xC0 {
            if *position + 1 >= raw.len() {
                return Err("Truncated DNS compression pointer".to_string());
            }
            *position += 2;
            return Ok(());
        }
        if length & 0xC0 != 0 || length > 63 {
            return Err("Invalid DNS label length".to_string());
        }
        *position += 1 + length as usize;
        if *position - start > 255 {
            return Err("DNS name too long".to_string());
        }
        if *position > raw.len() {
            return Err("Truncated DNS name".to_string());
        }
    }
}

/// Construit une réponse DNS d'erreur (FORMERR/REFUSED) sans trame de
/// réplication, en reprenant l'ID et la question d'origine.
pub fn build_replication_dns_error(query: &Message, code: ResponseCode) -> Message {
    let mut response = response_template(query);
    response
        .set_message_type(MessageType::Response)
        .set_op_code(OpCode::Query)
        .set_response_code(code)
        .set_recursion_desired(false)
        .set_recursion_available(false)
        .set_checking_disabled(false)
        .set_authentic_data(false)
        .set_authoritative(false)
        .set_truncated(false);
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_and_response_roundtrip_frame() {
        let frame = b"frame-bytes".to_vec();
        let query = build_replication_query(0x1234, &frame).unwrap();
        assert!(is_replication_query(&query));
        assert_eq!(query.id(), 0x1234);
        assert_eq!(query.message_type(), MessageType::Query);
        assert!(!query.recursion_desired());
        assert_eq!(query.queries().len(), 1);
        assert_eq!(query.queries()[0].query_class(), DNSClass::IN);
        assert_eq!(
            u16::from(query.queries()[0].query_type()),
            REPLICATION_QTYPE
        );
        let wire = query.to_vec().unwrap();
        assert_eq!(
            extract_replication_frame_from_wire(&wire, &query).unwrap(),
            frame
        );

        let response = build_replication_response(&query, b"reply-frame").unwrap();
        assert!(!is_replication_query(&response));
        assert_eq!(response.id(), 0x1234);
        assert_eq!(response.message_type(), MessageType::Response);
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert_eq!(response.queries(), query.queries());
        assert_eq!(response.recursion_available(), false);
        let wire = response.to_vec().unwrap();
        assert_eq!(
            extract_replication_frame_from_wire(&wire, &response).unwrap(),
            b"reply-frame"
        );
    }

    #[test]
    fn detection_requires_exact_question_and_query_flags() {
        let query = build_replication_query(1, b"x").unwrap();
        assert!(is_replication_query(&query));

        let mut wrong_name = query.clone();
        *wrong_name.queries_mut() = vec![Query::query(
            Name::from_ascii("other.invalid.").unwrap(),
            RecordType::Unknown(REPLICATION_QTYPE),
        )];
        assert!(!is_replication_query(&wrong_name));

        let mut wrong_type = query.clone();
        *wrong_type.queries_mut() = vec![Query::query(
            Name::from_ascii(REPLICATION_QNAME).unwrap(),
            RecordType::A,
        )];
        assert!(!is_replication_query(&wrong_type));

        let mut wrong_class = query.clone();
        wrong_class.queries_mut()[0].set_query_class(DNSClass::CH);
        assert!(!is_replication_query(&wrong_class));

        let mut two_questions = query.clone();
        two_questions.queries_mut().push(Query::query(
            Name::from_ascii("second.invalid.").unwrap(),
            RecordType::A,
        ));
        assert!(!is_replication_query(&two_questions));

        let mut response = query;
        response.set_message_type(MessageType::Response);
        assert!(!is_replication_query(&response));
    }

    #[test]
    fn missing_invalid_duplicate_and_oversized_frames_are_rejected() {
        let mut no_edns = Message::new();
        no_edns
            .set_id(1)
            .set_message_type(MessageType::Query)
            .add_query(Query::query(
                Name::from_ascii(REPLICATION_QNAME).unwrap(),
                RecordType::Unknown(REPLICATION_QTYPE),
            ));
        assert!(is_replication_query(&no_edns));
        assert!(extract_replication_frame(&no_edns).is_err());
        assert!(extract_replication_frame_from_wire(&no_edns.to_vec().unwrap(), &no_edns).is_err());

        let mut wrong_version = build_replication_query(2, b"x").unwrap();
        wrong_version
            .extensions_mut()
            .as_mut()
            .unwrap()
            .set_version(1);
        assert!(extract_replication_frame(&wrong_version).is_err());

        let mut extra_option = build_replication_query(3, b"x").unwrap();
        extra_option
            .extensions_mut()
            .as_mut()
            .unwrap()
            .options_mut()
            .insert(EdnsOption::Unknown(1234, vec![1, 2]));
        assert!(extract_replication_frame(&extra_option).is_err());
        assert!(extract_replication_frame_from_wire(
            &extra_option.to_vec().unwrap(),
            &extra_option
        )
        .is_err());

        let oversized = build_replication_query(4, &vec![0u8; MAX_FRAME_BYTES + 1]);
        assert!(oversized.is_err());

        // Message construit à la main avec une option 65080 de 32769 octets.
        let mut oversized_message = build_replication_query(5, b"ok").unwrap();
        oversized_message
            .extensions_mut()
            .as_mut()
            .unwrap()
            .options_mut()
            .insert(EdnsOption::Unknown(
                REPLICATION_EDNS_OPTION_CODE,
                vec![0u8; MAX_FRAME_BYTES + 1],
            ));
        assert!(extract_replication_frame(&oversized_message).is_err());
        assert!(extract_replication_frame_from_wire(
            &oversized_message.to_vec().unwrap(),
            &oversized_message
        )
        .is_err());
    }

    #[test]
    fn wire_validator_rejects_duplicate_option_and_truncation() {
        let valid = build_replication_query(6, b"x").unwrap();
        let valid_wire = valid.to_vec().unwrap();
        validate_replication_edns_wire(&valid_wire).unwrap();

        // Injecte un second enregistrement OPT minimal dans la section
        // additional de la requête : arcount passe à 2 et on ajoute un OPT
        // vide (racine, type 41, classe 4096, ttl 0, rdlength 0).
        let mut duplicate_opt = valid_wire.clone();
        let arcount = u16::from_be_bytes([duplicate_opt[10], duplicate_opt[11]]);
        duplicate_opt[10..12].copy_from_slice(&(arcount + 1).to_be_bytes());
        duplicate_opt.extend_from_slice(&[0u8, 0, 41, 0x10, 0x00, 0, 0, 0, 0, 0, 0]);
        assert!(validate_replication_edns_wire(&duplicate_opt).is_err());

        for length in [0usize, 1, 4, 11, valid_wire.len() - 1] {
            assert!(validate_replication_edns_wire(&valid_wire[..length]).is_err());
        }
        let mut trailing = valid_wire;
        trailing.push(0);
        assert!(validate_replication_edns_wire(&trailing).is_err());
    }

    #[test]
    fn dns_error_response_has_no_replication_frame() {
        let query = build_replication_query(0x4242, b"x").unwrap();
        let error = build_replication_dns_error(&query, ResponseCode::FormErr);
        assert_eq!(error.id(), 0x4242);
        assert_eq!(error.response_code(), ResponseCode::FormErr);
        assert_eq!(error.queries(), query.queries());
        assert!(extract_replication_frame(&error).is_err());
        assert!(error.extensions().is_some());
    }
}
