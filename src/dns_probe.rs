use std::net::Ipv4Addr;

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RecordType};
use thiserror::Error;

use crate::obfuscation::{random_below, random_u16};

/// DNS doğrulaması için sabit, zararsız ve genel amaçlı sorgu adı.
pub const PROBE_NAME: &str = "example.com.";
const DNS_PORT: u16 = 53;
const PROBE_SOURCE_PORT_MIN: u16 = 49_152;
const PROBE_SOURCE_PORT_MAX: u16 = 65_535;

#[derive(Debug, Error)]
pub enum DnsProbeError {
    #[error("DNS doğrulama sorgusu oluşturulamadı")]
    Build,
    #[error("kriptografik rastgele sayı üreteci başarısız oldu")]
    Random,
}

/// Tünel içinden gerçek bir DNS A sorgusu üretir ve yalnızca aynı sunucudan,
/// aynı işlem kimliğiyle ve aynı soruya gelen başarılı yanıtı kabul eder.
pub struct DnsProbe {
    txid: u16,
    source: Ipv4Addr,
    server: Ipv4Addr,
    source_port: u16,
    probe_name: Name,
    ipv4_packet: Vec<u8>,
}

impl DnsProbe {
    pub fn new(source: Ipv4Addr, server: Ipv4Addr) -> Result<Self, DnsProbeError> {
        let txid = random_u16().map_err(|_| DnsProbeError::Random)?;
        let span = u32::from(PROBE_SOURCE_PORT_MAX - PROBE_SOURCE_PORT_MIN) + 1;
        let source_port =
            PROBE_SOURCE_PORT_MIN + random_below(span).map_err(|_| DnsProbeError::Random)? as u16;
        let probe_name = Name::from_ascii(PROBE_NAME).map_err(|_| DnsProbeError::Build)?;

        let mut query = Message::new(txid, MessageType::Query, OpCode::Query);
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(probe_name.clone(), RecordType::A));
        let query_message = query.to_vec().map_err(|_| DnsProbeError::Build)?;

        let ipv4_packet =
            build_ipv4_udp_packet(source, server, source_port, DNS_PORT, &query_message)
                .ok_or(DnsProbeError::Build)?;

        Ok(Self {
            txid,
            source,
            server,
            source_port,
            probe_name,
            ipv4_packet,
        })
    }

    /// `Tunn::encapsulate` içine verilecek ham IP/DNS sorgu paketi.
    pub fn ipv4_packet(&self) -> &[u8] {
        &self.ipv4_packet
    }

    /// Tünelden çözülmüş ham IPv4 paketinin beklenen DNS yanıtı olup olmadığını doğrular.
    pub fn response_matches(&self, packet: &[u8]) -> bool {
        let Some(parsed) = parse_ipv4_udp(packet) else {
            return false;
        };
        if parsed.source != self.server
            || parsed.destination != self.source
            || parsed.source_port != DNS_PORT
            || parsed.destination_port != self.source_port
        {
            return false;
        }

        let Ok(message) = Message::from_vec(parsed.payload) else {
            return false;
        };
        if message.metadata.id != self.txid
            || message.metadata.message_type != MessageType::Response
            || message.metadata.op_code != OpCode::Query
            || message.metadata.response_code != ResponseCode::NoError
        {
            return false;
        }

        let question_matches = message.queries.iter().any(|query| {
            query.query_type() == RecordType::A
                && query.query_class() == DNSClass::IN
                && query
                    .name()
                    .to_ascii()
                    .eq_ignore_ascii_case(&self.probe_name.to_ascii())
        });
        if !question_matches {
            return false;
        }

        // En az bir A kaydı içeren başarılı yanıt, DNS sunucusunun tünel üzerinden
        // gerçekten çalıştığını ve veri dönüş yolunun açıldığını kanıtlar.
        message
            .answers
            .iter()
            .any(|record| record.record_type() == RecordType::A)
    }
}

fn build_ipv4_udp_packet(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_len = 8usize.checked_add(payload.len())?;
    let total_len = 20usize.checked_add(udp_len)?;
    if total_len > usize::from(u16::MAX) {
        return None;
    }
    let identification = random_u16().ok()?;

    let mut packet = vec![0u8; total_len];
    packet[0] = 0x45;
    packet[1] = 0;
    packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    packet[4..6].copy_from_slice(&identification.to_be_bytes());
    packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // Don't Fragment
    packet[8] = 64;
    packet[9] = 17; // UDP
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
    let ip_checksum = internet_checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

    let udp = 20;
    packet[udp..udp + 2].copy_from_slice(&source_port.to_be_bytes());
    packet[udp + 2..udp + 4].copy_from_slice(&destination_port.to_be_bytes());
    packet[udp + 4..udp + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    packet[udp + 8..].copy_from_slice(payload);

    let mut sum = 0u32;
    sum = checksum_add(sum, &source.octets());
    sum = checksum_add(sum, &destination.octets());
    sum = checksum_add(sum, &[0, 17]);
    sum = checksum_add(sum, &(udp_len as u16).to_be_bytes());
    sum = checksum_add(sum, &packet[udp..]);
    let mut udp_checksum = checksum_finish(sum);
    if udp_checksum == 0 {
        udp_checksum = 0xFFFF;
    }
    packet[udp + 6..udp + 8].copy_from_slice(&udp_checksum.to_be_bytes());
    Some(packet)
}

struct ParsedUdp<'a> {
    source: Ipv4Addr,
    destination: Ipv4Addr,
    source_port: u16,
    destination_port: u16,
    payload: &'a [u8],
}

fn parse_ipv4_udp(packet: &[u8]) -> Option<ParsedUdp<'_>> {
    if packet.len() < 28 || packet[0] >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if ihl < 20 || packet.len() < ihl + 8 {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len < ihl + 8 || total_len > packet.len() {
        return None;
    }
    let flags_and_fragment = u16::from_be_bytes([packet[6], packet[7]]);
    if flags_and_fragment & 0x1fff != 0 || packet[9] != 17 {
        return None;
    }
    if internet_checksum(&packet[..ihl]) != 0 {
        return None;
    }

    let udp_len = usize::from(u16::from_be_bytes([packet[ihl + 4], packet[ihl + 5]]));
    if udp_len < 8 || ihl + udp_len > total_len {
        return None;
    }
    let udp_slice = &packet[ihl..ihl + udp_len];
    let udp_checksum = u16::from_be_bytes([udp_slice[6], udp_slice[7]]);
    if udp_checksum != 0 {
        let mut sum = 0u32;
        sum = checksum_add(sum, &packet[12..20]);
        sum = checksum_add(sum, &[0, 17]);
        sum = checksum_add(sum, &(udp_len as u16).to_be_bytes());
        sum = checksum_add(sum, udp_slice);
        if checksum_finish(sum) != 0 {
            return None;
        }
    }

    let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let destination = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let source_port = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
    let destination_port = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
    Some(ParsedUdp {
        source,
        destination,
        source_port,
        destination_port,
        payload: &packet[ihl + 8..ihl + udp_len],
    })
}

fn checksum_add(mut sum: u32, bytes: &[u8]) -> u32 {
    let (chunks, remainder) = bytes.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let Some(&last) = remainder.first() {
        sum += u32::from(last) << 8;
    }
    sum
}

fn checksum_finish(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn internet_checksum(bytes: &[u8]) -> u16 {
    checksum_finish(checksum_add(0, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{RData, Record};

    fn sample_probe() -> DnsProbe {
        DnsProbe::new(Ipv4Addr::new(10, 7, 0, 2), Ipv4Addr::new(1, 1, 1, 1)).unwrap()
    }

    fn query_dns_bytes(probe: &DnsProbe) -> Vec<u8> {
        parse_ipv4_udp(probe.ipv4_packet())
            .expect("sorgu paketi geçerli IPv4/UDP")
            .payload
            .to_vec()
    }

    fn response_packet(probe: &DnsProbe) -> Vec<u8> {
        let mut response = Message::from_vec(&query_dns_bytes(probe)).unwrap();
        response.metadata.message_type = MessageType::Response;
        response.metadata.recursion_available = true;
        response.add_answer(Record::from_rdata(
            probe.probe_name.clone(),
            60,
            RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
        ));
        let bytes = response.to_vec().unwrap();
        build_ipv4_udp_packet(
            probe.server,
            probe.source,
            DNS_PORT,
            probe.source_port,
            &bytes,
        )
        .unwrap()
    }

    #[test]
    fn query_packet_is_valid_dns_and_has_valid_checksums() {
        let probe = sample_probe();
        let parsed = parse_ipv4_udp(probe.ipv4_packet()).expect("geçerli IPv4/UDP");
        assert_eq!(parsed.source, Ipv4Addr::new(10, 7, 0, 2));
        assert_eq!(parsed.destination, Ipv4Addr::new(1, 1, 1, 1));
        assert_eq!(parsed.destination_port, 53);
        assert_eq!(parsed.source_port, probe.source_port);
        let query = Message::from_vec(parsed.payload).unwrap();
        assert_eq!(query.metadata.id, probe.txid);
        assert_eq!(query.metadata.message_type, MessageType::Query);
        assert!(query.metadata.recursion_desired);
        assert_eq!(query.queries.len(), 1);
        assert_eq!(query.queries[0].query_type(), RecordType::A);
        assert_eq!(
            query.queries[0].name().to_ascii().to_ascii_lowercase(),
            PROBE_NAME
        );
    }

    #[test]
    fn matching_dns_response_is_accepted() {
        let probe = sample_probe();
        let response = response_packet(&probe);
        assert!(probe.response_matches(&response));
    }

    #[test]
    fn wrong_transaction_id_source_or_destination_is_rejected() {
        let probe = sample_probe();
        let response = response_packet(&probe);
        let mut wrong = response.clone();
        // DNS başlığındaki işlem kimliğini boz; UDP sağlama toplamı artık tutmaz,
        // bu yüzden paketi baştan inşa ediyoruz.
        let mut message = Message::from_vec(&response[28..]).unwrap();
        message.metadata.id ^= 0xffff;
        let dns_bytes = message.to_vec().unwrap();
        let rebuilt = build_ipv4_udp_packet(
            probe.server,
            probe.source,
            DNS_PORT,
            probe.source_port,
            &dns_bytes,
        )
        .unwrap();
        assert!(!probe.response_matches(&rebuilt));

        let wrong_server = build_ipv4_udp_packet(
            Ipv4Addr::new(8, 8, 8, 8),
            probe.source,
            DNS_PORT,
            probe.source_port,
            &dns_bytes,
        )
        .unwrap();
        assert!(!probe.response_matches(&wrong_server));

        let dns = Message::from_vec(&response[28..])
            .unwrap()
            .to_vec()
            .unwrap();
        let wrong_dest_port = build_ipv4_udp_packet(
            probe.server,
            probe.source,
            DNS_PORT,
            probe.source_port.wrapping_add(1),
            &dns,
        )
        .unwrap();
        assert!(!probe.response_matches(&wrong_dest_port));
        let wrong_source_port =
            build_ipv4_udp_packet(probe.server, probe.source, 5353, probe.source_port, &dns)
                .unwrap();
        assert!(!probe.response_matches(&wrong_source_port));

        wrong[3] ^= 0xff;
        assert!(!probe.response_matches(&wrong));
    }

    #[test]
    fn error_or_empty_response_is_rejected() {
        let probe = sample_probe();
        let mut message = Message::from_vec(&query_dns_bytes(&probe)).unwrap();
        message.metadata.message_type = MessageType::Response;
        // Cevap kaydı yok.
        let no_answer = build_ipv4_udp_packet(
            probe.server,
            probe.source,
            DNS_PORT,
            probe.source_port,
            &message.to_vec().unwrap(),
        )
        .unwrap();
        assert!(!probe.response_matches(&no_answer));

        message.metadata.response_code = ResponseCode::ServFail;
        message.add_answer(Record::from_rdata(
            probe.probe_name.clone(),
            60,
            RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
        ));
        let servfail = build_ipv4_udp_packet(
            probe.server,
            probe.source,
            DNS_PORT,
            probe.source_port,
            &message.to_vec().unwrap(),
        )
        .unwrap();
        assert!(!probe.response_matches(&servfail));
    }

    #[test]
    fn wrong_question_is_rejected_even_with_answer() {
        let probe = sample_probe();
        let mut message = Message::from_vec(&query_dns_bytes(&probe)).unwrap();
        message.metadata.message_type = MessageType::Response;
        message.queries[0] =
            Query::query(Name::from_ascii("baska.example.").unwrap(), RecordType::A);
        message.add_answer(Record::from_rdata(
            probe.probe_name.clone(),
            60,
            RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
        ));
        let bytes = build_ipv4_udp_packet(
            probe.server,
            probe.source,
            DNS_PORT,
            probe.source_port,
            &message.to_vec().unwrap(),
        )
        .unwrap();
        assert!(!probe.response_matches(&bytes));
    }

    #[test]
    fn garbage_and_truncated_packets_are_rejected() {
        let probe = sample_probe();
        assert!(!probe.response_matches(&[]));
        assert!(!probe.response_matches(&[0u8; 40]));
        let mut packet = response_packet(&probe);
        packet.truncate(20);
        assert!(!probe.response_matches(&packet));
    }
}
