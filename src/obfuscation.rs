use thiserror::Error;

pub const JITTER_PACKET_COUNT: usize = 5;
pub const JITTER_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);
pub const MIN_JITTER_LEN: usize = 60;
pub const MAX_JITTER_LEN: usize = 400;
pub const MIN_LOCAL_PORT: u16 = 20_000;
pub const MAX_LOCAL_PORT: u16 = 60_000;

#[derive(Debug, Error)]
#[error("kriptografik rastgele sayı üreteci başarısız oldu")]
pub struct RandomError;

/// [0, upper) aralığında tekdüze rastgele sayı; modulo yanlılığını reddetme örneklemesiyle önler.
pub fn random_below(upper: u32) -> Result<u32, RandomError> {
    if upper == 0 {
        return Err(RandomError);
    }
    let zone = u32::MAX - (u32::MAX % upper);
    loop {
        let value = random_u32()?;
        if value < zone {
            return Ok(value % upper);
        }
    }
}

pub fn random_u32() -> Result<u32, RandomError> {
    let mut bytes = [0u8; 4];
    getrandom::fill(&mut bytes).map_err(|_| RandomError)?;
    Ok(u32::from_le_bytes(bytes))
}

pub fn random_u16() -> Result<u16, RandomError> {
    let mut bytes = [0u8; 2];
    getrandom::fill(&mut bytes).map_err(|_| RandomError)?;
    Ok(u16::from_le_bytes(bytes))
}

/// 20000-60000 aralığından, bu oturumda daha önce kullanılmamış rastgele yerel UDP portu seçer.
pub fn choose_unused_local_port(used: &[u16]) -> Result<u16, RandomError> {
    let span = u32::from(MAX_LOCAL_PORT - MIN_LOCAL_PORT) + 1;
    for _ in 0..1024 {
        let candidate = MIN_LOCAL_PORT + random_below(span)? as u16;
        if !used.contains(&candidate) {
            return Ok(candidate);
        }
    }
    // 41001 portluk uzayda 1024 çakışma pratikte imkânsızdır; yine de deterministik taranmaz,
    // hata döndürmek yeni bir rastgele deneme yapılmasını sağlar.
    Err(RandomError)
}

/// El sıkışmadan önce gönderilecek rastgele UDP yükü: 60-400 bayt ve ilk bayt 1, 2, 3 veya 4 değil.
pub fn generate_jitter_packet() -> Result<Vec<u8>, RandomError> {
    let len = MIN_JITTER_LEN + random_below((MAX_JITTER_LEN - MIN_JITTER_LEN + 1) as u32)? as usize;
    let mut packet = vec![0u8; len];
    getrandom::fill(&mut packet).map_err(|_| RandomError)?;
    while matches!(packet[0], 1..=4) {
        let mut first = [0u8; 1];
        getrandom::fill(&mut first).map_err(|_| RandomError)?;
        packet[0] = first[0];
    }
    Ok(packet)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn jitter_packets_respect_length_and_first_byte_rules() {
        let mut first_bytes = HashSet::new();
        let mut lengths = HashSet::new();
        for _ in 0..10_000 {
            let packet = generate_jitter_packet().expect("rastgele paket");
            assert!((MIN_JITTER_LEN..=MAX_JITTER_LEN).contains(&packet.len()));
            assert!(
                !matches!(packet[0], 1..=4),
                "ilk bayt yasak değer: {}",
                packet[0]
            );
            first_bytes.insert(packet[0]);
            lengths.insert(packet.len());
        }
        assert!(lengths.len() > 300, "uzunluk dağılımı beklenenden dar");
        assert!(first_bytes.len() > 200, "ilk bayt dağılımı beklenenden dar");
        assert!(!first_bytes.contains(&1));
        assert!(!first_bytes.contains(&2));
        assert!(!first_bytes.contains(&3));
        assert!(!first_bytes.contains(&4));
    }

    #[test]
    fn local_ports_stay_in_range_and_avoid_used_ones() {
        let mut used = Vec::new();
        for _ in 0..512 {
            let port = choose_unused_local_port(&used).unwrap();
            assert!((MIN_LOCAL_PORT..=MAX_LOCAL_PORT).contains(&port));
            assert!(!used.contains(&port));
            used.push(port);
        }
    }

    #[test]
    fn local_port_range_is_inclusive() {
        assert_eq!(MIN_LOCAL_PORT, 20_000);
        assert_eq!(MAX_LOCAL_PORT, 60_000);
    }
}
