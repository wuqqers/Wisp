use std::fmt;
use std::fs;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ipnet::IpNet;
use thiserror::Error;
use zeroize::Zeroize;

/// WireGuard özel/ön paylaşımlı anahtarı. Bellekte tutulduğu sürece düz metindir,
/// düşerken sıfırlanır ve `Debug` çıktısında asla görünmez.
pub struct SecretKey32([u8; 32]);

impl SecretKey32 {
    pub(crate) fn expose(&self) -> &[u8; 32] {
        &self.0
    }

    fn from_base64(value: &str, line: usize, field: &'static str) -> Result<Self, ConfigError> {
        let invalid = || ConfigError::InvalidValue {
            line,
            field,
            reason: "32 baytlık standart base64 anahtar bekleniyor",
        };
        let mut decoded = BASE64_STANDARD
            .decode(value.trim())
            .map_err(|_| invalid())?;
        if decoded.len() != 32 {
            decoded.zeroize();
            return Err(invalid());
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&decoded);
        decoded.zeroize();
        Ok(Self(bytes))
    }
}

impl fmt::Debug for SecretKey32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<gizli>")
    }
}

impl Drop for SecretKey32 {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("yapılandırma dosyası okunamadı")]
    Read,
    #[error("yapılandırma UTF-8 metni değil")]
    InvalidEncoding,
    #[error("satır {line}: bölüm başlığı geçersiz")]
    InvalidSection { line: usize },
    #[error("satır {line}: bilinmeyen bölüm (yalnızca [Interface] ve [Peer] desteklenir)")]
    UnknownSection { line: usize },
    #[error("satır {line}: alan bir bölümün içinde olmalı")]
    FieldOutsideSection { line: usize },
    #[error("satır {line}: alan adı boş olamaz")]
    EmptyKey { line: usize },
    #[error("satır {line}: {field} alanının değeri eksik")]
    MissingValue { line: usize, field: &'static str },
    #[error("satır {line}: {field} alanı geçersiz ({reason})")]
    InvalidValue {
        line: usize,
        field: &'static str,
        reason: &'static str,
    },
    #[error("satır {line}: {field} alanı bu bölümde tekrar ediyor")]
    DuplicateField { line: usize, field: &'static str },
    #[error("[Interface] bölümü eksik")]
    MissingInterface,
    #[error("tam olarak bir [Peer] bölümü gerekli (bulunan: {found}); çoklu eş desteklenmiyor")]
    PeerCount { found: usize },
    #[error("{field} alanı zorunlu")]
    MissingField { field: &'static str },
    #[error("Address en az bir IPv4 adresi içermeli")]
    MissingIpv4Address,
    #[error("AllowedIPs tüm IPv4 trafiğini kapsamalı (0.0.0.0/0); bölünmüş tünel desteklenmiyor")]
    SplitTunnel,
    #[error("DNS en az bir IPv4 sunucusu içermeli (tünel doğrulaması için zorunlu)")]
    MissingIpv4Dns,
    #[error("IPv6 tüneli etkinleştirilmişken DNS en az bir IPv6 sunucusu içermeli")]
    MissingIpv6Dns,
}

/// Ayrıştırılmış ve doğrulanmış tünel yapılandırması.
/// Anahtarlar yalnızca burada ve `Tunn` içinde tutulur; log ve hata metinlerine girmez.
pub struct Config {
    private_key: SecretKey32,
    pub addresses: Vec<IpNet>,
    pub dns: Vec<std::net::IpAddr>,
    pub mtu: u16,
    pub peer_public_key: [u8; 32],
    preshared_key: Option<SecretKey32>,
    pub allowed_ips: Vec<IpNet>,
    pub endpoint: Endpoint,
    pub persistent_keepalive: Option<u16>,
    pub ignored_hook_count: usize,
    pub ipv6_enabled: bool,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("private_key", &"<gizli>")
            .field("addresses", &self.addresses)
            .field("dns", &self.dns)
            .field("mtu", &self.mtu)
            .field("peer_public_key", &"<genel anahtar>")
            .field(
                "preshared_key",
                &self.preshared_key.as_ref().map(|_| "<gizli>"),
            )
            .field("allowed_ips", &self.allowed_ips)
            .field("endpoint", &self.endpoint)
            .field("persistent_keepalive", &self.persistent_keepalive)
            .field("ignored_hook_count", &self.ignored_hook_count)
            .field("ipv6_enabled", &self.ipv6_enabled)
            .finish()
    }
}

impl Config {
    pub fn from_path(path: &Path) -> Result<Self, ConfigError> {
        let bytes = fs::read(path).map_err(|_| ConfigError::Read)?;
        let text = String::from_utf8(bytes).map_err(|_| ConfigError::InvalidEncoding)?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut section = Section::None;
        let mut interface: Option<InterfaceRaw> = None;
        let mut peers: Vec<PeerRaw> = Vec::new();
        let mut current_peer: Option<PeerRaw> = None;

        for (index, raw_line) in text.lines().enumerate() {
            let line_no = index + 1;
            let line = strip_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }

            if line.starts_with('[') {
                if let Some(peer) = current_peer.take() {
                    peers.push(peer);
                }
                if !line.ends_with(']') {
                    return Err(ConfigError::InvalidSection { line: line_no });
                }
                let name = line[1..line.len() - 1].trim().to_ascii_lowercase();
                match name.as_str() {
                    "interface" => {
                        if interface.is_some() {
                            return Err(ConfigError::DuplicateField {
                                line: line_no,
                                field: "[Interface]",
                            });
                        }
                        interface = Some(InterfaceRaw::default());
                        section = Section::Interface;
                    }
                    "peer" => {
                        current_peer = Some(PeerRaw::default());
                        section = Section::Peer;
                    }
                    _ => return Err(ConfigError::UnknownSection { line: line_no }),
                }
                continue;
            }

            let Some((raw_key, raw_value)) = line.split_once('=') else {
                return Err(ConfigError::InvalidValue {
                    line: line_no,
                    field: "satır",
                    reason: "anahtar=değer biçimi bekleniyor",
                });
            };
            let key = raw_key.trim().to_ascii_lowercase();
            if key.is_empty() {
                return Err(ConfigError::EmptyKey { line: line_no });
            }
            let value = raw_value.trim();
            let is_hook = matches!(key.as_str(), "preup" | "postup" | "predown" | "postdown");

            match section {
                Section::None => return Err(ConfigError::FieldOutsideSection { line: line_no }),
                Section::Interface => {
                    let interface = interface.as_mut().expect("bölüm durumu tutarlı");
                    if is_hook {
                        // Hook değeri hiçbir yerde saklanmaz ve asla çalıştırılmaz.
                        interface.ignored_hooks += 1;
                        continue;
                    }
                    if value.is_empty() {
                        return Err(ConfigError::MissingValue {
                            line: line_no,
                            field: static_field(&key),
                        });
                    }
                    match key.as_str() {
                        "privatekey" => {
                            if interface.private_key.is_some() {
                                return Err(ConfigError::DuplicateField {
                                    line: line_no,
                                    field: "PrivateKey",
                                });
                            }
                            interface.private_key =
                                Some(SecretKey32::from_base64(value, line_no, "PrivateKey")?);
                        }
                        "address" => {
                            parse_net_list(value, line_no, "Address", &mut interface.addresses)?
                        }
                        "dns" => parse_dns_list(value, line_no, &mut interface.dns)?,
                        "mtu" => {
                            if interface.mtu.is_some() {
                                return Err(ConfigError::DuplicateField {
                                    line: line_no,
                                    field: "MTU",
                                });
                            }
                            interface.mtu = Some(parse_mtu(value, line_no)?);
                        }
                        _ => {
                            // ListenPort, Table ve bilinmeyen anahtarlar bu istemcide kullanılmaz.
                        }
                    }
                }
                Section::Peer => {
                    let peer = current_peer.as_mut().expect("bölüm durumu tutarlı");
                    if is_hook {
                        if let Some(interface) = interface.as_mut() {
                            interface.ignored_hooks += 1;
                        }
                        continue;
                    }
                    if value.is_empty() {
                        return Err(ConfigError::MissingValue {
                            line: line_no,
                            field: static_field(&key),
                        });
                    }
                    match key.as_str() {
                        "publickey" => {
                            if peer.public_key.is_some() {
                                return Err(ConfigError::DuplicateField {
                                    line: line_no,
                                    field: "PublicKey",
                                });
                            }
                            peer.public_key = Some(parse_public_key(value, line_no)?);
                        }
                        "presharedkey" => {
                            if peer.preshared_key.is_some() {
                                return Err(ConfigError::DuplicateField {
                                    line: line_no,
                                    field: "PresharedKey",
                                });
                            }
                            peer.preshared_key =
                                Some(SecretKey32::from_base64(value, line_no, "PresharedKey")?);
                        }
                        "allowedips" => {
                            parse_net_list(value, line_no, "AllowedIPs", &mut peer.allowed_ips)?;
                        }
                        "endpoint" => {
                            if peer.endpoint.is_some() {
                                return Err(ConfigError::DuplicateField {
                                    line: line_no,
                                    field: "Endpoint",
                                });
                            }
                            peer.endpoint = Some(parse_endpoint(value, line_no)?);
                        }
                        "persistentkeepalive" => {
                            if peer.persistent_keepalive.is_some() {
                                return Err(ConfigError::DuplicateField {
                                    line: line_no,
                                    field: "PersistentKeepalive",
                                });
                            }
                            peer.persistent_keepalive = parse_keepalive(value, line_no)?;
                        }
                        _ => {}
                    }
                }
            }
        }
        if let Some(peer) = current_peer.take() {
            peers.push(peer);
        }

        let interface = interface.ok_or(ConfigError::MissingInterface)?;
        if peers.len() != 1 {
            return Err(ConfigError::PeerCount { found: peers.len() });
        }
        let peer = peers.into_iter().next().expect("tek eş doğrulandı");
        Self::validate(interface, peer)
    }

    fn validate(interface: InterfaceRaw, peer: PeerRaw) -> Result<Self, ConfigError> {
        let private_key = interface.private_key.ok_or(ConfigError::MissingField {
            field: "Interface.PrivateKey",
        })?;
        let peer_public_key = peer.public_key.ok_or(ConfigError::MissingField {
            field: "Peer.PublicKey",
        })?;
        let endpoint = peer.endpoint.ok_or(ConfigError::MissingField {
            field: "Peer.Endpoint",
        })?;

        if !interface.addresses.iter().any(|net| net.addr().is_ipv4()) {
            return Err(ConfigError::MissingIpv4Address);
        }
        if !covers_all_ipv4(&peer.allowed_ips) {
            return Err(ConfigError::SplitTunnel);
        }
        if !interface.dns.iter().any(|addr| addr.is_ipv4()) {
            return Err(ConfigError::MissingIpv4Dns);
        }

        let has_ipv6_address = interface.addresses.iter().any(|net| net.addr().is_ipv6());
        let ipv6_enabled = has_ipv6_address && covers_all_ipv6(&peer.allowed_ips);
        if ipv6_enabled && !interface.dns.iter().any(|addr| addr.is_ipv6()) {
            return Err(ConfigError::MissingIpv6Dns);
        }

        let InterfaceRaw {
            private_key: _,
            addresses,
            dns,
            mtu,
            ignored_hooks,
        } = interface;
        Ok(Self {
            private_key,
            addresses,
            dns,
            mtu: mtu.unwrap_or(DEFAULT_MTU),
            peer_public_key,
            preshared_key: peer.preshared_key,
            allowed_ips: peer.allowed_ips,
            endpoint,
            persistent_keepalive: peer.persistent_keepalive,
            ignored_hook_count: ignored_hooks,
            ipv6_enabled,
        })
    }

    pub fn private_key_bytes(&self) -> &[u8; 32] {
        self.private_key.expose()
    }

    pub fn preshared_key_bytes(&self) -> Option<[u8; 32]> {
        self.preshared_key.as_ref().map(|key| *key.expose())
    }

    pub fn ipv4_addresses(&self) -> impl Iterator<Item = ipnet::Ipv4Net> + '_ {
        self.addresses.iter().filter_map(|net| match net {
            IpNet::V4(net) => Some(*net),
            IpNet::V6(_) => None,
        })
    }

    pub fn ipv6_addresses(&self) -> impl Iterator<Item = ipnet::Ipv6Net> + '_ {
        self.addresses.iter().filter_map(|net| match net {
            IpNet::V6(net) => Some(*net),
            IpNet::V4(_) => None,
        })
    }

    pub fn ipv4_dns(&self) -> impl Iterator<Item = std::net::Ipv4Addr> + '_ {
        self.dns.iter().filter_map(|addr| match addr {
            std::net::IpAddr::V4(v4) => Some(*v4),
            std::net::IpAddr::V6(_) => None,
        })
    }

    pub fn ipv6_dns(&self) -> impl Iterator<Item = std::net::Ipv6Addr> + '_ {
        self.dns.iter().filter_map(|addr| match addr {
            std::net::IpAddr::V6(v6) => Some(*v6),
            std::net::IpAddr::V4(_) => None,
        })
    }

    /// Tünel içi DNS doğrulamasında kullanılacak ilk IPv4 adresi ve DNS sunucusu.
    pub fn probe_addresses(&self) -> Option<(std::net::Ipv4Addr, std::net::Ipv4Addr)> {
        let local = self.ipv4_addresses().next()?.addr();
        let dns = self.ipv4_dns().next()?;
        Some((local, dns))
    }
}

pub const DEFAULT_MTU: u16 = 1280;
pub const MIN_MTU: u16 = 576;
pub const MAX_MTU: u16 = 65_000;

#[derive(Default)]
struct InterfaceRaw {
    private_key: Option<SecretKey32>,
    addresses: Vec<IpNet>,
    dns: Vec<std::net::IpAddr>,
    mtu: Option<u16>,
    ignored_hooks: usize,
}

#[derive(Default)]
struct PeerRaw {
    public_key: Option<[u8; 32]>,
    preshared_key: Option<SecretKey32>,
    allowed_ips: Vec<IpNet>,
    endpoint: Option<Endpoint>,
    persistent_keepalive: Option<u16>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    None,
    Interface,
    Peer,
}

fn strip_comment(line: &str) -> &str {
    let cut = line.find(['#', ';']).unwrap_or(line.len());
    &line[..cut]
}

/// Hata mesajlarında ham anahtar adı yerine sabit ve güvenli alan adı döndürür.
fn static_field(key: &str) -> &'static str {
    match key {
        "privatekey" => "PrivateKey",
        "publickey" => "PublicKey",
        "presharedkey" => "PresharedKey",
        "address" => "Address",
        "dns" => "DNS",
        "mtu" => "MTU",
        "allowedips" => "AllowedIPs",
        "endpoint" => "Endpoint",
        "persistentkeepalive" => "PersistentKeepalive",
        _ => "bilinmeyen alan",
    }
}

fn parse_net_list(
    value: &str,
    line: usize,
    field: &'static str,
    target: &mut Vec<IpNet>,
) -> Result<(), ConfigError> {
    for item in value.split(',') {
        let item = item.trim();
        let net = parse_net(item).ok_or(ConfigError::InvalidValue {
            line,
            field,
            reason: "IP adresi/CIDR biçimi geçersiz",
        })?;
        target.push(net);
    }
    Ok(())
}

fn parse_net(value: &str) -> Option<IpNet> {
    if let Ok(net) = value.parse::<IpNet>() {
        return Some(net);
    }
    match value.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => Some(IpNet::V4(ipnet::Ipv4Net::new(v4, 32).ok()?)),
        Ok(std::net::IpAddr::V6(v6)) => Some(IpNet::V6(ipnet::Ipv6Net::new(v6, 128).ok()?)),
        Err(_) => None,
    }
}

fn parse_dns_list(
    value: &str,
    line: usize,
    target: &mut Vec<std::net::IpAddr>,
) -> Result<(), ConfigError> {
    for item in value.split(',') {
        let addr =
            item.trim()
                .parse::<std::net::IpAddr>()
                .map_err(|_| ConfigError::InvalidValue {
                    line,
                    field: "DNS",
                    reason: "IP adresi biçimi geçersiz",
                })?;
        target.push(addr);
    }
    Ok(())
}

fn parse_public_key(value: &str, line: usize) -> Result<[u8; 32], ConfigError> {
    let invalid = || ConfigError::InvalidValue {
        line,
        field: "PublicKey",
        reason: "32 baytlık standart base64 anahtar bekleniyor",
    };
    let mut decoded = BASE64_STANDARD
        .decode(value.trim())
        .map_err(|_| invalid())?;
    if decoded.len() != 32 {
        decoded.zeroize();
        return Err(invalid());
    }
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&decoded);
    decoded.zeroize();
    Ok(bytes)
}

fn parse_mtu(value: &str, line: usize) -> Result<u16, ConfigError> {
    let mtu = value
        .parse::<u16>()
        .map_err(|_| ConfigError::InvalidValue {
            line,
            field: "MTU",
            reason: "576 ile 65000 arasında tam sayı bekleniyor",
        })?;
    if !(MIN_MTU..=MAX_MTU).contains(&mtu) {
        return Err(ConfigError::InvalidValue {
            line,
            field: "MTU",
            reason: "576 ile 65000 arasında tam sayı bekleniyor",
        });
    }
    Ok(mtu)
}

fn parse_keepalive(value: &str, line: usize) -> Result<Option<u16>, ConfigError> {
    let seconds = value
        .parse::<u16>()
        .map_err(|_| ConfigError::InvalidValue {
            line,
            field: "PersistentKeepalive",
            reason: "0 ile 65535 arasında tam sayı bekleniyor",
        })?;
    Ok(if seconds == 0 { None } else { Some(seconds) })
}

fn parse_endpoint(value: &str, line: usize) -> Result<Endpoint, ConfigError> {
    let invalid = || ConfigError::InvalidValue {
        line,
        field: "Endpoint",
        reason: "host:port biçimi bekleniyor",
    };
    let value = value.trim();
    if value.is_empty() || value.chars().any(char::is_whitespace) {
        return Err(invalid());
    }

    let (host, port_text) = if let Some(rest) = value.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or_else(invalid)?;
        let port_text = after.strip_prefix(':').ok_or_else(invalid)?;
        (host, port_text)
    } else {
        let (host, port_text) = value.rsplit_once(':').ok_or_else(invalid)?;
        if host.contains(':') {
            // Köşeli parantezsiz IPv6 veya bozuk biçim: aile desteklenmiyor / geçersiz.
            if host.parse::<std::net::Ipv6Addr>().is_ok() {
                return Err(ConfigError::InvalidValue {
                    line,
                    field: "Endpoint",
                    reason: "yalnızca IPv4 adresi veya alan adı destekleniyor",
                });
            }
            return Err(invalid());
        }
        (host, port_text)
    };

    if host.is_empty() {
        return Err(invalid());
    }
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        return Err(ConfigError::InvalidValue {
            line,
            field: "Endpoint",
            reason: "yalnızca IPv4 adresi veya alan adı destekleniyor",
        });
    }
    let port = port_text.parse::<u16>().map_err(|_| invalid())?;
    if port == 0 {
        return Err(invalid());
    }
    if host.len() > 253
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(ConfigError::InvalidValue {
            line,
            field: "Endpoint",
            reason: "alan adı yalnızca ASCII harf, rakam, nokta, tire ve alt çizgi içerebilir",
        });
    }
    Ok(Endpoint {
        host: host.to_string(),
        port,
    })
}

fn covers_all_ipv4(nets: &[IpNet]) -> bool {
    let mut intervals: Vec<(u128, u128)> = nets
        .iter()
        .filter_map(|net| match net {
            IpNet::V4(v4) => {
                let host_bits = 32 - u32::from(v4.prefix_len());
                let start = u128::from(u32::from(v4.network()));
                let end = if host_bits == 32 {
                    u128::from(u32::MAX)
                } else {
                    start | ((1u128 << host_bits) - 1)
                };
                Some((start, end))
            }
            IpNet::V6(_) => None,
        })
        .collect();
    covers_interval(&mut intervals, u128::from(u32::MAX))
}

fn covers_all_ipv6(nets: &[IpNet]) -> bool {
    let mut intervals: Vec<(u128, u128)> = nets
        .iter()
        .filter_map(|net| match net {
            IpNet::V6(v6) => {
                let host_bits = 128 - u32::from(v6.prefix_len());
                let start = u128::from(v6.network());
                let end = if host_bits == 128 {
                    u128::MAX
                } else {
                    start | ((1u128 << host_bits) - 1)
                };
                Some((start, end))
            }
            IpNet::V4(_) => None,
        })
        .collect();
    covers_interval(&mut intervals, u128::MAX)
}

fn covers_interval(intervals: &mut [(u128, u128)], address_space_end: u128) -> bool {
    if intervals.is_empty() {
        return false;
    }
    intervals.sort_unstable();
    let Some((first_start, mut covered_end)) = intervals.first().copied() else {
        return false;
    };
    if first_start != 0 {
        return false;
    }
    for &(start, end) in &intervals[1..] {
        if covered_end == address_space_end {
            return true;
        }
        // Aralıklar arasında kapsanmayan en az bir adres varsa boşluk vardır.
        if start > covered_end && start - covered_end > 1 {
            return false;
        }
        covered_end = covered_end.max(end);
    }
    covered_end == address_space_end
}

#[cfg(test)]
mod tests {
    use super::*;

    // Testlerde kullanılan anahtarlar gerçek değildir; yalnızca 32 baytlık desenlerdir.
    const KEY_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const KEY_B: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    const KEY_C: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";

    fn sample_with_allowed(extra_interface: &str, allowed_lines: &str, extra_peer: &str) -> String {
        format!(
            "[Interface]\nPrivateKey = {KEY_A}\nAddress = 10.7.0.2/32\nDNS = 1.1.1.1\n{extra_interface}\n[Peer]\nPublicKey = {KEY_B}\n{allowed_lines}\nEndpoint = vpn.example.com:51820\n{extra_peer}\n"
        )
    }

    fn sample(extra_interface: &str, extra_peer: &str) -> String {
        sample_with_allowed(extra_interface, "AllowedIPs = 0.0.0.0/0", extra_peer)
    }

    #[test]
    fn parses_basic_config_with_default_mtu() {
        let config = Config::parse(&sample("", "")).expect("geçerli config");
        assert_eq!(config.mtu, DEFAULT_MTU);
        assert_eq!(config.endpoint.host, "vpn.example.com");
        // Yapılandırmadaki port kabul edilir ama aday sırası sabittir.
        assert_eq!(config.endpoint.port, 51820);
        assert!(!config.ipv6_enabled);
        assert_eq!(config.ignored_hook_count, 0);
        assert!(config.preshared_key_bytes().is_none());
        assert!(config.probe_addresses().is_some());
    }

    #[test]
    fn parses_ipv6_psk_keepalive_hooks_and_comments() {
        let text = format!(
            "\u{feff}# yorum satırı\n[Interface]\nPrivateKey={KEY_A} ; satır sonu yorumu\nAddress = 10.7.0.2/32, fd00:1234::2/128\nDNS = 1.1.1.1, 2606:4700:4700::1111\nMTU = 1420\nPreUp = echo gizli-olmamali > pwned.txt\nPostUp = whoami\n\n[Peer]\nPublicKey = {KEY_B}\nPresharedKey = {KEY_C}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 203.0.113.10:51820\nPersistentKeepalive = 25\nPreDown = echo down\n"
        );
        let config = Config::parse(&text).expect("geçerli config");
        assert_eq!(config.mtu, 1420);
        assert!(config.ipv6_enabled);
        assert_eq!(config.addresses.len(), 2);
        assert_eq!(config.dns.len(), 2);
        assert_eq!(config.persistent_keepalive, Some(25));
        assert_eq!(config.ignored_hook_count, 3);
        assert_eq!(config.preshared_key_bytes(), Some([2u8; 32]));
        assert_eq!(config.endpoint.host, "203.0.113.10");
    }

    #[test]
    fn accepts_split_allowed_ips_that_together_cover_ipv4() {
        let text = sample_with_allowed("", "AllowedIPs = 128.0.0.0/1\nAllowedIPs = 0.0.0.0/1", "");
        let config = Config::parse(&text).expect("birleşim tüm IPv4'ü kapsar");
        assert!(covers_all_ipv4(&config.allowed_ips));
    }

    #[test]
    fn rejects_split_tunnel() {
        let text = sample_with_allowed("", "AllowedIPs = 10.0.0.0/8", "");
        assert_eq!(Config::parse(&text).unwrap_err(), ConfigError::SplitTunnel);
    }

    #[test]
    fn rejects_invalid_keys_without_echoing_them() {
        for (field, secret) in [
            ("PrivateKey", "c2VjcmV0LWtleS1idXQtbm90LTMyLWJ5dGVz"),
            ("PublicKey", "!!!bu-bir-anahtar-degil!!!"),
            ("PresharedKey", "Z2l6bGktc2lya2V0LWFuY2FrLWRlenRla21leWVu"),
        ] {
            let invalid = format!("{field} = {secret}");
            let text = if field == "PrivateKey" {
                format!(
                    "[Interface]\n{invalid}\nAddress = 10.7.0.2/32\nDNS = 1.1.1.1\n[Peer]\nPublicKey = {KEY_B}\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.com:51820\n"
                )
            } else {
                sample("", &invalid)
            };
            let error = Config::parse(&text).expect_err("geçersiz anahtar reddedilmeli");
            let rendered = format!("{error} {error:?}");
            assert!(
                !rendered.contains(secret),
                "hata gizli değeri sızdırdı: {rendered}"
            );
        }
    }

    #[test]
    fn debug_output_redacts_keys() {
        let config = Config::parse(&sample("", &format!("PresharedKey = {KEY_C}"))).unwrap();
        let rendered = format!("{config:?}");
        assert!(!rendered.contains(KEY_A));
        assert!(!rendered.contains(KEY_B));
        assert!(!rendered.contains(KEY_C));
        assert!(rendered.contains("<gizli>"));
    }

    #[test]
    fn rejects_multiple_peers() {
        let text = sample("", "")
            + &format!(
                "[Peer]\nPublicKey = {KEY_C}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.11:51820\n"
            );
        assert_eq!(
            Config::parse(&text).unwrap_err(),
            ConfigError::PeerCount { found: 2 }
        );
    }

    #[test]
    fn missing_peer_is_rejected() {
        let text = format!("[Interface]\nPrivateKey={KEY_A}\nAddress=10.7.0.2/32\nDNS=1.1.1.1\n");
        assert_eq!(
            Config::parse(&text).unwrap_err(),
            ConfigError::PeerCount { found: 0 }
        );
    }

    #[test]
    fn duplicate_singleton_field_is_rejected() {
        let text = sample("MTU = 1280\nMTU = 1400", "");
        assert_eq!(
            Config::parse(&text).unwrap_err(),
            ConfigError::DuplicateField {
                line: 6,
                field: "MTU"
            }
        );
    }

    #[test]
    fn inline_and_full_line_comments_are_ignored() {
        let text = format!(
            "; başlık\n[Interface] # yorum\nPrivateKey = {KEY_A}\n# orta\nAddress = 10.7.0.2/32\nDNS = 1.1.1.1\n[Peer]\nPublicKey = {KEY_B}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.10:51820 # port yorumu\n"
        );
        let config = Config::parse(&text).unwrap();
        assert_eq!(config.endpoint.port, 51820);
    }

    #[test]
    fn invalid_mtu_and_keepalive_are_rejected() {
        let too_small = sample("MTU = 500", "");
        assert!(matches!(
            Config::parse(&too_small),
            Err(ConfigError::InvalidValue { field: "MTU", .. })
        ));
        let too_big = sample("MTU = 65001", "");
        assert!(matches!(
            Config::parse(&too_big),
            Err(ConfigError::InvalidValue { field: "MTU", .. })
        ));
        let bad_keepalive = sample("", "PersistentKeepalive = 70000");
        assert!(matches!(
            Config::parse(&bad_keepalive),
            Err(ConfigError::InvalidValue {
                field: "PersistentKeepalive",
                ..
            })
        ));
        let zero_keepalive = Config::parse(&sample("", "PersistentKeepalive = 0")).unwrap();
        assert_eq!(zero_keepalive.persistent_keepalive, None);
    }

    #[test]
    fn requires_ipv4_dns_and_addr() {
        let no_dns = sample("", "").replace("DNS = 1.1.1.1", "DNS = 2606:4700:4700::1111");
        assert_eq!(
            Config::parse(&no_dns).unwrap_err(),
            ConfigError::MissingIpv4Dns
        );

        let no_addr = sample("", "").replace("Address = 10.7.0.2/32", "Address = fd00::2/128");
        assert_eq!(
            Config::parse(&no_addr).unwrap_err(),
            ConfigError::MissingIpv4Address
        );
    }

    #[test]
    fn ipv6_requires_address_full_route_and_dns() {
        let enabled = sample("Address = fd00::2/128", "AllowedIPs = ::/0");
        assert_eq!(
            Config::parse(&enabled).unwrap_err(),
            ConfigError::MissingIpv6Dns
        );

        let ipv6_dns = sample(
            "Address = fd00::2/128\nDNS = 2606:4700:4700::1111",
            "AllowedIPs = ::/0",
        );
        assert!(Config::parse(&ipv6_dns).unwrap().ipv6_enabled);

        let partial_v6 = sample(
            "Address = fd00::2/128\nDNS = 2606:4700:4700::1111",
            "AllowedIPs = fd00::/8",
        );
        assert!(!Config::parse(&partial_v6).unwrap().ipv6_enabled);
    }

    #[test]
    fn endpoint_parsing_rejects_ipv6_and_bad_hosts() {
        for bad in [
            "[2001:db8::1]:51820",
            "2001:db8::1:51820",
            "host:0",
            "host",
            "host with space:443",
            "https://host:443",
        ] {
            let text = sample("", "").replace("vpn.example.com:51820", bad);
            assert!(Config::parse(&text).is_err(), "reddedilmeliydi: {bad}");
        }
    }

    #[test]
    fn missing_value_error_does_not_include_value() {
        let text = sample("PrivateKey =", "");
        // İlk PrivateKey geçerli, ikinci boş olduğu için MissingValue döner.
        let error = Config::parse(&text).unwrap_err();
        assert!(matches!(
            error,
            ConfigError::MissingValue {
                field: "PrivateKey",
                ..
            }
        ));
    }

    #[test]
    fn empty_private_key_is_missing_value_not_duplicate() {
        let text = format!(
            "[Interface]\nPrivateKey =\nAddress = 10.7.0.2/32\nDNS = 1.1.1.1\n[Peer]\nPublicKey = {KEY_B}\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.com:51820\n"
        );
        assert_eq!(
            Config::parse(&text).unwrap_err(),
            ConfigError::MissingValue {
                line: 2,
                field: "PrivateKey"
            }
        );
    }

    #[test]
    fn coverage_interval_edge_cases() {
        let mut gap = vec![(0u128, 10), (12, 100)];
        assert!(!covers_interval(&mut gap, 100));
        let mut contiguous = vec![(12, 100), (0, 10), (11, 20)];
        assert!(covers_interval(&mut contiguous, 100));
        assert!(covers_interval(&mut [(0, u128::MAX)], u128::MAX));
        assert!(!covers_interval(&mut [], 100));
    }
}
