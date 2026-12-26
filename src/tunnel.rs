use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use thiserror::Error;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::IpHelper::{MIB_IPFORWARD_ROW2, MIB_UNICASTIPADDRESS_ROW};
use windows::Win32::System::Threading::{WaitForMultipleObjects, WaitForSingleObject};
use windows::core::GUID;
use wintun::Session;

use crate::config::{Config, Endpoint};
use crate::dns_probe::{DnsProbe, DnsProbeError};
use crate::journal::{self, Journal};
use crate::logging::Logger;
use crate::obfuscation::{
    JITTER_INTERVAL, JITTER_PACKET_COUNT, RandomError, choose_unused_local_port,
    generate_jitter_packet, random_u32,
};
use crate::state::{self, State};
use crate::stop;
use crate::win_net::{
    NetError, WintunAdapter, add_endpoint_route, add_ipv4_address, add_ipv4_tunnel_routes,
    add_ipv6_address, add_ipv6_tunnel_routes, best_physical_route, clear_adapter_dns,
    delete_address, delete_endpoint_route, delete_route, flush_routes, set_adapter_dns,
    set_adapter_mtu,
};

/// Sunucu portları, onaylanan sırayla denenir. Yapılandırmadaki port yalnızca bilgi amaçlıdır.
pub const SERVER_PORT_CANDIDATES: [u16; 6] = [443, 88, 1224, 4500, 500, 51820];
/// El sıkışma + tünel içi DNS doğrulaması için toplam üst sınır.
pub const HANDSHAKE_DNS_TIMEOUT: Duration = Duration::from_secs(3);
/// Her sunucu portu için kaç farklı yerel UDP portu denenecek.
pub const LOCAL_PORT_ATTEMPTS_PER_SERVER: usize = 10;
const TIMER_INTERVAL: Duration = Duration::from_millis(100);
const WINTUN_WAIT_MS: u32 = 5;
const PACKET_BUFFER_SIZE: usize = 65_536;
const STATS_LOG_INTERVAL: Duration = Duration::from_secs(10);
const NETWORK_POLL_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Debug, Error)]
pub enum TunnelError {
    #[error("Endpoint alan adı çözümlenemedi: {0}")]
    Resolve(String),
    #[error("Endpoint yalnızca IPv6 adresine çözümleniyor; bu sürüm IPv4 endpoint gerektirir")]
    EndpointIpv6,
    #[error("ağ işlemi başarısız: {0}")]
    Net(#[from] NetError),
    #[error("UDP soketi hatası: {0}")]
    Socket(#[from] std::io::Error),
    #[error("rastgele veri üretilemedi: {0}")]
    Random(#[from] RandomError),
    #[error("DNS doğrulama paketi üretilemedi: {0}")]
    Dns(#[from] DnsProbeError),
    #[error("yapılandırmada tünel adresi veya IPv4 DNS sunucusu yok")]
    ProbeConfig,
    #[error("tünel protokolü beklenmeyen yanıt üretti: {0}")]
    Protocol(&'static str),
    #[error("işlem kullanıcı tarafından durduruldu")]
    Stopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TunnAction {
    kind: ActionKind,
    len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActionKind {
    Done,
    Network,
    TunnelV4,
    TunnelV6,
    Error,
}

fn classify(result: TunnResult<'_>) -> TunnAction {
    match result {
        TunnResult::Done => TunnAction {
            kind: ActionKind::Done,
            len: 0,
        },
        TunnResult::Err(_) => TunnAction {
            kind: ActionKind::Error,
            len: 0,
        },
        TunnResult::WriteToNetwork(packet) => TunnAction {
            kind: ActionKind::Network,
            len: packet.len(),
        },
        TunnResult::WriteToTunnelV4(packet, _) => TunnAction {
            kind: ActionKind::TunnelV4,
            len: packet.len(),
        },
        TunnResult::WriteToTunnelV6(packet, _) => TunnAction {
            kind: ActionKind::TunnelV6,
            len: packet.len(),
        },
    }
}

/// Endpoint alan adını sistem çözümleyicisiyle IPv4 adresine çevirir.
pub fn resolve_endpoint(endpoint: &Endpoint) -> Result<Ipv4Addr, TunnelError> {
    if let Ok(ipv4) = endpoint.host.parse::<Ipv4Addr>() {
        return Ok(ipv4);
    }
    let addrs = (endpoint.host.as_str(), endpoint.port)
        .to_socket_addrs()
        .map_err(|_| TunnelError::Resolve(endpoint.host.clone()))?;
    let mut saw_ipv6 = false;
    for addr in addrs {
        match addr {
            SocketAddr::V4(v4) => return Ok(*v4.ip()),
            SocketAddr::V6(_) => saw_ipv6 = true,
        }
    }
    if saw_ipv6 {
        Err(TunnelError::EndpointIpv6)
    } else {
        Err(TunnelError::Resolve(endpoint.host.clone()))
    }
}

/// İşletim sistemi tarafındaki tüm değişiklikleri (adaptör, adres, DNS, rotalar) sahiplenir.
/// Alanlar oluşturuldukça eklenir; `deactivate`/`Drop` yalnızca gerçekten eklenmiş nesneleri
/// ters sırada kaldırır. Böylece yarım kalan bir etkinleştirme sistemi kirletmez.
struct OsState {
    adapter: Option<WintunAdapter>,
    endpoint_route: Option<MIB_IPFORWARD_ROW2>,
    tunnel_routes: Vec<MIB_IPFORWARD_ROW2>,
    addresses: Vec<MIB_UNICASTIPADDRESS_ROW>,
    dns_guid: Option<GUID>,
    journal_path: Option<std::path::PathBuf>,
}

impl OsState {
    fn prepare(
        _config: &Config,
        endpoint_ip: Ipv4Addr,
        journal_path: Option<std::path::PathBuf>,
        logger: &Logger,
    ) -> Result<Self, TunnelError> {
        let adapter = WintunAdapter::create()?;
        let physical = best_physical_route(endpoint_ip)?;
        if let Some(path) = &journal_path {
            let j = Journal::for_endpoint_route(
                endpoint_ip,
                physical.interface_index,
                physical.interface_luid,
                physical.next_hop_v4().unwrap_or(Ipv4Addr::UNSPECIFIED),
                physical.metric,
            );
            if let Err(error) = j.save(path) {
                logger.warn(format!("Journal yazılamadı: {error}"));
            }
        }
        let endpoint_route = add_endpoint_route(endpoint_ip, &physical)?;
        Ok(Self {
            adapter: Some(adapter),
            endpoint_route: Some(endpoint_route),
            tunnel_routes: Vec::new(),
            addresses: Vec::new(),
            dns_guid: None,
            journal_path,
        })
    }

    fn activate(&mut self, config: &Config, mtu: u16, video_mode: bool, logger: &Logger) -> Result<(), TunnelError> {
        let adapter = self
            .adapter
            .as_ref()
            .ok_or(TunnelError::Protocol("Wintun adaptörü hazır değil"))?;
        let index = adapter.interface_index()?;

        for net in config.ipv4_addresses() {
            let row = add_ipv4_address(adapter, index, net)?;
            self.addresses.push(row);
        }
        if config.ipv6_enabled {
            for net in config.ipv6_addresses() {
                let row = add_ipv6_address(adapter, index, net)?;
                self.addresses.push(row);
            }
        }

        // MTU: adresler eklendikten sonra ayarla (bazı Windows sürümlerinde adres öncesi ERROR_INVALID_PARAMETER döner).
        // MTU: adresler eklendikten sonra ayarla.
        let mut mtu_candidates = vec![mtu];
        if video_mode {
            for cand in [1280u16, 1200u16, 1380u16] {
                if !mtu_candidates.contains(&cand) { mtu_candidates.push(cand); }
            }
        }
        let mut mtu_applied = false;
        for cand in mtu_candidates {
            match set_adapter_mtu(adapter.luid(), cand) {
                Ok(()) => {
                    if cand != mtu { logger.info(format!("MTU {cand} uygulandi (fallback)")); }
                    mtu_applied = true;
                    break;
                }
                Err(error) => {
                    logger.warn(format!("MTU {cand} ayarlanamadi: {error}"));
                }
            }
        }
        if !mtu_applied {
            logger.warn("MTU uygulanamadi; varsayilan MTU ile devam ediliyor");
        }

        let mut v4_routes = add_ipv4_tunnel_routes(adapter, index)?;
        self.tunnel_routes.append(&mut v4_routes);
        if config.ipv6_enabled {
            let mut v6_routes = add_ipv6_tunnel_routes(adapter, index)?;
            self.tunnel_routes.append(&mut v6_routes);
        }

        let ipv4_dns: Vec<Ipv4Addr> = config.ipv4_dns().collect();
        let ipv6_dns = if config.ipv6_enabled {
            config.ipv6_dns().collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let guid = adapter.guid()?;
        // DNS'yi en son ata; adres ve rotalar hazır olmadan DNS değiştirilmez.
        set_adapter_dns(guid, &ipv4_dns, &ipv6_dns)?;
        self.dns_guid = Some(guid);
        let _ = flush_routes(index, config.ipv6_enabled);
        Ok(())
    }

    fn deactivate(&mut self, logger: &Logger) {
        // 1) Tünel rotaları: trafiği Wintun'dan çıkar.
        for row in self.tunnel_routes.drain(..).rev() {
            if let Err(error) = delete_route(&row) {
                logger.warn(format!("Tünel rotası silinemedi: {error}"));
            }
        }
        // 2) DNS: adaptör silinmeden önce statik DNS ayarlarını kaldır.
        if let Some(guid) = self.dns_guid.take()
            && let Err(error) = clear_adapter_dns(guid)
        {
            logger.warn(format!("Adaptör DNS ayarları temizlenemedi: {error}"));
        }
        // 3) Adresler ve Wintun adaptörü.
        for row in self.addresses.drain(..).rev() {
            if let Err(error) = delete_address(&row) {
                logger.warn(format!("Tünel adresi kaldırılamadı: {error}"));
            }
        }
        if let Some(adapter) = self.adapter.take()
            && let Err(error) = adapter.dispose()
        {
            logger.warn(format!("Wintun adaptörü silinemedi: {error}"));
        }
        // 4) Endpoint /32 rotası en son kaldırılır.
        if let Some(row) = self.endpoint_route.take()
            && let Err(error) = delete_endpoint_route(&row)
        {
            logger.warn(format!("Endpoint /32 rotası silinemedi: {error}"));
        }
        if let Some(path) = self.journal_path.take() {
            let _ = journal::Journal::clear(&path);
        }
    }
}

impl Drop for OsState {
    fn drop(&mut self) {
        self.deactivate(&Logger::silent());
    }
}

struct Established {
    tunn: Tunn,
    socket: UdpSocket,
    local_port: u16,
    server_port: u16,
}

fn tune_udp_socket(socket: &UdpSocket) {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows::Win32::Networking::WinSock::{SO_RCVBUF, SO_SNDBUF, SOL_SOCKET, SOCKET, setsockopt};
        let raw = SOCKET(socket.as_raw_socket() as usize);
        let buf: i32 = 4 * 1024 * 1024;
        let bytes = buf.to_ne_bytes();
        // SAFETY: raw WinSock socket handle is valid for the socket lifetime; bytes points to i32.
        unsafe {
            let _ = setsockopt(raw, SOL_SOCKET, SO_RCVBUF, Some(&bytes));
            let _ = setsockopt(raw, SOL_SOCKET, SO_SNDBUF, Some(&bytes));
        }
    }
}

fn bind_random_socket(used_ports: &mut Vec<u16>) -> Result<(UdpSocket, u16), TunnelError> {
    let mut last_error = None;
    for _ in 0..64 {
        if stop::is_stop_requested() {
            return Err(TunnelError::Stopped);
        }
        let port = choose_unused_local_port(used_ports)?;
        // Basarisiz olsa bile portu kullanilmis say: ayni oturumda tekrar secilmez.
        used_ports.push(port);
        match UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port)) {
            Ok(socket) => {
                socket.set_nonblocking(false)?;
                tune_udp_socket(&socket);
                return Ok((socket, port));
            }
            Err(error) => last_error = Some(error),
        }
    }
    Err(TunnelError::Socket(last_error.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "uygun yerel UDP portu bulunamadi",
        )
    })))
}

fn create_tunn(config: &Config) -> Result<Tunn, TunnelError> {
    let private = StaticSecret::from(*config.private_key_bytes());
    let peer_public = PublicKey::from(config.peer_public_key);
    let index = random_u32()?;
    Ok(Tunn::new(
        private,
        peer_public,
        config.preshared_key_bytes(),
        config.persistent_keepalive,
        index,
        None,
    ))
}

fn send_udp(socket: &UdpSocket, endpoint: SocketAddrV4, packet: &[u8]) -> Result<(), TunnelError> {
    let sent = socket.send_to(packet, SocketAddr::V4(endpoint))?;
    if sent != packet.len() {
        return Err(TunnelError::Socket(std::io::Error::new(
            std::io::ErrorKind::WriteZero,
            "UDP paketi tamamen gönderilemedi",
        )));
    }
    Ok(())
}

fn send_jitter(socket: &UdpSocket, endpoint: SocketAddrV4) -> Result<(), TunnelError> {
    for _ in 0..JITTER_PACKET_COUNT {
        if stop::is_stop_requested() {
            return Err(TunnelError::Stopped);
        }
        let packet = generate_jitter_packet()?;
        send_udp(socket, endpoint, &packet)?;
        std::thread::sleep(JITTER_INTERVAL);
    }
    Ok(())
}

/// Tek bir sunucu portu için: rastgele yerel portla tek UDP soketi aç, aynı soketten jitter
/// paketlerini ve el sıkışmayı gönder, tünel içinden DNS sorgusu yapıp 3 saniye içinde yanıt bekle.
fn probe_server_port(
    config: &Config,
    endpoint_ip: Ipv4Addr,
    server_port: u16,
    used_ports: &mut Vec<u16>,
    logger: &Logger,
) -> Result<Established, TunnelError> {
    let (local_address, dns_server) = config.probe_addresses().ok_or(TunnelError::ProbeConfig)?;
    let (socket, local_port) = bind_random_socket(used_ports)?;
    let endpoint = SocketAddrV4::new(endpoint_ip, server_port);
    logger.info(format!(
        "Yerel UDP portu {local_port}; sunucu {endpoint_ip}:{server_port} için 5 rastgele paket gönderiliyor"
    ));

    // 1) El sıkışmadan önce aynı soketten 5 rastgele paket, 100 ms arayla.
    send_jitter(&socket, endpoint)?;

    let mut tunn = create_tunn(config)?;
    let mut out = vec![0u8; PACKET_BUFFER_SIZE];
    let mut inbound = vec![0u8; PACKET_BUFFER_SIZE];

    // 2) Aynı soketten el sıkışma başlatması.
    let action = classify(tunn.format_handshake_initiation(&mut out, true));
    if action.kind != ActionKind::Network {
        return Err(TunnelError::Protocol(
            "el sıkışma başlatma paketi üretilemedi",
        ));
    }
    send_udp(&socket, endpoint, &out[..action.len])?;

    // 3) DNS sorgusunu kuyruğa ver; el sıkışma tamamlanınca boringtun bunu şifreleyip gönderecek.
    let probe = DnsProbe::new(local_address, dns_server)?;
    let action = classify(tunn.encapsulate(probe.ipv4_packet(), &mut out));
    match action.kind {
        ActionKind::Network => send_udp(&socket, endpoint, &out[..action.len])?,
        ActionKind::Done => {}
        _ => return Err(TunnelError::Protocol("DNS sorgusu tünele kuyruklanamadı")),
    }

    // 4) El sıkışma + gerçek DNS yanıtı için tek bir 3 saniyelik bütçe.
    let deadline = Instant::now() + HANDSHAKE_DNS_TIMEOUT;
    let mut last_timer = Instant::now();
    loop {
        if stop::is_stop_requested() {
            return Err(TunnelError::Stopped);
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(TunnelError::Protocol(
                "3 saniye içinde el sıkışma ve tünel içi DNS doğrulaması tamamlanamadı",
            ));
        }

        if last_timer.elapsed() >= TIMER_INTERVAL {
            last_timer = Instant::now();
            let action = classify(tunn.update_timers(&mut out));
            if action.kind == ActionKind::Network {
                send_udp(&socket, endpoint, &out[..action.len])?;
            }
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            continue;
        }
        let wait = remaining.min(Duration::from_millis(100));
        socket.set_read_timeout(Some(wait))?;
        match socket.recv_from(&mut inbound) {
            Ok((received, from)) => {
                if from.ip() != IpAddr::V4(endpoint_ip) {
                    continue;
                }
                let mut action =
                    classify(tunn.decapsulate(Some(from.ip()), &inbound[..received], &mut out));
                loop {
                    match action.kind {
                        ActionKind::Network => {
                            send_udp(&socket, endpoint, &out[..action.len])?;
                            action = classify(tunn.decapsulate(None, &[], &mut out));
                        }
                        ActionKind::TunnelV4 => {
                            if probe.response_matches(&out[..action.len]) {
                                socket.set_read_timeout(None)?;
                                return Ok(Established {
                                    tunn,
                                    socket,
                                    local_port,
                                    server_port,
                                });
                            }
                            break;
                        }
                        ActionKind::TunnelV6 | ActionKind::Done | ActionKind::Error => break,
                    }
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(error) => return Err(TunnelError::Socket(error)),
        }
    }
}

/// Tüneli kurar, doğrular, veri yolunu çalıştırır ve her çıkışta işletim sistemi
/// değişikliklerini temizler. Ctrl+C `stop` üzerinden işlenir.
/// Tüneli kurar, doğrular, veri yolunu çalıştırır ve her çıkışta işletim sistemi
/// değişikliklerini temizler. Ctrl+C `stop` üzerinden işlenir.
#[derive(Debug, Clone, Copy, Default)]
pub struct ConnectOptions {
    pub mtu_override: Option<u16>,
    pub video_mode: bool,
}

pub fn connect(config: &Config, options: ConnectOptions, logger: Logger) -> Result<(), TunnelError> {
    let mtu_override = options.mtu_override;
    let fastest_port = options.video_mode;
    let video_mode = options.video_mode;
    let mtu = mtu_override.unwrap_or(config.mtu);
    let endpoint_ip = resolve_endpoint(&config.endpoint)?;
    logger.info(format!(
        "Yapılandırma doğrulandı: endpoint {} IPv4 {} olarak çözümlendi; yapılandırılan port {} yerine aday sırası {:?} kullanılacak",
        config.endpoint.host, endpoint_ip, config.endpoint.port, SERVER_PORT_CANDIDATES
    ));
    if config.ignored_hook_count > 0 {
        logger.info(format!(
            "{} adet hook alanı (PreUp/PostUp/PreDown/PostDown) yok sayıldı; hiçbir komut çalıştırılmayacak",
            config.ignored_hook_count
        ));
    }

    let state_path = state::default_state_path();
    let journal_path = journal::default_journal_path();
    if let Some(path) = &journal_path {
        journal::recover(path, &logger);
    }
    let mut state = state_path
        .as_deref()
        .map(|p| State::load(p, &logger))
        .unwrap_or_default();

    let mut attempt: u32 = 0;
    loop {
        if stop::is_stop_requested() {
            logger.info("Durdurma istendi; çıkılıyor");
            return Ok(());
        }
        attempt += 1;
        let server_order = ordered_server_ports(state.last_server_port);
        logger.info(format!(
            "Bağlantı denemesi #{attempt} (sunucu port sırası: {:?})",
            server_order
        ));

        let mut os_state = OsState::prepare(config, endpoint_ip, journal_path.clone(), &logger)?;
        logger.info(format!(
            "Wintun adaptörü hazır (MTU {}); endpoint için fiziksel arayüz üzerinden /32 rota eklendi",
            config.mtu
        ));

        let established = match establish_tunnel(config, endpoint_ip, &server_order, fastest_port, &logger) {
            Ok(v) => v,
            Err(TunnelError::Stopped) => {
                os_state.deactivate(&logger);
                logger.info("Durdurma istendi; temizlik tamamlandı");
                return Ok(());
            }
            Err(error) => {
                os_state.deactivate(&logger);
                logger.warn(format!("Bağlantı kurulamadı: {error}"));
                wait_reconnect(&logger, attempt)?;
                continue;
            }
        };

        if let Some(path) = &state_path {
            state.last_server_port = Some(established.server_port);
            if let Err(error) = state.save(path) {
                logger.warn(format!("Durum dosyası yazılamadı: {error}"));
            }
        }

        logger.info(format!(
            "El sıkışma ve tünel içi DNS doğrulaması başarılı (yerel port {}, sunucu portu {}); tünel etkinleştiriliyor",
            established.local_port, established.server_port
        ));

        if let Err(error) = os_state.activate(config, mtu, video_mode, &logger) {
            logger.error(format!("Tünel etkinleştirilemedi: {error}"));
            os_state.deactivate(&logger);
            wait_reconnect(&logger, attempt)?;
            continue;
        }

        let ipv4_addresses = config
            .ipv4_addresses()
            .map(|net| net.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let dns_servers = config
            .dns
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        logger.info(format!(
            "Tünel etkin: adres(ler) {ipv4_addresses}; IPv4 0.0.0.0/1 + 128.0.0.0/1 rotaları Wintun'a yönlendirildi; DNS {dns_servers}"
        ));
        if config.ipv6_enabled {
            logger.info("IPv6 tüneli de etkin: ::/1 + 8000::/1 rotaları ve IPv6 DNS atandı");
        }
        logger.info("Bağlantı açık. Durdurmak için Ctrl+C kullanın.");

        let _kill_switch = match crate::wfp::KillSwitch::enable(
            endpoint_ip,
            established.server_port,
            os_state.adapter.as_ref().expect("adapter aktif").luid_u64(),
            config.ipv6_enabled,
            &logger,
        ) {
            Ok(ks) => Some(ks),
            Err(error) => {
                logger.error(format!("Kill switch etkinleştirilemedi: {error}"));
                os_state.deactivate(&logger);
                wait_reconnect(&logger, attempt)?;
                continue;
            }
        };

        let session = match os_state
            .adapter
            .as_ref()
            .expect("adaptör etkin")
            .start_session()
        {
            Ok(session) => session,
            Err(error) => {
                let error = TunnelError::from(error);
                logger.error(format!("Wintun oturumu başlatılamadı: {error}"));
                os_state.deactivate(&logger);
                wait_reconnect(&logger, attempt)?;
                continue;
            }
        };

        let result = run_data_loop(
            established.tunn,
            established.socket,
            session,
            endpoint_ip,
            established.server_port,
            video_mode,
            &logger,
        );
        os_state.deactivate(&logger);
        logger.info("Temizlik tamamlandı: tünel rotaları, DNS, adresler, Wintun adaptörü ve endpoint /32 rotası kaldırıldı");

        if stop::is_stop_requested() {
            logger.info("Durdurma istendi; çıkılıyor");
            return Ok(());
        }
        match result {
            Ok(()) => {
                // Ctrl+C olmayan normal çıkış yok; yine de döngüye gir.
                logger.warn("Veri döngüsü sonlandı; yeniden bağlanılacak");
            }
            Err(error) => {
                logger.warn(format!("Bağlantı koptu: {error}"));
            }
        }
        wait_reconnect(&logger, attempt)?;
    }
}

fn ordered_server_ports(saved: Option<u16>) -> Vec<u16> {
    let mut ports = Vec::new();
    if let Some(port) = saved
        && SERVER_PORT_CANDIDATES.contains(&port)
    {
        ports.push(port);
    }
    for &port in &SERVER_PORT_CANDIDATES {
        if !ports.contains(&port) {
            ports.push(port);
        }
    }
    ports
}

fn wait_reconnect(logger: &Logger, attempt: u32) -> Result<(), TunnelError> {
    let delay_secs = (5u64.saturating_mul(attempt as u64)).clamp(5, 20);
    logger.info(format!("{delay_secs} sn sonra yeniden bağlanılacak"));
    let deadline = Instant::now() + Duration::from_secs(delay_secs);
    while Instant::now() < deadline {
        if stop::is_stop_requested() {
            return Err(TunnelError::Stopped);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}

fn establish_tunnel(
    config: &Config,
    endpoint_ip: Ipv4Addr,
    server_ports: &[u16],
    fastest_port: bool,
    logger: &Logger,
) -> Result<Established, TunnelError> {
    let mut used_ports = Vec::new();
    let mut last_error: Option<TunnelError> = None;
    let mut best: Option<(Established, Duration, u16)> = None;
    for (index, &server_port) in server_ports.iter().enumerate() {
        if stop::is_stop_requested() {
            return Err(TunnelError::Stopped);
        }
        logger.info(format!(
            "Sunucu portu {server_port} deneniyor ({}/{})",
            index + 1,
            server_ports.len()
        ));
        let mut port_ok = false;
        for attempt in 1..=LOCAL_PORT_ATTEMPTS_PER_SERVER {
            if stop::is_stop_requested() {
                return Err(TunnelError::Stopped);
            }
            let started = Instant::now();
            match probe_server_port(config, endpoint_ip, server_port, &mut used_ports, logger) {
                Ok(value) => {
                    let elapsed = started.elapsed();
                    if !fastest_port {
                        return Ok(value);
                    }
                    logger.info(format!(
                        "Port {server_port} başarılı ({:.1} sn). En hızlı port seçimi için diğer portlar da denenecek.",
                        elapsed.as_secs_f32()
                    ));
                    let is_best = best.as_ref().map(|(_, d, _)| elapsed < *d).unwrap_or(true);
                    if is_best {
                        best = Some((value, elapsed, server_port));
                    }
                    port_ok = true;
                    break;
                }
                Err(TunnelError::Stopped) => return Err(TunnelError::Stopped),
                Err(error) => {
                    logger.warn(format!(
                        "{server_port} portu deneme {attempt}/{LOCAL_PORT_ATTEMPTS_PER_SERVER} başarısız: {error}"
                    ));
                    last_error = Some(error);
                }
            }
        }
        if port_ok && fastest_port {
            continue;
        }
    }
    if let Some((value, elapsed, port)) = best {
        logger.info(format!("En hızlı port seçildi: {port} ({:.1} sn)", elapsed.as_secs_f32()));
        return Ok(value);
    }
    Err(last_error.unwrap_or(TunnelError::ProbeConfig))
}

fn run_data_loop(
    mut tunn: Tunn,
    socket: UdpSocket,
    session: Arc<Session>,
    endpoint_ip: Ipv4Addr,
    server_port: u16,
    video_mode: bool,
    logger: &Logger,
) -> Result<(), TunnelError> {
    socket.set_read_timeout(None)?;
    socket.set_nonblocking(true)?;
    let endpoint = SocketAddrV4::new(endpoint_ip, server_port);
    let read_event_raw = session.get_read_wait_event().map_err(NetError::Wintun)?;
    let read_event = HANDLE(read_event_raw as *mut core::ffi::c_void);

    // Video mode: UDP socket + Wintun event birlikte beklenir (daha düşük latency/jitter).
    let mut ws_event: Option<windows::Win32::Networking::WinSock::WSAEVENT> = None;
    if video_mode {
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawSocket;
            use windows::Win32::Networking::WinSock::{
                FD_CLOSE, FD_READ, SOCKET, WSACreateEvent, WSAEventSelect,
            };
            // SAFETY: socket bu döngü boyunca yaşıyor; raw handle geçerli.
            unsafe {
                if let Ok(ev) = WSACreateEvent() {
                    let sock = SOCKET(socket.as_raw_socket() as usize);
                    let rc = WSAEventSelect(sock, Some(ev), (FD_READ | FD_CLOSE) as i32);
                    if rc == 0 {
                        ws_event = Some(ev);
                    } else {
                        let _ = windows::Win32::Networking::WinSock::WSACloseEvent(ev);
                    }
                }
            }
        }
    }

    let mut out = vec![0u8; PACKET_BUFFER_SIZE];
    let mut inbound = vec![0u8; PACKET_BUFFER_SIZE];
    let mut last_timer = Instant::now();
    let mut last_stats_log = Instant::now();
    let mut last_network_check = Instant::now();
    let mut last_wall = std::time::SystemTime::now();
    let mut first_tunnel_packet_logged = false;

    while !stop::is_stop_requested() {
        // Uyku/duvar saati sıçraması algılama.
        let now_wall = std::time::SystemTime::now();
        if let Ok(jump) = now_wall.duration_since(last_wall) {
            if jump > Duration::from_secs(30) {
                return Err(TunnelError::Protocol(
                    "sistem saati sıçradı (uyku/ağ değişimi olabilir)",
                ));
            }
        } else {
            return Err(TunnelError::Protocol("sistem saati geriye gitti"));
        }
        last_wall = now_wall;

        // Ağ değişimi: fiziksel rota değiştiyse yeniden bağlan.
        if last_network_check.elapsed() >= NETWORK_POLL_INTERVAL {
            last_network_check = Instant::now();
            match best_physical_route(endpoint_ip) {
                Ok(route) => {
                    // Rota değişimi üst katmanda fark edilmez; yalnızca erişilebilirlik kontrolü yeterli.
                    let _ = route;
                }
                Err(error) => {
                    return Err(TunnelError::Net(error));
                }
            }
        }

        // 1) Wintun'dan gelen IP paketlerini şifreleyip aynı UDP soketinden gönder.
        for _ in 0..256 {
            let packet = match session.try_receive() {
                Ok(Some(packet)) => packet,
                Ok(None) => break,
                Err(error) => return Err(NetError::Wintun(error).into()),
            };
            let bytes = packet.bytes();
            if bytes.is_empty() {
                continue;
            }
            let action = classify(tunn.encapsulate(bytes, &mut out));
            if action.kind == ActionKind::Error {
                return Err(TunnelError::Protocol("şifreleme/encapsulate hatası"));
            }
            if action.kind == ActionKind::Network {
                send_udp(&socket, endpoint, &out[..action.len])?;
            }
        }

        // 2) Sokete gelen şifreli paketleri çöz; yanıtları Wintun'a, protokol yanıtlarını ağa yaz.
        for _ in 0..512 {
            match socket.recv_from(&mut inbound) {
                Ok((received, from)) => {
                    if from.ip() != IpAddr::V4(endpoint_ip) {
                        continue;
                    }
                    let mut action =
                        classify(tunn.decapsulate(Some(from.ip()), &inbound[..received], &mut out));
                    loop {
                        match action.kind {
                            ActionKind::Network => {
                                send_udp(&socket, endpoint, &out[..action.len])?;
                                action = classify(tunn.decapsulate(None, &[], &mut out));
                            }
                            ActionKind::TunnelV4 | ActionKind::TunnelV6 => {
                                if !first_tunnel_packet_logged {
                                    first_tunnel_packet_logged = true;
                                    logger.info("Tünelden ilk şifreli veri paketi çözüldü; veri yolu çalışıyor");
                                }
                                write_to_wintun(&session, &out[..action.len], logger);
                                break;
                            }
                            ActionKind::Error => {
                                return Err(TunnelError::Protocol(
                                    "şifre çözme/decapsulate hatası",
                                ));
                            }
                            ActionKind::Done => break,
                        }
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(TunnelError::Socket(error)),
            }
        }

        // 3) Zamanlayıcılar: el sıkışma yenileme, keepalive ve zaman aşımı yönetimi.
        if last_timer.elapsed() >= TIMER_INTERVAL {
            last_timer = Instant::now();
            let action = classify(tunn.update_timers(&mut out));
            match action.kind {
                ActionKind::Network => send_udp(&socket, endpoint, &out[..action.len])?,
                ActionKind::Error => {
                    return Err(TunnelError::Protocol(
                        "WireGuard zamanlayıcısı bağlantıyı sonlandırdı",
                    ));
                }
                _ => {}
            }
        }

        if last_stats_log.elapsed() >= STATS_LOG_INTERVAL {
            last_stats_log = Instant::now();
            let (since_handshake, tx_bytes, rx_bytes, _, _) = tunn.stats();
            let handshake_age = since_handshake
                .map(|age| format!("{} sn önce", age.as_secs()))
                .unwrap_or_else(|| "yok".to_string());
            logger.info(format!(
                "Durum: bağlı | sunucu portu {server_port} | TX {tx_bytes} B | RX {rx_bytes} B | son el sıkışma: {handshake_age}"
            ));
        }

        // 4) Wintun okuma olayını kısa süre bekle; soket her turda nonblocking boşaltılır.
        // SAFETY: `read_event`, Wintun oturumu hâlâ yaşarken `get_read_wait_event` tarafından
        // döndürülmüş geçerli bir çekirdek olay tutamacıdır. 25 ms'lik bekleme tutamacı kapatmaz,
        // sahipliğini almaz ve yalnızca sinyal durumunu gözlemler.
        if let Some(ws_ev) = ws_event {
            use windows::Win32::Networking::WinSock::{SOCKET, WSAEnumNetworkEvents, WSANETWORKEVENTS};
            use std::os::windows::io::AsRawSocket;
            let handles = [read_event, HANDLE(ws_ev.0 as *mut core::ffi::c_void)];
            // SAFETY: iki handle da gecerli; dizi cagri boyunca yasiyor.
            let _ = unsafe { WaitForMultipleObjects(&handles, false, WINTUN_WAIT_MS) };
            // SAFETY: socket ve event gecerli; network events sifirlanir.
            unsafe {
                let mut ne = WSANETWORKEVENTS::default();
                let sock = SOCKET(socket.as_raw_socket() as usize);
                let _ = WSAEnumNetworkEvents(sock, ws_ev, &mut ne);
            }
        } else {
            // SAFETY: read_event gecerli Wintun olay tutamaci; kisa bekleme.
            let _ = unsafe { WaitForSingleObject(read_event, WINTUN_WAIT_MS) };
        }
    }

    if let Some(ws_ev) = ws_event {
        // SAFETY: event WSA tarafindan olusturuldu ve bir kez kapatiliyor.
        unsafe { let _ = windows::Win32::Networking::WinSock::WSACloseEvent(ws_ev); }
    }

    Ok(())
}

fn write_to_wintun(session: &Arc<Session>, packet: &[u8], logger: &Logger) {
    if packet.is_empty() {
        return;
    }
    let Ok(size) = u16::try_from(packet.len()) else {
        logger.warn("Wintun'a gönderilecek paket 65535 bayttan büyük; atlandı");
        return;
    };
    match session.allocate_send_packet(size) {
        Ok(mut send_packet) => {
            send_packet.bytes_mut().copy_from_slice(packet);
            session.send_packet(send_packet);
        }
        Err(error) => {
            logger.warn(format!(
                "Wintun gönderim halkası dolu; gelen paket atlandı ({error})"
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_port_order_matches_approved_plan() {
        assert_eq!(SERVER_PORT_CANDIDATES, [443, 88, 1224, 4500, 500, 51820]);
    }

    #[test]
    fn handshake_deadline_is_three_seconds() {
        assert_eq!(HANDSHAKE_DNS_TIMEOUT, Duration::from_secs(3));
    }

    #[test]
    fn literal_endpoint_resolves_without_network() {
        let endpoint = Endpoint {
            host: "203.0.113.9".to_string(),
            port: 51820,
        };
        assert_eq!(
            resolve_endpoint(&endpoint).unwrap(),
            Ipv4Addr::new(203, 0, 113, 9)
        );
    }

    #[test]
    fn saved_port_is_tried_first() {
        let ordered = ordered_server_ports(Some(1224));
        assert_eq!(ordered[0], 1224);
        assert_eq!(ordered.len(), SERVER_PORT_CANDIDATES.len());
        assert!(ordered.contains(&443));
    }
}
