use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use ipnet::{Ipv4Net, Ipv6Net};
use thiserror::Error;
use windows::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToGuid, CreateIpForwardEntry2, CreateUnicastIpAddressEntry,
    DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_IPV6,
    DNS_SETTING_NAMESERVER, DeleteIpForwardEntry2, DeleteUnicastIpAddressEntry, FlushIpNetTable2,
    GetBestRoute2, GetIpInterfaceEntry, IP_ADDRESS_PREFIX, InitializeIpForwardEntry,
    InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry, MIB_IPFORWARD_ROW2,
    MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW, SetInterfaceDnsSettings, SetIpInterfaceEntry,
};
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, IpDadStatePreferred,
    IpPrefixOriginManual, IpSuffixOriginManual, MIB_IPPROTO_NETMGMT, NlroManual, SOCKADDR_IN,
    SOCKADDR_IN6, SOCKADDR_IN6_0, SOCKADDR_INET,
};
use windows::core::{GUID, PWSTR};
use wintun::{Adapter, Session, Wintun};

pub const ADAPTER_NAME: &str = "Wisp";
const ADAPTER_TYPE: &str = "Wisp";
/// Wintun halka tamponu: 2 MiB, gÃ¼Ã§-of-iki ve izin verilen aralÄ±kta.
const RING_CAPACITY: u32 = 0x20_0000;
const ERROR_NOT_FOUND_CODE: u32 = 1168;

#[derive(Debug, Error)]
pub enum NetError {
    #[error(
        "wintun.dll yÃ¼rÃ¼tÃ¼lebilir dosyanÄ±n yanÄ±nda bulunamadÄ±; DLL Ã§alÄ±ÅŸma zamanÄ±nda indirilmez"
    )]
    WintunMissing,
    #[error("yÃ¼rÃ¼tÃ¼lebilir dosyanÄ±n konumu belirlenemedi")]
    ExePath,
    #[error("wintun.dll yÃ¼klenemedi: {0}")]
    WintunLoad(String),
    #[error("Wintun iÅŸlemi baÅŸarÄ±sÄ±z: {0}")]
    Wintun(#[from] wintun::Error),
    #[error("{operation} baÅŸarÄ±sÄ±z (Windows hata kodu {code})")]
    Windows { operation: &'static str, code: u32 },
    #[error("Wintun adaptÃ¶rÃ¼ baÅŸka bir bileÅŸen tarafÄ±ndan hÃ¢lÃ¢ kullanÄ±lÄ±yor")]
    AdapterInUse,
    #[error("eski {ADAPTER_NAME} adaptÃ¶rÃ¼ aÃ§Ä±lamadÄ± veya silinemedi (Windows hata kodu {0})")]
    StaleAdapter(u32),
}

const ERROR_OBJECT_ALREADY_EXISTS: u32 = 5010;

fn check(
    code: windows::Win32::Foundation::WIN32_ERROR,
    operation: &'static str,
) -> Result<(), NetError> {
    if code.0 == 0 {
        Ok(())
    } else {
        Err(NetError::Windows {
            operation,
            code: code.0,
        })
    }
}

fn check_allow_exists(
    code: windows::Win32::Foundation::WIN32_ERROR,
    operation: &'static str,
) -> Result<(), NetError> {
    if code.0 == 0 || code.0 == ERROR_OBJECT_ALREADY_EXISTS {
        Ok(())
    } else {
        Err(NetError::Windows {
            operation,
            code: code.0,
        })
    }
}

fn check_cleanup(
    code: windows::Win32::Foundation::WIN32_ERROR,
    operation: &'static str,
) -> Result<(), NetError> {
    if code.0 == 0 || code.0 == ERROR_NOT_FOUND_CODE {
        Ok(())
    } else {
        Err(NetError::Windows {
            operation,
            code: code.0,
        })
    }
}

fn sockaddr_v4(addr: Ipv4Addr) -> SOCKADDR_INET {
    SOCKADDR_INET {
        Ipv4: SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(addr.octets()),
                },
            },
            sin_zero: [0; 8],
        },
    }
}

fn sockaddr_v6(addr: Ipv6Addr) -> SOCKADDR_INET {
    SOCKADDR_INET {
        Ipv6: SOCKADDR_IN6 {
            sin6_family: AF_INET6,
            sin6_port: 0,
            sin6_flowinfo: 0,
            sin6_addr: IN6_ADDR {
                u: IN6_ADDR_0 {
                    Byte: addr.octets(),
                },
            },
            Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
        },
    }
}

/// Wintun DLL'ini yalnÄ±zca yÃ¼rÃ¼tÃ¼lebilir dosyanÄ±n bulunduÄŸu klasÃ¶rden yÃ¼kler.
/// AÄŸ Ã¼zerinden DLL indirme veya sistem klasÃ¶rlerinden arama yapÄ±lmaz.
pub fn load_wintun() -> Result<Wintun, NetError> {
    let exe = std::env::current_exe().map_err(|_| NetError::ExePath)?;
    let directory = exe.parent().ok_or(NetError::ExePath)?;
    let dll_path = directory.join("wintun.dll");
    if !dll_path.is_file() {
        return Err(NetError::WintunMissing);
    }
    // SAFETY: Yol, yÃ¼rÃ¼tÃ¼lebilir dosyanÄ±n bulunduÄŸu klasÃ¶rdeki `wintun.dll` dosyasÄ±na sabitlenmiÅŸtir
    // ve dosyanÄ±n varlÄ±ÄŸÄ± kontrol edilmiÅŸtir. ResmÃ® imzalÄ± DLL paketle birlikte gelir; aÄŸdan
    // yÃ¼kleme yapÄ±lmaz. `load_from_path` DLL'i sÃ¼reÃ§ Ã¶mrÃ¼ boyunca yÃ¼klÃ¼ tutar.
    let wintun = unsafe { wintun::load_from_path(&dll_path) }
        .map_err(|error| NetError::WintunLoad(error.to_string()))?;
    Ok(wintun)
}

/// YalnÄ±zca Ge?it'e ait sabit isimli Wintun adaptÃ¶rÃ¼nÃ¼ sarar; baÅŸka adaptÃ¶rlere dokunmaz.
pub struct WintunAdapter {
    adapter: Arc<Adapter>,
}

impl WintunAdapter {
    /// Ã–nceki Ã§Ã¶kmeden kalmÄ±ÅŸ olabilecek kendi adaptÃ¶rÃ¼mÃ¼zÃ¼ siler, ardÄ±ndan yenisini oluÅŸturur.
    pub fn create() -> Result<Self, NetError> {
        let wintun = load_wintun()?;
        remove_stale_adapter(&wintun, ADAPTER_NAME)?;

        let adapter = Adapter::create(&wintun, ADAPTER_NAME, ADAPTER_TYPE, None)?;
        Ok(Self { adapter })
    }

    pub fn luid(&self) -> NET_LUID_LH {
        let raw = self.adapter.get_luid();
        // SAFETY: `wintun` crate'inin kullandÄ±ÄŸÄ± windows-sys `NET_LUID_LH` ile buradaki windows
        // `NET_LUID_LH`, aynÄ± C ABI'sine sahip `#[repr(C)]` 64 bitlik birliklerdir ve ikisinde de
        // `Value: u64` alanÄ± aynÄ± ofsttedir. Wintun tarafÄ±ndan dÃ¶ndÃ¼rÃ¼len deÄŸer okunup aynÄ± bit
        // dÃ¼zeniyle windows tÃ¼rÃ¼ne kopyalanÄ±r; iÅŸaretÃ§i veya sahiplik aktarÄ±lmaz.
        let value = unsafe { raw.Value };
        NET_LUID_LH { Value: value }
    }

    pub fn luid_u64(&self) -> u64 {
        // SAFETY: Aynı ABI düzenine sahip 64-bit birleşim; bit düzeyi kopya.
        unsafe { self.adapter.get_luid().Value }
    }

    pub fn interface_index(&self) -> Result<u32, NetError> {
        // Wintun sarmalayÄ±cÄ±sÄ± dizini LUID'den Ã¶nbelleÄŸe alÄ±r; netsh Ã§aÄŸrÄ±lmaz.
        Ok(self.adapter.get_adapter_index()?)
    }

    pub fn guid(&self) -> Result<GUID, NetError> {
        let luid = self.luid();
        let mut guid = GUID::zeroed();
        // SAFETY: `luid`, Wintun adaptÃ¶rÃ¼nÃ¼n geÃ§erli LUID'sinin kopyasÄ±dÄ±r; `guid` Ã§aÄŸrÄ± sÃ¼resince
        // geÃ§erli ve yazÄ±labilir bir yerel deÄŸiÅŸkendir. API yalnÄ±zca bu iki iÅŸaretÃ§iyi kullanÄ±r.
        let code = unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) };
        check(code, "ConvertInterfaceLuidToGuid")?;
        Ok(guid)
    }

    pub fn start_session(&self) -> Result<Arc<Session>, NetError> {
        let session = self.adapter.start_session(RING_CAPACITY)?;
        Ok(Arc::new(session))
    }

    /// AdaptÃ¶rÃ¼ tÃ¼ketir. Ã‡aÄŸÄ±ran, tÃ¼m oturum `Arc`'larÄ±nÄ± Ã¶nce dÃ¼ÅŸÃ¼rmelidir.
    pub fn dispose(self) -> Result<(), NetError> {
        match Arc::try_unwrap(self.adapter) {
            Ok(adapter) => Ok(adapter.delete()?),
            Err(_) => Err(NetError::AdapterInUse),
        }
    }
}

/// Önceki çökmelerden kalmış K-Vpn adaptörünü (varsa) kaldırır.
pub fn remove_adapter_if_exists() -> Result<(), NetError> {
    let wintun = match load_wintun() {
        Ok(w) => w,
        Err(NetError::WintunMissing | NetError::ExePath) => return Ok(()),
        Err(e) => return Err(e),
    };
    remove_stale_adapter(&wintun, ADAPTER_NAME)
}

fn remove_stale_adapter(wintun: &Wintun, name: &str) -> Result<(), NetError> {
    let existing = match Adapter::open(wintun, name) {
        Ok(adapter) => adapter,
        Err(_) => return Ok(()),
    };
    match Arc::try_unwrap(existing) {
        Ok(adapter) => adapter.delete().map_err(NetError::Wintun),
        Err(_) => Err(NetError::StaleAdapter(
            windows::Win32::Foundation::ERROR_BUSY.0,
        )),
    }
}

/// Wintun adapt?r?n?n MTU de?erini IP Helper API ile ayarlar (netsh kullan?lmaz).
pub fn set_adapter_mtu(luid: NET_LUID_LH, mtu: u16) -> Result<(), NetError> {
    for family in [AF_INET, AF_INET6] {
        let mut row = MIB_IPINTERFACE_ROW::default();
        // SAFETY: `row`, ?a?r? s?resince ge?erli ve yaz?labilir bir yerel de?i?kendir; API aile
        // alan?n? kullanarak sat?r? ba?lat?r. Sat?r daha sonra ayn? s?re?te doldurulur ve
        // `SetIpInterfaceEntry`'ye yaln?zca ge?erli i?aret?i ge?irilir.
        unsafe { InitializeIpInterfaceEntry(&mut row) };
        row.Family = family;
        row.InterfaceLuid = luid;

        // SAFETY: `row` ba?lat?lm?? ve aile/LUID ile kimliklendirilmi?tir; ?a?r? s?resince
        // ge?erli, yaz?labilir bir i?aret?idir. Ba?ar?s?zl?k (?r. IPv6 y???n? yok) ?a??rana iletilir.
        let code = unsafe { GetIpInterfaceEntry(&mut row) };
        if code.0 != 0 {
            // IPv6 aray?z sat?r? baz? sistemlerde hen?z haz?r olmayabilir; IPv4 hatas? ger?ek hatad?r.
            if family == AF_INET {
                check(code, "GetIpInterfaceEntry (MTU)")?;
            }
            continue;
        }

        row.NlMtu = u32::from(mtu);
        // SAFETY: `row`, `GetIpInterfaceEntry` ile doldurulmus gecerli bir arayuz satiridir;
        // yalnizca MTU ayarlanmistir ve isaretci cagri boyunca gecerlidir.
        let mut code = unsafe { SetIpInterfaceEntry(&mut row) };
        if code.0 == 87 {
            // Bazi Windows surumlerinde GetIpInterfaceEntry ile gelen satir 87 donebiliyor.
            // Minimal satirla yeniden dene.
            let mut row2 = MIB_IPINTERFACE_ROW::default();
            // SAFETY: row2 yerel, yazilabilir; InitializeIpInterfaceEntry alanlari baslatir.
            unsafe { InitializeIpInterfaceEntry(&mut row2) };
            row2.Family = family;
            row2.InterfaceLuid = luid;
            row2.NlMtu = u32::from(mtu);
            // SAFETY: row2 gecerli ve cagri boyunca yasiyor.
            code = unsafe { SetIpInterfaceEntry(&mut row2) };
        }
        if family == AF_INET {
            check(code, "SetIpInterfaceEntry (MTU)")?;
        } else if code.0 != 0 {
            // IPv6 MTU ayari basarisiz olursa IPv4 tuneli icin olumcul degildir.
        }
    }
    Ok(())
}

/// Endpoint'e fiziksel a? ?zerinden giden en iyi rotan?n anl?k g?r?nt?s?.
pub struct PhysicalRoute {
    pub(crate) interface_luid: NET_LUID_LH,
    pub(crate) interface_index: u32,
    pub(crate) next_hop: SOCKADDR_INET,
    pub(crate) metric: u32,
}

impl PhysicalRoute {
    pub(crate) fn next_hop_v4(&self) -> Option<Ipv4Addr> {
        // SAFETY: En iyi rota IPv4 endpoint için sorgulandığından NextHop IPv4 ailesindedir.
        unsafe {
            if self.next_hop.si_family != AF_INET {
                return None;
            }
            Some(Ipv4Addr::from(u32::from_ne_bytes(
                self.next_hop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
            )))
        }
    }
}

/// T?nel rotalar? eklenmeden ?nce endpoint i?in fiziksel aray?z? ve a? ge?idini bulur.
pub fn best_physical_route(endpoint: Ipv4Addr) -> Result<PhysicalRoute, NetError> {
    let destination = sockaddr_v4(endpoint);
    let mut best = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    // SAFETY: `destination`, i?aret?i ge?erlili?i boyunca ya?ayan ba?lat?lm?? bir SOCKADDR_INET'tir.
    // `GetBestRoute2` ??kt? parametreleri `best` ve `source` ?a?r? s?resince ge?erli, yaz?labilir
    // yerel de?i?kenlerdir; iste?e ba?l? giri? i?aret?ileri bilin?li olarak NULL b?rak?lm??t?r.
    let code = unsafe { GetBestRoute2(None, 0, None, &destination, 0, &mut best, &mut source) };
    check(code, "GetBestRoute2")?;

    let route = PhysicalRoute {
        interface_luid: best.InterfaceLuid,
        interface_index: best.InterfaceIndex,
        next_hop: best.NextHop,
        metric: best.Metric,
    };
    // Wintun adapt?r? hen?z rotas?z oldu?undan en iyi rota fiziksel bir aray?ze aittir.
    // Yine de yanl??l?kla t?nel adapt?r?n? se?meyi engellemek i?in aray?z dizini s?f?r olamaz.
    if route.interface_index == 0 {
        return Err(NetError::Windows {
            operation: "GetBestRoute2 (fiziksel aray?z bulunamadı)",
            code: 0,
        });
    }
    Ok(route)
}

pub fn add_endpoint_route(
    endpoint: Ipv4Addr,
    physical: &PhysicalRoute,
) -> Result<MIB_IPFORWARD_ROW2, NetError> {
    let mut row = MIB_IPFORWARD_ROW2::default();
    // SAFETY: `row`, Ã§aÄŸrÄ± sÃ¼resince geÃ§erli ve yazÄ±labilir bir yerel deÄŸiÅŸkendir; API tÃ¼m alanlarÄ±
    // gÃ¼venli varsayÄ±lanlarla baÅŸlatÄ±r, ardÄ±ndan biz gerekli alanlarÄ± aÃ§Ä±kÃ§a doldururuz.
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = physical.interface_luid;
    row.InterfaceIndex = physical.interface_index;
    row.DestinationPrefix = IP_ADDRESS_PREFIX {
        Prefix: sockaddr_v4(endpoint),
        PrefixLength: 32,
    };
    row.NextHop = physical.next_hop;
    row.Metric = physical.metric;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row.Origin = NlroManual;
    add_route(&row)?;
    Ok(row)
}

pub fn delete_endpoint_route(row: &MIB_IPFORWARD_ROW2) -> Result<(), NetError> {
    delete_route(row)
}

/// TÃ¼m IPv4 trafiÄŸini Wintun adaptÃ¶rÃ¼ne yÃ¶nlendiren 0.0.0.0/1 ve 128.0.0.0/1 rotalarÄ±nÄ± ekler.
/// VarsayÄ±lan 0.0.0.0/0 rotasÄ± silinmez veya deÄŸiÅŸtirilmez.
pub fn add_ipv4_tunnel_routes(
    adapter: &WintunAdapter,
    index: u32,
) -> Result<Vec<MIB_IPFORWARD_ROW2>, NetError> {
    let luid = adapter.luid();
    let mut rows = Vec::with_capacity(2);
    for (network, prefix) in [
        (Ipv4Addr::new(0, 0, 0, 0), 1u8),
        (Ipv4Addr::new(128, 0, 0, 0), 1u8),
    ] {
        let row = build_tunnel_route_v4(luid, index, network, prefix);
        if let Err(error) = add_route(&row) {
            for added in rows.iter().rev() {
                let _ = delete_route(added);
            }
            return Err(error);
        }
        rows.push(row);
    }
    Ok(rows)
}

fn build_tunnel_route_v4(
    luid: NET_LUID_LH,
    index: u32,
    network: Ipv4Addr,
    prefix: u8,
) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    // SAFETY: `row` Ã§aÄŸrÄ± sÃ¼resince geÃ§erli, yazÄ±labilir bir yerel deÄŸiÅŸkendir; baÅŸlatma rutini
    // tÃ¼m alanlarÄ± doldurur ve sonrasÄ±nda alanlar aÃ§Ä±kÃ§a atanÄ±r.
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = luid;
    row.InterfaceIndex = index;
    row.DestinationPrefix = IP_ADDRESS_PREFIX {
        Prefix: sockaddr_v4(network),
        PrefixLength: prefix,
    };
    row.NextHop = sockaddr_v4(Ipv4Addr::UNSPECIFIED);
    row.Metric = 0;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row.Origin = NlroManual;
    row
}

pub fn add_ipv6_tunnel_routes(
    adapter: &WintunAdapter,
    index: u32,
) -> Result<Vec<MIB_IPFORWARD_ROW2>, NetError> {
    let luid = adapter.luid();
    let mut rows = Vec::with_capacity(2);
    for (network, prefix) in [
        (Ipv6Addr::UNSPECIFIED, 1u8),
        (Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0), 1u8),
    ] {
        let mut row = MIB_IPFORWARD_ROW2::default();
        // SAFETY: `row` Ã§aÄŸrÄ± sÃ¼resince geÃ§erli, yazÄ±labilir bir yerel deÄŸiÅŸkendir; baÅŸlatma
        // rutini tÃ¼m alanlarÄ± doldurur ve sonrasÄ±nda alanlar aÃ§Ä±kÃ§a atanÄ±r.
        unsafe { InitializeIpForwardEntry(&mut row) };
        row.InterfaceLuid = luid;
        row.InterfaceIndex = index;
        row.DestinationPrefix = IP_ADDRESS_PREFIX {
            Prefix: sockaddr_v6(network),
            PrefixLength: prefix,
        };
        row.NextHop = sockaddr_v6(Ipv6Addr::UNSPECIFIED);
        row.Metric = 0;
        row.Protocol = MIB_IPPROTO_NETMGMT;
        row.Origin = NlroManual;
        if let Err(error) = add_route(&row) {
            for added in rows.iter().rev() {
                let _ = delete_route(added);
            }
            return Err(error);
        }
        rows.push(row);
    }
    Ok(rows)
}

fn add_route(row: &MIB_IPFORWARD_ROW2) -> Result<(), NetError> {
    // SAFETY: `row`, IP Helper tarafÄ±ndan beklenen tam MIB_IPFORWARD_ROW2 yapÄ±sÄ±dÄ±r; Ã§aÄŸrÄ±
    // sÃ¼resince geÃ§erli ve deÄŸiÅŸtirilemez bir referanstÄ±r. API yapÄ±yÄ± kopyalar, saklamaz.
    let code = unsafe { CreateIpForwardEntry2(row) };
    if code.0 == ERROR_OBJECT_ALREADY_EXISTS {
        // Eski/stale aynı rota kalmış olabilir; aynı anahtarla silip bir kez yeniden dene.
        // SAFETY: aynı geçerli row kopyası.
        let _ = unsafe { DeleteIpForwardEntry2(row) };
        let code2 = unsafe { CreateIpForwardEntry2(row) };
        check_allow_exists(code2, "CreateIpForwardEntry2")
    } else {
        check(code, "CreateIpForwardEntry2")
    }
}

pub fn delete_route(row: &MIB_IPFORWARD_ROW2) -> Result<(), NetError> {
    // SAFETY: `row`, daha Ã¶nce CreateIpForwardEntry2 ile eklenmiÅŸ rotanÄ±n birebir kopyasÄ±dÄ±r;
    // Ã§aÄŸrÄ± sÃ¼resince geÃ§erlidir ve API tarafÄ±ndan saklanmaz.
    let code = unsafe { DeleteIpForwardEntry2(row) };
    check_cleanup(code, "DeleteIpForwardEntry2")
}

pub fn add_ipv4_address(
    adapter: &WintunAdapter,
    index: u32,
    net: Ipv4Net,
) -> Result<MIB_UNICASTIPADDRESS_ROW, NetError> {
    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    // SAFETY: `row` Ã§aÄŸrÄ± sÃ¼resince geÃ§erli, yazÄ±labilir bir yerel deÄŸiÅŸkendir; baÅŸlatma rutini
    // tÃ¼m alanlarÄ± doldurur, ardÄ±ndan adres ailesine uygun alanlar aÃ§Ä±kÃ§a atanÄ±r.
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.Address = sockaddr_v4(net.addr());
    row.InterfaceLuid = adapter.luid();
    row.InterfaceIndex = index;
    row.PrefixOrigin = IpPrefixOriginManual;
    row.SuffixOrigin = IpSuffixOriginManual;
    row.ValidLifetime = u32::MAX;
    row.PreferredLifetime = u32::MAX;
    row.OnLinkPrefixLength = net.prefix_len();
    row.SkipAsSource = 0;
    row.DadState = IpDadStatePreferred;
    add_unicast(&row)?;
    Ok(row)
}

pub fn add_ipv6_address(
    adapter: &WintunAdapter,
    index: u32,
    net: Ipv6Net,
) -> Result<MIB_UNICASTIPADDRESS_ROW, NetError> {
    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    // SAFETY: `row` Ã§aÄŸrÄ± sÃ¼resince geÃ§erli, yazÄ±labilir bir yerel deÄŸiÅŸkendir; baÅŸlatma rutini
    // tÃ¼m alanlarÄ± doldurur, ardÄ±ndan adres ailesine uygun alanlar aÃ§Ä±kÃ§a atanÄ±r.
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.Address = sockaddr_v6(net.addr());
    row.InterfaceLuid = adapter.luid();
    row.InterfaceIndex = index;
    row.PrefixOrigin = IpPrefixOriginManual;
    row.SuffixOrigin = IpSuffixOriginManual;
    row.ValidLifetime = u32::MAX;
    row.PreferredLifetime = u32::MAX;
    row.OnLinkPrefixLength = net.prefix_len();
    row.SkipAsSource = 0;
    row.DadState = IpDadStatePreferred;
    add_unicast(&row)?;
    Ok(row)
}

fn add_unicast(row: &MIB_UNICASTIPADDRESS_ROW) -> Result<(), NetError> {
    // SAFETY: `row`, IP Helper tarafÄ±ndan beklenen tam MIB_UNICASTIPADDRESS_ROW yapÄ±sÄ±dÄ±r; Ã§aÄŸrÄ±
    // sÃ¼resince geÃ§erli ve deÄŸiÅŸtirilemez bir referanstÄ±r, API yapÄ±yÄ± kopyalar.
    let code = unsafe { CreateUnicastIpAddressEntry(row) };
    check_allow_exists(code, "CreateUnicastIpAddressEntry")
}

pub fn delete_address(row: &MIB_UNICASTIPADDRESS_ROW) -> Result<(), NetError> {
    // SAFETY: `row`, daha Ã¶nce CreateUnicastIpAddressEntry ile eklenmiÅŸ adresin birebir
    // kopyasÄ±dÄ±r; Ã§aÄŸrÄ± sÃ¼resince geÃ§erlidir ve API tarafÄ±ndan saklanmaz.
    let code = unsafe { DeleteUnicastIpAddressEntry(row) };
    check_cleanup(code, "DeleteUnicastIpAddressEntry")
}

pub fn flush_routes(index: u32, ipv6_enabled: bool) -> Result<(), NetError> {
    // SAFETY: YalnÄ±zca sayÄ±sal arayÃ¼z dizini ve adres ailesi sabiti geÃ§irilir; ham iÅŸaretÃ§i yoktur.
    let code = unsafe { FlushIpNetTable2(AF_INET, index) };
    check(code, "FlushIpNetTable2 (IPv4)")?;
    if ipv6_enabled {
        // SAFETY: YalnÄ±zca sayÄ±sal arayÃ¼z dizini ve adres ailesi sabiti geÃ§irilir; ham iÅŸaretÃ§i yoktur.
        let code = unsafe { FlushIpNetTable2(AF_INET6, index) };
        check(code, "FlushIpNetTable2 (IPv6)")?;
    }
    Ok(())
}

/// Wintun adaptÃ¶rÃ¼ne statik IPv4 (ve isteÄŸe baÄŸlÄ± IPv6) DNS sunucularÄ±nÄ± atar.
/// `netsh` veya harici komut Ã§alÄ±ÅŸtÄ±rÄ±lmaz; IP Helper API'si kullanÄ±lÄ±r.
pub fn set_adapter_dns(guid: GUID, ipv4: &[Ipv4Addr], ipv6: &[Ipv6Addr]) -> Result<(), NetError> {
    if !ipv4.is_empty() {
        let list = ipv4
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        set_dns_servers(guid, &list, false)?;
    }
    if !ipv6.is_empty() {
        let list = ipv6
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        set_dns_servers(guid, &list, true)?;
    }
    Ok(())
}

fn set_dns_servers(guid: GUID, servers: &str, ipv6: bool) -> Result<(), NetError> {
    let mut wide: Vec<u16> = servers.encode_utf16().chain(std::iter::once(0)).collect();
    let settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: u64::from(DNS_SETTING_NAMESERVER | if ipv6 { DNS_SETTING_IPV6 } else { 0 }),
        NameServer: PWSTR(wide.as_mut_ptr()),
        ..Default::default()
    };
    // SAFETY: `guid` geÃ§erli bir Wintun arayÃ¼z GUID'sidir. `settings`, Ã§aÄŸrÄ± sÃ¼resince yaÅŸayan ve
    // `wide` tamponuna iÅŸaret eden NULL sonlu UTF-16 dizesini iÃ§erir; tampon Ã§aÄŸrÄ± bitene kadar
    // taÅŸÄ±nmaz veya deÄŸiÅŸtirilmez. API iÅŸaretÃ§iyi Ã§aÄŸrÄ± sonrasÄ±nda saklamaz.
    let code = unsafe { SetInterfaceDnsSettings(guid, &settings) };
    check(code, "SetInterfaceDnsSettings")
}

/// AdaptÃ¶r silinmeden Ã¶nce DNS ayarlarÄ±nÄ± temizler (IPv4 ve IPv6).
pub fn clear_adapter_dns(guid: GUID) -> Result<(), NetError> {
    for ipv6 in [false, true] {
        let settings = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            Flags: u64::from(DNS_SETTING_NAMESERVER | if ipv6 { DNS_SETTING_IPV6 } else { 0 }),
            NameServer: PWSTR::null(),
            ..Default::default()
        };
        // SAFETY: `guid` geÃ§erli bir Wintun arayÃ¼z GUID'sidir. `settings` Ã§aÄŸrÄ± sÃ¼resince
        // geÃ§erlidir ve NULL `NameServer` ile yalnÄ±zca statik DNS listesini temizler; API
        // ayarlarÄ± Ã§aÄŸrÄ± sonrasÄ±nda saklamaz. IPv6 ayarÄ± henÃ¼z yoksa dÃ¶nen hata yok sayÄ±lÄ±r.
        let code = unsafe { SetInterfaceDnsSettings(guid, &settings) };
        if !ipv6 {
            check_cleanup(code, "SetInterfaceDnsSettings (temizleme)")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sockaddr_layouts_encode_addresses_in_network_order() {
        let v4 = sockaddr_v4(Ipv4Addr::new(203, 0, 113, 7));
        // SAFETY: Birlik `sockaddr_v4` tarafÄ±ndan `AF_INET` etkin alanÄ±yla baÅŸlatÄ±lmÄ±ÅŸtÄ±r;
        // yalnÄ±zca bu etkin alan okunur.
        let bytes = unsafe { v4.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes();
        assert_eq!(bytes, [203, 0, 113, 7]);
        // SAFETY: Etkin birlik alanÄ± `AF_INET` olarak ayarlanmÄ±ÅŸtÄ±r.
        assert_eq!(unsafe { v4.si_family }, AF_INET);

        let v6 = sockaddr_v6(Ipv6Addr::LOCALHOST);
        // SAFETY: Birlik `sockaddr_v6` tarafÄ±ndan `AF_INET6` etkin alanÄ±yla baÅŸlatÄ±lmÄ±ÅŸtÄ±r;
        // yalnÄ±zca bu etkin alan okunur.
        assert_eq!(
            unsafe { v6.Ipv6.sin6_addr.u.Byte },
            Ipv6Addr::LOCALHOST.octets()
        );
        // SAFETY: Etkin birlik alanÄ± `AF_INET6` olarak ayarlanmÄ±ÅŸtÄ±r.
        assert_eq!(unsafe { v6.si_family }, AF_INET6);
    }
}
