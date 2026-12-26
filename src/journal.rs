use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Networking::WinSock::{
    AF_INET, IN_ADDR, IN_ADDR_0, MIB_IPPROTO_NETMGMT, NlroManual, SOCKADDR_IN, SOCKADDR_INET,
};

use crate::logging::Logger;
use crate::win_net;

const KEY_ENDPOINT: &str = "endpoint_v4";
const KEY_IF_INDEX: &str = "if_index";
const KEY_IF_LUID: &str = "if_luid";
const KEY_NEXT_HOP: &str = "next_hop_v4";
const KEY_METRIC: &str = "metric";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Journal {
    pub endpoint_v4: Option<Ipv4Addr>,
    pub if_index: Option<u32>,
    pub if_luid: Option<u64>,
    pub next_hop_v4: Option<Ipv4Addr>,
    pub metric: Option<u32>,
}

impl Journal {
    pub fn for_endpoint_route(
        endpoint_v4: Ipv4Addr,
        if_index: u32,
        if_luid: NET_LUID_LH,
        next_hop_v4: Ipv4Addr,
        metric: u32,
    ) -> Self {
        // SAFETY: NET_LUID_LH aynı ABI'ye sahip 64-bit birleşimdir; Value alanını bit düzeyi okuyoruz.
        let luid_value = unsafe { if_luid.Value };
        Self {
            endpoint_v4: Some(endpoint_v4),
            if_index: Some(if_index),
            if_luid: Some(luid_value),
            next_hop_v4: Some(next_hop_v4),
            metric: Some(metric),
        }
    }

    pub fn load(path: &Path) -> io::Result<Option<Self>> {
        match fs::read_to_string(path) {
            Ok(content) => Ok(Some(parse(&content))),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut out = String::new();
        if let Some(v) = self.endpoint_v4 {
            out.push_str(&format!("{KEY_ENDPOINT}={v}\n"));
        }
        if let Some(v) = self.if_index {
            out.push_str(&format!("{KEY_IF_INDEX}={v}\n"));
        }
        if let Some(v) = self.if_luid {
            out.push_str(&format!("{KEY_IF_LUID}={v}\n"));
        }
        if let Some(v) = self.next_hop_v4 {
            out.push_str(&format!("{KEY_NEXT_HOP}={v}\n"));
        }
        if let Some(v) = self.metric {
            out.push_str(&format!("{KEY_METRIC}={v}\n"));
        }
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, out)?;
        if path.exists() {
            let _ = fs::remove_file(path);
        }
        fs::rename(tmp, path)
    }

    pub fn clear(path: &Path) -> io::Result<()> {
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }
}

fn parse(content: &str) -> Journal {
    let mut j = Journal::default();
    for line in content.lines() {
        let Some((k, v)) = line.trim().split_once('=') else {
            continue;
        };
        match k {
            KEY_ENDPOINT => j.endpoint_v4 = v.parse().ok(),
            KEY_IF_INDEX => j.if_index = v.parse().ok(),
            KEY_IF_LUID => j.if_luid = v.parse().ok(),
            KEY_NEXT_HOP => j.next_hop_v4 = v.parse().ok(),
            KEY_METRIC => j.metric = v.parse().ok(),
            _ => {}
        }
    }
    j
}

pub fn default_journal_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    Some(exe.parent()?.join("wisp-journal.txt"))
}

/// Çökme sonrası kalmış olabilecek OS durumunu en iyi çabayla temizler.
pub fn recover(path: &Path, logger: &Logger) {
    let journal = match Journal::load(path) {
        Ok(Some(j)) => j,
        Ok(None) => return,
        Err(error) => {
            logger.warn(format!("Journal okunamadı: {error}"));
            return;
        }
    };

    logger.warn("Önceki oturumdan kalan journal bulundu; temizlik deneniyor");

    // Önce adaptörü kaldır (adres/route/DNS bağları da gider).
    if let Err(error) = win_net::remove_adapter_if_exists() {
        logger.warn(format!("Eski K-Vpn adaptörü temizlenemedi: {error}"));
    }

    // Endpoint /32 rotasını kaldırmayı dene.
    if let (Some(endpoint), Some(if_index), Some(if_luid), Some(next_hop), Some(metric)) = (
        journal.endpoint_v4,
        journal.if_index,
        journal.if_luid,
        journal.next_hop_v4,
        journal.metric,
    ) {
        let luid = NET_LUID_LH { Value: if_luid };
        let mut row = windows::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_ROW2::default();
        // SAFETY: yerel değişken, başlatılıp alanları dolduruluyor.
        unsafe { windows::Win32::NetworkManagement::IpHelper::InitializeIpForwardEntry(&mut row) };
        row.InterfaceLuid = luid;
        row.InterfaceIndex = if_index;
        row.DestinationPrefix = windows::Win32::NetworkManagement::IpHelper::IP_ADDRESS_PREFIX {
            Prefix: SOCKADDR_INET {
                Ipv4: SOCKADDR_IN {
                    sin_family: AF_INET,
                    sin_port: 0,
                    sin_addr: IN_ADDR {
                        S_un: IN_ADDR_0 {
                            S_addr: u32::from_ne_bytes(endpoint.octets()),
                        },
                    },
                    sin_zero: [0; 8],
                },
            },
            PrefixLength: 32,
        };
        row.NextHop = SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(next_hop.octets()),
                    },
                },
                sin_zero: [0; 8],
            },
        };
        row.Metric = metric;
        row.Protocol = MIB_IPPROTO_NETMGMT;
        row.Origin = NlroManual;
        if let Err(error) = win_net::delete_route(&row) {
            logger.warn(format!("Eski endpoint rotası temizlenemedi: {error}"));
        }
    }

    let _ = Journal::clear(path);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_roundtrip_fields() {
        let j =
            parse("endpoint_v4=1.2.3.4\nif_index=5\nif_luid=123\nnext_hop_v4=1.2.3.1\nmetric=25\n");
        assert_eq!(j.endpoint_v4, Some(Ipv4Addr::new(1, 2, 3, 4)));
        assert_eq!(j.if_index, Some(5));
        assert_eq!(j.if_luid, Some(123));
        assert_eq!(j.next_hop_v4, Some(Ipv4Addr::new(1, 2, 3, 1)));
        assert_eq!(j.metric, Some(25));
    }
}
