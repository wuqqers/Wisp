use std::net::Ipv4Addr;

use windows::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0,
    FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_ALL_SET, FWP_UINT8, FWP_UINT16, FWP_UINT32, FWP_UINT64,
    FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_VALUE0, FWP_VALUE0_0, FWPM_ACTION0, FWPM_ACTION0_0,
    FWPM_CONDITION_FLAGS, FWPM_CONDITION_IP_LOCAL_INTERFACE, FWPM_CONDITION_IP_PROTOCOL,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
    FWPM_FILTER_CONDITION0, FWPM_FILTER0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SESSION0, FWPM_SUBLAYER0,
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmSubLayerAdd0, FwpmTransactionAbort0,
    FwpmTransactionBegin0, FwpmTransactionCommit0,
};
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows::core::{GUID, PWSTR};

use crate::logging::Logger;

const SUBLAYER_KEY: GUID = GUID::from_u128(0x5f2d_8a61_4a39_4a93_9d53_2d0d_2b7f_1c01);
const SUBLAYER_NAME: &str = "Wisp Kill Switch";
const SUBLAYER_DESC: &str = "K-Vpn dinamik kill switch katmanı";

pub struct KillSwitch {
    engine: HANDLE,
}

impl KillSwitch {
    /// Dinamik WFP oturumu açar ve kill switch filtrelerini ekler.
    pub fn enable(
        endpoint_ip: Ipv4Addr,
        endpoint_port: u16,
        tunnel_luid: u64,
        ipv6_enabled: bool,
        logger: &Logger,
    ) -> Result<Self, String> {
        let mut engine: HANDLE = HANDLE::default();
        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };
        // SAFETY: engine geçerli bir out pointer'dır; session bu kapsamda yaşar.
        let status = unsafe { FwpmEngineOpen0(None, RPC_C_AUTHN_WINNT, None, Some(&session), &mut engine) };
        if status != ERROR_SUCCESS.0 {
            return Err(format!("FwpmEngineOpen0 başarısız ({status})"));
        }

        let guard = Self { engine };
        guard.install(endpoint_ip, endpoint_port, tunnel_luid, ipv6_enabled)?;
        logger.info("Kill switch etkin (WFP dinamik oturum)");
        Ok(guard)
    }

    fn install(
        &self,
        endpoint_ip: Ipv4Addr,
        endpoint_port: u16,
        tunnel_luid: u64,
        ipv6_enabled: bool,
    ) -> Result<(), String> {
        // SAFETY: engine geçerli bir WFP oturum tanıtıcısıdır.
        let status = unsafe { FwpmTransactionBegin0(self.engine, 0) };
        if status != ERROR_SUCCESS.0 {
            return Err(format!("FwpmTransactionBegin0 başarısız ({status})"));
        }

        let result = (|| {
            self.add_sublayer()?;
            // IPv4: önce izinler (yüksek ağırlık), sonra blok.
            self.add_permit_loopback_v4()?;
            self.add_permit_tunnel_v4(tunnel_luid)?;
            self.add_permit_endpoint_v4(endpoint_ip, endpoint_port)?;
            self.add_block_all_v4()?;

            if !ipv6_enabled {
                // IPv6 tünel kapalıyken tüm IPv6 çıkışını blokla (sızıntı önleme).
                self.add_block_all_v6()?;
            } else {
                self.add_permit_loopback_v6()?;
                self.add_permit_tunnel_v6(tunnel_luid)?;
                self.add_block_all_v6()?;
            }
            Ok(())
        })();

        match result {
            Ok(()) => {
                // SAFETY: aynı engine üzerinde başlatılmış transaction.
                let status = unsafe { FwpmTransactionCommit0(self.engine) };
                if status != ERROR_SUCCESS.0 {
                    return Err(format!("FwpmTransactionCommit0 başarısız ({status})"));
                }
                Ok(())
            }
            Err(e) => {
                // SAFETY: aynı engine üzerinde başlatılmış transaction.
                unsafe {
                    let _ = FwpmTransactionAbort0(self.engine);
                }
                Err(e)
            }
        }
    }

    fn add_sublayer(&self) -> Result<(), String> {
        let mut name = to_wide(SUBLAYER_NAME);
        let mut desc = to_wide(SUBLAYER_DESC);
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: SUBLAYER_KEY,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                description: PWSTR(desc.as_mut_ptr()),
            },
            flags: 0,
            providerKey: std::ptr::null_mut(),
            providerData: Default::default(),
            weight: 0x4000,
        };
        // SAFETY: sublayer ve wide string'ler çağrı boyunca yaşar.
        let status = unsafe { FwpmSubLayerAdd0(self.engine, &sublayer, None) };
        if status != ERROR_SUCCESS.0 {
            return Err(format!("FwpmSubLayerAdd0 başarısız ({status})"));
        }
        Ok(())
    }

    fn add_filter(
        &self,
        name: &str,
        layer: GUID,
        action_type: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_ACTION_TYPE,
        weight: u8,
        conditions: &mut [FWPM_FILTER_CONDITION0],
    ) -> Result<(), String> {
        let mut name_w = to_wide(name);
        let mut weight_val: u64 = u64::from(weight);
        let filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name_w.as_mut_ptr()),
                description: PWSTR::null(),
            },
            layerKey: layer,
            subLayerKey: SUBLAYER_KEY,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_VALUE0_0 {
                    uint64: &mut weight_val as *mut u64,
                },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: if conditions.is_empty() {
                std::ptr::null_mut()
            } else {
                conditions.as_mut_ptr()
            },
            action: FWPM_ACTION0 {
                r#type: action_type,
                Anonymous: FWPM_ACTION0_0 {
                    filterType: GUID::zeroed(),
                },
            },
            ..Default::default()
        };
        // SAFETY: Filtre, koşul dizisi, isim ve ağırlık değeri çağrı boyunca yaşar.
        let status = unsafe { FwpmFilterAdd0(self.engine, &filter, None, None) };
        if status != ERROR_SUCCESS.0 {
            return Err(format!("FwpmFilterAdd0({name}) başarısız ({status})"));
        }
        Ok(())
    }

    fn add_permit_loopback_v4(&self) -> Result<(), String> {
        let mut cond = [FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_FLAGS,
            matchType: FWP_MATCH_FLAGS_ALL_SET,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT32,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                },
            },
        }];
        self.add_filter(
            "Wisp allow loopback IPv4",
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWP_ACTION_PERMIT,
            250,
            &mut cond,
        )
    }

    fn add_permit_loopback_v6(&self) -> Result<(), String> {
        let mut cond = [FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_FLAGS,
            matchType: FWP_MATCH_FLAGS_ALL_SET,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT32,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                },
            },
        }];
        self.add_filter(
            "Wisp allow loopback IPv6",
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWP_ACTION_PERMIT,
            250,
            &mut cond,
        )
    }

    fn add_permit_tunnel_v4(&self, tunnel_luid: u64) -> Result<(), String> {
        let mut luid = tunnel_luid;
        let mut cond = [FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    uint64: &mut luid as *mut u64,
                },
            },
        }];
        self.add_filter(
            "Wisp allow tunnel IPv4",
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWP_ACTION_PERMIT,
            200,
            &mut cond,
        )
    }

    fn add_permit_endpoint_v4(
        &self,
        endpoint_ip: Ipv4Addr,
        endpoint_port: u16,
    ) -> Result<(), String> {
        let mut addr = FWP_V4_ADDR_AND_MASK {
            // WFP UINT32 IPv4 adresi host-order sayısal değeri bekler.
            addr: u32::from(endpoint_ip),
            mask: u32::MAX,
        };
        let mut cond = [
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_V4_ADDR_MASK,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        v4AddrMask: &mut addr as *mut _,
                    },
                },
            },
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        uint16: endpoint_port,
                    },
                },
            },
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint8: 17 }, // UDP
                },
            },
        ];
        self.add_filter(
            "Wisp allow endpoint UDP",
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWP_ACTION_PERMIT,
            150,
            &mut cond,
        )
    }

    fn add_block_all_v4(&self) -> Result<(), String> {
        self.add_filter(
            "Wisp block all IPv4",
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWP_ACTION_BLOCK,
            1,
            &mut [],
        )
    }

    fn add_permit_tunnel_v6(&self, tunnel_luid: u64) -> Result<(), String> {
        let mut luid = tunnel_luid;
        let mut cond = [FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    uint64: &mut luid as *mut u64,
                },
            },
        }];
        self.add_filter(
            "Wisp allow tunnel IPv6",
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWP_ACTION_PERMIT,
            200,
            &mut cond,
        )
    }

    fn add_block_all_v6(&self) -> Result<(), String> {
        self.add_filter(
            "Wisp block all IPv6",
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWP_ACTION_BLOCK,
            1,
            &mut [],
        )
    }
}

impl Drop for KillSwitch {
    fn drop(&mut self) {
        if !self.engine.is_invalid() {
            // SAFETY: engine bu guard tarafından açılmış geçerli bir tanıtıcıdır.
            unsafe {
                let _ = FwpmEngineClose0(self.engine);
            }
            self.engine = HANDLE::default();
        }
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}
