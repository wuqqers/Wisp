//! K-Vpn: Wintun ve boringtun tabanlı, resmî WireGuard istemcisinden bağımsız WireGuard istemcisi.
//!
//! Aşama 1 kapsamı: yapılandırma ayrıştırma/doğrulama, rastgele jitter paketleri, tek UDP soketiyle
//! el sıkışma, tünel içi gerçek DNS doğrulaması, Wintun adaptörü, /32 endpoint rotası, /1 tünel
//! rotaları, adaptör DNS'i ve Ctrl+C/temizlik akışı.

pub mod cli;
pub mod config;
pub mod dns_probe;
pub mod gui;
pub mod journal;
pub mod logging;
pub mod obfuscation;
pub mod secure_store;
pub mod state;
pub mod stop;
pub mod tunnel;
pub mod wfp;
pub mod win_net;
