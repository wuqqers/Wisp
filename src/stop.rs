use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
static HANDLER: OnceLock<()> = OnceLock::new();

/// Ctrl+C isteğini işleyen tek seferlik konsol işleyicisini kurar.
/// İşleyici yalnızca atomik bir bayrak yazar; temizlik ağ işçisi tarafından yapılır.
pub fn install_handler() -> Result<(), ctrlc::Error> {
    if HANDLER.get().is_some() {
        return Ok(());
    }
    ctrlc::set_handler(|| {
        STOP_REQUESTED.store(true, Ordering::SeqCst);
    })?;
    let _ = HANDLER.set(());
    Ok(())
}

pub fn reset() {
    STOP_REQUESTED.store(false, Ordering::SeqCst);
}

pub fn request_stop() {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
}

pub fn is_stop_requested() -> bool {
    STOP_REQUESTED.load(Ordering::SeqCst)
}
