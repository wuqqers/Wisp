use std::sync::{Arc, Mutex};

/// Basit, iş parçacığı güvenli konsol günlükçüsü. Gizli değerler buraya asla aktarılmaz;
/// çağıranlar yalnızca host, port, sayaç ve durum bilgisi geçirir.
#[derive(Clone, Default)]
pub struct Logger {
    sink: Option<Arc<Mutex<Vec<String>>>>,
    quiet: bool,
}

impl Logger {
    pub fn console() -> Self {
        Self {
            sink: None,
            quiet: false,
        }
    }

    pub fn silent() -> Self {
        Self {
            sink: None,
            quiet: true,
        }
    }

    pub fn with_sink(sink: Arc<Mutex<Vec<String>>>) -> Self {
        Self {
            sink: Some(sink),
            quiet: false,
        }
    }

    fn push(&self, line: String) {
        if let Some(sink) = &self.sink
            && let Ok(mut guard) = sink.lock()
        {
            guard.push(line.clone());
            if guard.len() > 4000 {
                let drop_n = guard.len() - 4000;
                guard.drain(0..drop_n);
            }
        }
        if !self.quiet {
            println!("{}", line);
        }
    }

    fn push_err(&self, line: String) {
        if let Some(sink) = &self.sink
            && let Ok(mut guard) = sink.lock()
        {
            guard.push(line.clone());
            if guard.len() > 4000 {
                let drop_n = guard.len() - 4000;
                guard.drain(0..drop_n);
            }
        }
        if !self.quiet {
            eprintln!("{}", line);
        }
    }

    pub fn info(&self, message: impl AsRef<str>) {
        self.push(format!("[Ge?it] {}", message.as_ref()));
    }

    pub fn warn(&self, message: impl AsRef<str>) {
        self.push_err(format!("[Ge?it UYARI] {}", message.as_ref()));
    }

    pub fn error(&self, message: impl AsRef<str>) {
        self.push_err(format!("[Ge?it HATA] {}", message.as_ref()));
    }

    /// Windows konsolunda Türkçe karakterlerin düzgün görünmesi için UTF-8 kod sayfasını ayarlar.
    pub fn init_console_utf8() {
        #[cfg(windows)]
        {
            use windows::Win32::System::Console::{SetConsoleCP, SetConsoleOutputCP};
            // SAFETY: Sadece prosesin konsol kod sayfasını 65001 (UTF-8) yapar; geçersiz işaretçi kullanılmaz.
            unsafe {
                let _ = SetConsoleOutputCP(65001);
                let _ = SetConsoleCP(65001);
            }
        }
    }
}
