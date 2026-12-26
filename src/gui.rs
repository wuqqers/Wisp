use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui;
use egui::text::{LayoutJob, TextFormat};
use egui::{
    Align2, Color32, FontFamily, FontId, Painter, Pos2, Rect, Response, Sense, Stroke, StrokeKind,
    Ui, WidgetInfo, WidgetType, pos2, vec2,
};
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

use crate::config::Config;
use crate::logging::Logger;
use crate::secure_store;
use crate::stop;
use crate::tunnel;

// ---------------------------------------------------------------------------
// Colors. Translucent values are premultiplied.
// ---------------------------------------------------------------------------

const BG: Color32 = Color32::from_rgb(30, 25, 22);
const BG_WARM: Color32 = Color32::from_rgb(41, 29, 22);
const BG_DEEP: Color32 = Color32::from_rgb(26, 22, 19);
const MENU_BG: Color32 = Color32::from_rgb(44, 37, 33);
const TITLEBAR: Color32 = Color32::from_rgba_premultiplied(8, 7, 6, 115);
const SURFACE: Color32 = Color32::from_rgba_premultiplied(14, 13, 12, 14);
const SURFACE_HOVER: Color32 = Color32::from_rgba_premultiplied(26, 24, 22, 26);
const LOG_BG: Color32 = Color32::from_rgba_premultiplied(7, 6, 5, 148);
const BORDER: Color32 = Color32::from_rgba_premultiplied(26, 22, 20, 26);
const BORDER_STRONG: Color32 = Color32::from_rgba_premultiplied(41, 36, 32, 41);

const TEXT: Color32 = Color32::from_rgb(245, 242, 239);
const TEXT2: Color32 = Color32::from_rgb(168, 159, 151);
const TEXT3: Color32 = Color32::from_rgb(117, 109, 102);
const LOG_TEXT: Color32 = Color32::from_rgb(207, 198, 190);

const ACCENT: Color32 = Color32::from_rgb(249, 115, 22);
const ACCENT_HOVER: Color32 = Color32::from_rgb(251, 146, 60);
const ACCENT_ACTIVE: Color32 = Color32::from_rgb(234, 88, 12);
const ACCENT_TEXT: Color32 = Color32::from_rgb(22, 17, 13);
const ACCENT_TINT: Color32 = Color32::from_rgba_premultiplied(35, 16, 3, 36);
const ACCENT_SHADOW: Color32 = Color32::from_rgba_premultiplied(55, 25, 5, 56);

const OFFLINE: Color32 = Color32::from_rgb(120, 113, 108);
const CONNECTING: Color32 = Color32::from_rgb(251, 191, 36);
const CONNECTED: Color32 = Color32::from_rgb(34, 197, 94);

const ERROR: Color32 = Color32::from_rgb(248, 113, 113);
const DANGER_TEXT: Color32 = Color32::from_rgb(252, 165, 165);
const DANGER_BORDER: Color32 = Color32::from_rgba_premultiplied(96, 27, 27, 102);
const DANGER_BORDER_HOVER: Color32 = Color32::from_rgba_premultiplied(156, 44, 44, 166);
const DANGER_TINT: Color32 = Color32::from_rgba_premultiplied(36, 8, 8, 71);
const CLOSE_HOVER: Color32 = Color32::from_rgb(58, 35, 38);
const CLEAR: Color32 = Color32::TRANSPARENT;

// ---------------------------------------------------------------------------
// Layout, in points
// ---------------------------------------------------------------------------

const WIDTH: f32 = 340.0;
const LEFT: f32 = 16.0;
const INNER: f32 = WIDTH - 2.0 * LEFT;
const TITLE_H: f32 = 36.0;

const Y_LABEL: f32 = 52.0;
const Y_FILE: f32 = 74.0;
const Y_OPTIONS: f32 = 114.0;
const Y_MTU: f32 = 142.0;
const Y_ACTION: f32 = 176.0;
const Y_HELPER: f32 = 219.0;
const Y_LINE: f32 = 249.0;
const Y_LOG_HEAD: f32 = 260.0;
const Y_LOG: f32 = 290.0;

const LOG_H: f32 = 132.0;
const HEIGHT_CLOSED: f32 = 298.0;
const LOG_DRAWER: f32 = 140.0;
const SETTINGS_H: f32 = 96.0;
const CHOOSE_W: f32 = 98.0;

const MAX_LOG_LINES: usize = 1000;
/// Five rows are the most that fit below the field with the log closed.
const MAX_RECENT: usize = 5;

fn regular(size: f32) -> FontId {
    FontId::new(size, FontFamily::Proportional)
}

fn semibold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("semibold".into()))
}

fn mono(size: f32) -> FontId {
    FontId::new(size, FontFamily::Monospace)
}

fn setup_look(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let mut add = |name: &str, file: &str| -> bool {
        match std::fs::read(format!(r"C:\Windows\Fonts\{file}")) {
            Ok(bytes) => {
                fonts
                    .font_data
                    .insert(name.to_owned(), Arc::new(egui::FontData::from_owned(bytes)));
                true
            }
            Err(_) => false,
        }
    };
    let has_regular = add("segoe", "segoeui.ttf");
    let has_semibold = add("segoe-semibold", "seguisb.ttf");
    let has_mono = add("consolas", "consola.ttf");

    if has_regular {
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "segoe".to_owned());
    }
    if has_mono {
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .insert(0, "consolas".to_owned());
    }
    // This family must always exist, even without the font file.
    let mut strong = fonts
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    if has_semibold {
        strong.insert(0, "segoe-semibold".to_owned());
    }
    fonts
        .families
        .insert(FontFamily::Name("semibold".into()), strong);
    ctx.set_fonts(fonts);

    ctx.set_theme(egui::ThemePreference::Dark);
    ctx.style_mut_of(egui::Theme::Dark, |style| {
        let v = &mut style.visuals;
        v.panel_fill = BG;
        v.window_fill = BG;
        v.extreme_bg_color = BG_DEEP;
        v.widgets.noninteractive.fg_stroke.color = TEXT;
        v.selection.bg_fill = Color32::from_rgb(120, 53, 15);
        v.selection.stroke.color = ACCENT_HOVER;
    });
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum ConnState {
    Disconnected,
    Connecting,
    Connected,
}

impl ConnState {
    fn word(self) -> &'static str {
        match self {
            Self::Disconnected => "Offline",
            Self::Connecting => "Connecting",
            Self::Connected => "Connected",
        }
    }

    fn color(self) -> Color32 {
        match self {
            Self::Disconnected => OFFLINE,
            Self::Connecting => CONNECTING,
            Self::Connected => CONNECTED,
        }
    }
}

struct Notice {
    text: &'static str,
    error: bool,
}

struct LogEntry {
    time: String,
    text: String,
    error: bool,
}

/// Reads the connection state from a tunnel log line.
/// These strings must match what the tunnel module writes.
fn extract_after<'a>(s: &'a str, needle: &str) -> Option<&'a str> {
    let i = s.find(needle)?;
    Some(&s[i + needle.len()..])
}

fn infer_state(line: &str) -> Option<ConnState> {
    const UP: [&str; 4] = [
        "Tünel etkin",
        "Veri yolu çalışıyor",
        "ilk şifreli veri paketi çözüldü",
        "Durum: bağlı",
    ];
    const PENDING: [&str; 4] = [
        "Bağlantı koptu",
        "yeniden bağlanılacak",
        "Bağlantı denemesi #",
        "Durduruluyor",
    ];
    if UP.iter().any(|s| line.contains(s)) {
        Some(ConnState::Connected)
    } else if PENDING.iter().any(|s| line.contains(s)) {
        Some(ConnState::Connecting)
    } else {
        None
    }
}

fn push_line(sink: &Mutex<Vec<String>>, line: impl Into<String>) {
    if let Ok(mut lines) = sink.lock() {
        lines.push(line.into());
    }
}

// ---------------------------------------------------------------------------
// App
// ---------------------------------------------------------------------------

pub fn run() -> eframe::Result<()> {
    let icon = egui::IconData {
        rgba: mark_rgba(None),
        width: ICON_SIZE,
        height: ICON_SIZE,
    };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Wisp")
            .with_icon(icon)
            .with_inner_size([WIDTH, HEIGHT_CLOSED])
            .with_decorations(false)
            .with_resizable(false)
            .with_maximize_button(false),
        ..Default::default()
    };
    eframe::run_native(
        "Wisp",
        options,
        Box::new(|cc| {
            setup_look(&cc.egui_ctx);
            Ok(Box::new(App::new()?))
        }),
    )
}

struct App {
    config: Option<PathBuf>,
    recent: Vec<PathBuf>,
    recent_open: bool,
    has_saved: bool,
    save_copy: bool,
    mtu_input: String,
    video_mode: bool,
    settings_open: bool,
    elevated: bool,

    status: ConnState,
    stopping: bool,
    was_connected: bool,
    connected_since: Option<Instant>,
    notice: Option<Notice>,
    worker: Option<thread::JoinHandle<bool>>,

    /// Raw lines from the worker. Drained every frame.
    sink: Arc<Mutex<Vec<String>>>,
    /// Masked lines, ready to show or copy.
    log: VecDeque<LogEntry>,
    log_open: bool,
    copied_at: Option<Instant>,

    tray: TrayIcon,
    tray_show: MenuItem,
    tray_connect: MenuItem,
    tray_disconnect: MenuItem,
    tray_quit: MenuItem,
    tray_status: Option<ConnState>,
    tray_flags: Option<(bool, bool, bool)>,

    visible: bool,
    exit_requested: bool,
    window_height: f32,
}

impl App {
    fn new() -> Result<Self, String> {
        let tray_show = MenuItem::new("Hide", true, None);
        let tray_connect = MenuItem::new("Connect", false, None);
        let tray_disconnect = MenuItem::new("Disconnect", false, None);
        let tray_quit = MenuItem::new("Quit", true, None);

        let menu = Menu::new();
        let err = |e: tray_icon::menu::Error| e.to_string();
        menu.append(&tray_show).map_err(err)?;
        menu.append(&PredefinedMenuItem::separator()).map_err(err)?;
        menu.append(&tray_connect).map_err(err)?;
        menu.append(&tray_disconnect).map_err(err)?;
        menu.append(&PredefinedMenuItem::separator()).map_err(err)?;
        menu.append(&tray_quit).map_err(err)?;

        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("Wisp — Offline")
            .with_icon(tray_icon_for(ConnState::Disconnected)?)
            .build()
            .map_err(|e| e.to_string())?;

        let ui_state = load_ui_state();
        let app = Self {
            config: ui_state.last,
            recent: ui_state.recent,
            recent_open: false,
            has_saved: saved_copy_exists(),
            save_copy: false,
            mtu_input: "1280".to_owned(),
            video_mode: false,
            settings_open: false,
            elevated: win::is_elevated(),
            status: ConnState::Disconnected,
            stopping: false,
            was_connected: false,
            connected_since: None,
            notice: None,
            worker: None,
            sink: Arc::new(Mutex::new(Vec::new())),
            log: VecDeque::new(),
            log_open: false,
            copied_at: None,
            tray,
            tray_show,
            tray_connect,
            tray_disconnect,
            tray_quit,
            tray_status: None,
            tray_flags: None,
            visible: true,
            exit_requested: false,
            window_height: 0.0,
        };
        app.note("Wisp ready");
        if app.has_saved {
            app.note("Protected copy found");
        }
        Ok(app)
    }

    fn note(&self, msg: impl Into<String>) {
        push_line(&self.sink, msg);
    }

    // --- Connection --------------------------------------------------------

    fn start_connect(&mut self) {
        if self.worker.is_some() {
            return;
        }
        let Some(path) = self.config.clone() else {
            return;
        };
        self.notice = None;

        if self.save_copy && !is_protected(&path) {
            match import_config_dpapi(&path) {
                Ok(_) => {
                    self.has_saved = true;
                    self.note("Protected copy saved");
                }
                Err(e) => {
                    self.note(format!("Error: {e}"));
                    self.notice = Some(Notice {
                        text: "Couldn't save the copy. Check the log.",
                        error: true,
                    });
                    return;
                }
            }
        }

        self.note(format!("Starting {}", display_name(&path)));
        self.pump_log();
        self.status = ConnState::Connecting;
        self.stopping = false;
        self.was_connected = false;
        self.connected_since = None;
        stop::reset();

        let mtu_override = self.mtu_input.trim().parse::<u16>().ok().filter(|v| (576..=1500).contains(v));
        let video_mode = self.video_mode;
        let sink = self.sink.clone();
        self.worker = Some(thread::spawn(move || {
            let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
                let config = match load_config_auto(&path) {
                    Ok(config) => config,
                    Err(e) => {
                        push_line(&sink, format!("Error: {e}"));
                        return false;
                    }
                };
                push_line(&sink, "Config loaded");
                let _ = stop::install_handler();
                let logger = Logger::with_sink(sink.clone());
                match tunnel::connect(&config, tunnel::ConnectOptions { mtu_override, video_mode }, logger) {
                    Ok(()) => {
                        push_line(&sink, "Stopped");
                        true
                    }
                    Err(e) => {
                        push_line(&sink, format!("Error: {e}"));
                        false
                    }
                }
            }));
            result.unwrap_or_else(|_| {
                push_line(&sink, "Error: worker stopped unexpectedly");
                false
            })
        }));
    }

    fn request_disconnect(&mut self) {
        if self.worker.is_none() || self.stopping {
            return;
        }
        self.stopping = true;
        self.note("Stop requested");
        stop::request_stop();
    }

    /// Moves new lines into the visible log and updates the state from them.
    fn pump_log(&mut self) {
        let fresh = match self.sink.lock() {
            Ok(mut lines) => std::mem::take(&mut *lines),
            Err(poisoned) => std::mem::take(&mut *poisoned.into_inner()),
        };
        for line in fresh {
            if self.worker.is_some()
                && !self.stopping
                && let Some(state) = infer_state(&line)
            {
                self.set_live_state(state);
            }
            let (time, text) = split_time(&line);
            self.log.push_back(LogEntry {
                time: time.map_or_else(win::local_time, str::to_owned),
                text: mask_sensitive(text),
                error: text.starts_with("Error:"),
            });
        }
        while self.log.len() > MAX_LOG_LINES {
            self.log.pop_front();
        }
    }

    fn set_live_state(&mut self, state: ConnState) {
        if state == ConnState::Connected {
            self.was_connected = true;
            self.connected_since.get_or_insert_with(Instant::now);
        } else {
            self.connected_since = None;
        }
        self.status = state;
    }

    fn reap_worker(&mut self) {
        if !self.worker.as_ref().is_some_and(|h| h.is_finished()) {
            return;
        }
        let ok = self
            .worker
            .take()
            .and_then(|h| h.join().ok())
            .unwrap_or(false);
        self.pump_log();

        let requested = self.stopping || stop::is_stop_requested();
        let error = |text| Some(Notice { text, error: true });
        self.notice = match (ok, requested) {
            (true, true) => None,
            (true, false) => Some(Notice {
                text: "Disconnected",
                error: false,
            }),
            (false, true) => error("Stopped with an error. Check the log."),
            (false, false) if self.was_connected => error("Connection ended. Check the log."),
            (false, false) => error("Couldn't connect. Check the log."),
        };
        self.status = ConnState::Disconnected;
        self.connected_since = None;
        self.stopping = false;
    }

    // --- Config ------------------------------------------------------------

    fn choose_file(&mut self) {
        if let Some(path) = rfd::FileDialog::new()
            .add_filter("WireGuard config", &["conf"])
            .pick_file()
        {
            self.note(format!("Selected {}", display_name(&path)));
            remember_config(&mut self.config, &mut self.recent, path);
            self.notice = None;
        }
    }

    fn use_saved(&mut self) {
        self.has_saved = saved_copy_exists();
        if self.has_saved {
            if let Some(path) = default_imported_path() {
                remember_config(&mut self.config, &mut self.recent, path);
            }
            self.notice = None;
            self.note("Using saved copy");
        } else {
            self.notice = Some(Notice {
                text: "Saved copy not found",
                error: true,
            });
        }
    }

    // --- Window and tray ---------------------------------------------------

    fn on_screen(&self, ctx: &egui::Context) -> bool {
        self.visible && !ctx.input(|i| i.viewport().minimized.unwrap_or(false))
    }

    fn set_visible(&mut self, ctx: &egui::Context, visible: bool) {
        self.visible = visible;
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(visible));
        if visible {
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }
    }

    fn handle_tray_events(&mut self, ctx: &egui::Context) {
        while let Ok(event) = MenuEvent::receiver().try_recv() {
            if event.id == self.tray_show.id() {
                let show = !self.on_screen(ctx);
                self.set_visible(ctx, show);
            } else if event.id == self.tray_connect.id() {
                self.start_connect();
            } else if event.id == self.tray_disconnect.id() {
                self.request_disconnect();
            } else if event.id == self.tray_quit.id() {
                self.exit_requested = true;
                if self.worker.is_some() {
                    self.request_disconnect();
                    self.set_visible(ctx, true);
                } else {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }
    }

    fn handle_close(&mut self, ctx: &egui::Context) {
        let closing = ctx.input(|i| i.viewport().close_requested());
        if self.exit_requested && self.worker.is_none() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        } else if closing {
            // Hide to tray, or wait for the tunnel to stop before leaving.
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            if !self.exit_requested {
                self.set_visible(ctx, false);
            }
        }
    }

    fn sync_tray(&mut self, ctx: &egui::Context) {
        if self.tray_status != Some(self.status) {
            self.tray_status = Some(self.status);
            let _ = self
                .tray
                .set_tooltip(Some(format!("Wisp — {}", self.status.word())));
            if let Ok(icon) = tray_icon_for(self.status) {
                let _ = self.tray.set_icon(Some(icon));
            }
        }
        let flags = (
            self.on_screen(ctx),
            self.worker.is_none() && self.config.is_some(),
            self.worker.is_some() && !self.stopping,
        );
        if self.tray_flags != Some(flags) {
            self.tray_flags = Some(flags);
            self.tray_show.set_text(if flags.0 { "Hide" } else { "Show" });
            self.tray_connect.set_enabled(flags.1);
            self.tray_disconnect.set_enabled(flags.2);
        }
    }

    // --- Drawing -----------------------------------------------------------

    fn draw(&mut self, ui: &mut Ui, log_t: f32, settings_t: f32, draw_border: bool) {
        let window = ui.max_rect();
        paint_background(ui.painter(), window);
        let origin = window.min;
        let lower = origin + vec2(0.0, SETTINGS_H * settings_t);

        self.draw_titlebar(ui, origin);
        self.draw_config(ui, origin);
        self.draw_settings_inline(ui, origin, settings_t);
        self.draw_action(ui, lower);
        self.draw_log(ui, lower, log_t);
        // Drawn last, so it sits on top of everything else.
        self.draw_recent_popup(ui, origin);

        if draw_border {
            ui.painter().rect_stroke(
                window,
                0.0,
                Stroke::new(1.0f32, BORDER_STRONG),
                StrokeKind::Inside,
            );
        }
    }

    fn draw_titlebar(&mut self, ui: &Ui, o: Pos2) {
        let bar = area(o, 0.0, 0.0, WIDTH, TITLE_H);
        let drag = ui.interact(bar, ui.id().with("titlebar"), Sense::drag());
        if drag.drag_started() {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::StartDrag);
        }

        let painter = ui.painter().clone();
        painter.rect_filled(bar, 0.0, TITLEBAR);
        painter.hline(
            bar.x_range(),
            bar.bottom() - 0.5,
            Stroke::new(1.0f32, BORDER),
        );

        let cy = bar.center().y;
        paint_mark(&painter, pos2(bar.left() + 14.0, cy - 7.0), 14.0 / 16.0);
        painter.text(
            pos2(bar.left() + 36.0, cy),
            Align2::LEFT_CENTER,
            "Wisp",
            semibold(13.0),
            TEXT,
        );

        // The pill hugs its text, so the gap to the buttons never changes.
        let label = painter.text(
            pos2(bar.right() - 98.0, cy),
            Align2::RIGHT_CENTER,
            self.status.word(),
            regular(12.0),
            TEXT2,
        );
        let mut dot = self.status.color();
        if self.status == ConnState::Connecting {
            let time = ui.input(|i| i.time);
            let wave = (time * std::f64::consts::TAU / 1.1).cos() as f32;
            dot = dot.gamma_multiply(0.7 + 0.3 * wave);
        }
        painter.circle_filled(pos2(label.left() - 9.5, cy), 3.5, dot);

        let settings = area(o, WIDTH - 90.0, 6.0, 26.0, 24.0);
        let settings_resp = ui.interact(settings, ui.id().with("settings_btn"), Sense::click());
        let settings_hot = settings_resp.hovered() || self.settings_open;
        let settings_bg = if settings_hot { SURFACE_HOVER } else { CLEAR };
        painter.rect_filled(settings, 4.0, settings_bg);
        painter.text(settings.center(), Align2::CENTER_CENTER, "⚙", regular(13.0), if settings_hot { TEXT } else { TEXT2 });
        if settings_resp.clicked() { self.settings_open = !self.settings_open; }
        settings_resp.on_hover_text("Settings / stats");

        let minimize = area(o, WIDTH - 62.0, 6.0, 26.0, 24.0);
        if window_button(ui, minimize, "Minimize", false) {
            ui.ctx()
                .send_viewport_cmd(egui::ViewportCommand::Minimized(true));
        }
        let close = area(o, WIDTH - 34.0, 6.0, 26.0, 24.0);
        if window_button(ui, close, "Hide to tray", true) {
            let ctx = ui.ctx().clone();
            self.set_visible(&ctx, false);
        }
    }

    fn draw_config(&mut self, ui: &mut Ui, o: Pos2) {
        let idle = self.worker.is_none();
        let painter = ui.painter().clone();

        painter.text(
            o + vec2(LEFT, Y_LABEL + 8.0),
            Align2::LEFT_CENTER,
            "Config",
            regular(11.5),
            TEXT2,
        );

        // The field is a dropdown once there is another config to switch to.
        let field = field_rect(o);
        let has_menu = self.recent.iter().any(|p| self.config.as_ref() != Some(p));
        let name = self.config.as_deref().map(display_name);
        let shown = name.as_deref().unwrap_or("No file selected");
        let field_clicked = button(ui, field, "file", "", &FIELD, idle, shown);

        let color = match (&name, idle) {
            (None, _) => TEXT3,
            (Some(_), true) => TEXT,
            (Some(_), false) => TEXT2,
        };
        let arrow_space = if has_menu { 18.0 } else { 0.0 };
        painter.text(
            pos2(field.left() + 10.0, field.center().y),
            Align2::LEFT_CENTER,
            fit_middle(
                &painter,
                shown,
                regular(12.5),
                field.width() - 20.0 - arrow_space,
            ),
            regular(12.5),
            color,
        );
        if has_menu {
            let c = pos2(field.right() - 14.0, field.center().y);
            let dy = if self.recent_open { -1.75 } else { 1.75 };
            let arrow = if idle { TEXT2 } else { TEXT3 };
            painter.add(egui::Shape::line(
                vec![c + vec2(-3.5, -dy), c + vec2(0.0, dy), c + vec2(3.5, -dy)],
                Stroke::new(1.3f32, arrow),
            ));
        }
        if self.recent_open {
            painter.rect_stroke(
                field,
                6.0,
                Stroke::new(1.0f32, ACCENT_HOVER),
                StrokeKind::Inside,
            );
        }

        let choose_rect = area(o, field.right() - o.x + 8.0, Y_FILE, CHOOSE_W, 32.0);
        let choose = button(
            ui,
            choose_rect,
            "choose",
            "Choose .conf",
            &SECONDARY,
            idle,
            "Choose .conf",
        );

        let using_saved = self.config.as_deref().is_some_and(is_protected);
        if checkbox(
            ui,
            o + vec2(LEFT, Y_OPTIONS),
            "Save protected copy",
            self.save_copy && !using_saved,
            idle && !using_saved,
        ) {
            self.save_copy = !self.save_copy;
        }

        // Text lines up with the right edge; the hover area extends past it.
        let link_w = text_width(&painter, "Use saved", regular(12.0)) + 12.0;
        let link_rect = area(o, LEFT + INNER + 6.0 - link_w, Y_OPTIONS, link_w, 22.0);
        let can_use = idle && self.has_saved && !using_saved;
        let load = button(
            ui,
            link_rect,
            "saved",
            "Use saved",
            &LINK,
            can_use,
            "Use saved",
        );

        if checkbox(
            ui,
            o + vec2(LEFT, Y_MTU - 2.0),
            "Video mode (auto optimize)",
            self.video_mode,
            idle,
        ) {
            self.video_mode = !self.video_mode;
        }

        if field_clicked && has_menu {
            self.recent_open = !self.recent_open;
        } else if choose || field_clicked {
            self.recent_open = false;
            self.choose_file();
        } else if load {
            self.recent_open = false;
            self.use_saved();
        }
    }

    fn draw_settings_inline(&mut self, ui: &mut Ui, o: Pos2, t: f32) {
        if t <= 0.01 {
            return;
        }
        let top = o.y + Y_MTU + 24.0;
        let h = SETTINGS_H * t;
        let rect = Rect::from_min_size(pos2(o.x + LEFT, top), vec2(INNER, h - 6.0));
        ui.set_clip_rect(rect);

        let p = ui.painter().clone();
        let y = top;
        p.text(pos2(rect.left(), y + 8.0), Align2::LEFT_CENTER, "MTU", regular(11.5), TEXT2);
        let mtu_rect = Rect::from_min_size(pos2(rect.left() + 34.0, y - 2.0), vec2(62.0, 24.0));
        let mtu_resp = ui.put(
            mtu_rect,
            egui::TextEdit::singleline(&mut self.mtu_input)
                .desired_width(54.0)
                .font(regular(12.0))
                .hint_text("1280"),
        );
        if mtu_resp.changed() {
            self.mtu_input.retain(|c| c.is_ascii_digit());
            self.mtu_input.truncate(4);
        }
        p.text(pos2(rect.left() + 104.0, y + 8.0), Align2::LEFT_CENTER, "Video mode: auto fallback", regular(10.5), TEXT3);

        let (tx, rx, hs, port) = self.latest_stats();
        p.text(pos2(rect.left(), y + 34.0), Align2::LEFT_CENTER, format!("Download: {rx}    Upload: {tx}"), regular(11.0), TEXT2);
        p.text(pos2(rect.left(), y + 54.0), Align2::LEFT_CENTER, format!("Last handshake: {hs}"), regular(11.0), TEXT2);
        p.text(pos2(rect.left(), y + 74.0), Align2::LEFT_CENTER, format!("Server port: {port}"), regular(11.0), TEXT2);

        ui.set_clip_rect(ui.max_rect());
    }

    fn latest_stats(&self) -> (String, String, String, String) {
        let mut tx = "-".to_string();
        let mut rx = "-".to_string();
        let mut hs = "-".to_string();
        let mut port = "-".to_string();
        for entry in self.log.iter().rev() {
            let t = &entry.text;
            if t.contains("TX ") && t.contains("RX ") {
                // example: Durum: bağlı | sunucu portu 500 | TX 123 B | RX 456 B | son el sıkışma: 10 sn önce
                if let Some(v) = extract_after(t, "TX ") { tx = v.split_whitespace().take(2).collect::<Vec<_>>().join(" "); }
                if let Some(v) = extract_after(t, "RX ") { rx = v.split_whitespace().take(2).collect::<Vec<_>>().join(" "); }
                if let Some(v) = extract_after(t, "son el sıkışma: ") { hs = v.trim().to_string(); }
                if let Some(v) = extract_after(t, "sunucu portu ") { port = v.split('|').next().unwrap_or("-").trim().to_string(); }
                break;
            }
        }
        (tx, rx, hs, port)
    }

    fn draw_recent_popup(&mut self, ui: &Ui, o: Pos2) {
        const ROW: f32 = 28.0;
        const PAD: f32 = 4.0;

        if !self.recent_open {
            return;
        }
        let escape = ui.input(|i| i.key_pressed(egui::Key::Escape));
        if escape || self.worker.is_some() || self.recent.is_empty() {
            self.recent_open = false;
            return;
        }

        let field = field_rect(o);
        let items: Vec<&PathBuf> = self.recent.iter().take(MAX_RECENT).collect();
        let menu = Rect::from_min_size(
            pos2(field.left(), field.bottom() + 4.0),
            vec2(field.width(), items.len() as f32 * ROW + PAD * 2.0),
        );

        // Covers the controls underneath, so they don't react through the menu.
        let menu_id = ui.id().with("recent-menu");
        let _ = ui.interact(menu, menu_id, Sense::click());

        let painter = ui.painter();
        let shadow = egui::Shadow {
            offset: [0, 6],
            blur: 16,
            spread: 0,
            color: Color32::from_black_alpha(110),
        };
        painter.add(shadow.as_shape(menu, 6.0));
        painter.rect(
            menu,
            6.0,
            MENU_BG,
            Stroke::new(1.0f32, BORDER_STRONG),
            StrokeKind::Inside,
        );

        let mut picked: Option<PathBuf> = None;
        for (i, path) in items.iter().enumerate() {
            let row = Rect::from_min_size(
                pos2(menu.left() + PAD, menu.top() + PAD + i as f32 * ROW),
                vec2(menu.width() - PAD * 2.0, ROW),
            );
            // Add the folder when two files share a name.
            let name = display_name(path);
            let same = items.iter().filter(|p| display_name(p) == name).count();
            let folder = path.parent().and_then(|p| p.file_name());
            let label = match folder {
                Some(folder) if same > 1 => format!("{name} ({})", folder.to_string_lossy()),
                _ => name,
            };

            let selected = self.config.as_ref() == Some(*path);
            let resp = ui.interact(row, menu_id.with(i), Sense::click());
            resp.widget_info(|| WidgetInfo::selected(WidgetType::Button, true, selected, &label));
            if resp.hovered() || resp.has_focus() {
                painter.rect_filled(row, 4.0, SURFACE_HOVER);
            }
            painter.text(
                pos2(row.left() + 6.0, row.center().y),
                Align2::LEFT_CENTER,
                fit_middle(painter, &label, regular(12.5), row.width() - 30.0),
                regular(12.5),
                TEXT,
            );
            if selected {
                let c = pos2(row.right() - 11.0, row.center().y);
                painter.add(egui::Shape::line(
                    vec![c + vec2(-3.5, 0.2), c + vec2(-1.0, 2.7), c + vec2(3.5, -2.4)],
                    Stroke::new(1.5f32, ACCENT_HOVER),
                ));
            }
            if resp.clicked() {
                picked = Some(path.to_path_buf());
            }
        }

        let clicked_outside = ui.input(|i| {
            i.pointer.any_click()
                && i.pointer
                    .interact_pos()
                    .is_some_and(|p| !menu.contains(p) && !field.contains(p))
        });

        if let Some(path) = picked {
            self.recent_open = false;
            if path.exists() {
                self.note(format!("Selected {}", display_name(&path)));
                remember_config(&mut self.config, &mut self.recent, path);
                self.notice = None;
            } else {
                self.recent.retain(|p| p != &path);
                save_ui_state(self.config.as_ref(), &self.recent);
                self.notice = Some(Notice {
                    text: "That file no longer exists",
                    error: true,
                });
            }
        } else if clicked_outside {
            self.recent_open = false;
        }
    }

    fn draw_action(&mut self, ui: &Ui, o: Pos2) {
        let rect = area(o, LEFT, Y_ACTION, INNER, 36.0);
        let (label, skin, enabled) = match self.status {
            _ if self.stopping => ("Stopping…", &NEUTRAL, false),
            ConnState::Disconnected => ("Connect", &PRIMARY, self.config.is_some()),
            ConnState::Connecting => ("Cancel", &NEUTRAL, true),
            ConnState::Connected => ("Disconnect", &DANGER, true),
        };
        if self.status == ConnState::Disconnected && enabled {
            let shadow = egui::Shadow {
                offset: [0, 4],
                blur: 14,
                spread: 0,
                color: ACCENT_SHADOW,
            };
            ui.painter().add(shadow.as_shape(rect, 7.0));
        }
        let clicked = button(ui, rect, "action", label, skin, enabled, label);

        let (text, error) = self.helper();
        ui.painter().text(
            o + vec2(LEFT, Y_HELPER + 8.0),
            Align2::LEFT_CENTER,
            text,
            regular(11.5),
            if error { ERROR } else { TEXT2 },
        );

        if clicked {
            if self.status == ConnState::Disconnected {
                self.start_connect();
            } else {
                self.request_disconnect();
            }
        }
    }

    fn helper(&self) -> (String, bool) {
        if self.stopping {
            return ("Closing the connection…".to_owned(), false);
        }
        let text = match self.status {
            ConnState::Connected => {
                let secs = self.connected_since.map_or(0, |t| t.elapsed().as_secs());
                return (
                    format!(
                        "Active {:02}:{:02}:{:02}",
                        secs / 3600,
                        secs / 60 % 60,
                        secs % 60
                    ),
                    false,
                );
            }
            ConnState::Connecting if self.was_connected => "Traffic paused until reconnected",
            ConnState::Connecting => "Starting tunnel…",
            ConnState::Disconnected => {
                if let Some(notice) = &self.notice {
                    return (notice.text.to_owned(), notice.error);
                }
                if self.config.is_none() {
                    "Select a .conf file to start"
                } else if !self.elevated {
                    "Run as administrator to connect"
                } else {
                    "Ready"
                }
            }
        };
        (text.to_owned(), false)
    }

    fn draw_log(&mut self, ui: &mut Ui, o: Pos2, log_t: f32) {
        ui.painter().hline(
            egui::Rangef::new(o.x + LEFT, o.x + LEFT + INNER),
            o.y + Y_LINE + 0.5,
            Stroke::new(1.0f32, BORDER),
        );

        // Toggle
        let toggle = area(o, LEFT, Y_LOG_HEAD, 48.0, 22.0);
        let resp = ui.interact(toggle, ui.id().with("log-toggle"), Sense::click());
        let open = self.log_open;
        resp.widget_info(|| {
            WidgetInfo::selected(WidgetType::CollapsingHeader, true, open, "Logs")
        });
        focus_ring(ui.painter(), &resp, toggle, 4);
        let color = if resp.hovered() { TEXT } else { TEXT2 };
        let center = pos2(toggle.left() + 5.0, toggle.center().y);
        let (sin, cos) = (log_t * std::f32::consts::FRAC_PI_2).sin_cos();
        let turn = |x: f32, y: f32| center + vec2(x * cos - y * sin, x * sin + y * cos);
        ui.painter().add(egui::Shape::line(
            vec![turn(-1.5, -3.0), turn(1.5, 0.0), turn(-1.5, 3.0)],
            Stroke::new(1.3f32, color),
        ));
        ui.painter().text(
            pos2(toggle.left() + 15.0, toggle.center().y),
            Align2::LEFT_CENTER,
            "Logs",
            regular(12.0),
            color,
        );
        if resp.clicked() {
            self.log_open = !self.log_open;
        }

        if open {
            let has_lines = !self.log.is_empty();
            let copied = self
                .copied_at
                .is_some_and(|t| t.elapsed() < Duration::from_secs(1));
            let copy_label = if copied { "Copied" } else { "Copy" };
            let copy = area(o, LEFT + INNER - 104.0, Y_LOG_HEAD, 54.0, 22.0);
            if button(ui, copy, "copy", copy_label, &MINI, has_lines, "Copy log") {
                let lines: Vec<String> = self
                    .log
                    .iter()
                    .map(|l| format!("{}  {}", l.time, l.text))
                    .collect();
                ui.ctx().copy_text(lines.join("\n"));
                self.copied_at = Some(Instant::now());
            }
            let clear = area(o, LEFT + INNER - 44.0, Y_LOG_HEAD, 44.0, 22.0);
            if button(ui, clear, "clear", "Clear", &MINI, has_lines, "Clear log") {
                self.log.clear();
            }
        }

        if log_t > 0.0 {
            let rect = area(o, LEFT, Y_LOG, INNER, LOG_H);
            ui.painter().rect(
                rect,
                6.0,
                LOG_BG,
                Stroke::new(1.0f32, BORDER),
                StrokeKind::Inside,
            );
            let inner = rect.shrink2(vec2(10.0, 8.0));
            let mut child = ui.new_child(egui::UiBuilder::new().max_rect(inner));
            egui::ScrollArea::vertical()
                .id_salt("log")
                .stick_to_bottom(true)
                .auto_shrink([false, false])
                .min_scrolled_height(inner.height())
                .max_height(inner.height())
                .show(&mut child, |ui| self.draw_log_lines(ui));
        }
    }

    fn draw_log_lines(&self, ui: &mut Ui) {
        ui.spacing_mut().item_spacing.y = 3.0;
        if self.log.is_empty() {
            ui.label(
                egui::RichText::new("No activity yet")
                    .font(regular(11.0))
                    .color(TEXT3),
            );
        }
        for line in &self.log {
            let color = if line.error { ERROR } else { LOG_TEXT };
            let mut job = LayoutJob::default();
            job.append(&line.time, 0.0, TextFormat::simple(mono(11.0), TEXT3));
            job.append(&line.text, 6.0, TextFormat::simple(mono(11.0), color));
            ui.add(egui::Label::new(job).wrap());
        }
    }
}

impl eframe::App for App {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        [30.0 / 255.0, 25.0 / 255.0, 22.0 / 255.0, 1.0]
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // winit can restore window styles, so this runs every frame.
        let rounded = win::enforce_chrome();

        self.handle_tray_events(ctx);
        self.pump_log();
        self.reap_worker();
        self.handle_close(ctx);

        let log_t =
            ctx.animate_bool_with_time(egui::Id::new("log-drawer"), self.log_open, 0.14);
        let settings_t =
            ctx.animate_bool_with_time(egui::Id::new("settings-drawer"), self.settings_open, 0.14);
        let height = (HEIGHT_CLOSED + LOG_DRAWER * log_t + SETTINGS_H * settings_t).round();
        if (height - self.window_height).abs() > 0.5 {
            self.window_height = height;
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(vec2(WIDTH, height)));
        }

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(BG))
            .show(ctx, |ui| self.draw(ui, log_t, settings_t, !rounded));

        self.sync_tray(ctx);

        // Tray events and worker logs are polled; the pulsing dot needs more frames.
        let pulsing = self.status == ConnState::Connecting && self.on_screen(ctx);
        ctx.request_repaint_after(Duration::from_millis(if pulsing { 33 } else { 100 }));
    }
}

// ---------------------------------------------------------------------------
// Widgets
// ---------------------------------------------------------------------------

struct Skin {
    fill: Color32,
    hover: Color32,
    active: Color32,
    border: Color32,
    border_hover: Color32,
    text: Color32,
    size: f32,
    strong: bool,
    radius: u8,
}

const PRIMARY: Skin = Skin {
    fill: ACCENT,
    hover: ACCENT_HOVER,
    active: ACCENT_ACTIVE,
    border: CLEAR,
    border_hover: CLEAR,
    text: ACCENT_TEXT,
    size: 13.0,
    strong: true,
    radius: 7,
};

const NEUTRAL: Skin = Skin {
    fill: SURFACE,
    hover: SURFACE_HOVER,
    active: SURFACE,
    border: BORDER_STRONG,
    border_hover: BORDER_STRONG,
    text: TEXT,
    size: 13.0,
    strong: true,
    radius: 7,
};

const DANGER: Skin = Skin {
    fill: SURFACE,
    hover: DANGER_TINT,
    active: SURFACE,
    border: DANGER_BORDER,
    border_hover: DANGER_BORDER_HOVER,
    text: DANGER_TEXT,
    size: 13.0,
    strong: true,
    radius: 7,
};

const SECONDARY: Skin = Skin {
    fill: SURFACE,
    hover: SURFACE_HOVER,
    active: SURFACE,
    border: BORDER,
    border_hover: BORDER_STRONG,
    text: TEXT,
    size: 12.5,
    strong: false,
    radius: 6,
};

const FIELD: Skin = Skin {
    hover: SURFACE,
    ..SECONDARY
};

const LINK: Skin = Skin {
    fill: CLEAR,
    hover: ACCENT_TINT,
    active: CLEAR,
    border: CLEAR,
    border_hover: CLEAR,
    text: ACCENT_HOVER,
    size: 12.0,
    strong: false,
    radius: 4,
};

const MINI: Skin = Skin {
    text: TEXT2,
    size: 11.0,
    radius: 4,
    ..SECONDARY
};

fn area(origin: Pos2, x: f32, y: f32, w: f32, h: f32) -> Rect {
    Rect::from_min_size(origin + vec2(x, y), vec2(w, h))
}

/// The config field. The recent list opens right below it.
fn field_rect(origin: Pos2) -> Rect {
    area(origin, LEFT, Y_FILE, INNER - CHOOSE_W - 8.0, 32.0)
}

fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let (a, b) = (a.to_array(), b.to_array());
    let c = |i: usize| (f32::from(a[i]) + (f32::from(b[i]) - f32::from(a[i])) * t).round() as u8;
    Color32::from_rgba_premultiplied(c(0), c(1), c(2), c(3))
}

/// A button with an exact position. `spoken` is its name for screen readers.
fn button(
    ui: &Ui,
    rect: Rect,
    key: &str,
    label: &str,
    skin: &Skin,
    enabled: bool,
    spoken: &str,
) -> bool {
    let id = ui.id().with(key);
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let resp = ui.interact(rect, id, sense);
    resp.widget_info(|| WidgetInfo::labeled(WidgetType::Button, enabled, spoken));

    let hot = enabled && resp.hovered();
    let t = ui
        .ctx()
        .animate_bool_with_time(id.with("hover"), hot, 0.12);
    let fade = |c: Color32| if enabled { c } else { c.gamma_multiply(0.45) };
    let fill = if enabled && resp.is_pointer_button_down_on() {
        skin.active
    } else {
        mix(skin.fill, skin.hover, t)
    };

    let painter = ui.painter();
    painter.rect(
        rect,
        skin.radius,
        fade(fill),
        Stroke::new(1.0f32, fade(mix(skin.border, skin.border_hover, t))),
        StrokeKind::Inside,
    );
    if !label.is_empty() {
        let font = if skin.strong {
            semibold(skin.size)
        } else {
            regular(skin.size)
        };
        painter.text(
            rect.center(),
            Align2::CENTER_CENTER,
            label,
            font,
            fade(skin.text),
        );
    }
    focus_ring(painter, &resp, rect, skin.radius);
    resp.clicked()
}

fn focus_ring(painter: &Painter, resp: &Response, rect: Rect, radius: u8) {
    if resp.has_focus() {
        painter.rect_stroke(
            rect.expand(1.0),
            radius + 1,
            Stroke::new(1.5f32, ACCENT_HOVER),
            StrokeKind::Outside,
        );
    }
}

fn checkbox(ui: &Ui, pos: Pos2, label: &str, checked: bool, enabled: bool) -> bool {
    let painter = ui.painter();
    let width = 21.0 + text_width(painter, label, regular(12.0));
    let rect = Rect::from_min_size(pos, vec2(width, 22.0));
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let resp = ui.interact(rect, ui.id().with(label), sense);
    resp.widget_info(|| WidgetInfo::selected(WidgetType::Checkbox, enabled, checked, label));

    let fade = |c: Color32| if enabled { c } else { c.gamma_multiply(0.45) };
    let hot = enabled && resp.hovered();
    let cy = rect.center().y;
    let mark = Rect::from_min_size(pos2(rect.left(), cy - 7.0), vec2(14.0, 14.0));
    if checked {
        let fill = if hot { ACCENT_HOVER } else { ACCENT };
        painter.rect_filled(mark, 3.0, fade(fill));
        painter.add(egui::Shape::line(
            vec![
                mark.min + vec2(3.5, 7.2),
                mark.min + vec2(6.0, 9.7),
                mark.min + vec2(10.5, 4.6),
            ],
            Stroke::new(1.6f32, fade(ACCENT_TEXT)),
        ));
    } else {
        painter.rect(
            mark,
            3.0,
            fade(if hot { SURFACE_HOVER } else { SURFACE }),
            Stroke::new(1.0f32, fade(TEXT3)),
            StrokeKind::Inside,
        );
    }
    painter.text(
        pos2(mark.right() + 7.0, cy),
        Align2::LEFT_CENTER,
        label,
        regular(12.0),
        fade(if hot { TEXT } else { TEXT2 }),
    );
    focus_ring(painter, &resp, rect, 3);
    resp.clicked()
}

fn window_button(ui: &Ui, rect: Rect, name: &str, close: bool) -> bool {
    let resp = ui.interact(rect, ui.id().with(name), Sense::click());
    resp.widget_info(|| WidgetInfo::labeled(WidgetType::Button, true, name));
    let (fill, color) = match (resp.hovered(), close) {
        (false, _) => (CLEAR, TEXT2),
        (true, false) => (SURFACE_HOVER, TEXT),
        (true, true) => (CLOSE_HOVER, DANGER_TEXT),
    };
    let painter = ui.painter();
    painter.rect_filled(rect, 4.0, fill);
    let c = rect.center();
    let stroke = Stroke::new(1.2f32, color);
    if close {
        painter.line_segment([c + vec2(-3.0, -3.0), c + vec2(3.0, 3.0)], stroke);
        painter.line_segment([c + vec2(3.0, -3.0), c + vec2(-3.0, 3.0)], stroke);
    } else {
        painter.line_segment([c + vec2(-3.5, 0.0), c + vec2(3.5, 0.0)], stroke);
    }
    focus_ring(painter, &resp, rect, 4);
    resp.clicked()
}

/// Warm light from the top-left corner.
fn paint_background(painter: &Painter, rect: Rect) {
    let mut mesh = egui::Mesh::default();
    mesh.colored_vertex(rect.left_top(), BG_WARM);
    mesh.colored_vertex(rect.right_top(), BG);
    mesh.colored_vertex(rect.left_bottom(), BG);
    mesh.colored_vertex(rect.right_bottom(), BG_DEEP);
    mesh.add_triangle(0, 1, 2);
    mesh.add_triangle(2, 1, 3);
    painter.add(egui::Shape::mesh(mesh));
}

fn text_width(painter: &Painter, text: &str, font: FontId) -> f32 {
    painter
        .layout_no_wrap(text.to_owned(), font, TEXT)
        .size()
        .x
}

/// Shortens in the middle, so the start and the extension stay readable.
fn fit_middle(painter: &Painter, text: &str, font: FontId, max: f32) -> String {
    if text_width(painter, text, font.clone()) <= max {
        return text.to_owned();
    }
    let chars: Vec<char> = text.chars().collect();
    let mut keep = chars.len().min(60);
    while keep > 8 {
        keep -= 1;
        let tail = keep / 2;
        let start: String = chars[..keep - tail].iter().collect();
        let end: String = chars[chars.len() - tail..].iter().collect();
        let short = format!("{start}…{end}");
        if text_width(painter, &short, font.clone()) <= max {
            return short;
        }
    }
    chars[..8.min(chars.len())].iter().collect()
}

// ---------------------------------------------------------------------------
// Mark: three arcs on a 16 x 16 grid
// ---------------------------------------------------------------------------

const MARK: [[(f32, f32); 4]; 3] = [
    [(2.5, 5.5), (5.0, 3.5), (11.0, 3.5), (13.5, 5.5)],
    [(4.5, 8.5), (6.3, 7.0), (9.7, 7.0), (11.5, 8.5)],
    [(6.8, 11.5), (7.5, 10.9), (8.5, 10.9), (9.2, 11.5)],
];

fn paint_mark(painter: &Painter, origin: Pos2, scale: f32) {
    for curve in MARK {
        let points = curve.map(|(x, y)| origin + vec2(x, y) * scale);
        painter.add(egui::epaint::CubicBezierShape::from_points_stroke(
            points,
            false,
            CLEAR,
            Stroke::new(1.5 * scale, ACCENT_HOVER),
        ));
    }
}

const ICON_SIZE: u32 = 32;

/// The mark as icon pixels, with a status dot when a state is given.
fn mark_rgba(state: Option<ConnState>) -> Vec<u8> {
    const STEPS: usize = 40;
    let mut path = Vec::with_capacity(MARK.len() * (STEPS + 1));
    for c in MARK {
        for i in 0..=STEPS {
            let t = i as f32 / STEPS as f32;
            let u = 1.0 - t;
            let w = [u * u * u, 3.0 * u * u * t, 3.0 * u * t * t, t * t * t];
            let x: f32 = (0..4).map(|k| w[k] * c[k].0).sum();
            let y: f32 = (0..4).map(|k| w[k] * c[k].1).sum();
            path.push(((x - 8.0) * 2.5 + 15.5, (y - 7.8) * 2.5 + 15.0));
        }
    }

    let mut rgba = Vec::with_capacity((ICON_SIZE * ICON_SIZE * 4) as usize);
    for py in 0..ICON_SIZE {
        for px in 0..ICON_SIZE {
            let (x, y) = (px as f32, py as f32);
            let near = path
                .iter()
                .map(|(a, b)| ((x - a).powi(2) + (y - b).powi(2)).sqrt())
                .fold(f32::MAX, f32::min);
            let mut alpha = (2.5 - near).clamp(0.0, 1.0);
            let mut color = ACCENT_HOVER;
            if let Some(state) = state {
                let d = ((x - 25.0).powi(2) + (y - 25.0).powi(2)).sqrt();
                let dot = (5.5 - d).clamp(0.0, 1.0);
                // Clear a gap around the dot so it reads on any taskbar.
                alpha *= 1.0 - (7.5 - d).clamp(0.0, 1.0);
                if dot > 0.0 {
                    alpha = dot;
                    color = state.color();
                }
            }
            rgba.extend_from_slice(&[color.r(), color.g(), color.b(), (alpha * 255.0) as u8]);
        }
    }
    rgba
}

fn tray_icon_for(state: ConnState) -> Result<Icon, String> {
    Icon::from_rgba(mark_rgba(Some(state)), ICON_SIZE, ICON_SIZE).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Log text
// ---------------------------------------------------------------------------

/// Splits a leading `12:04:08` or `[12:04:08]` from a line, if there is one.
fn split_time(line: &str) -> (Option<&str>, &str) {
    let body = line.strip_prefix('[').unwrap_or(line);
    let b = body.as_bytes();
    let is_time = b.len() >= 8
        && b[..8].iter().enumerate().all(|(i, c)| match i {
            2 | 5 => *c == b':',
            _ => c.is_ascii_digit(),
        });
    if is_time {
        let rest = body[8..].trim_start_matches([']', ' ']);
        (Some(&body[..8]), rest)
    } else {
        (None, line)
    }
}

const MASK: &str = "***";

/// Hides keys, IP addresses and host names before a line reaches the log.
fn mask_sensitive(line: &str) -> String {
    let no_keys = map_runs(
        line,
        |c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/'),
        |run| (run.len() >= 43).then(|| MASK.to_owned()),
    );
    map_runs(
        &no_keys,
        |c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '/'),
        |run| {
            if is_address(run) {
                return Some(MASK.to_owned());
            }
            let core = run.trim_end_matches(['.', ':']);
            let labelled = core
                .split_once(':')
                .is_some_and(|(_, rest)| is_address(rest));
            (is_address(core) || labelled).then(|| format!("{MASK}{}", &run[core.len()..]))
        },
    )
}

fn map_runs(text: &str, in_run: fn(char) -> bool, map: fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        let end = rest.find(|c: char| !in_run(c)).unwrap_or(rest.len());
        let (run, tail) = rest.split_at(end);
        if !run.is_empty() {
            match map(run) {
                Some(masked) => out.push_str(&masked),
                None => out.push_str(run),
            }
        }
        let next = tail.find(in_run).unwrap_or(tail.len());
        out.push_str(&tail[..next]);
        rest = &tail[next..];
    }
    out
}

fn is_address(text: &str) -> bool {
    const FILE_TYPES: [&str; 8] = ["conf", "dpapi", "exe", "dll", "sys", "log", "rs", "txt"];
    let host = text.split_once('/').map_or(text, |(host, _)| host);
    if host.parse::<IpAddr>().is_ok() || host.parse::<SocketAddr>().is_ok() {
        return true;
    }
    let name = match host.rsplit_once(':') {
        Some((name, port)) if port.parse::<u16>().is_ok() => name,
        _ => host,
    };
    let labels: Vec<&str> = name.split('.').collect();
    let last = labels[labels.len() - 1];
    labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty() && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
        && last.len() >= 2
        && last.chars().all(|c| c.is_ascii_alphabetic())
        && !FILE_TYPES.contains(&last.to_ascii_lowercase().as_str())
}

// ---------------------------------------------------------------------------
// Remembered selection
// ---------------------------------------------------------------------------

#[derive(Default)]
struct UiState {
    last: Option<PathBuf>,
    recent: Vec<PathBuf>,
}

fn ui_state_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    Some(exe.parent()?.join("wisp-ui-state.txt"))
}

fn load_ui_state() -> UiState {
    let mut st = UiState::default();
    let Some(path) = ui_state_path() else {
        return st;
    };
    let Ok(text) = std::fs::read_to_string(path) else {
        return st;
    };
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("last=") {
            st.last = Some(PathBuf::from(v.trim())).filter(|p| p.exists());
        } else if let Some(v) = line.strip_prefix("recent=") {
            let path = PathBuf::from(v.trim());
            if path.exists() && !is_protected(&path) && !st.recent.contains(&path) {
                st.recent.push(path);
            }
        }
    }
    if let Some(last) = st.last.clone()
        && !is_protected(&last)
        && !st.recent.contains(&last)
    {
        st.recent.insert(0, last);
    }
    st.recent.truncate(MAX_RECENT);
    st
}

fn save_ui_state(last: Option<&PathBuf>, recent: &[PathBuf]) {
    let Some(path) = ui_state_path() else {
        return;
    };
    let mut out = String::new();
    if let Some(last) = last {
        out.push_str(&format!("last={}\n", last.display()));
    }
    for path in recent.iter().take(MAX_RECENT) {
        out.push_str(&format!("recent={}\n", path.display()));
    }
    let _ = std::fs::write(path, out);
}

fn remember_config(app_last: &mut Option<PathBuf>, recent: &mut Vec<PathBuf>, path: PathBuf) {
    // The saved copy has its own button, so it stays out of the list.
    if !is_protected(&path) {
        recent.retain(|p| p != &path);
        recent.insert(0, path.clone());
        recent.truncate(MAX_RECENT);
    }
    *app_last = Some(path);
    save_ui_state(app_last.as_ref(), recent);
}

// ---------------------------------------------------------------------------
// Config files
// ---------------------------------------------------------------------------

fn is_protected(path: &Path) -> bool {
    path.extension().and_then(|s| s.to_str()) == Some("dpapi")
}

fn display_name(path: &Path) -> String {
    if is_protected(path) {
        return "Saved copy".to_owned();
    }
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "Config".to_owned())
}

fn default_imported_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    Some(exe.parent()?.join("wisp-imported.conf.dpapi"))
}

fn saved_copy_exists() -> bool {
    default_imported_path().is_some_and(|p| p.exists())
}

fn import_config_dpapi(path: &Path) -> Result<PathBuf, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("Could not read file: {e}"))?;
    let text = String::from_utf8(bytes.clone()).map_err(|_| "Config is not UTF-8".to_string())?;
    let _ = Config::parse(&text).map_err(|e| format!("Invalid config: {e}"))?;
    let protected = secure_store::protect(&bytes)?;
    let out = default_imported_path().ok_or("Could not resolve target path")?;
    std::fs::write(&out, protected).map_err(|e| format!("Could not write file: {e}"))?;
    Ok(out)
}

fn load_config_auto(path: &Path) -> Result<Config, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("Could not read config: {e}"))?;
    let plain = if is_protected(path) {
        secure_store::unprotect(&bytes)?
    } else {
        bytes
    };
    let text = String::from_utf8(plain).map_err(|_| "Config is not UTF-8".to_string())?;
    Config::parse(&text).map_err(|e| format!("Invalid config: {e}"))
}

// ---------------------------------------------------------------------------
// Windows
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, Ordering};

    use windows::Win32::Foundation::{HWND, LPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GWL_STYLE, GetClassNameW, GetWindowLongW, GetWindowTextW,
        GetWindowThreadProcessId, SW_HIDE, SWP_FRAMECHANGED, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER,
        SetWindowLongW, SetWindowPos, ShowWindow, WS_CAPTION, WS_MAXIMIZEBOX, WS_MINIMIZEBOX,
        WS_SYSMENU, WS_THICKFRAME,
    };

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn IsUserAnAdmin() -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetLocalTime(time: *mut u16);
    }

    #[link(name = "dwmapi")]
    unsafe extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: *mut c_void,
            attribute: u32,
            value: *const c_void,
            size: u32,
        ) -> i32;
    }

    static STYLED: AtomicBool = AtomicBool::new(false);
    static ROUNDED: AtomicBool = AtomicBool::new(false);

    pub fn is_elevated() -> bool {
        // SAFETY: takes no arguments and only reads the current process token.
        unsafe { IsUserAnAdmin() != 0 }
    }

    pub fn local_time() -> String {
        // SYSTEMTIME is eight u16 fields; hour, minute and second are 4 to 6.
        let mut t = [0u16; 8];
        // SAFETY: t has the size and alignment of SYSTEMTIME.
        unsafe { GetLocalTime(t.as_mut_ptr()) };
        format!("{:02}:{:02}:{:02}", t[4], t[5], t[6])
    }

    /// Keeps the window frameless and hides this process's console windows.
    /// Returns true when Windows draws the rounded corners and border.
    pub fn enforce_chrome() -> bool {
        // SAFETY: the callback only uses its arguments; lparam is a process id.
        unsafe {
            let _ = EnumWindows(Some(on_window), LPARAM(std::process::id() as isize));
        }
        ROUNDED.load(Ordering::Relaxed)
    }

    unsafe extern "system" fn on_window(hwnd: HWND, lparam: LPARAM) -> windows::core::BOOL {
        let next = windows::core::BOOL(1);
        let mut pid = 0u32;
        // SAFETY: hwnd comes from EnumWindows; pid is a valid out pointer.
        unsafe {
            GetWindowThreadProcessId(hwnd, Some(&mut pid));
        }
        if pid as isize != lparam.0 {
            return next;
        }

        let mut buf = [0u16; 64];
        // SAFETY: buf is a valid writable buffer.
        let len = unsafe { GetClassNameW(hwnd, &mut buf) }.max(0) as usize;
        let class = String::from_utf16_lossy(&buf[..len]);
        if class == "PseudoConsoleWindow" || class == "ConsoleWindowClass" {
            // SAFETY: hides a console window owned by this process.
            unsafe {
                let _ = ShowWindow(hwnd, SW_HIDE);
            }
            return next;
        }

        // SAFETY: buf is a valid writable buffer.
        let len = unsafe { GetWindowTextW(hwnd, &mut buf) }.max(0) as usize;
        if String::from_utf16_lossy(&buf[..len]) != "Wisp" {
            return next;
        }

        // SAFETY: reads and changes the style of our own window.
        unsafe {
            let frame = WS_CAPTION.0
                | WS_THICKFRAME.0
                | WS_MINIMIZEBOX.0
                | WS_MAXIMIZEBOX.0
                | WS_SYSMENU.0;
            let style = GetWindowLongW(hwnd, GWL_STYLE) as u32;
            if style & frame != 0 {
                let _ = SetWindowLongW(hwnd, GWL_STYLE, (style & !frame) as i32);
                let _ = SetWindowPos(
                    hwnd,
                    None,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED,
                );
            }
        }

        if !STYLED.swap(true, Ordering::Relaxed) {
            // Windows 11 only; Windows 10 returns an error and keeps square corners.
            const CORNER_PREFERENCE: u32 = 33;
            const BORDER_COLOR: u32 = 34;
            let round: u32 = 2;
            let border: u32 = 0x0034_3942; // 0x00BBGGRR
            // SAFETY: both values are u32 and outlive the calls.
            unsafe {
                let ok = DwmSetWindowAttribute(
                    hwnd.0,
                    CORNER_PREFERENCE,
                    (&raw const round).cast(),
                    4,
                );
                let _ = DwmSetWindowAttribute(
                    hwnd.0,
                    BORDER_COLOR,
                    (&raw const border).cast(),
                    4,
                );
                ROUNDED.store(ok == 0, Ordering::Relaxed);
            }
        }
        next
    }
}

#[cfg(not(windows))]
mod win {
    pub fn is_elevated() -> bool {
        true
    }

    pub fn local_time() -> String {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        format!(
            "{:02}:{:02}:{:02}",
            secs / 3600 % 24,
            secs / 60 % 60,
            secs % 60
        )
    }

    pub fn enforce_chrome() -> bool {
        false
    }
}