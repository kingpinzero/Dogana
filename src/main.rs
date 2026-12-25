#![cfg_attr(windows, windows_subsystem = "windows")]
//! Dogana: controlla un file scaricato prima che tu lo apra. Non lo esegue mai.
mod archive;
mod catalog;
mod lang;
mod scan;
mod sign;
mod store;
mod vt;

use eframe::egui::{self, Align2, Color32, FontFamily, FontId, Pos2, Rect, RichText, Sense, Stroke, Vec2};
use lang::{clean, Lang};
use scan::{Finding, Level, Local};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const INK: Color32 = Color32::from_rgb(0x14, 0x28, 0x3a);
const INK_SOFT: Color32 = Color32::from_rgb(0x52, 0x66, 0x73);
const PAPER: Color32 = Color32::from_rgb(0xe9, 0xef, 0xec);
const SHEET: Color32 = Color32::from_rgb(0xfb, 0xfd, 0xfc);
const RULE: Color32 = Color32::from_rgb(0xc6, 0xd3, 0xce);
const SIGNAL: Color32 = Color32::from_rgb(0xf0, 0xb2, 0x3a);
const RED: Color32 = Color32::from_rgb(0xb8, 0x23, 0x2a);
const AMBER: Color32 = Color32::from_rgb(0x96, 0x5a, 0x00);
const TEAL: Color32 = Color32::from_rgb(0x1b, 0x68, 0x5a);
const SLATE: Color32 = Color32::from_rgb(0x46, 0x59, 0x68);

#[derive(Clone)]
enum Vt {
    NoKey,
    Looking,
    Unknown,
    Uploading,
    Analysing,
    Done(vt::Report),
    Failed(vt::Error),
}

struct Job {
    path: PathBuf,
    name: String,
    size: u64,
    read: Arc<AtomicU64>,
    sent: Arc<AtomicU64>,
    local: Option<Result<Local, String>>,
    vt: Vt,
    /// Esito dei programmi dentro l'archivio: posizione in `contents.items` e risposta
    inner: Vec<(usize, Vt)>,
}
type Shared = Arc<Mutex<Job>>;

/// Quanti programmi di un archivio chiedere per volta, per non consumare la quota gratuita
const BATCH: usize = 8;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Verdict {
    Genuine,
    Working,
    Danger,
    Caution,
    NothingKnown,
    NeverSeen,
    LocalOnly,
    Unreadable,
}

/// Regola unica: un dubbio locale non viene mai cancellato da uno "zero" di VirusTotal
fn verdict(local: &Option<Result<Local, String>>, vt: &Vt, inner: &[(usize, Vt)]) -> Verdict {
    let l = match local {
        None => return Verdict::Working,
        Some(Err(_)) => return Verdict::Unreadable,
        Some(Ok(l)) => l,
    };
    let worst = l.findings.iter().map(Finding::level).max().unwrap_or(Level::Info);
    let reports = || std::iter::once(vt).chain(inner.iter().map(|(_, v)| v));
    let done = || reports().filter_map(|v| if let Vt::Done(r) = v { Some(r) } else { None });
    if worst == Level::Danger || done().any(|r| r.bad >= 3) {
        return Verdict::Danger;
    }
    if worst == Level::Caution || done().any(|r| r.bad + r.suspicious > 0) {
        return Verdict::Caution;
    }
    if l.genuine.is_some() {
        return Verdict::Genuine;
    }
    if reports().any(|v| matches!(v, Vt::Looking | Vt::Uploading | Vt::Analysing)) {
        return Verdict::Working;
    }
    let fresh = |r: &vt::Report| r.total < 10 || r.age_days.is_none_or(|d| d < 7);
    if done().any(fresh) {
        return Verdict::Caution;
    }
    if !inner.is_empty() {
        // Conta il programma messo peggio, non il voto dell'archivio
        if inner.iter().any(|(_, v)| matches!(v, Vt::Unknown)) {
            return Verdict::NeverSeen;
        }
        if inner.iter().any(|(_, v)| !matches!(v, Vt::Done(_))) || matches!(vt, Vt::NoKey | Vt::Failed(_)) {
            return Verdict::LocalOnly;
        }
        return Verdict::NothingKnown;
    }
    match vt {
        Vt::Done(_) => Verdict::NothingKnown,
        Vt::Unknown => Verdict::NeverSeen,
        Vt::Looking | Vt::Uploading | Vt::Analysing => Verdict::Working,
        Vt::NoKey | Vt::Failed(_) => Verdict::LocalOnly,
    }
}

impl Verdict {
    fn colour(self) -> Color32 {
        match self {
            Verdict::Danger => RED,
            Verdict::Caution => AMBER,
            Verdict::NothingKnown | Verdict::Genuine => TEAL,
            _ => SLATE,
        }
    }
    fn stamp(self, l: Lang) -> &'static str {
        match self {
            Verdict::Genuine => l.t("CATALOGATO", "CATALOGUED"),
            Verdict::Danger => l.t("FERMATO", "STOPPED"),
            Verdict::Caution => l.t("DA VERIFICARE", "INSPECT"),
            Verdict::NothingKnown => l.t("NULLA DI NOTO", "NOTHING KNOWN"),
            Verdict::NeverSeen => l.t("IGNOTO", "UNKNOWN"),
            Verdict::LocalOnly => l.t("PARZIALE", "PARTIAL"),
            Verdict::Unreadable => l.t("ILLEGGIBILE", "UNREADABLE"),
            Verdict::Working => "",
        }
    }
    fn title(self, l: Lang) -> &'static str {
        match self {
            Verdict::Genuine => l.t("È la copia catalogata", "It is the catalogued copy"),
            Verdict::Danger => l.t("Non aprirlo", "Do not open it"),
            Verdict::Caution => l.t("Fai attenzione", "Be careful"),
            Verdict::NothingKnown => l.t("Nessuna minaccia nota", "No known threats"),
            Verdict::NeverSeen => l.t("Mai visto da VirusTotal", "Never seen by VirusTotal"),
            Verdict::LocalOnly => l.t("Controllo parziale", "Partial check"),
            Verdict::Unreadable => l.t("Non riesco a leggerlo", "It cannot be read"),
            Verdict::Working => l.t("Controllo in corso", "Checking"),
        }
    }
    fn detail(self, l: Lang) -> &'static str {
        match self {
            Verdict::Genuine => l.t("È identico, bit per bit, a quello registrato da chi conserva i giochi originali.", "It is identical, bit for bit, to the one recorded by game preservationists."),
            Verdict::Danger => l.t("Cancellalo, oppure tienilo chiuso finché non hai chiarito da dove arriva.", "Delete it, or keep it closed until you know where it came from."),
            Verdict::Caution => l.t("C'è almeno un motivo per non fidarsi. Leggi qui sotto prima di aprirlo.", "There is at least one reason not to trust it. Read below before opening it."),
            Verdict::NothingKnown => l.t("Non vuol dire che sia sicuro: un malware nuovo può non essere ancora riconosciuto.", "This does not mean it is safe: new malware may not be recognised yet."),
            Verdict::NeverSeen => l.t("Normale per un file raro o fatto in casa, sospetto per un gioco o un programma famoso.", "Normal for a rare or home-made file, suspicious for a well-known game or program."),
            Verdict::LocalOnly => l.t("I controlli sul PC non hanno trovato trucchi evidenti, ma il parere di VirusTotal manca o è incompleto.", "The checks on this PC found no obvious tricks, but VirusTotal's opinion is missing or incomplete."),
            Verdict::Unreadable => l.t("Il file è in uso, è stato spostato o è già stato bloccato dall'antivirus.", "The file is in use, has been moved or was already blocked by your antivirus."),
            Verdict::Working => l.t("Il file viene letto, mai eseguito.", "The file is read, never run."),
        }
    }
}

struct App {
    lang: Lang,
    key: Option<String>,
    client: Arc<vt::Client>,
    jobs: Vec<Shared>,
    current: usize,
    settings: bool,
    key_input: String,
    key_error: bool,
    menu_on: bool,
    menu_error: bool,
    confirm: Option<Shared>,
    notice: Option<&'static str>,
    shelf: Arc<catalog::Shelf>,
    fetch: Arc<Mutex<Fetch>>,
}

#[derive(Clone, Copy, PartialEq, Default)]
enum Fetch {
    #[default]
    Idle,
    Running(usize, usize),
    Done(usize),
    Failed,
}

impl App {
    fn new(cc: &eframe::CreationContext) -> Self {
        fonts(&cc.egui_ctx);
        style(&cc.egui_ctx);
        let italian = store::load_lang().map(|l| l.trim() == "it").unwrap_or_else(store::system_is_italian);
        let mut app = App {
            lang: if italian { Lang::It } else { Lang::En },
            key: store::load_key(),
            client: Arc::new(vt::Client::new()),
            jobs: Vec::new(),
            current: 0,
            settings: false,
            key_input: String::new(),
            key_error: false,
            menu_on: store::menu::enabled(),
            menu_error: false,
            confirm: None,
            notice: None,
            shelf: Default::default(),
            fetch: Default::default(),
        };
        let shelf = app.shelf.clone();
        std::thread::spawn(move || shelf.load());
        let args: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
        app.add(args, &cc.egui_ctx);
        app
    }

    fn add(&mut self, paths: Vec<PathBuf>, ctx: &egui::Context) {
        if paths.is_empty() {
            return;
        }
        self.notice = None;
        let first = self.jobs.len();
        for path in paths {
            if path.is_dir() {
                self.notice = Some(self.lang.t("Le cartelle non sono ancora supportate: trascina i file.", "Folders are not supported yet: drop the files."));
                continue;
            }
            let job = Arc::new(Mutex::new(Job {
                name: path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
                size: std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0),
                path,
                read: Default::default(),
                sent: Default::default(),
                local: None,
                vt: Vt::NoKey,
                inner: Vec::new(),
            }));
            self.jobs.push(job.clone());
            let (ctx, client, key, shelf) = (ctx.clone(), self.client.clone(), self.key.clone(), self.shelf.clone());
            std::thread::spawn(move || {
                let (path, read) = { let j = job.lock().unwrap(); (j.path.clone(), j.read.clone()) };
                let mut r = scan::scan(&path, &read).map_err(|e| e.to_string());
                if let Ok(l) = &mut r {
                    scan::apply_catalog(l, &shelf.wait());
                }
                // Una copia gia' riconosciuta non consuma richieste
                let ok = r.as_ref().is_ok_and(|l| l.genuine.is_none());
                let inner = r.as_ref().map(programs).unwrap_or_default();
                {
                    let mut j = job.lock().unwrap();
                    j.local = Some(r);
                    j.inner = inner;
                    if ok && key.is_some() {
                        j.vt = Vt::Looking;
                    }
                }
                ctx.request_repaint();
                if let (true, Some(key)) = (ok, key) {
                    look_up(&job, &client, &key, &ctx);
                    look_inside(&job, &client, &key, &ctx);
                }
            });
        }
        if self.jobs.len() > first {
            self.current = first;
        }
    }

    fn retry(&self, job: &Shared, ctx: &egui::Context) {
        let Some(key) = self.key.clone() else { return };
        job.lock().unwrap().vt = Vt::Looking;
        let (job, client, ctx) = (job.clone(), self.client.clone(), ctx.clone());
        std::thread::spawn(move || {
            look_up(&job, &client, &key, &ctx);
            look_inside(&job, &client, &key, &ctx);
        });
    }

    fn more(&self, job: &Shared, ctx: &egui::Context) {
        let Some(key) = self.key.clone() else { return };
        let (job, client, ctx) = (job.clone(), self.client.clone(), ctx.clone());
        std::thread::spawn(move || look_inside(&job, &client, &key, &ctx));
    }

    fn download_catalogs(&self, ctx: &egui::Context) {
        *self.fetch.lock().unwrap() = Fetch::Running(0, 0);
        let (fetch, shelf, jobs, ctx) = (self.fetch.clone(), self.shelf.clone(), self.jobs.clone(), ctx.clone());
        std::thread::spawn(move || {
            let r = catalog::download(&|a, b| {
                *fetch.lock().unwrap() = Fetch::Running(a, b);
                ctx.request_repaint();
            });
            shelf.load();
            let cat = shelf.wait();
            for j in &jobs {
                if let Some(Ok(l)) = &mut j.lock().unwrap().local {
                    scan::apply_catalog(l, &cat);
                }
            }
            *fetch.lock().unwrap() = r.map_or(Fetch::Failed, Fetch::Done);
            ctx.request_repaint();
        });
    }

    fn upload(&self, job: &Shared, ctx: &egui::Context) {
        let Some(key) = self.key.clone() else { return };
        let (job, client, ctx) = (job.clone(), self.client.clone(), ctx.clone());
        {
            let mut j = job.lock().unwrap();
            j.sent.store(0, Ordering::Relaxed);
            j.vt = Vt::Uploading;
        }
        std::thread::spawn(move || {
            let (path, sent, size, sha) = {
                let j = job.lock().unwrap();
                let Some(Ok(l)) = &j.local else { return };
                (j.path.clone(), j.sent.clone(), l.item.size, l.item.sha256.clone())
            };
            let r = client.upload(&path, size, &key, &sent).and_then(|id| {
                job.lock().unwrap().vt = Vt::Analysing;
                ctx.request_repaint();
                client.wait(&id, &sha, &key)
            });
            job.lock().unwrap().vt = match r {
                Ok(r) => Vt::Done(r),
                Err(e) => Vt::Failed(e),
            };
            ctx.request_repaint();
        });
    }

    fn pick(&mut self, ctx: &egui::Context) {
        #[cfg(windows)]
        if let Some(p) = rfd::FileDialog::new().pick_files() {
            self.add(p, ctx);
        }
        #[cfg(not(windows))]
        let _ = ctx;
    }
}

fn look_up(job: &Shared, client: &vt::Client, key: &str, ctx: &egui::Context) {
    let sha = match &job.lock().unwrap().local {
        Some(Ok(l)) => l.item.sha256.clone(),
        _ => return,
    };
    let r = client.lookup(&sha, key);
    job.lock().unwrap().vt = match r {
        Ok(Some(r)) => Vt::Done(r),
        Ok(None) => Vt::Unknown,
        Err(e) => Vt::Failed(e),
    };
    ctx.request_repaint();
}

/// I programmi leggibili dentro l'archivio, senza doppioni
fn programs(l: &Local) -> Vec<(usize, Vt)> {
    let mut seen = std::collections::HashSet::new();
    l.contents.iter().flat_map(|c| c.items.iter().enumerate())
        .filter(|(_, i)| i.runnable() && i.whole && i.size > 0 && i.hit.is_none() && seen.insert(&i.sha256))
        .map(|(n, _)| (n, Vt::NoKey))
        .collect()
}

/// Chiede a VirusTotal i prossimi programmi dell'archivio, dal piu' sospetto
fn look_inside(job: &Shared, client: &vt::Client, key: &str, ctx: &egui::Context) {
    let todo: Vec<(usize, String)> = {
        let mut j = job.lock().unwrap();
        let j = &mut *j;
        // Se l'archivio e' gia' condannato o VirusTotal non risponde, inutile insistere
        let stop = match &j.vt { Vt::Done(r) => r.bad >= 3, Vt::Failed(_) => true, _ => false };
        let Some(Ok(Local { contents: Some(c), .. })) = &j.local else { return };
        if stop {
            return;
        }
        j.inner.iter_mut().enumerate().filter(|(_, (_, v))| matches!(v, Vt::NoKey | Vt::Failed(_))).take(BATCH)
            .map(|(k, (n, v))| { *v = Vt::Looking; (k, c.items[*n].sha256.clone()) })
            .collect()
    };
    ctx.request_repaint();
    let mut broken = None;
    for (k, sha) in todo {
        let v = match &broken {
            Some(e) => Vt::Failed(vt::Error::clone(e)),
            None => match client.lookup(&sha, key) {
                Ok(Some(r)) => Vt::Done(r),
                Ok(None) => Vt::Unknown,
                Err(e) => { broken = Some(e.clone()); Vt::Failed(e) }
            },
        };
        job.lock().unwrap().inner[k].1 = v;
        ctx.request_repaint();
    }
}

// ---------- Aspetto ----------

fn cond(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("cond".into()))
}
fn semi(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("semi".into()))
}

fn fonts(ctx: &egui::Context) {
    let mut f = egui::FontDefinitions::empty();
    let mut fam = |name: &str, family: FontFamily, data: &'static [u8]| {
        f.font_data.insert(name.into(), Arc::new(egui::FontData::from_static(data)));
        f.families.insert(family, vec![name.into()]);
    };
    fam("sans", FontFamily::Proportional, include_bytes!("../assets/Sans-Regular.ttf"));
    fam("mono", FontFamily::Monospace, include_bytes!("../assets/Mono-Regular.ttf"));
    fam("semi", FontFamily::Name("semi".into()), include_bytes!("../assets/Sans-SemiBold.ttf"));
    fam("cond", FontFamily::Name("cond".into()), include_bytes!("../assets/Cond-Bold.ttf"));
    // Per i nomi in giapponese, cirillico e altri alfabeti si usano i caratteri di Windows
    if let Some(win) = std::env::var_os("WINDIR") {
        for file in ["segoeui.ttf", "YuGothR.ttc"] {
            if let Ok(data) = std::fs::read(PathBuf::from(&win).join("Fonts").join(file)) {
                f.font_data.insert(file.into(), Arc::new(egui::FontData::from_owned(data)));
                for l in f.families.values_mut() {
                    l.push(file.into());
                }
            }
        }
    }
    ctx.set_fonts(f);
}

fn style(ctx: &egui::Context) {
    ctx.set_theme(egui::Theme::Light);
    ctx.all_styles_mut(|s| {
        use egui::TextStyle::*;
        s.text_styles = [
            (Small, FontId::proportional(13.0)),
            (Body, FontId::proportional(15.0)),
            (Button, semi(15.0)),
            (Heading, cond(20.0)),
            (Monospace, FontId::monospace(13.0)),
        ]
        .into();
        s.spacing.button_padding = Vec2::new(14.0, 7.0);
        s.spacing.item_spacing = Vec2::new(10.0, 8.0);
        let v = &mut s.visuals;
        v.override_text_color = None;
        v.panel_fill = PAPER;
        v.window_fill = SHEET;
        v.window_stroke = Stroke::new(1.0_f32, RULE);
        v.extreme_bg_color = Color32::WHITE;
        v.selection.bg_fill = Color32::from_rgb(0xc9, 0xdd, 0xe6);
        v.selection.stroke = Stroke::new(2.0_f32, INK);
        v.hyperlink_color = Color32::from_rgb(0x0e, 0x5a, 0x7a);
        for (w, fill, line) in [
            (&mut v.widgets.noninteractive, SHEET, RULE),
            (&mut v.widgets.inactive, SHEET, Color32::from_rgb(0x8d, 0xa0, 0xa6)),
            (&mut v.widgets.hovered, Color32::WHITE, INK),
            (&mut v.widgets.active, PAPER, INK),
            (&mut v.widgets.open, SHEET, INK),
        ] {
            w.bg_fill = fill;
            w.weak_bg_fill = fill;
            w.bg_stroke = Stroke::new(1.0_f32, line);
            w.fg_stroke = Stroke::new(1.0_f32, INK);
            w.corner_radius = 3.into();
            w.expansion = 0.0;
        }
    });
}

fn primary(text: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(text).color(INK).font(semi(15.0))).fill(SIGNAL).stroke(Stroke::new(1.0_f32, Color32::from_rgb(0xc8, 0x8d, 0x1c)))
}

/// Fascio di onde sfasate, come la filigrana dei documenti di viaggio
fn guilloche(p: &egui::Painter, r: Rect, colour: Color32, lines: usize, waves: f32) {
    let p = p.with_clip_rect(p.clip_rect().intersect(r));
    for i in 0..lines {
        let ph = i as f32 / lines as f32;
        let pts: Vec<Pos2> = (0..=(r.width() / 6.0) as usize)
            .map(|k| {
                let x = k as f32 * 6.0;
                let a = x / r.width() * std::f32::consts::TAU * waves;
                let y = r.center().y + r.height() * 0.62 * (a + ph * std::f32::consts::TAU).sin() * (a * 0.31 + ph).cos();
                Pos2::new(r.left() + x, y)
            })
            .collect();
        p.add(egui::Shape::line(pts, Stroke::new(0.8_f32, colour)));
    }
}

fn stamp(p: &egui::Painter, centre: Pos2, text: &str, colour: Color32) {
    let angle = -0.12_f32;
    let g = p.layout_no_wrap(text.into(), cond(23.0), colour);
    let half = g.size() / 2.0;
    let rot = egui::emath::Rot2::from_angle(angle);
    for (pad, w) in [(Vec2::new(16.0, 9.0), 3.0), (Vec2::new(11.0, 4.0), 1.0_f32)] {
        let h = half + pad;
        let c: Vec<Pos2> = [(-1., -1.), (1., -1.), (1., 1.), (-1., 1.)].iter().map(|(x, y)| centre + rot * Vec2::new(h.x * x, h.y * y)).collect();
        p.add(egui::Shape::closed_line(c, Stroke::new(w, colour)));
    }
    p.add(egui::epaint::TextShape::new(centre + rot * -half, g, colour).with_angle(angle));
}

/// Accorcia al centro: l'estensione deve restare sempre visibile
fn shorten(s: &str, max: usize) -> String {
    let c: Vec<char> = s.chars().collect();
    if c.len() <= max {
        return s.into();
    }
    let tail = 8.min(max / 2);
    format!("{}…{}", c[..max - tail - 1].iter().collect::<String>(), c[c.len() - tail..].iter().collect::<String>())
}

fn bytes(n: u64, l: Lang) -> String {
    let (v, u) = match n {
        0..=1023 => return format!("{n} byte"),
        1024..=1048575 => (n as f64 / 1024.0, "KB"),
        1048576..=1073741823 => (n as f64 / 1048576.0, "MB"),
        _ => (n as f64 / 1073741824.0, "GB"),
    };
    let s = format!("{v:.1} {u}");
    if l == Lang::It { s.replace('.', ",") } else { s }
}

fn section(ui: &mut egui::Ui, title: &str, body: impl FnOnce(&mut egui::Ui)) {
    ui.add_space(16.0);
    ui.label(RichText::new(title).font(cond(19.0)).color(INK));
    let y = ui.cursor().top() - 3.0;
    ui.painter().hline(ui.max_rect().x_range(), y, Stroke::new(1.0_f32, RULE));
    ui.add_space(5.0);
    body(ui);
}

fn progress(ui: &mut egui::Ui, part: u64, total: u64) {
    let f = if total == 0 { 0.0 } else { part as f32 / total as f32 };
    let (r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 6.0), Sense::hover());
    ui.painter().rect_filled(r, 0, RULE);
    ui.painter().rect_filled(Rect::from_min_size(r.min, Vec2::new(r.width() * f.min(1.0), r.height())), 0, INK);
}

impl eframe::App for App {
    fn clear_color(&self, _: &egui::Visuals) -> [f32; 4] {
        PAPER.to_normalized_gamma_f32()
    }

    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        let l = self.lang;
        let dropped: Vec<PathBuf> = ctx.input(|i| i.raw.dropped_files.iter().filter_map(|f| f.path.clone()).collect());
        self.add(dropped, ctx);
        let hovering = ctx.input(|i| !i.raw.hovered_files.is_empty());

        self.header(ctx);
        if self.jobs.len() > 1 {
            self.list(ctx);
        }
        if !self.jobs.is_empty() {
            egui::TopBottomPanel::bottom("azioni").frame(egui::Frame::new().fill(PAPER).inner_margin(egui::Margin::symmetric(24, 12))).show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if ui.add(primary(l.t("Controlla un altro file", "Check another file"))).clicked() {
                        self.pick(ctx);
                    }
                    ui.label(RichText::new(l.t("oppure trascinalo qui", "or drop it here")).color(INK_SOFT));
                });
            });
        }
        egui::CentralPanel::default().frame(egui::Frame::new().fill(if self.jobs.is_empty() { PAPER } else { SHEET })).show(ctx, |ui| {
            if let Some(job) = self.jobs.get(self.current).cloned() {
                egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| self.report(ui, &job));
            } else {
                self.empty(ui, hovering);
            }
        });
        if hovering && !self.jobs.is_empty() {
            let r = ctx.screen_rect();
            let p = ctx.layer_painter(egui::LayerId::new(egui::Order::Foreground, "rilascio".into()));
            p.rect_filled(r, 0, INK.gamma_multiply(0.92));
            p.text(r.center(), Align2::CENTER_CENTER, l.t("Lascia il file per controllarlo", "Drop the file to check it"), cond(30.0), PAPER);
        }
        self.settings_window(ctx);
        self.confirm_window(ctx);

        let busy = self.jobs.iter().any(|j| {
            let j = j.lock().unwrap();
            j.local.is_none() || matches!(j.vt, Vt::Uploading)
        });
        if busy {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }
    }
}

impl App {
    fn header(&mut self, ctx: &egui::Context) {
        let l = self.lang;
        egui::TopBottomPanel::top("testata").show_separator_line(false).frame(egui::Frame::new().fill(INK).inner_margin(egui::Margin::symmetric(24, 13))).show(ctx, |ui| {
            let r = ui.max_rect().expand2(Vec2::new(24.0, 13.0));
            guilloche(ui.painter(), r, Color32::from_rgb(0x20, 0x3b, 0x50), 14, 2.6);
            ui.horizontal(|ui| {
                ui.label(RichText::new("DOGANA").font(cond(28.0)).color(PAPER));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let b = |t: &str| egui::Button::new(RichText::new(t.to_string()).color(PAPER)).fill(INK).stroke(Stroke::new(1.0_f32, Color32::from_rgb(0x5d, 0x78, 0x8a)));
                    if ui.add(b(l.t("Impostazioni", "Settings"))).clicked() {
                        self.settings = !self.settings;
                    }
                    if ui.add(b(l.t("English", "Italiano"))).clicked() {
                        self.lang = if l == Lang::It { Lang::En } else { Lang::It };
                        store::save_lang(if self.lang == Lang::It { "it" } else { "en" });
                    }
                });
            });
        });
    }

    fn empty(&mut self, ui: &mut egui::Ui, hovering: bool) {
        let l = self.lang;
        let area = ui.max_rect().shrink(24.0);
        let zone = Rect::from_min_max(area.min, Pos2::new(area.right(), area.bottom() - 58.0));
        let p = ui.painter().clone();
        p.rect_filled(zone, 4, if hovering { Color32::WHITE } else { SHEET });
        guilloche(&p, zone.shrink2(Vec2::new(2.0, 0.0)), Color32::from_rgb(0xdd, 0xe7, 0xe3), 22, 1.4);
        let c = [zone.left_top(), zone.right_top(), zone.right_bottom(), zone.left_bottom(), zone.left_top()];
        p.add(egui::Shape::dashed_line(&c, Stroke::new(if hovering { 3.0 } else { 1.5_f32 }, INK), 9.0, 6.0));
        let m = zone.center();
        p.text(m - Vec2::new(0.0, 62.0), Align2::CENTER_CENTER, if hovering { l.t("Lascialo qui", "Drop it here") } else { l.t("Trascina qui un file", "Drop a file here") }, cond(40.0), INK);
        p.text(m - Vec2::new(0.0, 20.0), Align2::CENTER_CENTER, l.t("Viene letto e confrontato, mai eseguito.", "It is read and compared, never run."), FontId::proportional(16.0), INK_SOFT);
        let ctx = ui.ctx().clone();
        if ui.put(Rect::from_center_size(m + Vec2::new(0.0, 38.0), Vec2::new(190.0, 42.0)), primary(l.t("Scegli un file", "Choose a file"))).clicked() {
            self.pick(&ctx);
        }
        let foot = Rect::from_min_max(Pos2::new(area.left(), area.bottom() - 42.0), area.max);
        ui.scope_builder(egui::UiBuilder::new().max_rect(foot).layout(egui::Layout::left_to_right(egui::Align::Center)), |ui| {
            if let Some(n) = self.notice {
                ui.label(RichText::new(n).color(AMBER));
            } else if self.key.is_none() {
                ui.label(RichText::new(l.t("Senza chiave VirusTotal funzionano solo i controlli sul PC.", "Without a VirusTotal key, only the checks on this PC run.")).color(INK_SOFT));
                if ui.button(l.t("Aggiungi la chiave", "Add the key")).clicked() {
                    self.settings = true;
                }
            } else {
                ui.label(RichText::new(l.t("VirusTotal collegato: viene inviata solo l'impronta del file.", "VirusTotal connected: only the file's fingerprint is sent.")).color(INK_SOFT));
            }
        });
    }

    fn list(&mut self, ctx: &egui::Context) {
        egui::SidePanel::left("registro").exact_width(210.0).resizable(false).frame(egui::Frame::new().fill(PAPER).inner_margin(egui::Margin::symmetric(0, 10))).show(ctx, |ui| {
            egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                for (i, j) in self.jobs.iter().enumerate() {
                    let (name, v) = { let j = j.lock().unwrap(); (clean(&j.name), verdict(&j.local, &j.vt, &j.inner)) };
                    let short = shorten(&name, 23);
                    let (r, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 46.0), Sense::click());
                    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, format!("{name}: {}", v.title(self.lang))));
                    if i == self.current {
                        ui.painter().rect_filled(r, 0, SHEET);
                    }
                    if resp.hovered() || resp.has_focus() {
                        ui.painter().rect_stroke(r.shrink(1.0), 0, Stroke::new(1.0_f32, INK_SOFT), egui::StrokeKind::Inside);
                    }
                    ui.painter().rect_filled(Rect::from_min_size(r.min + Vec2::new(12.0, 9.0), Vec2::new(5.0, 28.0)), 0, v.colour());
                    let p = ui.painter().with_clip_rect(r.shrink2(Vec2::new(8.0, 0.0)));
                    p.text(r.min + Vec2::new(26.0, 7.0), Align2::LEFT_TOP, short, semi(14.0), INK);
                    p.text(r.min + Vec2::new(26.0, 25.0), Align2::LEFT_TOP, v.title(self.lang), FontId::proportional(12.5), v.colour());
                    if resp.clicked() {
                        self.current = i;
                    }
                }
            });
        });
    }

    fn report(&mut self, ui: &mut egui::Ui, job: &Shared) {
        let l = self.lang;
        let (name, size, read, sent, local, vt, inner) = {
            let j = job.lock().unwrap();
            (clean(&j.name), j.size, j.read.load(Ordering::Relaxed), j.sent.load(Ordering::Relaxed), j.local.clone(), j.vt.clone(), j.inner.clone())
        };
        let v = verdict(&local, &vt, &inner);

        // Esito
        let w = ui.available_width();
        let mark = v.stamp(l);
        let text_w = w - 48.0 - if mark.is_empty() { 0.0 } else { 220.0 };
        let title = ui.painter().layout(v.title(l).into(), cond(34.0), Color32::WHITE, text_w);
        let detail = ui.painter().layout(v.detail(l).into(), FontId::proportional(15.0), Color32::WHITE, text_w);
        let h = 22.0 + title.size().y + 6.0 + detail.size().y + 24.0;
        let (r, resp) = ui.allocate_exact_size(Vec2::new(w, h), Sense::hover());
        resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Label, true, format!("{}. {}", v.title(l), v.detail(l))));
        let p = ui.painter();
        p.rect_filled(r, 0, v.colour());
        let clear = r.left() + 48.0 + title.size().x.max(detail.size().x);
// Le onde sfumano verso il testo, cosi' non lo disturbano
        let waves = Rect::from_min_max(Pos2::new(clear, r.top()), r.max);
        for k in 0..8u8 {
            let x = waves.left() + k as f32 * 14.0;
            let end = if k == 7 { waves.right() } else { x + 14.0 };
            let strip = Rect::from_min_max(Pos2::new(x, r.top()), Pos2::new(end, r.bottom()));
            guilloche(&p.with_clip_rect(p.clip_rect().intersect(strip)), waves, Color32::from_white_alpha(2 * k), 16, 1.2);
        }
        let y = title.size().y;
        p.galley(r.min + Vec2::new(24.0, 22.0), title, Color32::WHITE);
        p.galley(r.min + Vec2::new(24.0, 28.0 + y), detail, Color32::WHITE);
        if !mark.is_empty() {
            stamp(p, Pos2::new(r.right() - 122.0, r.center().y), mark, Color32::from_white_alpha(235));
        }

        egui::Frame::new().inner_margin(egui::Margin { left: 24, right: 24, top: 14, bottom: 22 }).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add(egui::Label::new(RichText::new(&name).font(semi(18.0)).color(INK)).wrap());
            match &local {
                None => {
                    ui.label(RichText::new(if read < size { l.t("Calcolo l'impronta…", "Computing the fingerprint…") } else { l.t("Guardo dentro l'archivio e nei cataloghi…", "Looking inside the archive and in the catalogues…") }).color(INK_SOFT));
                    progress(ui, read, size);
                }
                Some(Err(e)) => {
                    ui.label(RichText::new(e).color(INK_SOFT));
                }
                Some(Ok(f)) => {
                    self.findings(ui, f);
                    self.virustotal(ui, job, f, &vt, sent);
                    self.inside(ui, job, f, &inner);
                    self.card(ui, f);
                }
            }
        });
    }

    fn findings(&self, ui: &mut egui::Ui, f: &Local) {
        let l = self.lang;
        section(ui, l.t("Controlli sul PC", "Checks on this PC"), |ui| {
            if f.findings.is_empty() {
                ui.label(l.t("Nome e contenuto non mostrano trucchi noti.", "Name and content show no known tricks."));
            }
            for x in &f.findings {
                let (colour, word) = match x.level() {
                    Level::Danger => (RED, l.t("Pericolo", "Danger")),
                    Level::Caution => (AMBER, l.t("Attenzione", "Caution")),
                    Level::Info => (SLATE, l.t("Nota", "Note")),
                    Level::Good => (TEAL, l.t("Bene", "Good")),
                };
                ui.horizontal_top(|ui| {
                    ui.allocate_ui_with_layout(Vec2::new(84.0, 20.0), egui::Layout::left_to_right(egui::Align::TOP), |ui| {
                        ui.set_min_width(84.0);
                        ui.label(RichText::new(word).font(semi(15.0)).color(colour));
                    });
                    ui.add(egui::Label::new(l.finding(x)).wrap());
                });
            }
        });
    }

    fn virustotal(&mut self, ui: &mut egui::Ui, job: &Shared, f: &Local, vt: &Vt, sent: u64) {
        let l = self.lang;
        let ctx = ui.ctx().clone();
        section(ui, "VirusTotal", |ui| match vt {
            Vt::NoKey => {
                if f.genuine.is_some() {
                    ui.label(l.t("Non serve: la copia è già riconosciuta e così risparmi una richiesta.", "Not needed: the copy is already recognised, which saves you a request."));
                }
                if self.key.is_some() {
                    if ui.button(l.t("Chiedi a VirusTotal", "Ask VirusTotal")).clicked() {
                        self.retry(job, &ctx);
                    }
                } else if f.genuine.is_none() {
                    ui.label(l.t("Serve una chiave gratuita per sentire il parere di decine di antivirus.", "A free key is needed to get the opinion of dozens of antivirus engines."));
                    if ui.button(l.t("Aggiungi la chiave", "Add the key")).clicked() {
                        self.settings = true;
                    }
                }
            }
            Vt::Looking => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(l.t("Cerco l'impronta del file. Se ne controlli molti insieme, può volerci qualche minuto.", "Looking up the file's fingerprint. If you check many at once, this can take a few minutes."));
                });
            }
            Vt::Unknown => {
                ui.label(l.t("Nessuno ha mai analizzato questo file. Puoi inviarlo tu.", "Nobody has ever analysed this file. You can send it."));
                if f.item.size > vt::MAX_UPLOAD {
                    ui.label(RichText::new(l.error(&vt::Error::TooBig)).color(AMBER));
                } else if ui.button(l.t("Invia il file a VirusTotal…", "Send the file to VirusTotal…")).clicked() {
                    self.confirm = Some(job.clone());
                }
            }
            Vt::Uploading => {
                ui.label(format!("{} {} / {}", l.t("Invio il file:", "Sending the file:"), bytes(sent, l), bytes(f.item.size, l)));
                progress(ui, sent, f.item.size);
            }
            Vt::Analysing => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(l.t("VirusTotal sta analizzando il file. Di solito bastano pochi minuti.", "VirusTotal is analysing the file. It usually takes a few minutes."));
                });
            }
            Vt::Failed(e) => {
                ui.label(RichText::new(l.error(e)).color(AMBER));
                if ui.button(l.t("Riprova", "Try again")).clicked() {
                    self.retry(job, &ctx);
                }
            }
            Vt::Done(r) => {
                let hits = r.bad + r.suspicious;
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("{hits} / {}", r.total)).font(cond(30.0)).color(if r.bad >= 3 { RED } else if hits > 0 { AMBER } else { INK }));
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.label(l.t("antivirus lo segnalano", "engines flag it"));
                        let age = match r.age_days {
                            None => l.t("Data della prima analisi non disponibile", "First analysis date not available").to_string(),
                            Some(0) => l.t("Visto per la prima volta oggi", "First seen today").to_string(),
                            Some(1) => l.t("Visto per la prima volta ieri", "First seen yesterday").to_string(),
                            Some(d) if d < 730 => if l == Lang::It { format!("Visto per la prima volta {d} giorni fa") } else { format!("First seen {d} days ago") },
                            Some(d) => if l == Lang::It { format!("Visto per la prima volta {} anni fa", d / 365) } else { format!("First seen {} years ago", d / 365) },
                        };
                        ui.label(RichText::new(age).small().color(INK_SOFT));
                    });
                });
                if let Some(t) = &r.label {
                    ui.label(format!("{} {t}", l.t("Tipo di minaccia:", "Threat type:")));
                }
                if hits == 0 && r.age_days.is_none_or(|d| d < 7) {
                    ui.label(RichText::new(l.t("È un file recente: gli antivirus potrebbero non averlo ancora studiato. Ricontrollalo tra qualche giorno.", "This file is recent: engines may not have studied it yet. Check it again in a few days.")).color(AMBER));
                }
                if (1..3).contains(&r.bad) {
                    ui.label(RichText::new(l.t("Con una o due segnalazioni può essere un falso allarme, comune con emulatori e programmi amatoriali.", "One or two detections can be a false alarm, common with emulators and hobby programs.")).color(AMBER));
                }
                egui::Grid::new("motori").num_columns(2).spacing(Vec2::new(18.0, 3.0)).show(ui, |ui| {
                    for (engine, what) in r.detections.iter().take(6) {
                        ui.label(RichText::new(clean(engine)).font(semi(14.0)));
                        ui.add(egui::Label::new(RichText::new(clean(what)).monospace().color(INK_SOFT)).truncate());
                        ui.end_row();
                    }
                });
                if r.detections.len() > 6 {
                    let n = r.detections.len() - 6;
                    ui.label(RichText::new(if l == Lang::It { format!("e altri {n}") } else { format!("and {n} more") }).color(INK_SOFT));
                }
                ui.hyperlink_to(l.t("Apri il rapporto completo", "Open the full report"), format!("https://www.virustotal.com/gui/file/{}", f.item.sha256));
            }
        });
    }

    fn inside(&self, ui: &mut egui::Ui, job: &Shared, f: &Local, inner: &[(usize, Vt)]) {
        let Some(c) = &f.contents else { return };
        let l = self.lang;
        let ctx = ui.ctx().clone();
        section(ui, l.t("Dentro l'archivio", "Inside the archive"), |ui| {
            let n = c.items.iter().filter(|i| i.runnable()).count();
            let what = match (n, l) {
                (0, Lang::It) => format!("{} file, nessun programma", c.files),
                (0, _) if c.files == 1 => "1 file, no programs".into(),
                (0, _) => format!("{} files, no programs", c.files),
                (1, Lang::It) => format!("{} file, di cui 1 può eseguire comandi", c.files),
                (1, _) => format!("{} files, 1 of which can run commands", c.files),
                (n, Lang::It) => format!("{} file, di cui {n} possono eseguire comandi", c.files),
                (n, _) => format!("{} files, {n} of which can run commands", c.files),
            };
            ui.label(what);
            const ROWS: usize = 24;
            egui::Grid::new("contenuto").num_columns(2).spacing(Vec2::new(18.0, 3.0)).show(ui, |ui| {
                // Prima i segnalati, poi gli altri nell'ordine di partenza
                let mut rows: Vec<_> = inner.iter().collect();
                rows.sort_by_key(|(_, v)| std::cmp::Reverse(if let Vt::Done(r) = v { r.bad + r.suspicious } else { 0 }));
                for (n, v) in rows.into_iter().take(ROWS) {
                    let i = &c.items[*n];
                    let name = clean(&i.name);
                    ui.label(RichText::new(shorten(&name, 52)).monospace()).on_hover_text(name);
                    let (text, colour) = match v {
                        Vt::NoKey => (l.t("non chiesto", "not asked").to_string(), INK_SOFT),
                        Vt::Looking | Vt::Uploading | Vt::Analysing => (l.t("in attesa…", "waiting…").to_string(), INK_SOFT),
                        Vt::Unknown => (l.t("mai visto", "never seen").to_string(), SLATE),
                        Vt::Failed(_) => (l.t("nessuna risposta", "no answer").to_string(), AMBER),
                        Vt::Done(r) => (format!("{} / {}", r.bad + r.suspicious, r.total), if r.bad >= 3 { RED } else if r.bad + r.suspicious > 0 { AMBER } else { TEAL }),
                    };
                    let t = RichText::new(text).font(semi(14.0)).color(colour);
                    if matches!(v, Vt::Done(_)) {
                        ui.hyperlink_to(t, format!("https://www.virustotal.com/gui/file/{}", i.sha256));
                    } else {
                        ui.label(t);
                    }
                    ui.end_row();
                }
            });
            if inner.len() > ROWS {
                let k = inner.len() - ROWS;
                ui.label(RichText::new(if l == Lang::It { format!("e altri {k}") } else { format!("and {k} more") }).color(INK_SOFT));
            }
            let left = inner.iter().filter(|(_, v)| matches!(v, Vt::NoKey | Vt::Failed(_))).count();
            let busy = inner.iter().any(|(_, v)| matches!(v, Vt::Looking));
            if left > 0 && !busy && self.key.is_some() {
                let k = left.min(BATCH);
                if ui.button(if l == Lang::It { format!("Chiedi a VirusTotal ({k} di {left})") } else { format!("Ask VirusTotal ({k} of {left})") }).clicked() {
                    self.more(job, &ctx);
                }
            }
        });
    }

    fn card(&self, ui: &mut egui::Ui, l_: &Local) {
        let l = self.lang;
        let f = &l_.item;
        section(ui, l.t("Scheda del file", "File details"), |ui| {
            let said = if f.ext.is_empty() { l.t("nessuna", "none").to_string() } else { format!(".{}", clean(&f.ext)) };
            let mut rows = vec![
                (l.t("Contenuto", "Content"), l.kind(f.kind).to_string(), false),
                (l.t("Estensione", "Extension"), said, false),
                (l.t("Dimensione", "Size"), bytes(f.size, l), false),
            ];
            if let Some(o) = &l_.origin {
                rows.push((l.t("Scaricato da", "Downloaded from"), clean(o), false));
            }
            for (n, h) in [("SHA-256", f.sha256.clone()), ("SHA-1", scan::hex(&f.sha1)), ("MD5", scan::hex(&f.md5)), ("CRC32", format!("{:08x}", f.crc32))] {
                rows.push((n, h, true));
            }
            egui::Grid::new("scheda").num_columns(2).spacing(Vec2::new(18.0, 5.0)).show(ui, |ui| {
                for (k, v, hash) in rows {
                    ui.label(RichText::new(k).color(INK_SOFT));
                    if hash {
                        let r = ui.add(egui::Label::new(RichText::new(&v).monospace()).truncate().sense(Sense::click())).on_hover_text(l.t("Clicca per copiare", "Click to copy"));
                        if r.clicked() {
                            ui.ctx().copy_text(v);
                        }
                    } else {
                        ui.label(v);
                    }
                    ui.end_row();
                }
            });
        });
    }

    fn settings_window(&mut self, ctx: &egui::Context) {
        if !self.settings {
            return;
        }
        let l = self.lang;
        let mut close = false;
        let modal = egui::Modal::new("impostazioni".into()).frame(egui::Frame::window(&ctx.style()).inner_margin(24)).show(ctx, |ui| {
            ui.set_width(470.0);
            ui.label(RichText::new(l.t("Impostazioni", "Settings")).font(cond(26.0)).color(INK));
            section(ui, l.t("Chiave VirusTotal", "VirusTotal key"), |ui| {
                if self.key.is_some() {
                    ui.label(l.t("La chiave è salvata, cifrata con il tuo account Windows.", "The key is saved, encrypted with your Windows account."));
                    if ui.button(l.t("Rimuovi la chiave", "Remove the key")).clicked() {
                        store::delete_key();
                        self.key = None;
                    }
                } else {
                    ui.label(l.t("È gratuita: crea un account su VirusTotal e copiala dal tuo profilo.", "It is free: create a VirusTotal account and copy it from your profile."));
                    ui.hyperlink_to(l.t("Apri la pagina della chiave", "Open the key page"), "https://www.virustotal.com/gui/my-apikey");
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut self.key_input).password(true).desired_width(330.0).margin(Vec2::new(8.0, 7.0)).hint_text(l.t("Incolla qui la chiave", "Paste the key here")));
                        if ui.add(primary(l.t("Salva", "Save"))).clicked() {
                            let k = self.key_input.trim().to_string();
                            if k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit()) && store::save_key(&k) {
                                self.key = Some(k);
                                self.key_input.clear();
                                self.key_error = false;
                                // I file gia' controllati senza chiave si completano da soli
                                for j in &self.jobs {
                                    let waiting = { let j = j.lock().unwrap(); matches!((&j.local, &j.vt), (Some(Ok(_)), Vt::NoKey)) };
                                    if waiting {
                                        self.retry(j, ctx);
                                    }
                                }
                            } else {
                                self.key_error = true;
                            }
                        }
                    });
                    if self.key_error {
                        ui.label(RichText::new(l.t("Chiave non salvata: deve avere 64 caratteri, solo cifre e lettere da a a f.", "Key not saved: it must be 64 characters, digits and letters a to f only.")).color(RED));
                    }
                }
                ui.label(RichText::new(l.t("A VirusTotal arriva solo l'impronta del file. Il file intero parte solo se lo confermi tu.", "VirusTotal only receives the file's fingerprint. The whole file is sent only if you confirm.")).small().color(INK_SOFT));
            });
            section(ui, l.t("Cataloghi dei giochi", "Game catalogues"), |ui| {
                let state = *self.fetch.lock().unwrap();
                ui.label(match self.shelf.peek() {
                    None => l.t("Li sto leggendo…", "Reading them…").to_string(),
                    Some(c) if c.is_empty() => l.t("Servono a riconoscere le copie originali di ROM e dischi. Occupano circa 55 MB.", "They recognise original copies of ROMs and discs. They take about 55 MB.").to_string(),
                    Some(c) if l == Lang::It => format!("{} cataloghi, {} copie conosciute.", c.files(), c.entries()),
                    Some(c) => format!("{} catalogues, {} known copies.", c.files(), c.entries()),
                });
                ui.horizontal(|ui| {
                    if let Fetch::Running(a, b) = state {
                        ui.spinner();
                        ui.label(format!("{} {a} / {b}", l.t("Scarico", "Downloading")));
                    } else if ui.button(l.t("Scarica o aggiorna", "Download or update")).clicked() {
                        self.download_catalogs(ctx);
                    }
                    match state {
                        Fetch::Done(0) => { ui.label(l.t("Già aggiornati.", "Already up to date.")); }
                        Fetch::Done(n) => { ui.label(if l == Lang::It { format!("Aggiornati: {n}.") } else { format!("Updated: {n}.") }); }
                        Fetch::Failed => { ui.label(RichText::new(l.t("Scaricamento interrotto. Riprova più tardi.", "Download interrupted. Try again later.")).color(RED)); }
                        _ => {}
                    }
                });
                ui.label(RichText::new(l.t("Puoi aggiungere i tuoi file .dat nella cartella «dat» accanto al programma. Dati di No-Intro e Redump, da libretro-database (CC BY-SA 4.0).", "You can add your own .dat files to the “dat” folder next to the program. Data by No-Intro and Redump, from libretro-database (CC BY-SA 4.0).")).small().color(INK_SOFT));
            });
            section(ui, l.t("Tasto destro", "Right-click menu"), |ui| {
                let mut on = self.menu_on;
                if ui.checkbox(&mut on, l.t("Mostra «Controlla con Dogana» in Esplora file", "Show “Check with Dogana” in File Explorer")).changed() {
                    self.menu_error = !store::menu::set(on, l.t("Controlla con Dogana", "Check with Dogana"));
                    self.menu_on = store::menu::enabled();
                }
                if self.menu_error {
                    ui.label(RichText::new(l.t("Windows non ha accettato la modifica.", "Windows did not accept the change.")).color(RED));
                }
                ui.label(RichText::new(l.t("Su Windows 11 è sotto «Mostra altre opzioni». Se sposti il programma, riattivala.", "On Windows 11 it is under “Show more options”. If you move the program, turn it on again.")).small().color(INK_SOFT));
            });
            ui.add_space(18.0);
            close = ui.button(l.t("Chiudi", "Close")).clicked();
        });
        if close || modal.should_close() {
            self.settings = false;
            self.key_input.clear();
            self.key_error = false;
        }
    }

    fn confirm_window(&mut self, ctx: &egui::Context) {
        let Some(job) = self.confirm.clone() else { return };
        let l = self.lang;
        let mut close = false;
        let modal = egui::Modal::new("conferma".into()).frame(egui::Frame::window(&ctx.style()).inner_margin(24)).show(ctx, |ui| {
            ui.set_width(430.0);
            ui.label(RichText::new(l.t("Inviare il file a VirusTotal?", "Send the file to VirusTotal?")).font(cond(26.0)).color(INK));
            ui.label(RichText::new(clean(&job.lock().unwrap().name)).font(semi(15.0)));
            ui.label(l.t(
                "Il file intero viene caricato e può essere condiviso con aziende e ricercatori di sicurezza. Non si può ritirare: non farlo con documenti personali o di lavoro.",
                "The whole file is uploaded and may be shared with security companies and researchers. It cannot be withdrawn: do not do this with personal or work documents.",
            ));
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if ui.add(primary(l.t("Invia il file", "Send the file"))).clicked() {
                    self.upload(&job, ctx);
                    close = true;
                }
                close |= ui.button(l.t("Annulla", "Cancel")).clicked();
            });
        });
        if close || modal.should_close() {
            self.confirm = None;
        }
    }
}

fn main() -> eframe::Result {
    let icon = image::load_from_memory(include_bytes!("../assets/dogana.png")).map(|i| i.to_rgba8()).ok();
    let mut vp = egui::ViewportBuilder::default().with_title("Dogana").with_inner_size([860.0, 740.0]).with_min_inner_size([660.0, 520.0]).with_drag_and_drop(true);
    if let Some(i) = icon {
        vp = vp.with_icon(egui::IconData { width: i.width(), height: i.height(), rgba: i.into_raw() });
    }
    eframe::run_native("Dogana", eframe::NativeOptions { viewport: vp, centered: true, ..Default::default() }, Box::new(|cc| Ok(Box::new(App::new(cc)))))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local(f: Vec<Finding>, genuine: bool) -> Option<Result<Local, String>> {
        let (item, _) = scan::Examiner::new("a.zip", 0).finish(false);
        let genuine = genuine.then(|| catalog::Hit { game: String::new(), system: String::new(), source: "" });
        Some(Ok(Local { item, origin: None, findings: f, contents: None, genuine }))
    }
    fn done(bad: u32, total: u32, age: i64) -> Vt {
        Vt::Done(vt::Report { bad, total, age_days: Some(age), ..Default::default() })
    }

    #[test]
    fn regole_del_verdetto() {
        let v = |vt: Vt, inner: Vec<Vt>| verdict(&local(vec![], false), &vt, &inner.into_iter().enumerate().collect::<Vec<_>>());
        let good = || done(0, 70, 900);
        assert_eq!(v(good(), vec![]), Verdict::NothingKnown);
        assert_eq!(v(done(0, 70, 1), vec![]), Verdict::Caution);
        assert_eq!(v(done(0, 2, 900), vec![]), Verdict::Caution);
        assert_eq!(v(done(1, 70, 900), vec![]), Verdict::Caution);
        assert_eq!(v(done(3, 70, 900), vec![]), Verdict::Danger);
        assert_eq!(v(Vt::Unknown, vec![]), Verdict::NeverSeen);
        assert_eq!(v(Vt::Failed(vt::Error::Network), vec![]), Verdict::LocalOnly);
        // Archivi: decide il programma messo peggio
        assert_eq!(v(Vt::Unknown, vec![good(), done(40, 70, 900)]), Verdict::Danger);
        assert_eq!(v(good(), vec![good(), done(1, 70, 900)]), Verdict::Caution);
        assert_eq!(v(good(), vec![good(), Vt::Unknown]), Verdict::NeverSeen);
        assert_eq!(v(good(), vec![good(), Vt::Looking]), Verdict::Working);
        assert_eq!(v(good(), vec![good(), Vt::NoKey]), Verdict::LocalOnly);
        assert_eq!(v(Vt::Unknown, vec![good(), good()]), Verdict::NothingKnown);
        // Un trucco evidente e una copia catalogata
        let fake = local(vec![Finding::Disguised { ext: "zip".into() }], true);
        for x in [Vt::NoKey, Vt::Looking, good()] {
            assert_eq!(verdict(&fake, &x, &[]), Verdict::Danger);
        }
        assert_eq!(verdict(&local(vec![], true), &Vt::NoKey, &[]), Verdict::Genuine);
        assert_eq!(verdict(&local(vec![], true), &done(5, 70, 900), &[]), Verdict::Danger);
    }
}
