//! Guarda dentro ZIP, RAR, 7z e ISO tenendo tutto in memoria: nessun file viene scritto su disco.
//! I lettori sono in Rust, senza codice C: un archivio costruito male non deve poter attaccare chi lo controlla.
use crate::scan::{Examiner, Finding, Item, Kind, Level};
use std::collections::HashSet;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};

const MAX_FILES: usize = 20_000;
const MAX_BYTES: u64 = 64 << 30;
const NESTED_MAX: usize = 256 << 20;
/// Sotto questa soglia non si parla mai di espansione anomala
const FLOOR: u64 = if cfg!(test) { 16 << 20 } else { 4 << 30 };
const MAX_DEPTH: u8 = 2;

#[derive(Clone, Debug, Default)]
pub struct Contents {
    pub items: Vec<Item>,
    /// File esaminati in tutto, compresi quelli non riportati in `items`
    pub files: usize,
    pub unread: usize,
    pub locked: bool,
    pub damaged: bool,
    pub cut: bool,
    pub opaque: bool,
    pub bomb: bool,
}

impl Contents {
    pub fn findings(&self) -> Vec<Finding> {
        let mut out = Vec::new();
        for (level, make) in [
            (Level::Danger, (|name| Finding::InnerDisguised { name }) as fn(String) -> Finding),
            (Level::Caution, |name| Finding::InnerOdd { name }),
        ] {
            if let Some(i) = self.items.iter().find(|i| i.findings.iter().any(|f| f.level() == level)) {
                out.push(make(i.name.clone()));
            }
        }
        for (on, f) in [(self.locked, Finding::Locked), (self.damaged, Finding::Damaged), (self.bomb || self.cut, Finding::Bomb), (self.opaque, Finding::Opaque)] {
            if on {
                out.push(f);
            }
        }
        if self.unread > 0 && !self.locked && !self.damaged {
            out.push(Finding::Unread { n: self.unread });
        }
        out
    }
}

struct Walk {
    c: Contents,
    bytes: u64,
    /// Blocca l'espansione appena supera di molto la dimensione dell'archivio
    ceiling: u64,
}

pub fn inspect(kind: Kind, src: impl Read + Seek + 'static, size: u64) -> Contents {
    let mut w = Walk { c: Contents::default(), bytes: 0, ceiling: MAX_BYTES.min(size.saturating_mul(250).max(FLOOR)) };
    // Un errore dentro un lettore non deve chiudere il programma
    let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| w.open(kind, src, "", 0))).is_ok();
    w.c.damaged |= !ok;
    w.c.bomb = w.bytes >= w.ceiling;
    // I file innocui servono solo per i cataloghi: gli eseguibili vanno per primi
    w.c.items.sort_by_key(|i| (!i.runnable(), !i.findings.iter().any(|f| f.level() == Level::Danger), i.kind == Kind::Dll));
    w.c
}

struct Stop;

impl Walk {
    fn room(&mut self) -> bool {
        let ok = self.bytes < self.ceiling && self.c.files < MAX_FILES;
        self.c.cut |= !ok;
        ok
    }

    fn open(&mut self, kind: Kind, src: impl Read + Seek, prefix: &str, depth: u8) {
        match kind {
            Kind::Zip => self.zip(src, prefix, depth),
            Kind::SevenZip => self.seven(src, prefix, depth),
            Kind::Rar => self.rar(src, prefix, depth),
            Kind::Iso => self.iso(src, prefix, depth),
            _ => {}
        }
    }

    fn done(&mut self, ex: Examiner, prefix: &str, depth: u8, whole: bool) {
        let (item, nested) = ex.finish(true);
        let (kind, name) = (item.kind, item.name.clone());
        self.c.files += 1;
        if let Some(data) = nested {
            if depth < MAX_DEPTH {
                self.open(kind, Cursor::new(data), &format!("{prefix}{} › ", name.rsplit(['/', '\\']).next().unwrap_or(&name)), depth + 1);
            }
        } else if kind.is_container() {
            self.c.opaque = true;
        }
        self.c.items.push(Item { name: format!("{prefix}{name}"), whole, ..item });
    }

    /// Passa il contenuto all'esaminatore. `light`: smette appena vede che il file e' innocuo.
    fn feed(&mut self, r: &mut dyn Read, ex: &mut Examiner, light: bool) -> Result<bool, Stop> {
        let mut buf = vec![0u8; 256 << 10];
        loop {
            let n = match r.read(&mut buf) {
                Ok(0) => return Ok(true),
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Ok(false),
            };
            let _ = ex.write_all(&buf[..n]);
            self.bytes += n as u64;
            if self.bytes >= self.ceiling {
                self.c.cut = true;
                return Err(Stop);
            }
            if light && ex.head_full() && !ex.interesting() {
                return Ok(true);
            }
        }
    }

    fn zip(&mut self, src: impl Read + Seek, prefix: &str, depth: u8) {
        let Ok(mut z) = zip::ZipArchive::new(src) else {
            self.c.damaged = true;
            return;
        };
        for i in 0..z.len() {
            let (name, dir, enc) = match z.by_index_raw(i) {
                Ok(e) => (e.name().to_string(), e.is_dir(), e.encrypted()),
                Err(_) => { self.c.unread += 1; continue }
            };
            if dir {
                continue;
            }
            if !self.room() {
                return;
            }
            // Anche se il contenuto e' cifrato, il nome si legge e puo' tradire un trucco
            let mut ex = Examiner::new(&name, NESTED_MAX);
            if enc {
                self.c.locked = true;
                self.done(ex, prefix, depth, false);
                continue;
            }
            let full = match z.by_index(i) {
                Ok(mut e) => match self.feed(&mut e, &mut ex, false) { Ok(f) => f, Err(Stop) => return },
                Err(_) => false,
            };
            self.c.unread += !full as usize;
            self.done(ex, prefix, depth, full);
        }
    }

    fn seven(&mut self, src: impl Read + Seek, prefix: &str, depth: u8) {
        use sevenz_rust2::{ArchiveReader, Error, Password};
        let locked = |e: &Error| matches!(e, Error::PasswordRequired | Error::MaybeBadPassword(_)) || matches!(e, Error::UnsupportedCompressionMethod(m) if m.contains("AES"));
        let mut a = match ArchiveReader::new(src, Password::empty()) {
            Ok(a) => a,
            Err(e) => {
                if locked(&e) { self.c.locked = true } else { self.c.damaged = true }
                return;
            }
        };
        let total = a.archive().files.iter().filter(|f| !f.is_directory()).count();
        let names: Vec<String> = a.archive().files.iter().filter(|f| !f.is_directory()).map(|f| f.name().to_string()).collect();
        let mut seen = 0;
        let r = a.for_each_entries(|e, r| {
            if e.is_directory() {
                return Ok(true);
            }
            if !self.room() {
                return Ok(false);
            }
            seen += 1;
            let mut ex = Examiner::new(e.name(), NESTED_MAX);
            match self.feed(r, &mut ex, false) {
                Ok(true) => self.done(ex, prefix, depth, true),
                Ok(false) => { self.c.unread += 1; self.done(ex, prefix, depth, false); return Err(Error::Other("lettura".into())) }
                Err(Stop) => return Ok(false),
            }
            Ok(true)
        });
        if let Err(e) = r {
            self.c.unread += total.saturating_sub(seen);
            if locked(&e) {
                self.c.locked = true;
            }
            for n in names.iter().skip(seen).take(MAX_FILES) {
                self.done(Examiner::new(n, 0), prefix, depth, false);
            }
        }
    }

    fn rar(&mut self, src: impl Read + Seek, prefix: &str, depth: u8) {
        use rar_reader::{Archive, Error, Limits};
        let mut limits = Limits::default();
        limits.max_memory = 1 << 30;
        limits.max_ratio = u64::MAX;
        limits.max_total_size = self.ceiling.saturating_sub(self.bytes);
        let mut a = match Archive::with_limits(src, limits) {
            Ok(a) => a,
            Err(e) => {
                if format!("{e:?}").contains("Encrypt") { self.c.locked = true } else { self.c.damaged = true }
                return;
            }
        };
        for i in 0..a.entries().len() {
            let e = &a.entries()[i];
            if !e.is_file() {
                continue;
            }
            let name = e.name.clone();
            if !self.room() {
                return;
            }
            let mut ex = Examiner::new(&name, NESTED_MAX);
            let r: Result<u64, Error> = a.extract(i, &mut ex);
            let whole = r.is_ok();
            match r {
                Ok(n) => self.bytes += n,
                Err(e) if format!("{e:?}").contains("Encrypt") => self.c.locked = true,
                Err(_) => self.c.unread += 1,
            }
            self.done(ex, prefix, depth, whole);
        }
    }

    /// ISO 9660, con i nomi lunghi Joliet se ci sono
    fn iso(&mut self, mut src: impl Read + Seek, prefix: &str, depth: u8) {
        let mut sector = |lba: u64, len: usize| -> Option<Vec<u8>> {
            let mut b = vec![0u8; len];
            src.seek(SeekFrom::Start(lba.checked_mul(2048)?)).ok()?;
            src.read_exact(&mut b).ok()?;
            Some(b)
        };
        let le = |b: &[u8]| u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let (mut root, mut joliet) = (None, false);
        for s in 16..64 {
            let Some(d) = sector(s, 2048) else { break };
            if &d[1..6] != b"CD001" || d[0] == 255 {
                break;
            }
            let entry = (le(&d[158..]), le(&d[166..]));
            if d[0] == 1 && root.is_none() {
                root = Some(entry);
            } else if d[0] == 2 && d[88..90] == *b"%/" {
                root = Some(entry);
                joliet = true;
            }
        }
        let Some((lba, len)) = root else {
            self.c.opaque = true;
            return;
        };
        let (mut dirs, mut seen, mut files) = (vec![(lba, len, String::new())], HashSet::new(), Vec::new());
        while let Some((lba, len, path)) = dirs.pop() {
            if !seen.insert(lba) || len > 16 << 20 || files.len() >= MAX_FILES {
                continue;
            }
            let Some(d) = sector(lba as u64, len as usize) else { self.c.damaged = true; continue };
            let mut p = 0;
            while p + 34 <= d.len() {
                let l = d[p] as usize;
                if l == 0 {
                    p = (p / 2048 + 1) * 2048;
                    continue;
                }
                let n = d[p + 32] as usize;
                if l < 34 || p + l > d.len() || 33 + n > l {
                    self.c.damaged = true;
                    break;
                }
                let raw = &d[p + 33..p + 33 + n];
                if !(n == 1 && raw[0] < 2) {
                    let name = if joliet {
                        String::from_utf16_lossy(&raw.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect::<Vec<_>>())
                    } else {
                        String::from_utf8_lossy(raw).into_owned()
                    };
                    let name = format!("{path}{}", name.split(';').next().unwrap_or("").trim_end_matches('.'));
                    let at = (le(&d[p + 2..]), le(&d[p + 10..]));
                    if d[p + 25] & 2 != 0 { dirs.push((at.0, at.1, name + "/")) } else { files.push((at.0, at.1, name)) }
                }
                p += l;
            }
        }
        self.c.opaque |= files.is_empty();
        for (lba, len, name) in files {
            if !self.room() {
                return;
            }
            let mut ex = Examiner::new(&name, NESTED_MAX);
            if src.seek(SeekFrom::Start(lba as u64 * 2048)).is_err() {
                self.c.unread += 1;
                continue;
            }
            match self.feed(&mut (&mut src).take(len as u64), &mut ex, true) {
                // I file innocui di un disco si contano e basta: conta l'impronta del disco intero
                Ok(_) if !ex.interesting() => self.c.files += 1,
                Ok(full) => {
                    self.c.unread += !full as usize;
                    self.done(ex, prefix, depth, full);
                }
                Err(Stop) => return,
            }
        }
    }
}
