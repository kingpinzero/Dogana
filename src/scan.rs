//! Controlli locali: leggono il file, non lo eseguono mai e non estraggono nulla su disco.
use crate::archive::{self, Contents};
use crate::catalog::{Catalog, Hit};
use sha2::Digest;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Level {
    Good,
    Info,
    Caution,
    Danger,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Finding {
    // Nome e contenuto
    Disguised { ext: String },
    OddProgram { ext: String },
    DoubleExt { ext: String },
    HiddenChars,
    Mismatch { ext: String, real: Kind },
    Program,
    Script,
    Shortcut,
    // Archivi
    InnerDisguised { name: String },
    InnerOdd { name: String },
    Locked,
    Damaged,
    Unread { n: usize },
    Bomb,
    Opaque,
    // Firma digitale
    #[cfg_attr(not(windows), allow(dead_code))]
    Signed { who: String },
    #[cfg_attr(not(windows), allow(dead_code))]
    Unsigned,
    #[cfg_attr(not(windows), allow(dead_code))]
    SignBroken { who: String },
    #[cfg_attr(not(windows), allow(dead_code))]
    SignLocal { who: String, root: String },
    // Cataloghi
    Catalogued { n: usize, hit: Hit },
    NotCatalogued,
}

impl Finding {
    pub fn level(&self) -> Level {
        use Finding::*;
        match self {
            Disguised { .. } | DoubleExt { .. } | HiddenChars | InnerDisguised { .. } => Level::Danger,
            OddProgram { .. } | Mismatch { .. } | Shortcut | InnerOdd { .. } | Locked | Damaged | Unread { .. } | Bomb
            | SignBroken { .. } | SignLocal { .. } => Level::Caution,
            Program | Script | Opaque | Unsigned | NotCatalogued => Level::Info,
            Signed { .. } | Catalogued { .. } => Level::Good,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Exe, Dll, Dos, Elf, Zip, Rar, SevenZip, Gzip, Bzip2, Xz, Cab, Pdf, Png, Jpeg, Gif, Ole, Lnk,
    Iso, Chd, Nes, N64, Mp4, Script, Text, Unknown,
}

impl Kind {
    pub fn is_pe(self) -> bool {
        matches!(self, Kind::Exe | Kind::Dll | Kind::Dos)
    }
    pub fn is_container(self) -> bool {
        matches!(self, Kind::Zip | Kind::Rar | Kind::SevenZip | Kind::Iso)
    }
}

/// Un file, da solo o dentro un archivio
#[derive(Clone, Debug)]
pub struct Item {
    pub name: String,
    pub ext: String,
    pub size: u64,
    pub kind: Kind,
    pub sha256: String,
    pub sha1: [u8; 20],
    pub md5: [u8; 16],
    pub crc32: u32,
    pub findings: Vec<Finding>,
    pub hit: Option<Hit>,
    /// Falso se il contenuto non si e' potuto leggere tutto: l'impronta allora non vale
    pub whole: bool,
}

impl Item {
    /// File che possono eseguire qualcosa: gli unici per cui vale la pena chiedere a VirusTotal
    pub fn runnable(&self) -> bool {
        self.kind.is_pe() || matches!(self.kind, Kind::Script | Kind::Lnk) || RUN_EXT.contains(&self.ext.as_str())
    }
    fn is_rom(&self) -> bool {
        ROM_EXT.contains(&self.ext.as_str()) && !self.runnable()
    }
}

#[derive(Clone, Debug)]
pub struct Local {
    pub item: Item,
    pub origin: Option<String>,
    pub findings: Vec<Finding>,
    pub contents: Option<Contents>,
    pub genuine: Option<Hit>,
}

const PE_EXT: &[&str] = &[
    "exe", "dll", "sys", "scr", "com", "ocx", "cpl", "efi", "drv", "mui", "ax", "acm", "tsp", "pyd",
    "node", "winmd", "asi", "pif", "8bf", "vst3", "flt", "fon", "xll",
];
const RUN_EXT: &[&str] = &[
    "exe", "scr", "com", "pif", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "hta", "msi",
    "msix", "appx", "lnk", "jar", "cpl", "reg", "dll",
];
const SCRIPT_EXT: &[&str] = &["bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "hta", "reg"];
const HARMLESS_LOOK: &[&str] = &[
    "zip", "rar", "7z", "pdf", "txt", "jpg", "jpeg", "png", "gif", "doc", "docx", "xls", "xlsx",
    "mp3", "mp4", "mkv", "avi", "iso", "bin", "cue", "chd", "nes", "sfc", "smc", "gb", "gbc", "gba",
    "nds", "n64", "z64", "v64", "md", "gen", "sms", "pce", "adf", "lha", "rom", "cso", "wbfs", "rvz",
];

const ROM_EXT: &[&str] = &[
    "nes", "unf", "fds", "sfc", "smc", "gb", "gbc", "gba", "nds", "3ds", "n64", "z64", "v64", "md", "gen", "smd", "sms",
    "gg", "32x", "sg", "pce", "adf", "ipf", "a26", "a52", "a78", "lnx", "j64", "ngp", "ngc", "ws", "wsc", "vb", "min",
    "col", "int", "vec", "iso", "bin", "rom", "pkg", "cci", "xiso",
];

fn ext_of(name: &str) -> String {
    match name.rsplit_once('.') {
        Some((_, e)) => e.trim().to_lowercase(),
        None => String::new(),
    }
}

/// "gioco.zip.exe", anche con spazi messi per nascondere la fine del nome
fn double_ext(name: &str) -> Option<String> {
    let (stem, last) = name.rsplit_once('.')?;
    let last = last.trim().to_lowercase();
    let before = ext_of(stem.trim_end());
    (RUN_EXT.contains(&last.as_str()) && HARMLESS_LOOK.contains(&before.as_str())).then_some(last)
}

/// Caratteri invisibili che cambiano l'ordine di lettura: "fotoexe.jpg" al posto di "fotogpj.exe"
fn hidden_chars(name: &str) -> bool {
    name.chars().any(|c| matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{200B}'))
}

/// Quanto basta per riconoscere anche un'immagine ISO (firma a 0x8001)
pub const HEAD: usize = 0x9000;

fn detect(head: &[u8], ext: &str) -> Kind {
    let s = |m: &[u8]| head.starts_with(m);
    if s(b"MZ") {
        if head.len() >= 0x40 {
            let off = u32::from_le_bytes([head[0x3c], head[0x3d], head[0x3e], head[0x3f]]) as usize;
            if let Some(pe) = off.checked_add(24).and_then(|end| head.get(off..end)) {
                if &pe[..4] == b"PE\0\0" {
                    let flags = u16::from_le_bytes([pe[22], pe[23]]);
                    return if flags & 0x2000 != 0 { Kind::Dll } else { Kind::Exe };
                }
            }
        }
        return Kind::Dos;
    }
    let k = if s(b"PK\x03\x04") || s(b"PK\x05\x06") { Kind::Zip }
        else if s(b"Rar!\x1a\x07") { Kind::Rar }
        else if s(b"7z\xbc\xaf\x27\x1c") { Kind::SevenZip }
        else if s(b"\x7fELF") { Kind::Elf }
        else if s(b"\x1f\x8b") { Kind::Gzip }
        else if s(b"BZh") { Kind::Bzip2 }
        else if s(b"\xfd7zXZ\0") { Kind::Xz }
        else if s(b"MSCF") { Kind::Cab }
        else if s(b"%PDF") { Kind::Pdf }
        else if s(b"\x89PNG\r\n\x1a\n") { Kind::Png }
        else if s(b"\xff\xd8\xff") { Kind::Jpeg }
        else if s(b"GIF8") { Kind::Gif }
        else if s(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") { Kind::Ole }
        else if s(b"\x4c\0\0\0\x01\x14\x02\0") { Kind::Lnk }
        else if s(b"MComprHD") { Kind::Chd }
        else if s(b"NES\x1a") { Kind::Nes }
        else if s(b"\x80\x37\x12\x40") || s(b"\x37\x80\x40\x12") || s(b"\x40\x12\x37\x80") { Kind::N64 }
        else if head.len() > 8 && &head[4..8] == b"ftyp" { Kind::Mp4 }
        else { Kind::Unknown };
    if k != Kind::Unknown {
        return k;
    }
    if head.get(0x8001..0x8006) == Some(b"CD001") {
        return Kind::Iso;
    }
    if SCRIPT_EXT.contains(&ext) {
        return Kind::Script;
    }
    if !head.is_empty() && std::str::from_utf8(&head[..head.len().min(512) / 4 * 4]).is_ok_and(|t| !t.chars().any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))) {
        return Kind::Text;
    }
    Kind::Unknown
}

/// Estensioni il cui contenuto ha una firma certa
fn expected(ext: &str) -> Option<&'static [Kind]> {
    Some(match ext {
        "zip" | "docx" | "xlsx" | "pptx" | "jar" | "apk" | "cbz" | "epub" => &[Kind::Zip],
        "rar" | "cbr" => &[Kind::Rar],
        "7z" => &[Kind::SevenZip],
        "pdf" => &[Kind::Pdf],
        "png" => &[Kind::Png],
        "jpg" | "jpeg" => &[Kind::Jpeg],
        "gif" => &[Kind::Gif],
        "chd" => &[Kind::Chd],
        "nes" => &[Kind::Nes],
        "msi" => &[Kind::Ole],
        _ => return None,
    })
}

fn name_checks(name: &str, kind: Kind, ext: &str, inner: bool) -> Vec<Finding> {
    let mut f = Vec::new();
    if kind.is_pe() && !PE_EXT.contains(&ext) && ext != "tmp" {
        // Un .zip o un .iso che e' un programma e' un inganno; un'estensione strana e' solo insolita
        let lie = HARMLESS_LOOK.contains(&ext) && !(inner && ext == "bin");
        f.push(if lie { Finding::Disguised { ext: ext.into() } } else { Finding::OddProgram { ext: ext.into() } });
    }
    if let Some(e) = double_ext(name) {
        f.push(Finding::DoubleExt { ext: e });
    }
    if hidden_chars(name) {
        f.push(Finding::HiddenChars);
    }
    f
}

/// Riceve un file a pezzi: riconosce il tipo e calcola le impronte senza salvarlo
pub struct Examiner {
    head: Vec<u8>,
    size: u64,
    h256: sha2::Sha256,
    h1: sha1::Sha1,
    h5: md5::Md5,
    crc: crc32fast::Hasher,
    ext: String,
    name: String,
    /// Copia in memoria, solo per gli archivi annidati e solo fino a questo limite
    keep_max: usize,
    keep: Option<Vec<u8>>,
}

impl Examiner {
    pub fn new(name: &str, keep_max: usize) -> Self {
        let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
        Examiner {
            head: Vec::new(), size: 0,
            h256: sha2::Sha256::new(), h1: sha1::Sha1::new(), h5: md5::Md5::new(), crc: crc32fast::Hasher::new(),
            ext: ext_of(base), name: name.into(), keep_max, keep: None,
        }
    }
    pub fn head_full(&self) -> bool {
        self.head.len() >= HEAD
    }
    /// Vero se il file puo' eseguire qualcosa o contenere altri file
    pub fn interesting(&self) -> bool {
        let k = detect(&self.head, &self.ext);
        k.is_pe() || k.is_container() || matches!(k, Kind::Script | Kind::Lnk) || RUN_EXT.contains(&self.ext.as_str())
    }
    pub fn finish(self, inner: bool) -> (Item, Option<Vec<u8>>) {
        let kind = detect(&self.head, &self.ext);
        let base = self.name.rsplit(['/', '\\']).next().unwrap_or(&self.name);
        let findings = name_checks(base, kind, &self.ext, inner);
        let nested = if !kind.is_container() || self.keep_max == 0 { None }
            else if self.size as usize <= self.head.len() { Some(self.head) }
            else { self.keep };
        (Item {
            findings, kind, size: self.size, ext: self.ext, name: self.name, hit: None, whole: true,
            sha256: hex(&self.h256.finalize()), sha1: self.h1.finalize().into(), md5: self.h5.finalize().into(), crc32: self.crc.finalize(),
        }, nested)
    }
}

impl Write for Examiner {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let before = self.head.len();
        if before < HEAD {
            self.head.extend_from_slice(&b[..b.len().min(HEAD - before)]);
        }
        let used = self.head.len() - before;
        if before < HEAD && self.head.len() == HEAD && self.keep_max > 0 && detect(&self.head, &self.ext).is_container() {
            self.keep = Some(self.head.clone());
        }
        if let Some(k) = &mut self.keep {
            if k.len() + b.len() - used > self.keep_max {
                self.keep = None;
            } else {
                k.extend_from_slice(&b[used..]);
            }
        }
        self.size += b.len() as u64;
        self.h256.update(b);
        self.h1.update(b);
        self.h5.update(b);
        self.crc.update(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Da dove Windows ricorda che il file e' stato scaricato (solo il nome del sito)
fn origin(path: &Path) -> Option<String> {
    if !cfg!(windows) {
        return None;
    }
    let mut p = path.as_os_str().to_owned();
    p.push(":Zone.Identifier");
    let mut raw = Vec::new();
    File::open(p).ok()?.take(8192).read_to_end(&mut raw).ok()?;
    let txt = String::from_utf8_lossy(&raw);
    let get = |k: &str| txt.lines().find_map(|l| l.strip_prefix(k)).map(str::trim);
    let url = get("HostUrl=").filter(|u| u.contains("://")).or_else(|| get("ReferrerUrl="))?;
    let host = url.split("://").nth(1)?.split(['/', '?', '#']).next()?.rsplit('@').next()?;
    (!host.is_empty()).then(|| host.to_string())
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn scan(path: &Path, done: &AtomicU64) -> std::io::Result<Local> {
    let mut file = File::open(path)?;
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let mut ex = Examiner::new(&name, 0);
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        ex.write_all(&buf[..n])?;
        done.fetch_add(n as u64, Ordering::Relaxed);
    }
    let (item, _) = ex.finish(false);
    let (kind, ext) = (item.kind, item.ext.as_str());
    let mut findings = item.findings.clone();
    if !kind.is_pe() {
        if let Some(exp) = expected(ext) {
            if !exp.contains(&kind) {
                findings.push(Finding::Mismatch { ext: ext.into(), real: kind });
            }
        }
    }
    match kind {
        Kind::Script => findings.push(Finding::Script),
        Kind::Lnk => findings.push(Finding::Shortcut),
        Kind::Cab | Kind::Gzip | Kind::Bzip2 | Kind::Xz => findings.push(Finding::Opaque),
        _ => {}
    }
    if kind.is_pe() || ext == "msi" {
        if findings.is_empty() {
            findings.push(Finding::Program);
        }
        if let Some(f) = crate::sign::check(path) {
            findings.push(f);
        }
    }
    let mut contents = None;
    if kind.is_container() {
        file.seek(SeekFrom::Start(0))?;
        let c = archive::inspect(kind, file, item.size);
        findings.extend(c.findings());
        contents = Some(c);
    }
    Ok(Local { item, origin: origin(path), findings, contents, genuine: None })
}

/// Confronta con i cataloghi. Si puo' ripetere quando ne arrivano di nuovi.
pub fn apply_catalog(l: &mut Local, cat: &Catalog) {
    l.findings.retain(|f| !matches!(f, Finding::Catalogued { .. } | Finding::NotCatalogued));
    l.genuine = None;
    l.item.hit = cat.find(&l.item);
    let mut roms_missing = l.item.is_rom() && l.item.hit.is_none();
    let mut hits: Vec<Hit> = l.item.hit.iter().cloned().collect();
    let mut clean = true;
    if let (Some(c), None) = (&mut l.contents, &l.item.hit) {
        for i in &mut c.items {
            i.hit = cat.find(i);
            hits.extend(i.hit.clone());
            // Le tracce audio dei CD spesso non sono elencate una per una
            roms_missing |= i.is_rom() && i.hit.is_none() && !i.name.contains("(Track ");
            clean &= i.hit.is_some() || !(i.runnable() || i.kind.is_container());
        }
        clean &= c.unread == 0 && !c.cut && !c.locked && !c.damaged;
        if l.item.kind == Kind::Iso {
            roms_missing = l.item.hit.is_none();
        }
    }
    let bad = l.findings.iter().any(|f| f.level() >= Level::Caution);
    if let Some(first) = hits.first() {
        if clean && !roms_missing && !bad {
            l.genuine = Some(first.clone());
        }
        l.findings.push(Finding::Catalogued { n: hits.len(), hit: first.clone() });
    }
    if roms_missing && !cat.is_empty() {
        l.findings.push(Finding::NotCatalogued);
    }
    l.findings.sort_by_key(|f| std::cmp::Reverse(f.level()));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pe() -> Vec<u8> {
        let mut b = vec![0u8; 256];
        b[..2].copy_from_slice(b"MZ");
        b[0x3c] = 0x80;
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        b
    }
    fn run(name: &str, data: &[u8]) -> Local {
        let d = std::env::temp_dir().join(format!("dogana-{}-{:?}", std::process::id(), std::thread::current().id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join(name);
        std::fs::write(&p, data).unwrap();
        let r = scan(&p, &AtomicU64::new(0)).unwrap();
        std::fs::remove_file(p).unwrap();
        r
    }
    fn sample(n: &str) -> Local {
        scan(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join(n), &AtomicU64::new(0)).unwrap()
    }
    fn names(l: &Local) -> Vec<&str> {
        l.contents.as_ref().unwrap().items.iter().map(|i| i.name.as_str()).collect()
    }
    fn zip_of(items: &[(&str, &[u8])]) -> Vec<u8> {
        let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (n, d) in items {
            z.start_file(*n, zip::write::SimpleFileOptions::default()).unwrap();
            z.write_all(d).unwrap();
        }
        z.finish().unwrap().into_inner()
    }

    #[test]
    fn travestimenti() {
        let r = run("Chrono Trigger.zip", &pe());
        assert_eq!(r.item.kind, Kind::Exe);
        // Su Windows si aggiunge l'esito della firma, che qui manca
        let no_sign = |l: Local| l.findings.into_iter().filter(|f| *f != Finding::Unsigned).collect::<Vec<_>>();
        assert_eq!(cfg!(windows), r.findings.contains(&Finding::Unsigned));
        assert_eq!(no_sign(r), [Finding::Disguised { ext: "zip".into() }]);
        for n in ["gioco.zip.exe", "gioco.zip      .exe"] {
            assert!(run(n, &pe()).findings.contains(&Finding::DoubleExt { ext: "exe".into() }), "{n}");
        }
        assert!(run("foto\u{202E}gpj.exe", &pe()).findings.contains(&Finding::HiddenChars));
        assert_eq!(no_sign(run("setup.exe", &pe())), [Finding::Program]);
        assert_eq!(run("motore.bpl", &pe()).findings[0].level(), Level::Caution);
        for n in ["Sonic v1.2.zip", "libreria.v2.dll", "note.txt"] {
            assert!(double_ext(n).is_none(), "{n}");
        }
    }
    #[test]
    fn zip() {
        assert!(run("Mario.zip", &zip_of(&[("Mario.sfc", b"dati della rom")])).findings.is_empty());
        let r = run("a.zip", &zip_of(&[("leggimi.txt", b"ciao"), ("dir/setup.exe", &pe())]));
        assert!(r.findings.is_empty());
        assert_eq!(names(&r)[0], "dir/setup.exe");
        assert_eq!(r.contents.unwrap().items[0].sha256, run("setup.exe", &pe()).item.sha256);
        assert_eq!(run("b.zip", &zip_of(&[("gioco.iso", &pe())])).findings, [Finding::InnerDisguised { name: "gioco.iso".into() }]);
        assert_eq!(run("a.zip", b"PK\x03\x04rotto").findings, [Finding::Damaged]);
        assert!(matches!(run("a.zip", b"Rar!\x1a\x07\x01\0").findings[0], Finding::Mismatch { .. }));
        assert!(matches!(run("vuoto.zip", b"").findings[0], Finding::Mismatch { .. }));
    }
    #[test]
    fn altri_archivi() {
        assert_eq!(sample("finto.7z").findings, [Finding::InnerDisguised { name: "giochi/Zelda.iso".into() }]);
        for n in ["chiuso.7z", "chiuso-nomi.7z", "rar5-chiuso.rar"] {
            let r = sample(n);
            assert_eq!(r.findings, [Finding::Locked], "{n}");
            assert!(r.contents.unwrap().items.iter().all(|i| !i.whole));
        }
        for n in ["rar4.rar", "rar5-solido.rar"] {
            let r = sample(n);
            assert!(r.findings.is_empty(), "{n} {:?}", r.findings);
            assert!(names(&r).len() > 1);
        }
        let r = sample("disco.iso");
        assert_eq!(names(&r), ["cartella lunga/setup.exe"]);
        assert_eq!((r.contents.as_ref().unwrap().files, r.contents.unwrap().items[0].size), (2, 9000));
        assert_eq!(sample("annidato.zip").findings, [Finding::InnerDisguised { name: "interno.zip › foto.jpg".into() }]);
    }
    #[test]
    fn bomba_fermata() {
        assert_eq!(sample("bomba.zip").findings, [Finding::Bomb]);
    }
    /// Prova vera, con la rete: DOGANA_DAT=cartella cargo test -- --ignored
    #[test]
    #[ignore]
    fn scarica_cataloghi() {
        println!("nuovi: {:?}", crate::catalog::download(&|_, _| {}));
        println!("di nuovo: {:?}", crate::catalog::download(&|_, _| {}));
        let t = std::time::Instant::now();
        let s = crate::catalog::Shelf::default();
        s.load();
        let c = s.wait();
        println!("{} file, {} copie, {:?}", c.files(), c.entries(), t.elapsed());
        assert!(c.entries() > 100_000);
    }
    /// Archivi tagliati o alterati: mai un arresto del programma
    #[test]
    fn archivi_rovinati() {
        for n in ["finto.7z", "rar4.rar", "rar5-solido.rar", "disco.iso", "annidato.zip"] {
            let good = std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join(n)).unwrap();
            let kind = detect(&good[..good.len().min(HEAD)], "");
            let mut seed = 7u64;
            for k in 0..150 {
                let mut b = good.clone();
                if k % 3 == 0 {
                    b.truncate(good.len() * k / 150);
                }
                for _ in 0..4 {
                    seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                    if !b.is_empty() {
                        let at = (seed >> 33) as usize % b.len();
                        b[at] ^= (seed >> 20) as u8;
                    }
                }
                let size = b.len() as u64;
                let _ = archive::inspect(kind, std::io::Cursor::new(b), size);
            }
        }
    }
    #[test]
    fn impronte() {
        let r = run("a.txt", b"abc").item;
        assert_eq!(r.sha256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(hex(&r.sha1), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(hex(&r.md5), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(r.crc32, 0x352441c2);
    }
    #[test]
    fn cataloghi() {
        let mut c = Catalog::default();
        c.add("clrmamepro (\n name \"X\"\n)\ngame (\n\tname \"Gioco \"\n)\ngame (\n\tname \"Abc sha1 (Europe)\"\n\trom ( name \"Abc sha1 (Europe).sfc\" size 3 crc 352441C2 md5 900150983CD24FB0D6963F7D28E17F72 sha1 A9993E364706816ABA3E25717850C26C9CD0D89D serial \"Q\" )\n)\n", Path::new("dat/no-intro/Super Nintendo.dat"));
        c.add("<?xml version=\"1.0\"?><datafile><header><name>PSX</name><url>redump.org</url></header><game name=\"Tom &amp; Jerry\"><rom name=\"a.bin\" size=\"1\" crc=\"0\" md5=\"0cc175b9c0f1b6a831c399e269772661\"/></game></datafile>", Path::new("mio.dat"));
        assert_eq!((c.files(), c.entries()), (2, 2));
        let go = |n: &str, d: &[u8]| { let mut r = run(n, d); apply_catalog(&mut r, &c); r };

        let r = go("x.sfc", b"abc");
        let h = r.genuine.unwrap();
        assert_eq!((h.game.as_str(), h.system.as_str(), h.source), ("Abc sha1 (Europe)", "Super Nintendo", "No-Intro"));
        let h = go("x.bin", b"a").genuine.unwrap();
        assert_eq!((h.game.as_str(), h.system.as_str(), h.source), ("Tom & Jerry", "PSX", "Redump"));
        assert!(go("x.zip", &zip_of(&[("x.sfc", b"abc"), ("info.txt", b"!")])).genuine.is_some());
        // Un programma o una ROM ignota accanto a quella buona tolgono la garanzia
        assert!(go("x.zip", &zip_of(&[("x.sfc", b"abc"), ("setup.exe", &pe())])).genuine.is_none());
        assert!(go("x.zip", &zip_of(&[("x.sfc", b"abc"), ("y.sfc", b"abd")])).genuine.is_none());
        assert!(go("x.sfc", b"abd").findings.contains(&Finding::NotCatalogued));
    }
}
