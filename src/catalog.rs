//! Cataloghi No-Intro e Redump: file .dat letti dalla cartella "dat" accanto al programma.
use crate::scan::{hex, Item};
use sha1::Digest;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};

const API: &str = "https://api.github.com/repos/libretro/libretro-database/contents/metadat/";
const RAW: &str = "https://raw.githubusercontent.com/libretro/libretro-database/";

#[derive(Clone, Debug, PartialEq)]
pub struct Hit {
    pub game: String,
    pub system: String,
    pub source: &'static str,
}

#[derive(Default)]
pub struct Catalog {
    sha1: HashMap<[u8; 20], (u32, u16)>,
    md5: HashMap<[u8; 16], (u32, u16)>,
    games: Vec<Box<str>>,
    systems: Vec<(String, &'static str)>,
}

fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 || !s.is_ascii() {
        return None;
    }
    let mut o = [0; N];
    for (i, b) in o.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(o)
}

/// Valore tra virgolette dopo una chiave
fn quoted<'a>(s: &'a str, key: &str) -> Option<&'a str> {
    let r = &s[s.find(key)? + key.len()..];
    Some(&r[..r.find('"')?])
}
fn unescape(s: &str) -> String {
    s.replace("&quot;", "\"").replace("&apos;", "'").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
}

impl Catalog {
    pub fn is_empty(&self) -> bool {
        self.sha1.is_empty() && self.md5.is_empty()
    }
    pub fn entries(&self) -> usize {
        self.sha1.len() + self.md5.len()
    }
    pub fn files(&self) -> usize {
        self.systems.len()
    }

    /// Solo SHA-1 o MD5: il CRC32 si falsifica in un attimo
    pub fn find(&self, i: &Item) -> Option<Hit> {
        if i.size == 0 {
            return None;
        }
        let &(g, s) = self.sha1.get(&i.sha1).or_else(|| self.md5.get(&i.md5))?;
        let (system, source) = &self.systems[s as usize];
        Some(Hit { game: self.games[g as usize].to_string(), system: system.clone(), source })
    }

    fn put(&mut self, game: &str, sys: u16, sha1: Option<&str>, md5: Option<&str>) {
        let (s, m) = (sha1.and_then(unhex), md5.and_then(unhex));
        if s.is_none() && m.is_none() {
            return;
        }
        if self.games.last().is_none_or(|g| **g != *game) {
            self.games.push(game.into());
        }
        let at = (self.games.len() as u32 - 1, sys);
        match (s, m) {
            (Some(s), _) => { self.sha1.entry(s).or_insert(at); }
            (_, Some(m)) => { self.md5.entry(m).or_insert(at); }
            _ => {}
        }
    }

    /// Accetta i due formati in uso: clrmamepro e XML (Logiqx)
    pub fn add(&mut self, text: &str, file: &Path) {
        let start = &text[..text.char_indices().nth(4000).map_or(text.len(), |(i, _)| i)];
        let hint = format!("{} {}", file.display(), start).to_lowercase();
        let source = if hint.contains("redump") { "Redump" } else if hint.contains("no-intro") || hint.contains("nointro") { "No-Intro" } else { "DAT" };
        let stem = file.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        if self.systems.len() >= u16::MAX as usize {
            return;
        }
        let sys = self.systems.len() as u16;
        let before = self.entries();
        self.systems.push((stem, source));
        if text.trim_start_matches('\u{feff}').trim_start().starts_with('<') {
            if let Some(n) = start.split_once("<name>").and_then(|(_, r)| r.split_once("</name>")) {
                self.systems[sys as usize].0 = unescape(n.0);
            }
            let mut game = String::new();
            for tag in text.split('<').skip(1) {
                if tag.starts_with("game ") || tag.starts_with("machine ") {
                    game = unescape(quoted(tag, "name=\"").unwrap_or_default());
                } else if tag.starts_with("rom ") {
                    self.put(&game, sys, quoted(tag, "sha1=\""), quoted(tag, "md5=\""));
                }
            }
        } else {
            let mut game = "";
            for line in text.lines().map(str::trim) {
                if let Some(r) = line.strip_prefix("name \"") {
                    game = r.strip_suffix('"').unwrap_or(r);
                } else if let Some(r) = line.strip_prefix("rom (") {
                    // I nomi possono contenere spazi: si salta il testo tra virgolette
                    let after = r.split_once('"').and_then(|(_, x)| x.split_once("\" ")).map_or(r, |x| x.1);
                    let word = |k: &str| { let mut w = after.split_whitespace(); w.find(|x| *x == k).and(w.next()) };
                    self.put(game, sys, word("sha1"), word("md5"));
                }
            }
        }
        if self.entries() == before {
            self.systems.pop();
        }
    }

    fn read_dir(&mut self, d: &Path, depth: u8) {
        for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                if depth < 3 {
                    self.read_dir(&p, depth + 1);
                }
            } else if p.extension().is_some_and(|x| x.eq_ignore_ascii_case("dat") || x.eq_ignore_ascii_case("xml")) && e.metadata().is_ok_and(|m| m.len() < 512 << 20) {
                if let Ok(b) = std::fs::read(&p) {
                    self.add(&String::from_utf8_lossy(&b), &p);
                }
            }
        }
    }
}

/// Accanto all'eseguibile; se li' non si puo' scrivere, tra i dati dell'utente
pub fn folder() -> Option<PathBuf> {
    let near = std::env::var_os("DOGANA_DAT").map(PathBuf::from).or_else(|| Some(std::env::current_exe().ok()?.parent()?.join("dat")))?;
    if std::fs::create_dir_all(&near).is_ok() && std::fs::write(near.join(".prova"), b"").is_ok() {
        let _ = std::fs::remove_file(near.join(".prova"));
        return Some(near);
    }
    let d = crate::store::dir()?.join("dat");
    std::fs::create_dir_all(&d).ok()?;
    Some(d)
}

/// Il catalogo in uso, caricato in un altro filo per non far aspettare la finestra
#[derive(Default)]
pub struct Shelf {
    now: Mutex<Option<Arc<Catalog>>>,
    ready: Condvar,
}

impl Shelf {
    pub fn load(&self) {
        let mut c = Catalog::default();
        let near = std::env::current_exe().ok().and_then(|p| Some(p.parent()?.join("dat")));
        let mut dirs: Vec<PathBuf> = near.into_iter().chain(folder()).collect();
        dirs.dedup();
        for d in dirs {
            c.read_dir(&d, 0);
        }
        *self.now.lock().unwrap() = Some(Arc::new(c));
        self.ready.notify_all();
    }
    pub fn wait(&self) -> Arc<Catalog> {
        let g = self.ready.wait_while(self.now.lock().unwrap(), |c| c.is_none()).unwrap();
        g.clone().unwrap()
    }
    pub fn peek(&self) -> Option<Arc<Catalog>> {
        self.now.lock().unwrap().clone()
    }
}

/// Scarica solo i cataloghi nuovi o cambiati. Ogni file e' verificato con l'impronta data da GitHub.
pub fn download(progress: &dyn Fn(usize, usize)) -> Option<usize> {
    let agent = ureq::AgentBuilder::new().timeout_connect(std::time::Duration::from_secs(15)).timeout_read(std::time::Duration::from_secs(60)).redirects(0).user_agent("Dogana/1.0").build();
    #[allow(unused_mut)]
    let (mut api, mut raw) = (API.to_string(), RAW.to_string());
    #[cfg(feature = "prova")]
    if let Ok(b) = std::env::var("DOGANA_GH") {
        (api, raw) = (format!("{b}/api/"), format!("{b}/raw/"));
    }
    let root = folder()?;
    let mut list = Vec::new();
    for group in ["no-intro", "redump"] {
        let v: serde_json::Value = agent.get(&format!("{api}{group}")).call().ok()?.into_json().ok()?;
        for f in v.as_array()? {
            let (n, sha, url) = (f["name"].as_str()?, f["sha"].as_str()?, f["download_url"].as_str().unwrap_or(""));
            if n.ends_with(".dat") && !n.contains(['/', '\\', ':']) && url.starts_with(raw.as_str()) {
                list.push((group, n.to_string(), sha.to_string(), url.to_string()));
            }
        }
    }
    let git_sha = |b: &[u8]| {
        let mut h = sha1::Sha1::new();
        h.update(format!("blob {}\0", b.len()));
        h.update(b);
        hex(&h.finalize())
    };
    let (total, mut new) = (list.len(), 0);
    for (i, (group, name, sha, url)) in list.into_iter().enumerate() {
        progress(i, total);
        let dir = root.join(group);
        std::fs::create_dir_all(&dir).ok()?;
        let to = dir.join(&name);
        if std::fs::read(&to).is_ok_and(|b| git_sha(&b) == sha) {
            continue;
        }
        let mut b = Vec::new();
        std::io::Read::read_to_end(&mut std::io::Read::take(agent.get(&url).call().ok()?.into_reader(), 256 << 20), &mut b).ok()?;
        if git_sha(&b) != sha {
            return None;
        }
        let tmp = dir.join(format!("{name}.parte"));
        std::fs::write(&tmp, &b).ok()?;
        std::fs::rename(&tmp, &to).ok()?;
        new += 1;
    }
    Some(new)
}
