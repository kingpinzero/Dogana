//! Client minimo per l'API pubblica v3 di VirusTotal.
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{Cursor, Read};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const MAX_UPLOAD: u64 = 650 * 1024 * 1024;
const DIRECT_UPLOAD: u64 = 32 * 1024 * 1024;

#[derive(Clone, Debug, Default)]
pub struct Report {
    pub bad: u32,
    pub suspicious: u32,
    pub total: u32,
    pub label: Option<String>,
    pub detections: Vec<(String, String)>,
    pub age_days: Option<i64>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Error {
    BadKey,
    Quota,
    Network,
    TooBig,
    Changed,
    Timeout,
    File,
    Other(u16),
}

pub struct Client {
    agent: ureq::Agent,
    base: String,
    recent: Mutex<VecDeque<Instant>>,
    known: Mutex<HashMap<String, Report>>,
}

impl Client {
    pub fn new() -> Self {
        #[allow(unused_mut)]
        let mut base = "https://www.virustotal.com/api/v3".to_string();
        #[cfg(feature = "prova")]
        if let Ok(b) = std::env::var("DOGANA_API") {
            base = b;
        }
        Client {
            agent: ureq::AgentBuilder::new()
                .timeout_connect(Duration::from_secs(15))
                .timeout_read(Duration::from_secs(120))
                .redirects(0)
                .user_agent("Dogana/1.0")
                .build(),
            base,
            recent: Mutex::new(VecDeque::new()),
            known: Default::default(),
        }
    }

    /// Il piano gratuito ammette 4 richieste al minuto: le altre aspettano il turno
    fn turn(&self) {
        loop {
            let wait = {
                let mut q = self.recent.lock().unwrap();
                while q.front().is_some_and(|t| t.elapsed() > Duration::from_secs(61)) {
                    q.pop_front();
                }
                if q.len() < 4 {
                    q.push_back(Instant::now());
                    return;
                }
                Duration::from_secs(61).saturating_sub(q[0].elapsed())
            };
            std::thread::sleep(wait.max(Duration::from_millis(200)));
        }
    }

    fn get(&self, url: &str, key: &str) -> Result<Option<Value>, Error> {
        self.turn();
        match self.agent.get(url).set("x-apikey", key).call() {
            Ok(r) => r.into_json().map(Some).map_err(|_| Error::Network),
            Err(ureq::Error::Status(404, _)) => Ok(None),
            Err(e) => Err(convert(e)),
        }
    }

    /// Chiede solo se l'impronta e' gia' nota: il file non lascia il PC
    pub fn lookup(&self, sha256: &str, key: &str) -> Result<Option<Report>, Error> {
        // Lo stesso file non si chiede due volte nella stessa sessione
        if let Some(r) = self.known.lock().unwrap().get(sha256) {
            return Ok(Some(r.clone()));
        }
        let r = self.get(&format!("{}/files/{sha256}", self.base), key)?.as_ref().map(parse);
        if let Some(r) = &r {
            self.known.lock().unwrap().insert(sha256.into(), r.clone());
        }
        Ok(r)
    }

    pub fn upload(&self, path: &Path, size: u64, key: &str, sent: &AtomicU64) -> Result<String, Error> {
        if size > MAX_UPLOAD {
            return Err(Error::TooBig);
        }
        let mut url = format!("{}/files", self.base);
        if size > DIRECT_UPLOAD {
            let v = self.get(&format!("{url}/upload_url"), key)?.ok_or(Error::Other(404))?;
            url = v["data"].as_str().unwrap_or_default().to_string();
            // La chiave viaggia solo verso VirusTotal
            let host = url.strip_prefix("https://").and_then(|u| u.split('/').next()).unwrap_or("");
            if !cfg!(feature = "prova") && host != "virustotal.com" && !host.ends_with(".virustotal.com") {
                return Err(Error::Other(0));
            }
        }
        let file = File::open(path).map_err(|_| Error::File)?;
        if file.metadata().map_err(|_| Error::File)?.len() != size {
            return Err(Error::Changed);
        }
        let b = "----dogana-7f3a9c51e2";
        // Il nome vero non serve all'analisi e puo' contenere dati personali
        let head = format!("--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"file\"\r\nContent-Type: application/octet-stream\r\n\r\n");
        let tail = format!("\r\n--{b}--\r\n");
        let len = head.len() as u64 + size + tail.len() as u64;
        let body = Cursor::new(head).chain(Counted(file.take(size), sent)).chain(Cursor::new(tail));
        self.turn();
        let r = self
            .agent
            .post(&url)
            .set("x-apikey", key)
            .set("Content-Type", &format!("multipart/form-data; boundary={b}"))
            .set("Content-Length", &len.to_string())
            .send(body)
            .map_err(convert)?;
        let v: Value = r.into_json().map_err(|_| Error::Network)?;
        v["data"]["id"].as_str().map(str::to_string).ok_or(Error::Other(200))
    }

    /// Aspetta la fine dell'analisi e rilegge il risultato dall'impronta calcolata qui
    pub fn wait(&self, id: &str, sha256: &str, key: &str) -> Result<Report, Error> {
        let start = Instant::now();
        let pause = if cfg!(feature = "prova") { 1 } else { 20 };
        while start.elapsed() < Duration::from_secs(20 * 60) {
            std::thread::sleep(Duration::from_secs(pause));
            let v = self.get(&format!("{}/analyses/{id}", self.base), key)?;
            if v.is_some_and(|v| v["data"]["attributes"]["status"] == "completed") {
                return self.lookup(sha256, key)?.ok_or(Error::Changed);
            }
        }
        Err(Error::Timeout)
    }
}

struct Counted<'a, R>(R, &'a AtomicU64);
impl<R: Read> Read for Counted<'_, R> {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        let n = self.0.read(b)?;
        self.1.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

fn convert(e: ureq::Error) -> Error {
    match e {
        ureq::Error::Status(401 | 403, _) => Error::BadKey,
        ureq::Error::Status(429, _) => Error::Quota,
        ureq::Error::Status(413, _) => Error::TooBig,
        ureq::Error::Status(c, _) => Error::Other(c),
        ureq::Error::Transport(_) => Error::Network,
    }
}

fn parse(v: &Value) -> Report {
    let a = &v["data"]["attributes"];
    let s = |k: &str| a["last_analysis_stats"][k].as_u64().unwrap_or(0) as u32;
    let mut detections: Vec<(String, String)> = a["last_analysis_results"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, r)| matches!(r["category"].as_str(), Some("malicious" | "suspicious")))
        .map(|(n, r)| (n.clone(), r["result"].as_str().unwrap_or("-").to_string()))
        .collect();
    detections.sort_by_key(|(n, _)| n.to_lowercase());
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    Report {
        bad: s("malicious"),
        suspicious: s("suspicious"),
        total: s("malicious") + s("suspicious") + s("undetected") + s("harmless"),
        label: a["popular_threat_classification"]["suggested_threat_label"].as_str().map(str::to_string),
        detections,
        age_days: a["first_submission_date"].as_i64().map(|t| (now - t).max(0) / 86400),
    }
}
