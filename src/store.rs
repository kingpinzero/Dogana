//! Impostazioni, chiave API cifrata con l'account Windows, voce del menu del tasto destro.
use std::path::PathBuf;

pub fn dir() -> Option<PathBuf> {
    let base = std::env::var_os(if cfg!(windows) { "APPDATA" } else { "DOGANA_DIR" })?;
    let d = PathBuf::from(base).join("Dogana");
    std::fs::create_dir_all(&d).ok()?;
    Some(d)
}

pub fn load_key() -> Option<String> {
    let raw = std::fs::read(dir()?.join("chiave.bin")).ok()?;
    String::from_utf8(crypt(&raw, false)?).ok()
}
pub fn save_key(k: &str) -> bool {
    (|| std::fs::write(dir()?.join("chiave.bin"), crypt(k.as_bytes(), true)?).ok())().is_some()
}
pub fn delete_key() {
    if let Some(d) = dir() {
        let _ = std::fs::remove_file(d.join("chiave.bin"));
    }
}
pub fn load_lang() -> Option<String> {
    std::fs::read_to_string(dir()?.join("lingua.txt")).ok()
}
pub fn save_lang(l: &str) {
    if let Some(d) = dir() {
        let _ = std::fs::write(d.join("lingua.txt"), l);
    }
}

#[cfg(windows)]
fn crypt(data: &[u8], protect: bool) -> Option<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::*;
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
    let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    let n = std::ptr::null();
    // SAFETY: i puntatori sono validi per la durata della chiamata; l'uscita e' liberata con LocalFree
    unsafe {
        let ok = if protect {
            CryptProtectData(&input, n, std::ptr::null(), std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        } else {
            CryptUnprotectData(&input, std::ptr::null_mut(), std::ptr::null(), std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        };
        if ok == 0 || out.pbData.is_null() {
            return None;
        }
        let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(out.pbData as _);
        Some(v)
    }
}
#[cfg(not(windows))]
fn crypt(data: &[u8], _: bool) -> Option<Vec<u8>> {
    Some(data.to_vec())
}

#[cfg(windows)]
pub mod menu {
    use winreg::{enums::HKEY_CURRENT_USER, RegKey};
    const K: &str = r"Software\Classes\*\shell\Dogana";

    fn command() -> Option<String> {
        Some(format!("\"{}\" \"%1\"", std::env::current_exe().ok()?.display()))
    }
    /// Attiva solo se punta a questo eseguibile, non a una copia spostata o cancellata
    pub fn enabled() -> bool {
        RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey(format!(r"{K}\command"))
            .and_then(|k| k.get_value::<String, _>(""))
            .is_ok_and(|v| Some(v) == command())
    }
    pub fn set(on: bool, label: &str) -> bool {
        let root = RegKey::predef(HKEY_CURRENT_USER);
        if !on {
            return root.delete_subkey_all(K).is_ok();
        }
        (|| {
            let (k, _) = root.create_subkey(K).ok()?;
            k.set_value("", &label).ok()?;
            k.set_value("Icon", &format!("\"{}\"", std::env::current_exe().ok()?.display())).ok()?;
            let (c, _) = k.create_subkey("command").ok()?;
            c.set_value("", &command()?).ok()
        })()
        .is_some()
    }
}
#[cfg(not(windows))]
pub mod menu {
    pub fn enabled() -> bool { false }
    pub fn set(_: bool, _: &str) -> bool { false }
}

pub fn system_is_italian() -> bool {
    #[cfg(windows)]
    // SAFETY: funzione senza argomenti
    unsafe {
        windows_sys::Win32::Globalization::GetUserDefaultUILanguage() & 0x3ff == 0x10
    }
    #[cfg(not(windows))]
    true
}
