//! Firma digitale dei programmi, verificata da Windows.
use crate::scan::Finding;
use std::path::Path;

#[cfg(not(windows))]
pub fn check(_: &Path) -> Option<Finding> {
    None
}

/// Impronte pubblicate da Microsoft: https://www.microsoft.com/pkiops/docs/repository.htm
#[cfg(windows)]
const MICROSOFT_ROOTS: &[&str] = &[
    "f40042e2e5f7e8ef8189fed15519aece42c3bfa2", // Identity Verification Root 2020
    "3b1efd3a66ea28b16697394703a72ca340a05bd5", // Root 2010
    "8f43288ad272f3103b6fb1428485ea3014c0bcfe", // Root 2011
];

#[cfg(windows)]
pub fn check(path: &Path) -> Option<Finding> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Security::Cryptography::*;
    use windows_sys::Win32::Security::WinTrust::*;

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();

    unsafe fn name(cert: *const CERT_CONTEXT) -> String {
        let mut b = [0u16; 256];
        let n = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, std::ptr::null(), b.as_mut_ptr(), 256);
        String::from_utf16_lossy(&b[..(n as usize).saturating_sub(1)])
    }
    /// Radice distribuita da Microsoft, non aggiunta a mano su questo PC
    unsafe fn official(root: *const CERT_CONTEXT, chain: *const CERT_CHAIN_CONTEXT) -> bool {
        let der = std::slice::from_raw_parts((*root).pbCertEncoded, (*root).cbCertEncoded as usize);
        if MICROSOFT_ROOTS.contains(&crate::scan::hex(&<sha1::Sha1 as sha1::Digest>::digest(der)).as_str()) {
            return true;
        }
        let store_name: Vec<u16> = "AuthRoot\0".encode_utf16().collect();
        let store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG, store_name.as_ptr() as _);
        if !store.is_null() {
            let c = CertFindCertificateInStore(store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_EXISTING, root as _, std::ptr::null());
            let found = !c.is_null();
            if found {
                CertFreeCertificateContext(c);
            }
            CertCloseStore(store, 0);
            if found {
                return true;
            }
        }
        if chain.is_null() {
            return false;
        }
        let mut para: CERT_CHAIN_POLICY_PARA = std::mem::zeroed();
        para.cbSize = size_of::<CERT_CHAIN_POLICY_PARA>() as u32;
        let mut st: CERT_CHAIN_POLICY_STATUS = std::mem::zeroed();
        st.cbSize = size_of::<CERT_CHAIN_POLICY_STATUS>() as u32;
        CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_MICROSOFT_ROOT, chain, &para, &mut st) != 0 && st.dwError == 0
    }

    // SAFETY: le strutture sono azzerate e dimensionate come chiede l'API; lo stato si chiude sempre alla fine,
    // e i puntatori che ne derivano si usano solo prima della chiusura
    unsafe {
        let mut file: WINTRUST_FILE_INFO = std::mem::zeroed();
        file.cbStruct = size_of::<WINTRUST_FILE_INFO>() as u32;
        file.pcwszFilePath = wide.as_ptr();
        let mut d: WINTRUST_DATA = std::mem::zeroed();
        d.cbStruct = size_of::<WINTRUST_DATA>() as u32;
        d.dwUIChoice = WTD_UI_NONE;
        d.fdwRevocationChecks = WTD_REVOKE_NONE;
        d.dwUnionChoice = WTD_CHOICE_FILE;
        d.Anonymous.pFile = &mut file;
        d.dwStateAction = WTD_STATEACTION_VERIFY;
        d.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let no_window = -1isize as _;
        let rc = WinVerifyTrust(no_window, &mut action, &mut d as *mut _ as _);

        let (mut who, mut root, mut good_root) = (String::new(), String::new(), false);
        let prov = WTHelperProvDataFromStateData(d.hWVTStateData);
        if !prov.is_null() {
            let s = WTHelperGetProvSignerFromChain(prov, 0, 0, 0);
            if !s.is_null() && (*s).csCertChain > 0 && !(*s).pasCertChain.is_null() {
                who = name((*(*s).pasCertChain).pCert);
                let last = (*(*s).pasCertChain.add((*s).csCertChain as usize - 1)).pCert;
                root = name(last);
                good_root = official(last, (*s).pChainContext);
            }
        }
        d.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(no_window, &mut action, &mut d as *mut _ as _);

        const NO_SIGNATURE: i32 = 0x800B0100u32 as i32;
        const UNKNOWN_FORM: i32 = 0x800B0003u32 as i32;
        const NO_PROVIDER: i32 = 0x800B0001u32 as i32;
        Some(match rc {
            0 if good_root => Finding::Signed { who },
            0 => Finding::SignLocal { who, root },
            NO_SIGNATURE | UNKNOWN_FORM | NO_PROVIDER if who.is_empty() => Finding::Unsigned,
            _ => Finding::SignBroken { who },
        })
    }
}
