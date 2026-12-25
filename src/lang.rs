//! Testi in italiano e inglese.
use crate::scan::{Finding, Kind};
use crate::vt::Error;

#[derive(Clone, Copy, PartialEq)]
pub enum Lang {
    It,
    En,
}

impl Lang {
    pub fn t(self, it: &'static str, en: &'static str) -> &'static str {
        if self == Lang::It { it } else { en }
    }

    pub fn kind(self, k: Kind) -> &'static str {
        match k {
            Kind::Exe | Kind::Dos => self.t("programma Windows", "Windows program"),
            Kind::Dll => self.t("libreria Windows (DLL)", "Windows library (DLL)"),
            Kind::Elf => self.t("programma Linux", "Linux program"),
            Kind::Zip => self.t("archivio ZIP", "ZIP archive"),
            Kind::Rar => self.t("archivio RAR", "RAR archive"),
            Kind::SevenZip => self.t("archivio 7-Zip", "7-Zip archive"),
            Kind::Gzip => self.t("archivio gzip", "gzip archive"),
            Kind::Bzip2 => self.t("archivio bzip2", "bzip2 archive"),
            Kind::Xz => self.t("archivio xz", "xz archive"),
            Kind::Cab => self.t("archivio CAB", "CAB archive"),
            Kind::Pdf => self.t("documento PDF", "PDF document"),
            Kind::Png => self.t("immagine PNG", "PNG image"),
            Kind::Jpeg => self.t("immagine JPEG", "JPEG image"),
            Kind::Gif => self.t("immagine GIF", "GIF image"),
            Kind::Ole => self.t("documento Office o pacchetto MSI", "Office document or MSI package"),
            Kind::Lnk => self.t("collegamento di Windows", "Windows shortcut"),
            Kind::Iso => self.t("immagine disco ISO", "ISO disc image"),
            Kind::Chd => self.t("immagine disco CHD", "CHD disc image"),
            Kind::Nes => self.t("ROM NES", "NES ROM"),
            Kind::N64 => self.t("ROM Nintendo 64", "Nintendo 64 ROM"),
            Kind::Mp4 => self.t("video MP4", "MP4 video"),
            Kind::Script => self.t("script", "script"),
            Kind::Text => self.t("testo", "text"),
            Kind::Unknown => self.t("non riconosciuto", "not recognised"),
        }
    }

    pub fn finding(self, f: &Finding) -> String {
        let it = self == Lang::It;
        match f {
            Finding::Disguised { ext } if it => format!("Si presenta come .{ext}, ma è un programma Windows."),
            Finding::Disguised { ext } => format!("It claims to be .{ext}, but it is a Windows program."),
            Finding::DoubleExt { ext } if it => format!("Ha una doppia estensione: quella vera è .{ext}."),
            Finding::DoubleExt { ext } => format!("It has a double extension: the real one is .{ext}."),
            Finding::HiddenChars => self.t(
                "Il nome contiene caratteri invisibili, usati per mascherare l'estensione.",
                "The name contains invisible characters, used to mask the extension.",
            ).into(),
            Finding::Mismatch { ext, real } if it => format!("L'estensione è .{ext}, ma il contenuto non corrisponde ({}).", self.kind(*real)),
            Finding::Mismatch { ext, real } => format!("The extension is .{ext}, but the content does not match ({}).", self.kind(*real)),
            Finding::Program => self.t(
                "È un programma: aprilo solo se ti fidi di chi lo ha fatto.",
                "It is a program: open it only if you trust its author.",
            ).into(),
            Finding::Script => self.t(
                "È uno script: esegue comandi appena lo apri.",
                "It is a script: it runs commands as soon as you open it.",
            ).into(),
            Finding::Shortcut => self.t(
                "È un collegamento: può avviare comandi nascosti. Raro in un download onesto.",
                "It is a shortcut: it can launch hidden commands. Rare in an honest download.",
            ).into(),
            Finding::InnerDisguised { name } if it => format!("Dentro l'archivio c'è un programma camuffato: {}", clean(name)),
            Finding::InnerDisguised { name } => format!("The archive holds a disguised program: {}", clean(name)),
            Finding::InnerOdd { name } if it => format!("Dentro c'è un programma con un'estensione insolita: {}", clean(name)),
            Finding::InnerOdd { name } => format!("Inside there is a program with an unusual extension: {}", clean(name)),
            Finding::OddProgram { ext } if ext.is_empty() => self.t("È un programma Windows, ma il nome non lo dice.", "It is a Windows program, but its name does not say so.").into(),
            Finding::OddProgram { ext } if it => format!("È un programma Windows con un'estensione insolita: .{ext}"),
            Finding::OddProgram { ext } => format!("It is a Windows program with an unusual extension: .{ext}"),
            Finding::Unread { n } if it => format!("{n} file nell'archivio non si possono leggere: ricontrollali dopo averli estratti."),
            Finding::Unread { n } => format!("{n} files in the archive cannot be read: check them again after extracting them."),
            Finding::Bomb => self.t("L'archivio si espande in modo anomalo: ho interrotto la lettura.", "The archive expands abnormally: reading was stopped.").into(),
            Finding::Signed { who } if it => format!("Firma digitale valida: {}", clean(who)),
            Finding::Signed { who } => format!("Valid digital signature: {}", clean(who)),
            Finding::Unsigned => self.t("Non ha una firma digitale: nulla dimostra chi l'ha fatto.", "It has no digital signature: nothing proves who made it.").into(),
            Finding::SignBroken { who } if who.is_empty() => self.t("La firma digitale non è valida: il file può essere stato modificato.", "The digital signature is not valid: the file may have been modified.").into(),
            Finding::SignBroken { who } if it => format!("La firma di {} non è valida: il file può essere stato modificato.", clean(who)),
            Finding::SignBroken { who } => format!("The signature by {} is not valid: the file may have been modified.", clean(who)),
            Finding::SignLocal { who, root } if it => format!("Firmato da {}, ma vale solo perché su questo PC è stato aggiunto il certificato «{}».", clean(who), clean(root)),
            Finding::SignLocal { who, root } => format!("Signed by {}, but only trusted because the certificate “{}” was added to this PC.", clean(who), clean(root)),
            Finding::Catalogued { n: 1, hit } if it => format!("Identico alla copia catalogata: {} ({}, {})", clean(&hit.game), clean(&hit.system), hit.source),
            Finding::Catalogued { n: 1, hit } => format!("Identical to the catalogued copy: {} ({}, {})", clean(&hit.game), clean(&hit.system), hit.source),
            Finding::Catalogued { n, hit } if it => format!("{n} file identici alle copie catalogate, tra cui {} ({}, {})", clean(&hit.game), clean(&hit.system), hit.source),
            Finding::Catalogued { n, hit } => format!("{n} files identical to the catalogued copies, including {} ({}, {})", clean(&hit.game), clean(&hit.system), hit.source),
            Finding::NotCatalogued => self.t("Non è nei cataloghi di giochi: può essere una traduzione, una hack o una copia diversa.", "It is not in the game catalogues: it may be a translation, a hack or a different copy.").into(),
            Finding::Locked => self.t(
                "L'archivio è protetto da password: gli antivirus non possono guardarci dentro.",
                "The archive is password protected: antivirus engines cannot look inside.",
            ).into(),
            Finding::Damaged => self.t(
                "L'archivio è danneggiato o incompleto.",
                "The archive is damaged or incomplete.",
            ).into(),
            Finding::Opaque => self.t(
                "Non so guardare dentro questo formato: ricontrolla i file dopo averli estratti.",
                "I cannot look inside this format: check the files again after extracting them.",
            ).into(),
        }
    }

    pub fn error(self, e: &Error) -> String {
        match e {
            Error::BadKey => self.t("VirusTotal non accetta la chiave. Controllala nelle impostazioni.", "VirusTotal rejected the key. Check it in the settings."),
            Error::Quota => self.t("Hai esaurito le richieste gratuite di VirusTotal. Riprova più tardi.", "You have used up your free VirusTotal requests. Try again later."),
            Error::Network => self.t("Non riesco a raggiungere VirusTotal. Controlla la connessione e riprova.", "VirusTotal cannot be reached. Check your connection and try again."),
            Error::TooBig => self.t("Il file supera i 650 MB, il massimo che VirusTotal accetta.", "The file is over 650 MB, the most VirusTotal accepts."),
            Error::Changed => self.t("Il file è cambiato durante il controllo. Ricontrollalo.", "The file changed during the check. Check it again."),
            Error::Timeout => self.t("L'analisi è ancora in corso su VirusTotal. Riprova tra qualche minuto.", "VirusTotal is still analysing. Try again in a few minutes."),
            Error::File => self.t("Non riesco più a leggere il file.", "The file can no longer be read."),
            Error::Other(c) => return format!("{} ({c}).", self.t("VirusTotal ha risposto con un errore", "VirusTotal returned an error")),
        }
        .into()
    }
}

/// Rende visibili i caratteri che servono a ingannare chi legge il nome
pub fn clean(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{200B}' => '¿',
            c if c.is_control() => '¿',
            c => c,
        })
        .collect()
}
