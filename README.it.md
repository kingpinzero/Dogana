<div align="center">

<img src="docs/logo.png" alt="Dogana" width="460">

**Controlla un file scaricato prima di aprirlo. Un solo piccolo <code>.exe</code>, senza installazione.**

[![Latest release](https://img.shields.io/github/v/release/kingpinzero/Dogana?style=flat-square&color=f0b23a&labelColor=14283a)](https://github.com/kingpinzero/Dogana/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-1b685a?style=flat-square&labelColor=14283a)](LICENSE)
![Windows 10 / 11](https://img.shields.io/badge/Windows-10%20%7C%2011-1b685a?style=flat-square&labelColor=14283a)
![Rust](https://img.shields.io/badge/made%20with-Rust-1b685a?style=flat-square&labelColor=14283a)

[English](README.md) · **Italiano**

<img src="docs/archive.png" alt="Dogana avvisa di un programma nascosto in un archivio" width="760">

</div>

Alla dogana niente passa senza un controllo. Trascina un file sulla finestra: Dogana lo legge, **non lo esegue mai**, e ti dice in parole semplici se fidarti.

È nata nel dicembre 2026, dopo che Vimm's Lair, un sito di conservazione dei videogiochi attivo dal 1997, è stato violato e i suoi download sono stati sostituiti con malware travestito da file ZIP.

<p align="center"><a href="https://www.paypal.com/donate?business=9AU7V4X7P2UEN&no_recurring=0&currency_code=EUR&item_name=To+support+more+projects+and+development+costs.+Anything+helps%2C+even+a+coffee%21+Thanks+from+the+bottom+of+my+heart%21"><img src="https://www.paypalobjects.com/en_US/IT/i/btn/btn_donateCC_LG.gif" alt="Donate with PayPal"></a><br>
<i>Ti piace? Sostieni lo sviluppo di questo e dei progetti futuri con una donazione, anche solo un caffè ☕ Grazie di cuore ❤️</i></p>

## Scaricala

Prendi `Dogana.exe` dall'**[ultima versione](https://github.com/kingpinzero/Dogana/releases/latest)** e avviala. Non c'è nulla da installare.

> L'exe non ha una firma digitale, quindi la prima volta SmartScreen può avvisarti. Non devi fidarti sulla parola: confronta lo SHA-256 con quello nelle note di versione, oppure verifica che sia stato compilato da GitHub a partire da questi sorgenti con `gh attestation verify Dogana.exe --repo kingpinzero/Dogana`.

## Cosa controlla

- **Travestimenti**, anche senza connessione: programmi che si spacciano per ZIP, immagini o ROM, doppie estensioni (`gioco.zip.exe`), nomi con caratteri invisibili.
- **Dentro gli archivi:** ZIP, RAR, 7z e ISO si aprono in memoria, senza estrarre nulla su disco. L'esito lo decide il file messo peggio.
- **VirusTotal:** il parere di decine di antivirus, con la tua chiave gratuita.
- **Cataloghi dei giochi:** se una ROM o un'immagine disco è identica alla copia registrata da [No-Intro](https://no-intro.org) o [Redump](http://redump.org), Dogana lo dice.
- **Firma digitale:** chi ha firmato un programma, se è stato modificato dopo, e se la firma vale solo perché qualcuno ha aggiunto un certificato al tuo PC.

| | |
|:-:|:-:|
| ![Un programma travestito da ZIP](docs/disguised.png) | ![Una copia riconosciuta nel catalogo](docs/catalogued.png) |
| Un programma travestito da ZIP | Una copia trovata nel catalogo No-Intro |
| ![Impostazioni](docs/settings.png) | ![La finestra iniziale](docs/start.png) |
| Le impostazioni, mentre scarica i cataloghi | Pronta per un file |

*Le due schermate rosse sono realizzate con file e risultati inventati. L'app è anche in italiano.*

## Come si prepara

1. **Chiave VirusTotal** (facoltativa, consigliata). Crea un account gratuito su [VirusTotal](https://www.virustotal.com), copia la chiave dal tuo profilo e incollala in *Impostazioni*.
2. **Cataloghi dei giochi** (facoltativi). In *Impostazioni* premi *Scarica o aggiorna* (circa 55 MB). Puoi anche mettere i tuoi file `.dat` nella cartella `dat` accanto all'exe.
3. **Tasto destro** (facoltativo). Attivalo in *Impostazioni* per controllare i file da Esplora file. Su Windows 11 è sotto *Mostra altre opzioni*.

## Cosa non può fare

- **Dogana non è un antivirus.** Controlla i file che le dai, quando glieli dai. Tieni acceso il tuo antivirus.
- **Non dice mai che un file è "pulito".** "Nessuna minaccia nota" significa solo questo: un malware nuovo può non essere ancora riconosciuto.
- Una o due segnalazioni possono essere un falso allarme, comune con emulatori e programmi amatoriali.
- Non può guardare dentro gli archivi protetti da password, e lo dice. Le immagini CHD non si possono confrontare con i cataloghi.
- La chiave gratuita di VirusTotal ammette 4 richieste al minuto e 500 al giorno. Dogana aspetta il suo turno e chiede 8 programmi per archivio alla volta.

## La tua privacy

- A VirusTotal arriva solo l'**impronta** del file (SHA-256). Il file intero parte solo se premi il pulsante e confermi: i file caricati possono essere condivisi con aziende di sicurezza, quindi non farlo con documenti personali.
- La chiave è cifrata con il tuo account Windows e viene inviata solo a VirusTotal.
- Il confronto con i cataloghi avviene sul tuo PC. Dogana non ha telemetria, account o aggiornamenti automatici.

## Compilarla

Servono [Rust](https://rustup.rs) e *Build Tools per Visual Studio* con il carico di lavoro C++.

```bat
cargo test
cargo build --release
```

Il risultato è `target\release\dogana.exe`. I lettori di archivi sono scritti in Rust, senza codice C: un archivio ostile non deve poter attaccare il programma che lo controlla.

## Crediti

Dogana è piccola perché si appoggia al lavoro di altri. Grazie a:

- **[VirusTotal](https://www.virustotal.com)** e alle aziende antivirus che ne fanno parte, per un servizio che chiunque può usare gratis
- **[No-Intro](https://no-intro.org)** e **[Redump](http://redump.org)**, i volontari che catalogano i giochi originali, e **[libretro](https://github.com/libretro/libretro-database)**, che ne pubblica i dati (CC BY-SA 4.0)
- **[egui](https://github.com/emilk/egui)** di Emil Ernerfeldt e collaboratori, che disegna la finestra
- **[rar-reader](https://github.com/centrevilletech/rar-reader)** di Josh Lambert, derivato da **[libarchive](https://github.com/libarchive/libarchive)** di Tim Kientzle e collaboratori, e gli autori di **sevenz-rust2** e **zip**, per i lettori di archivi
- **[ureq](https://github.com/algesten/ureq)**, **[rustls](https://github.com/rustls/rustls)** e **[RustCrypto](https://github.com/RustCrypto)**, per le connessioni sicure e le impronte
- **[IBM Plex](https://github.com/IBM/plex)**, il carattere tipografico

Idea, direzione e prove di **KingpinZero**. Codice e grafica realizzati con **[Claude](https://claude.ai)** di Anthropic.

L'elenco completo, con le licenze, è in [THIRD_PARTY.md](THIRD_PARTY.md).

Dogana è un progetto indipendente. Non è affiliata a VirusTotal, Google, No-Intro, Redump o libretro, né approvata da loro. I nomi appartengono ai rispettivi proprietari.

## Altri progetti dello stesso autore

* **[SSF2T DOS Edition Remastered](https://github.com/kingpinzero/SSF2T-DOS-Edition-Remastered)**: il dimenticato *Super Street Fighter II Turbo* per PC CD-ROM del 1995, nativo su Windows
* **[Pray for Death: Dead Again](https://github.com/kingpinzero/DEADAGAIN)**: il picchiaduro DOS del 1996, ricompilato staticamente per Windows e Linux
* **[Fightin' Spirit CD32 Remaster](https://github.com/kingpinzero/Fightin-Spirit-Perpetual-Craze)**: il picchiaduro italiano di culto di Light Shock, nativo su Windows e Linux
* **[Gekido Collection](https://github.com/kingpinzero/Gekido-Collection)**: *Gekido: Urban Fighters* (PS1) e *Gekido Advance* (GBA), ricompilati, con launcher ed extra
* **[TOTO: Prism Arts Rally Collection](https://github.com/kingpinzero/TOTO)**: *Rally de Africa* e *Rally de Europe* (PS1), ricompilati per Windows
* **[KZ Release Tracker](https://github.com/kingpinzero/kz-release-tracker)**: una piccola app per Windows che segue le ultime versioni dei progetti che ti interessano

## Licenza

[MIT](LICENSE). Copyright (c) 2026 KingpinZero.
