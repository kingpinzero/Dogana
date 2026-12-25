<div align="center">

<img src="docs/logo.png" alt="Dogana" width="460">

**Check a downloaded file before you open it. One small portable <code>.exe</code>.**

[![Latest release](https://img.shields.io/github/v/release/kingpinzero/Dogana?style=flat-square&color=f0b23a&labelColor=14283a)](https://github.com/kingpinzero/Dogana/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-1b685a?style=flat-square&labelColor=14283a)](LICENSE)
![Windows 10 / 11](https://img.shields.io/badge/Windows-10%20%7C%2011-1b685a?style=flat-square&labelColor=14283a)
![Rust](https://img.shields.io/badge/made%20with-Rust-1b685a?style=flat-square&labelColor=14283a)

**English** · [Italiano](README.it.md)

<img src="docs/archive.png" alt="Dogana warns about a program hidden inside an archive" width="760">

</div>

*Dogana* is Italian for *customs*: nothing gets in without an inspection. Drop a file on the window and Dogana reads it, **never runs it**, and tells you in plain words whether to trust it.

It was born in December 2026, after Vimm's Lair, a game preservation site online since 1997, was hijacked and its downloads were replaced with malware disguised as ZIP files.

<p align="center"><a href="https://www.paypal.com/donate?business=9AU7V4X7P2UEN&no_recurring=0&currency_code=EUR&item_name=To+support+more+projects+and+development+costs.+Anything+helps%2C+even+a+coffee%21+Thanks+from+the+bottom+of+my+heart%21"><img src="https://www.paypalobjects.com/en_US/IT/i/btn/btn_donateCC_LG.gif" alt="Donate with PayPal"></a><br>
<i>Enjoying it? Support the development of this and future projects with a donation, even just a coffee ☕ Thank you from the bottom of my heart ❤️</i></p>

## Download

Get `Dogana.exe` from the **[latest release](https://github.com/kingpinzero/Dogana/releases/latest)** and run it. There is nothing to install.

> The exe is not code-signed, so Windows SmartScreen may warn you the first time. You don't have to take our word for it: compare its SHA-256 with the one in the release notes, or check that GitHub built it from this source with `gh attestation verify Dogana.exe --repo kingpinzero/Dogana`.

## What it checks

- **Disguises**, even offline: programs that pretend to be a ZIP, a picture or a ROM, double extensions (`game.zip.exe`), names with invisible characters.
- **Inside archives:** ZIP, RAR, 7z and ISO are opened in memory, nothing is extracted to disk. The worst file inside decides the result.
- **VirusTotal:** the opinion of dozens of antivirus engines, with your own free key.
- **Game catalogues:** if a ROM or disc image is identical to the copy recorded by [No-Intro](https://no-intro.org) or [Redump](http://redump.org), Dogana says so.
- **Digital signature:** who signed a program, whether it was modified afterwards, and whether the signature is trusted only because someone added a certificate to your PC.

| | |
|:-:|:-:|
| ![A program disguised as a ZIP](docs/disguised.png) | ![A copy recognised in the catalogue](docs/catalogued.png) |
| A program disguised as a ZIP | A copy found in the No-Intro catalogue |
| ![Settings](docs/settings.png) | ![The start window](docs/start.png) |
| Settings, while the catalogues download | Ready for a file |

*The two red screenshots were made with invented files and results.*

## Set it up

1. **VirusTotal key** (optional, recommended). Create a free account on [VirusTotal](https://www.virustotal.com), copy the key from your profile and paste it in *Settings*.
2. **Game catalogues** (optional). In *Settings*, press *Download or update* (about 55 MB). You can also put your own `.dat` files in the `dat` folder next to the exe.
3. **Right-click menu** (optional). Turn it on in *Settings* to check files from File Explorer. On Windows 11 it is under *Show more options*.

## What it cannot do

- **Dogana is not an antivirus.** It checks the files you give it, when you give them. Keep your antivirus on.
- **It never says a file is "clean".** "No known threats" means just that: new malware may not be recognised yet.
- One or two detections can be a false alarm, common with emulators and hobby programs.
- It cannot look inside password-protected archives, and it says so. CHD images cannot be compared with the catalogues.
- A free VirusTotal key allows 4 requests a minute and 500 a day. Dogana waits its turn, and asks about 8 programs per archive at a time.

## Your privacy

- Only the file's **fingerprint** (SHA-256) is sent to VirusTotal. The whole file is uploaded only if you press the button and confirm: uploaded files may be shared with security companies, so don't do it with personal documents.
- The key is encrypted with your Windows account and is sent to VirusTotal only.
- Catalogues are compared on your PC. Dogana has no telemetry, no account and no automatic updates.

## Build it

You need [Rust](https://rustup.rs) and *Build Tools for Visual Studio* with the C++ workload.

```bat
cargo test
cargo build --release
```

The result is `target\release\dogana.exe`. The archive readers are written in Rust with no C code, because a malicious archive must not be able to attack the program that inspects it.

| File | What it does |
|---|---|
| `src/scan.rs` | File type, fingerprints, disguises |
| `src/archive.rs` | ZIP, RAR, 7z and ISO, in memory and with limits |
| `src/catalog.rs` | No-Intro and Redump catalogues |
| `src/sign.rs` | Digital signature, verified by Windows |
| `src/vt.rs` | VirusTotal |
| `src/main.rs`, `src/lang.rs` | The window, the final result and the texts |

## Credits

Dogana is small because it stands on the work of others. Thank you to:

- **[VirusTotal](https://www.virustotal.com)** and the antivirus companies behind it, for a service anyone can use for free
- **[No-Intro](https://no-intro.org)** and **[Redump](http://redump.org)**, the volunteers who catalogue original games, and **[libretro](https://github.com/libretro/libretro-database)**, which publishes their data (CC BY-SA 4.0)
- **[egui](https://github.com/emilk/egui)** by Emil Ernerfeldt and contributors, which draws the window
- **[rar-reader](https://github.com/centrevilletech/rar-reader)** by Josh Lambert, ported from **[libarchive](https://github.com/libarchive/libarchive)** by Tim Kientzle and contributors, and the authors of **sevenz-rust2** and **zip**, for the archive readers
- **[ureq](https://github.com/algesten/ureq)**, **[rustls](https://github.com/rustls/rustls)** and **[RustCrypto](https://github.com/RustCrypto)**, for secure connections and fingerprints
- **[IBM Plex](https://github.com/IBM/plex)**, the typeface

Idea, direction and testing by **KingpinZero**. The code and the artwork were written with **[Claude](https://claude.ai)** by Anthropic.

The full list, with licences, is in [THIRD_PARTY.md](THIRD_PARTY.md).

Dogana is an independent project. It is not affiliated with or endorsed by VirusTotal, Google, No-Intro, Redump or libretro. Names belong to their owners.

## More projects by the same author

* **[SSF2T DOS Edition Remastered](https://github.com/kingpinzero/SSF2T-DOS-Edition-Remastered)**: the forgotten 1995 PC CD-ROM *Super Street Fighter II Turbo*, native on Windows
* **[Pray for Death: Dead Again](https://github.com/kingpinzero/DEADAGAIN)**: the 1996 DOS fighting game, statically recompiled for Windows and Linux
* **[Fightin' Spirit CD32 Remaster](https://github.com/kingpinzero/Fightin-Spirit-Perpetual-Craze)**: Light Shock's Italian cult fighter, native on Windows and Linux
* **[Gekido Collection](https://github.com/kingpinzero/Gekido-Collection)**: *Gekido: Urban Fighters* (PS1) and *Gekido Advance* (GBA), recompiled, with a launcher and extras
* **[TOTO: Prism Arts Rally Collection](https://github.com/kingpinzero/TOTO)**: *Rally de Africa* and *Rally de Europe* (PS1), recompiled for Windows
* **[KZ Release Tracker](https://github.com/kingpinzero/kz-release-tracker)**: a tiny Windows app that follows the latest releases of the projects you care about

## License

[MIT](LICENSE). Copyright (c) 2026 KingpinZero.
