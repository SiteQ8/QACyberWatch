# Changelog

All notable changes to QACyberWatch are documented in this file. The format follows Keep a Changelog and the project adheres to Semantic Versioning.

## [Unreleased]

### Changed
- The console reads the names of new certificates from two logs (Gouda and Eszigno, with Tuscolo and Trastevere in reserve), in the light files that these logs publish for the purpose, and opens a certificate only for a name that imitates a brand. It used to download the certificates of every log that lets a page in, about 100 MB a minute. It now takes less than 1 MB a minute, counts a certificate once when both logs hold it, and downloads nothing while the feed is paused.
- The coverage in the console counts the entries that a refusing log still holds back as missed.
- The tailer gives the logs its name, its version and the address of this site. Two of the logs refuse most of what a reader without an address asks for.
- The CertStream address in the settings and in `config.yaml` is now that of a server on your own computer, such as [Tayyar](https://github.com/SiteQ8/Tayyar). The public server that stood there sends nothing any more.
- The built-in addresses of the logs, for the time when Google's list cannot be read, follow the date and need no renewal at each half of a year.
- The website is laid out again around the register, with a check that runs the engine in the page, in Arabic and English. The check stands first, under one line of text. There is a notice on the first visit and a tour, and the tool has a new mark.
- A page follows one alert from the certificate log to the takedown request, on an invented bank, with a ten second film of the console. The film opens the README as well.
- The website and the console are set in Fira Sans, Noto Sans Arabic and Fira Mono, served from the site itself.
- The website, the console and the page about the tool share deep garnet, white and paper. The console has a light theme and a neutral dark one, and its words are plainer.
- On a phone the tables of the console are read from top to bottom, with the name and the score first, and the search shows what each command does.
- The console and its reports use one word for one thing (sample, feed, false positive), write numbers and nouns that agree, and say "not known" where a lookup gave no answer. The advice under a scan is in plain sentences.
- The website says how much of the logs the last reading covered.

### Fixed
- An everyday word was taken for a slip of a world brand, "finance" for Binance and "apply" for Apple. World brands are now matched closely and everyday words are left alone.
- `main.py monitor` and the published feed never found an Arabic watch word, because a certificate writes an Arabic name in its `xn--` form. The console did find it. A word with a letter of another alphabet in it, such as a Cyrillic а, is found in both now.
- A watch word of five letters counts only at the start or the end of a word, as shorter ones did, so `casadadonna` is no longer taken for `sadad`.
- The addresses that the large clouds give to their own machines are left out of the feed and of the register.
- An address under gov.qa, edu.qa or mil.qa is no longer taken for an imitation of another official body.
- The feed no longer shows a name of three or four letters as an imitation of another because one letter differs, as in `qnc` and `qnb`, unless a word such as login stands beside it.
- The index of the feed archive listed itself as a day.
- Arabic typed into the fields of the console lost the dots and tails of its letters.
- The typosquat hunter counted no name as "not known" when DNS was switched off, although every row said so.
- When a certificate held two names of one domain, the alert could lose its DNS and RDAP answers, or the second name. Both are kept now.
- An alert carries the abuse mailbox of the registrar, which its own advice asks you to write to, and shows the day of registration in the same form as every other time.

### Security
- **Placeholder credentials are no longer honoured.** The API used to start with the admin login `admin` / `admin`, the analyst login `analyst` / `analyst` and the token signing key `change-me-in-production`, and only logged a warning, so a deployment left on its defaults accepted a public password and tokens anyone could forge. Now an account whose password is empty or a published placeholder cannot sign in, and a missing or placeholder signing key is replaced by a random key that lasts for one process. `config.yaml` and `docker-compose.yml` ship with no credentials. Set `QCW_ADMIN_PASSWORD`, `QCW_ANALYST_PASSWORD` and `QCW_API_SECRET` to enable the logins and keep tokens across restarts.
- The relay workflow passes its manual `seconds` input through an environment variable instead of expanding it inside the shell command.

## [1.0.0] - 2026-10-03

First release. QACyberWatch is the Qatar edition of the open-source Certificate Transparency monitoring engine that powers KWTCyberWatch 2.5.0, rebuilt for the State of Qatar's brands, suffixes, keywords and regulatory context.

### Added
- **34 Qatari brand profiles** across banking (QNB, Commercial Bank, Doha Bank, QIB, Masraf Al Rayan, Dukhan Bank, Ahlibank, QIIB, QDB, QCB, QFC), payments (Himyan and NAPS, Sadad), telecom (Ooredoo, Vodafone Qatar), government (Hukoomi, MOI and Metrash, NCSA and Q-CERT, MOPH, MCIT, MOCI, Ashghal, Qatar Post), health (HMC), energy (Kahramaa, QatarEnergy), aviation (Qatar Airways, Hamad International Airport), charity (Qatar Charity, QRCS), commerce (Snoonu, Talabat) and education (Qatar University, Qatar Foundation), each with official domains, aliases, Arabic names and a priority.
- **94 Qatar watch keywords** for the relay and the console, in Latin and Arabic script, including the 974 dialling code and Doha, plus a watch on every certificate issued for a name under the .qa ccTLD. The bare token qa is deliberately not a keyword, because it is the universal abbreviation for quality-assurance hosts, and digit-only keywords must match a whole token.
- **Qatari suffix table**: com.qa, net.qa, org.qa, gov.qa, edu.qa, mil.qa, name.qa and sch.qa are registrable-domain aware; gov.qa, edu.qa and mil.qa count as official suffixes for the fake-official check.
- **Qatar context tokens** (qa, qatar, doha, 974) and official tokens (hukoomi, metrash, moi) in both engines.
- **Qatar alignment note** (`docs/qatar-alignment.md`) describing how the tool relates to NCSA's mandate, the National Information Assurance standard and QCB's expectations, and a protected brand reference (`docs/brands.md`).
- Bilingual landing page with an Arabic summary.

### Inherited from the engine (KWTCyberWatch 2.5.0)
- Direct tailing of RFC 6962 and Static CT API logs with shard selection by certificate lifetime.
- Browser console with a JavaScript engine tested for parity with the Python engine.
- Hosting platforms scored once, a leading www ignored, short keywords anchored to label edges.
- Alert lifecycle, enrichment, STIX 2.1 and CSV exports, reports, notifications, hardened API and a scheduled relay feed.

[1.0.0]: https://github.com/SiteQ8/QACyberWatch/releases/tag/v1.0.0
