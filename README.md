<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="about/logo-dark.svg">
    <img src="about/logo.svg" height="84" alt="QACyberWatch">
  </picture>
</p>
<!-- /logo -->

# QACyberWatch

Look-alike domains aimed at Qatar, seen early. QACyberWatch reads the public Certificate Transparency logs, compares the new names with Qatar's banks, payment services, telecoms and government services, and shows the ones that imitate them with the reason for every point. It opens in the browser with nothing to install, or runs as a Python service on your own server.

[Website](https://qacyberwatch.3li.info/) and [console](https://qacyberwatch.3li.info/demo/)

[![CI](https://github.com/SiteQ8/QACyberWatch/actions/workflows/ci.yml/badge.svg)](https://github.com/SiteQ8/QACyberWatch/actions/workflows/ci.yml)
![Version 1.0.0](https://img.shields.io/badge/version-1.0.0-8a1538)
[![MIT licence](https://img.shields.io/badge/licence-MIT-8a1538)](LICENSE)

![The dashboard of the console with sample data](docs/screenshots/02-dashboard.png)

The example names in the console, the website, the screenshots and this README, such as `qnb-secure-login.xyz`, are made up to show how the tool works. None of them is a report about a real site.

## How it works

Browsers only trust a certificate that has been written in a public log, so a site that imitates a bank or a ministry usually shows up there before the first message reaches anyone.

1. **Read.** The tool follows every log that can still receive new certificates, both RFC 6962 logs and Static CT API logs, with its own certificate parser. It depends on no paid feed.
2. **Score.** It works out the domain that was registered, turns look-alike letters back into the ones they imitate, and compares the name with 34 Qatari profiles and 94 watch words in Latin and Arabic letters. Every certificate issued under `.qa` is looked at too.
3. **Review.** Alerts for one domain are kept together with its DNS records and the age of its registration. You investigate, resolve or dismiss each one, and hand it over as STIX 2.1, CSV or a report.

Scores run from 0 to 100: critical from 80, high from 60, medium from 40, low from 20, and clean below that. The distance the engine allows depends on the length of the name, so QNB, CBQ, QIB and QCB are not taken for one another.

## The console

Open <https://qacyberwatch.3li.info/demo/>. It reads the logs from your browser, scores the names on your device and keeps its data there.

| Page | What you do there |
|---|---|
| Live feed | Watch new certificates for Qatari names as they are logged, with the state and coverage of each log |
| Domain scanner, bulk scanner | Score one name or a list, with every indicator and a comparison letter by letter |
| Typosquat hunter | Build the likely imitations of a name and see which of them are in use |
| Domain intel, CT log explorer, DNS, RDAP | Look one domain up in public sources |
| Alerts, sightings | Work through what was found, and let the Watchtower sweep check your names on a schedule |
| Analytics, settings | See the week, set watch words, names and detection rules, and back up the workspace |

![A scan of a made-up name, with what it was scored for](docs/screenshots/04-scanner.png)

## The register

A scheduled job on GitHub Actions runs the tailer several times a day for about 25 minutes and publishes the names that matched to `demo/feed/latest.json`, with 14 days of history in `demo/feed/archive/` and the totals in `demo/feed/summary.json`. The website and the console read these files. The run of 22 December 2026 opened 603,967 certificates from 52 logs. An entry is an observation of public data and a candidate for review, and most entries score low.

## Run it on a server

Python 3.10 or later.

```bash
git clone https://github.com/SiteQ8/QACyberWatch.git
cd QACyberWatch
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt

cp config.yaml config.local.yaml      # git-ignored: keys and webhooks go here
export QCW_ADMIN_PASSWORD='a-strong-password'
export QCW_API_SECRET='a-long-random-secret'
```

| Command | What it does |
|---|---|
| `python main.py scan qnb-secure-login.xyz` | Scores one name. Add `--intel` for the threat feeds, `--enrich` for DNS and RDAP, `--json` for JSON |
| `python main.py bulk domains.txt --csv out.csv` | Scores a list |
| `python main.py monitor` | Follows the certificate logs |
| `python main.py permutations qnb.com --tlds com qa com.qa --resolve` | Builds the imitations of a name and looks them up |
| `python main.py watch-squats` | Does the same for every protected name on a schedule |
| `python main.py api` | REST API and console on <http://localhost:5000>, with its documentation at `/api/v1/docs` |
| `python main.py report --days 7 --out report.md` | Activity report |
| `python main.py export-stix --out indicators.json` | STIX 2.1 bundle |
| `python main.py config --check` | Lists unsafe or missing settings |
| `python main.py test-notify` | Sends a test to every channel |

`docker compose up -d` starts the API, the monitor and the watcher together.

Settings are read from `config.local.yaml`, then `config.yaml`, and `QCW_*` environment variables come before both. Alerts can go to email, Slack, Microsoft Teams, Telegram, a signed webhook and Syslog in CEF. OpenPhish and URLhaus work without a key, and VirusTotal, URLScan, PhishTank and Google Safe Browsing need one. There are no default logins: the admin and analyst accounts stay off until their passwords are set.

## Protected names

The 34 profiles cover banks, payments and finance, telecoms, government, health, energy, aviation, charity, commerce and education. [docs/brands.md](docs/brands.md) lists each one with its official domains and Arabic names. Add your own under `brands:` in `config.yaml`:

```yaml
brands:
  - name: My Bank
    domains: [mybank.com.qa]
    keywords: [mybank, my bank qatar]
    arabic_keywords: [بنكي]
    priority: critical
```

The names say what the tool protects. They belong to their owners, who have no part in this project.

[docs/qatar-alignment.md](docs/qatar-alignment.md) explains who can use the tool and how it relates to the National Information Assurance standard and to what Qatar Central Bank expects of the institutions it licenses.

## Development

```bash
pytest tests/ -v                      # the tests need no network
flake8 src/ tests/ main.py
black --check src/ tests/ main.py
python scripts/export_engine_data.py  # after changing the tables of the engine
```

The engine exists in Python (`src/core`) and in JavaScript (`demo/engine.js`), and `tests/test_js_engine.py` compares the two on the same names. QACyberWatch is built on the engine of [KWTCyberWatch](https://github.com/SiteQ8/KWTCyberWatch).

## Limits

The findings are automatic estimates from public data. A flagged name is a candidate for review, not an accusation, and honest sites do appear among the results. The tool does not visit the sites and does not confirm that a page is phishing. Verify before you block, report or name anyone, and take what looks like a live campaign to the owner of the name and to the National Cyber Security Agency before you publish it.

A reading does not cover every certificate. When the logs grow faster than it can read, the tailer skips entries to keep up with the new ones, and both the console and `demo/feed/latest.json` show the share that was read (`coverage`, 12.6% on 22 December 2026). A name that was not flagged has not been cleared.

The full terms are in [DISCLAIMER.md](DISCLAIMER.md).

<div dir="rtl">

## بالعربية

ترصد QACyberWatch النطاقات التي تقلد الجهات القطرية في وقت مبكر، فهي تقرأ سجلات شفافية الشهادات مباشرة، وتقارن الأسماء الجديدة بأسماء المصارف وخدمات الدفع وشركات الاتصالات والجهات الحكومية بالحروف اللاتينية والعربية، ثم تعرض ما يقلدها مع سبب كل نقطة في درجته.

تعمل الأداة من المتصفح بلا تثبيت، أو على خادمك مع واجهة برمجة وتنبيهات تصل بالبريد وغيره، ونتائجها تقدير آلي يحتاج إلى تحقق وليس اتهاما لأحد، والأسماء المقلدة في الأمثلة مختلقة.

</div>

<!-- about -->
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

QACyberWatch is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). The register is refreshed several times a day, so each revision of the chapter on monitoring takes its latest figures from it, with their date. It adds:

- Where watching for look-alike domains fits in Qatar’s information assurance standard (chapter 4, Laws, Regulations, and Standards)
- Worked examples of a name imitated with one foreign letter or an Arabic word (chapter 7, Cryptography and Trust Infrastructure)
- A daily count of what watching a whole country finds, and how little of it needs action (chapter 19, Security Operations, Threat Intelligence and Incident Response)

The [About page](https://qacyberwatch.3li.info/about/en/) shows where each of these lands in the book.

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

تعرض QACyberWatch لفرق الأمن في قطر ما يظهر في سجلات الشهادات العامة من نطاقات تقلد المصارف والخدمات الحكومية.

الأداة من إعداد [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

تتجدد حصيلة السجل عدة مرات في اليوم، فكلما روجع فصل المراقبة أخذ منها آخر الأرقام مع تاريخها.

- أمثلة على تقليد الاسم بحرف من أبجدية أخرى أو بكلمة عربية (الفصل 2، التهديدات والمهاجمون)
- موضع مراقبة النطاقات المقلدة من معيار تأمين المعلومات الوطنية في قطر (الفصل 4، الحوكمة والسياسات والأطر والامتثال)
- حصيلة يومية تبين كم اسما ترصده مراقبة بلد كامل وكم منها يستحق المتابعة (الفصل 14، مراقبة الأمن والعمليات الأمنية)

في [صفحة عن الأداة](https://qacyberwatch.3li.info/about/) موضع كل إضافة من فصول الكتاب.

<br clear="both">

</div>
<!-- /about -->

## Licence

MIT, see [LICENSE](LICENSE).
