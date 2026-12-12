---
title: NetGuard AI
emoji: 🛡️
colorFrom: indigo
colorTo: blue
sdk: docker
app_port: 5080
---

# NetGuard AI - .NET backend

ASP.NET Core MVC on .NET 10 (target framework `net10.0`). It serves your existing frontend from
`wwwroot`, answers
`POST /api/scan`, stores every scan in SQL Server with EF Core, pulls CVE data from the NVD API,
and scores each CVE description with the TF-IDF + LogisticRegression model from your notebook,
in C#, with no Python at run time.

## What is real and what is simulated

- **Host and service discovery: real, by nmap.** The backend runs the nmap binary with
  `-sT -sV` and reads its XML: hosts, open ports, service, product, version and the CPE name nmap
  detected. That CPE goes to NVD, and the description that comes back is what the model scores.
  No Python at run time: python-nmap is only a wrapper around this same binary, so the backend
  calls nmap directly. Section 5 has the command, the three modes and what happens when nmap is
  not installed.
- **Simulated mode is still there** behind `Scan:Mode` in `appsettings.json`. Set it to `Simulated`
  and discovery reads the seeded catalogue of four hosts on `192.168.1.0/24` instead of touching
  the network. Useful for the defence room when the network is unavailable, and for demoing the
  four-host story. The report and the page both say which one ran.
- **CVE data: real.** Queried from NVD REST 2.0 by CPE name (vendor, product, version), cached in
  the database with a TTL, paged and retried with backoff. The seeded offline catalogue is used by
  the simulated scanner only: a real scan never gets catalogue CVEs, and if NVD cannot be reached
  the report says so instead of quietly filling in lookalike findings.
- **Severity model: the only severity there is.** The app refuses to start without `model.json`
  and there is no CVSS path left: NVD supplies the CVE id and the description, the model supplies
  the label, and nothing else may. A description too short or too ambiguous to call is marked
  low-confidence rather than given a confident label.

## 1. Requirements

- .NET 10 SDK (`dotnet --version` should print 10.x). This is what the project targets.
- **nmap**, from <https://nmap.org/download>. Install it, then check `nmap --version` in a new
  terminal. The Windows installer adds nmap to PATH; if it is somewhere else, set `Scan:NmapPath`
  in `appsettings.json` to the full path of `nmap.exe`. Without nmap the app still runs: it logs a
  warning and falls back to the built-in scanner (section 5).
- SQL Server. LocalDB (installed with Visual Studio) is enough and is the default.
- Internet for the first `dotnet restore` (NuGet packages).

The only NuGet dependency is EF Core 8.0.34 with its SQL Server provider. Those packages ship for
`net8.0` and run unchanged on .NET 10 - built and run here on SDK 10.0.404 with no warnings. Move
them to 10.0.x only if you hit a problem that points there.

## 2. Run it

Open `NetGuard.sln` in Visual Studio and press F5, or from a terminal:

```
cd src/NetGuard.Web
dotnet run
```

Then open <http://localhost:5080>. The database is created and seeded on the first run: SQL Server
if one answers, otherwise a SQLite file next to the project (see section 3).

## 3. Which database it uses

Two settings in `src/NetGuard.Web/appsettings.json` decide it:

| key | default | meaning |
| --- | --- | --- |
| `Database:Provider` | `Auto` | `Auto`, `SqlServer` or `Sqlite` |
| `Database:SqlitePath` | `netguard.db` | the SQLite file, relative to the project folder unless the path is absolute |

**Auto (the default).** Startup tries SQL Server and runs on SQLite when nothing answers, so
`dotnet run` works on a machine with only the .NET SDK. Targets are tried in this order, each with a
3 second limit: the server in `ConnectionStrings:Default` (when it is not already in the list),
`(localdb)\MSSQLLocalDB`, `.\SQLEXPRESS`, `localhost\SQLEXPRESS`, `localhost`, `.\MSSQLSERVER`.

When one answers, the log names it and the connection string it settled on:

```
info: NetGuard.Database[0]
      Database: connected to SQL Server 'localhost\SQLEXPRESS' (candidate 2 of 6 in Auto mode). Effective connection string: Data Source=localhost\SQLEXPRESS;Initial Catalog=NetGuardAI;Integrated Security=True;MultipleActiveResultSets=True;TrustServerCertificate=True;Connect Timeout=3
```

When none answers, the log says why for each one and names the SQLite file it fell back to:

```
warn: NetGuard.Database[0]
      Database: no SQL Server answered, so the app runs on SQLite. Tried: (localdb)\MSSQLLocalDB -> SqlException 52: A local database runtime error occurred... | localhost -> timed out after 3 s. SQLite file: C:\NetGuard\src\NetGuard.Web\netguard.db
```

The app never stops because a database is missing, and nothing is lost by starting on SQLite: the
same schema, the same seed and the same tables are created in the file, so the scan history works.
The first start takes a few seconds longer while the targets time out; later starts are the same.

**Forcing one provider.** `Database:Provider` set to `Sqlite` skips SQL Server entirely and says so
in the log (fastest start). Set it to `SqlServer` to use `ConnectionStrings:Default` and nothing
else; if that server cannot be reached the app still starts, on SQLite, with a warning naming the
reason.

To be sure LocalDB is the one in use once it is installed, set `"Provider": "SqlServer"` with the
connection string of your instance, for example:

```
Server=localhost\SQLEXPRESS;Database=NetGuardAI;Trusted_Connection=True;TrustServerCertificate=True
```

## 4. The model (model.json)

`src/NetGuard.Web/model.json` is already in the project, so the Severity column is a model's output
from the first run. It is a TF-IDF + logistic-regression model trained on this project's
`advisory.csv`: 36,446 advisories, 32,798 kept after filtering to the four labels, 87,799 features,
classes CRITICAL / HIGH / LOW / MEDIUM. The pipeline is the notebook's shape -
`TfidfVectorizer(ngram_range=(1,2), min_df=4, max_df=0.95, max_features=200000, sublinear_tf=True)`
with `LogisticRegression(max_iter=2000, class_weight="balanced", C=0.7)` - and the training run
reported accuracy 0.5422 and macro-F1 0.4958 on a stratified 20% holdout (`random_state=55`).

**It is not the notebook's own model.** The notebook trains on the 244 MB `nvd_cves` export, which
is not in this repository; this one is trained on the advisory corpus, so its numbers are not the
notebook's numbers. Replacing it with your own takes three steps.

**The app will not start without it.** If `model.json` is missing or cannot be read, startup stops
with an `InvalidOperationException` naming the path, and `POST /api/scan` answers `503`. That is
deliberate: a severity that did not come from the model is worse than no severity. `Model:Path` in
`appsettings.json` points somewhere else if you keep the file outside the project.

1. Run this cell in the notebook (it is the cell you were sent) and keep the `model.json` it writes:

```python
import json
v = model.named_steps["tfidf"]
clf = model.named_steps["clf"]
json.dump({
  "classes": [str(c) for c in clf.classes_],
  "vocabulary": {t: int(i) for t, i in v.vocabulary_.items()},
  "idf": [float(x) for x in v.idf_],
  "coef": [[float(x) for x in r] for r in clf.coef_],
  "intercept": [float(x) for x in clf.intercept_],
  "ngram_range": list(v.ngram_range),
  "sublinear_tf": bool(v.sublinear_tf),
  "norm": v.norm,
  "lowercase": bool(v.lowercase),
  "token_pattern": v.token_pattern,
}, open("model.json", "w"))
print("saved", len(v.vocabulary_))
```

2. Copy `model.json` into `src/NetGuard.Web/` (next to `Program.cs`) and restart. Another path
   works too: set `Model:Path` in `appsettings.json`.
3. Check it loaded: <http://localhost:5080/api/model> should report `"source": "model.json"` with
   the feature count and classes. To compare one description with the notebook, POST it to
   `/api/model/score`:

```
curl -X POST http://localhost:5080/api/model/score -H "Content-Type: application/json" ^
     -d "{\"description\":\"A heap buffer overflow allows remote attackers to execute arbitrary code.\",\"cvss\":9.8}"
```

The reply carries the label, the confidence, the cleaned text, all four class probabilities and
the heaviest features. It is the fastest way to prove C# and Python agree before a demo.

## 5. The scan engine

`POST /api/scan` accepts an IPv4 address, a CIDR block (`192.168.1.0/24`) or a hostname
(`scanme.nmap.org`, `localhost`). A hostname is resolved first and only its IPv4 addresses are
scanned.

`Scan:Mode` picks the engine:

| mode | what runs | when to use it |
| --- | --- | --- |
| `Nmap` (default) | the nmap binary, `-sT -sV -Pn -T4 --version-light -p <the port list> --max-retries 1 --host-timeout 45s -oX <temp file>` | normal use, and the demo |
| `Real` | the built-in TCP connect scan with banner detection (23 common ports) | nmap is missing, or you want a scan with no external binary |
| `Simulated` | the seeded catalogue of four hosts, no network at all | the defence room with no network |

**Why nmap and why `-sT`.** nmap does the service and version detection, which is the part that is
genuinely hard to write yourself, and it names the CPE for each service, so the NVD lookup is
version specific instead of a keyword guess. `-sT` is a full TCP connect scan: it needs no
administrator rights, so it works in a normal Windows terminal and in Visual Studio's F5. `-sS`
(the default half-open scan) needs Npcap and admin, which is exactly what breaks a demo on a
lecturer's laptop. `-Pn` skips host discovery, so a host that blocks ping is still scanned.

**Why an explicit port list and not `--top-ports`.** The ports are the same list the built-in
scanner uses, kept in `Scan:Ports` (empty means the list `Scan:PortProfile` names: 23 ports for
`Common`, 10 for `Quick`). A filtered internet host such as
scanme.nmap.org drops most packets, so `--top-ports 200` spends minutes on connect timeouts before
nmap finishes; the named ports with `--max-retries 0`, `--min-rate 200` and `--host-timeout 30s`
finish in seconds. Set `Scan:PortProfile` to `Quick` for the 10-port list, or put your own ports in
`Scan:Ports` when you want a wider sweep on a network you control.

The backend starts nmap as a child process with `-oX <temp file>`, reads that file (stdout is
captured and drained too, and used if the file is missing), and parses: every `<host>`, every open
`<port>`, the `<service>` name, product and version, and the `<cpe>` entries. The parse is
deliberately tolerant, because nmap versions differ in the details: a byte order mark, CRLF line
endings or junk before the root element are stripped, `<hosthint>` elements are ignored, `<host>`
without `<hostnames>` is fine, a missing `<status>` counts as up, `open|filtered` is reported with
that state, and the `<extraports>` counts are folded in.

The document nmap writes starts with an XML declaration, `<!DOCTYPE nmaprun>` and an
`xml-stylesheet` processing instruction pointing at `nmap.xsl`. .NET's XML reader refuses DTD
processing by default, and that refusal used to end the parse with zero hosts, so the reader here
runs with `DtdProcessing.Ignore` and a null resolver; if a document still will not load, the prolog
is stripped and it is tried again. A host that answered but has no open port
still appears in the report with a note saying how many ports were filtered or closed, instead of
disappearing. When nmap reports a CPE, that CPE is used for the NVD lookup; the built-in product
map (`CpeCatalog`) is only the fallback for a service where nmap gave no CPE. nmap 6.x packs the
distribution into the version string (`6.6.1p1 Ubuntu 2ubuntu2.13`), so the version is taken from
the CPE when there is one.

If nmap is missing, cannot start, times out or exits non-zero, the app logs a warning naming the
path it tried and runs the built-in scanner for that scan instead; the report says so in its notes.

If nmap's output cannot be read at all, the log says so with the length and the first 400
characters of what nmap wrote, so the cause is visible without guessing.

The child process is handled carefully, because a scanner that hangs looks exactly like a bug in
the app: both stdout and stderr are redirected and drained on their own tasks from the moment nmap
starts (reading one pipe and leaving the other unread deadlocks as soon as it fills), the app waits
for both to end, and on timeout it kills the whole process tree. nmap's stderr tail goes into the
warning line, so a failure can be diagnosed from the console without guessing. A bare `nmap` is
looked for in `C:\Program Files (x86)\Nmap\nmap.exe` and `C:\Program Files\Nmap\nmap.exe` before
PATH, because a terminal that was already open when nmap was installed does not see the new PATH.

The built-in scanner (`Real` mode), for reference: it opens a TCP connection to 23 common ports
with a 700 ms timeout, up to 128 at a time, reads the SSH/FTP/SMTP/IMAP/POP3/MySQL/Redis greeting
or sends `HEAD /` on HTTP ports, and maps the product to a CPE itself. It does not do SYN scans,
UDP, OS fingerprinting or nmap's version probes, and it reports RDP, SMB, PostgreSQL, DNS, MongoDB
and memcached by port name only. Its ports: 21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995,
3306, 3389, 5432, 6379, 8000, 8080, 8443, 8888, 9200, 11211, 27017.

**What to be honest about either way.** Version detection can be wrong: a banner can lie or report
a distribution backport (an old-looking OpenSSH with the fix applied), so the CVE list is a lead to
verify, not a verdict. A port that answers with nothing we can identify still appears in the table
as an open port with nmap's service name and no version.

Settings in `appsettings.json`, section `Scan`:

| key | default | meaning |
| --- | --- | --- |
| `Mode` | `Nmap` | `Nmap`, `Real` (built-in scanner) or `Simulated` (seeded catalogue) |
| `NmapPath` | `nmap` | the nmap executable, or a full path |
| `NmapHostTimeoutSeconds` | `30` | `--host-timeout`; the process is killed 10 s later (40 s) |
| `NmapDataDirectory` | `""` | optional `NMAPDIR` for a portable nmap build |
| `ConnectTimeoutMs` | `700` | per port connect timeout |
| `MaxConcurrency` | `128` | parallel connect attempts |
| `MaxHosts` | `254` | addresses per scan; the rest are skipped and the report says so |
| `BudgetSeconds` | `60` | overall time budget; when it runs out you get what was found so far, with a note |
| `BannerTimeoutMs` | `900` | how long to wait for a banner before giving up on that port |
| `Ports` | `[]` | the port list for both scanners; set it to override the profile |
| `PortProfile` | `Common` | `Common` (23 ports) or `Quick` (21, 22, 23, 80, 443, 3306, 3389, 5432, 8080, 8443); ignored when `Ports` is set |
| `AllowPublicTargets` | `false` | when false, only private ranges, localhost and `AllowedPublicHosts` may be scanned |
| `AllowedPublicHosts` | `["scanme.nmap.org"]` | public host names that may be scanned anyway |
| `MinSecondsBetweenScans` | `3` | minimum gap between two scans from the same address |

A `/24` on a local network finishes in a few seconds. Scanning 254 hosts x 23 ports is 5,842
connect attempts, which is why the budget and the concurrency cap are there.

Only scan hosts you own or have written permission to test. The scanner cannot know who owns an
address.

## 6. NVD settings

`appsettings.json`, section `Nvd`:

| key | default | meaning |
| --- | --- | --- |
| `Enabled` | `true` | `false` uses only the cache and the local catalogue |
| `ApiKey` | `""` | optional; with a key NVD allows 50 requests per 30 s instead of 5 |
| `ResultsPerPage` | `50` | CVEs requested per HTTP call (capped at 50) |
| `MaxResultsPerLookup` | `100` | CVEs collected for one service version, across pages |
| `MaxQueriesPerScan` | `5` | NVD lookups per scan; the rest come from the cache |
| `CacheTtlDays` | `7` | how long a cached lookup is trusted before NVD is asked again |
| `TimeoutSeconds` | `10` | per request |

Requests are rate limited to 5 per 30 seconds without a key, so the **first** scan of a network
takes a few seconds per product; later scans hit the cache and finish in well under a second.
A 403, 408, 429 or 5xx answer is retried three times at 1 s, 3 s and 7 s, honouring `Retry-After`
(capped at 30 s); results are paged with `startIndex` up to `MaxResultsPerLookup`.
`CveCacheEntries` and `CveMatchEntries` hold the cache, including products NVD has nothing for.

NVD's own CVSS score and base severity are never read. Only the CVE id and the English description
come back from the API.

## 7. What you should see

- `index.html`: type an address you are allowed to scan (`127.0.0.1`, a host on your own network,
  or `scanme.nmap.org`, the host Nmap publishes for exactly this). The button shows the progress
  steps, then the results page opens.
- `results.html`: the host cards, the risk donut, the severity panel, scan information, the vulnerability
  table with the model's severity and its confidence, and the recommendations. The note at the bottom
  names the engine that ran: "nmap -sT -sV scan of ..." in nmap mode, "TCP connect scan of ..." in
  `Real` mode, or the simulated wording when `Scan:Mode` is `Simulated`.
- With `Scan:Mode` at `Simulated` and target `192.168.1.0/24` you get the original four host cards
  (4 hosts, 12 services, the CVE count, the risk level).
- `http://localhost:5080/Scans`: the stored scan history (MVC + EF Core). `Details` shows one scan
  with its hosts, CVEs and recommendations.
- The only two files changed from your frontend are `wwwroot/js/script.js` and
  `wwwroot/js/results.js`. HTML, CSS and images are byte for byte yours.

## 8. API

```
POST /api/scan          {"target":"192.168.1.0/24"}
  -> { scanId, hosts, services, risk, scanTime, ports, type, severity, confidence,
       vulns:[{cve, service, version, severity, confidence, lowConfidence}],
       recs:[...], meta:{...} }
GET  /api/model         what the classifier is right now
POST /api/model/score   {"description":"..."} -> label, confidence, probabilities, top features
```

`severity` is the model's label (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`) and the only severity the app
has; `confidence` is a percentage; `lowConfidence` is true when the text was under three tokens or
the winning probability under 0.45. `risk` is the highest label among the findings, and the table is
ordered by that label, then by confidence. No CVSS score appears anywhere in the response.

The endpoint answers `503` when the model is not loaded, `403` for a target outside
`Scan:AllowedPublicHosts` and the private ranges, and `429` while another scan is running or within
`Scan:MinSecondsBetweenScans` of the last one from the same address.

`/api/model/score` still accepts a `cvss` field so the notebook comparison keeps working; it is
ignored. Changing it does not change the answer.

## 9. Database

Created with `Database.EnsureCreated()` and seeded at startup, so nothing extra to run. It is SQL
Server when one answers and a SQLite file (`netguard.db`) otherwise; section 3 covers the choice.

`EnsureCreated` never migrates an existing database, and this build dropped the old CVSS columns.
So an older database is detected at startup, copied to `<file>.db.bak-<timestamp>`, and recreated:
the app always runs, and the previous scan history is on disk if you want it back.

- `CatalogHosts`, `CatalogPorts`, `CatalogVulnerabilities`: the simulated network and the offline CVE list.
- `Scans`, `ScanHosts`, `ScanPorts`, `ScanVulnerabilities`, `ScanRecommendations`: history.
- `CveCacheEntries`, `CveMatchEntries`: the NVD cache.

The save uses its own 30 second budget, not the request's cancellation token, so a finished scan is
still stored when the browser closes the page or gives up on the request.

A scan that cannot be saved does not lose the result: the report is returned as usual, the
recommendations end with a line saying it was not stored and why, and the full exception (message
and inner exception) is logged once at error level.

Once you start changing the model, switch to migrations: `dotnet ef migrations add InitialCreate`
(install the tool once with `dotnet tool install --global dotnet-ef`), then replace
`EnsureCreated()` in `Program.cs` with `Migrate()`.

## 10. How this was checked

- `dotnet build` on SDK 10.0.404, target `net10.0`: clean, 0 warnings, 0 errors.
- Real scan of `127.0.0.1` with a known OpenSSH banner listening: port found, `OpenSSH 9.6p1`
  parsed out of the banner, mapped to the `openbsd:openssh` CPE, five CVEs returned from NVD and
  scored (`CVE-2024-6387`, severity `HIGH` 82.4%).
- nmap mode on `scanme.nmap.org` through the app, with the shipped arguments: 6.9 s end to end.
  nmap returned 22/tcp `OpenSSH 6.6.1p1` (`cpe:/a:openbsd:openssh:6.6.1p1`) and 80/tcp
  `Apache httpd 2.4.7` (`cpe:/a:apache:http_server:2.4.7`); with NVD enabled the same scan returned
  10 CVEs and risk Critical.
- The pipe handling was tested on purpose: an nmap stand-in that writes 2 MB to stderr and then the
  XML to stdout completed in 0.3 s, so neither pipe blocks the run.
- A hanging nmap stand-in (`sleep 300`) was killed at the timeout, left no process behind, and the
  scan still returned a report from the built-in scanner with the fallback note. The log line names
  the timeout and carries nmap's stderr tail.
- nmap mode on `127.0.0.1` with a local web server listening: the port was reported with nmap's
  service name and no version, and the scan still completed.
- The parser was checked against a document with the exact header nmap 7.993 writes on Windows
  (`<?xml ...?>`, `<!DOCTYPE nmaprun>`, `<?xml-stylesheet href="file:///C:/Program Files (x86)/Nmap/nmap.xsl" ...?>`,
  a comment, then the root): 1 host, 2 services, `OpenSSH 6.6.1p1` and `Apache httpd 2.4.7`, both
  with their CPE. Before the DTD handling this document produced zero hosts.
- A client disconnect was simulated: the request was cut two seconds in, while the save was still
  pending, and the scan was written to the database anyway.
- The parser was also checked against a 7.x-shaped document (byte order mark, CRLF, a `<hosthint>`
  element, `<extraports>` counts, an `open|filtered` port, a host without `<hostnames>`, and a host
  whose ports are all filtered): both hosts came through, the `open|filtered` state was kept, the
  filtered host was reported with "23 filtered, 0 closed", and the log said "1 host(s) with open
  ports, 2 host(s) in the XML". The fixture is built from a real 6.49 scan, not captured from
  nmap 7.99: no Windows build was available here.
- Built-in scanner (`Scan:Mode=Real`) on `scanme.nmap.org` (the host Nmap publishes for testing, so
  an authorised target):
  45.33.32.156, 22/tcp `OpenSSH 6.6.1p1` and 80/tcp `Apache httpd 2.4.7`, 10 CVEs from NVD, risk
  Critical, first row `CVE-2016-1908` with severity `CRITICAL` at 89.2% confidence. The scan took 1.1 s.
- The results page was rendered against a real scan of `scanme.nmap.org`: the vulnerability table's
  columns are CVE ID, Service, Version, Severity, Confidence and Action, and neither the page
  nor `POST /api/scan` carries a CVSS score. The word CVSS survives only inside the fallback
  classifier's name in the footer note, which is what tells a reader the label is not the model.
- Simulated mode with `Scan:Mode=Simulated` on `192.168.1.0/24`: the same four catalogue hosts and
  12 findings as before, so the switch works both ways.
- A hostname, a CIDR block and a single IP all accepted; junk input and an unresolvable hostname
  both answered `400` with a readable message.
- Run end to end on .NET 10 against a SQLite build of the same code: scan, NVD lookup, cache hit on the
  second scan, offline fallback, the two MVC pages, and the JSON the page consumes.
- The ML path was checked against scikit-learn with an exported `model.json`: same labels on all
  test descriptions, probabilities identical to six decimals.
- `results.html` was rendered with a real API response in a headless DOM (jsdom): cards, table,
  pills, severity column, note and the empty-result case all render.
- The SQL Server schema was generated from the shipped model without a live server: 10 tables with
  the cascade foreign keys and indexes above.
- Not verified here: an actual SQL Server connection (no instance in this environment), so the first
  `dotnet run` on your machine is the first real database run, and a real browser (the page was
  rendered in a headless DOM instead).

## 11. Layout

```
NetGuard.sln
src/NetGuard.Web/
  Program.cs                 startup: MVC, EF Core, NVD, model loading, DB create + seed
  Controllers/               HomeController, ScansController (MVC), ScanApiController, ModelController
  Views/                     _Layout, Scans/Index, Scans/Details, Shared/Error
  Data/                      entities, DbContext, seed data, DatabaseSchema (old-database detection)
  Services/                  IScanProvider + NmapScanProvider (default), TcpConnectScanProvider
                             (built-in real scan) and SimulatedScanProvider, ScanOptions,
                             BannerParser, CpeCatalog,
                             ScanException, NvdClient, NvdRateLimiter, CveResolver,
                             ScanService, ScanTarget, ScanThrottle
  Ml/                        TfidfLogisticModel, ModelFile, ITextCleaner, classifiers, SeverityMap
  wwwroot/                   your frontend, wired to /api/scan
tools/ModelCheck/            console check: 20 descriptions against sklearn, plus the guards
Dockerfile                   multi-stage image with nmap inside, SQLite on a volume
```

## 12. Docker and the model check

**Container.** `Dockerfile` is a two-stage build: the SDK image publishes the app, the ASP.NET
runtime image gets `nmap` and `ca-certificates`, and the app runs as `Database:Provider=Sqlite`
with the file on a volume.

```
docker build -t netguard-ai .
docker run --rm -p 5080:5080 -v netguard-data:/data netguard-ai
```

The image sets `ASPNETCORE_URLS=http://0.0.0.0:5080`, `Database:SqlitePath=/data/netguard.db` and
`Scan:NmapPath=/usr/bin/nmap`. (Docker is not available in the environment this was built in, so
the image itself has not been run here; the Dockerfile is a plain two-stage build of the project
that builds and runs as described above.)

**Model check.** `tools/ModelCheck` proves the C# inference matches sklearn for the shipped
`model.json`:

```
dotnet run --project tools/ModelCheck
```

It runs 20 real advisory descriptions (5 per class, sampled from `advisory.csv`) through the C#
pipeline and compares the label, the confidence and all four class probabilities with
`LogisticRegression.predict_proba` over the exported weights, within 0.0001. It also checks that the
classifier reports `source = model.json`, that two different descriptions give different
probabilities, that a one-word description comes back low-confidence, and that an unknown label
throws instead of becoming Low. Exit code 0 means everything matched.

Last run: 20/20 descriptions matched, all guard checks passed.
