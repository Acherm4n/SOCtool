# JDLThreatIntel v4 — SOC Investigation Platform

A VirusTotal-style investigation tool for files, URLs, IP addresses and domains. One search checks
VirusTotal, AbuseIPDB, GreyNoise, Shodan InternetDB, AlienVault OTX, MalwareBazaar, URLhaus, RDAP,
urlscan.io and Triage / ANY.RUN sandboxes, then explains the result in plain language.

No build step: open `index.html` or serve the folder (`python3 -m http.server`).

## Features
- **Search**: hash, IP, domain or URL (defanged input works), plus drag-and-drop file hashing. Files are hashed in the browser and only uploaded if you detonate them.
- **Entity pages**: detection ring, verdict banner, vendor grid with filters, and Detection / Details / Behavior / Intel / Response tabs.
- **Local static analysis**: file type, PE sections and entropy, strings, capability hints and embedded IOCs.
- **Sandbox**: Triage or ANY.RUN detonation with processes, network, ATT&CK techniques and a kill chain.
- **Tools**: bulk IOC lookup, email header analyzer (SPF/DKIM/DMARC, spoofing signs, hops), PCAP/PCAPng analyzer (DNS, TLS SNI, HTTP hosts), and a decoder (Base64, PowerShell, XOR, JWT, entropy/DGA).
- **Case**: every lookup is collected automatically. Export as TXT, CSV, JSON, STIX 2.1 or an ATT&CK Navigator layer, generate Sigma/SPL/KQL/Elastic/YARA rules, and build an HTML/PDF report with a SANS remediation plan.
- **Languages**: English, Filipino, Español. **Themes**: light and dark.

## Structure
```
index.html      app shell (strict CSP, no inline scripts)
css/app.css     design system, light/dark themes, responsive layout
js/lang.js      Filipino and Spanish translations (English text is the key)
js/i18n.js      language switcher and t() helper
js/core.js      helpers, IOC parsing, case storage, detection rules
js/views.js     file / IP / domain / URL pages, sandbox, local analysis
js/tools.js     bulk, email, PCAP and decoder tools
js/case.js      case page, exports and report
js/app.js       router, event handling, startup
```

To add a language, add it to `LANGS` in `js/i18n.js` and add a column to `js/lang.js`.

API keys stay on the Cloudflare Worker backend (`WORKER` in `js/core.js`).
