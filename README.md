# CyberCmds101

A searchable cybersecurity command reference. Look up a tool, see what it does, copy a ready-to-run usage line, and find out when a tool has been replaced by something newer.

**Live site:** https://riddhisc.github.io/CyberCmds101/

Static site built with plain HTML, CSS and JavaScript. No framework, no build step, no dependencies.

---

## Features

- **49 tools across 8 categories**, each with a short description, a usage line and (where useful) a worked example.
- **Instant search** across tool names, descriptions and usage text.
- **Category filter pills** that stay pinned at the top while you scroll.
- **Outdated tools flagged.** Retired or unmaintained tools show a warning with the tool that replaced them.
- **"Current best practice" badges** on the tools most people reach for today.
- **One-click copy** of any usage line and example.
- **Favorites.** Star the commands you use most; they are saved in your browser and show up under a Favorites filter.
- **Light and dark themes.** Follows your system setting, with a manual toggle.
- **Responsive.** Works on desktop, tablet and phone.
- **Keyboard friendly.** Press `/` to jump to search, `Esc` to clear it.
- **Learning links** to hands-on practice platforms at the bottom of the page.

---

## Categories

| Category | Tools | Covers |
|---|---|---|
| Network Recon & Scanning | 7 | nmap, rustscan, masscan, netcat, ss, tcpdump, tshark |
| Web Application Security | 7 | Burp Suite, ffuf, gobuster, nuclei, sqlmap, nikto, subfinder + httpx |
| Passwords & Cryptography | 6 | hashcat, John the Ripper, Hydra, openssl, gpg, CyberChef |
| Digital Forensics & IR | 6 | Volatility 3, Autopsy / Sleuth Kit, dc3dd, exiftool, KAPE, Velociraptor |
| Malware Analysis & RE | 6 | Ghidra, IDA, radare2 / Cutter, YARA, CAPE Sandbox, x64dbg |
| Active Directory & Post-Exploitation | 6 | BloodHound, NetExec, Impacket, Mimikatz, Responder, PowerView |
| Cloud Security | 5 | ScoutSuite, Prowler, Pacu, Trivy, TruffleHog |
| OSINT & Wireless | 6 | theHarvester, Maltego, Shodan, aircrack-ng, Wifite, Kismet |

---

## Outdated tools and their replacements

The original version of this project listed several tools that have since been superseded. They are still searchable, but now carry a warning.

| Older tool | Why it is flagged | Use instead |
|---|---|---|
| `netstat` | Part of the frozen net-tools package | `ss` |
| `dirb` / DirBuster | Slow and no longer meaningfully updated | `ffuf` or `gobuster` |
| Volatility 2 | No longer in active development, needs manual OS profiles | Volatility 3 |
| CrackMapExec | Repository archived in 2023 | NetExec |
| Cuckoo Sandbox | Original project effectively unmaintained | CAPE Sandbox |

---

## Project structure

```
CyberCmds101/
├── index.html    Page markup (hero, search bar, containers)
├── styles.css    All styling, including light and dark themes
├── script.js     Command data, rendering, search, favorites, theme toggle
└── README.md
```

---

## Run it locally

No install needed.

1. Clone the repository:
   ```
   git clone https://github.com/riddhisc/CyberCmds101.git
   cd CyberCmds101
   ```
2. Open `index.html` in any modern browser.

Optionally, serve it with a local web server:

```
python -m http.server 8000
```

Then visit http://localhost:8000.

Fonts (Inter, JetBrains Mono, Space Grotesk) load from Google Fonts. Offline, the page falls back to your system fonts and works the same.

---

## Add or edit a tool

All content lives in the `DATA` array near the top of `script.js`. Each category has a list of `commands`. To add a tool, append an object to the right category:

```js
{
  name: "ffuf",
  desc: "Fast Go-based fuzzer for directories, vhosts and parameters.",
  usage: "ffuf -w <wordlist> -u https://target/FUZZ",
  example: "ffuf -w common.txt -u https://target/FUZZ -mc 200,301,403",
  modern: true
}
```

| Field | Required | Purpose |
|---|---|---|
| `name` | yes | Tool name shown on the card |
| `desc` | yes | One or two sentences on what it does |
| `usage` | yes | Generic syntax with `<placeholders>` |
| `example` | no | A concrete example command |
| `modern` | no | `true` shows the "current best practice" badge |
| `legacy` | no | Shows an outdated warning, see below |

To flag a tool as outdated, add a `legacy` field:

```js
legacy: {
  note: "Volatility 2 is no longer in active development.",
  replacement: "Volatility 3"
}
```

To add a whole category, add a new object to `DATA` with an `id`, `label`, `desc` and `commands` list, then give it a color in the `CAT_COLORS` map in `script.js` and a matching `--c-<id>` color variable in `styles.css`.

---

## Deploy on GitHub Pages

1. Open the repository **Settings** → **Pages**.
2. Under **Build and deployment**, set **Source** to **Deploy from a branch**.
3. Choose branch `master` and folder `/ (root)`, then save.
4. After a minute or two the site is live at `https://<your-username>.github.io/CyberCmds101/`.

Every push to `master` redeploys automatically.

---

## Keyboard shortcuts

| Key | Action |
|---|---|
| `/` | Focus the search box |
| `Esc` | Clear the search and leave the box |

---

## Responsible use

This is a quick-lookup reference for learning and authorized work. Many of the listed tools are offensive security tools. Only run them against systems you own or have explicit written permission to test. Unauthorized scanning, access or credential attacks are illegal in most places.

For legal practice, try intentionally vulnerable labs such as TryHackMe, Hack The Box, PortSwigger Web Security Academy and picoCTF.

---

## Learning resources

- [TryHackMe](https://tryhackme.com): guided rooms for beginners
- [Hack The Box](https://www.hackthebox.com): realistic machines and an academy
- [PortSwigger Web Security Academy](https://portswigger.net/web-security): free web security labs
- [OWASP](https://owasp.org): Top 10 and the Testing Guide
- [SANS / GIAC](https://www.sans.org): formal training and certifications
- [picoCTF](https://picoctf.org): free beginner-friendly CTF

---

## Contributing

Found an outdated command, a missing tool or a typo? Open an issue or send a pull request. Keep entries short, accurate and focused on tools that are actively maintained.

---

## Author

Built by [riddhisc](https://github.com/riddhisc).