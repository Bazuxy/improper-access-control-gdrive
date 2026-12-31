# Improper Access Control GDrive

Dorking & crawling tool to collect exposed Google Drive, Docs, Sheets, and Forms links from a target domain (including subdomains), check their access status, and trace the source page (Affected URL) for PoC reporting.

**Author:** BayzOzora | IG: [@0bayzz_](https://instagram.com/0bayzz_)

## Features

- Multi-engine dorking (Google, Bing, Yahoo, Brave, DDG Lite, ddgs, SearXNG)
- Subdomain enumeration (`crt.sh`, `hackertarget`, `rapiddns`)
- Sitemap and `robots.txt` crawling (Katana-style)
- Extracts GDrive/Docs/Sheets/Forms links from HTML, search snippets, JS, and `href`/`src` attributes
- Nested link extraction from public Docs/Sheets (`export`, `htmlview`, `/edit`)
- Reverse lookup for orphan / direct-indexed links to find the Affected URL
- Optional access status check (`PUBLIC` / `RESTRICTED`)
- Exports PoC report to `.txt` and `.json`

## Requirements

- Python 3.10+
- Dependencies listed in `requirements.txt`

## Installation

```bash
git clone https://github.com/Bazuxy/improper-access-control-gdrive.git
cd improper-access-control-gdrive
pip install -r requirements.txt
```

## Usage

```bash
python3 scanner.py example.com -t 12 --depth 2 --crawl-max 200 --check
```

### Options

| Flag | Description |
| --- | --- |
| `-u, --url` / positional | Target domain (e.g. `example.com`) |
| `-n, --max` | Max results per query/engine |
| `-o, --output` | Output `.txt` filename |
| `-t, --threads` | Number of threads (default: 12) |
| `--depth` | Internal crawl depth |
| `--crawl-max` | Max pages to crawl |
| `--nested-depth` | Depth for nested Doc/Sheet extraction |
| `--no-nested` | Disable nested Drive extraction |
| `--no-verify-origin` | Disable reverse origin lookup |
| `--max-verify` | Max orphan links for reverse lookup |
| `--check` | Check access status (`PUBLIC` / `RESTRICTED`) |

### Examples

```bash
# Quick scan without access check
python3 scanner.py example.com -t 8 --depth 1 --crawl-max 100

# Full scan with nested extraction, origin lookup, and access check
python3 scanner.py example.com -t 12 --depth 2 --crawl-max 200 --nested-depth 2 --check
```

## Output

- `gdrive_<domain>.txt` - list of Drive/Docs/Sheets URLs
- `gdrive_<domain>_checked.txt` - URLs with access status (if `--check` is used)
- `poc_<domain>.txt` - full PoC report with Affected URL, method, and context
- `poc_<domain>.json` - machine-readable version

## Disclaimer

This tool is intended for authorized security audits, bug bounty programs, and research on domains you own or have written permission to test.

Do not download, modify, or distribute sensitive data even if a link is publicly accessible. The author is not responsible for any misuse or damage caused by this tool.

## License

MIT License. See [LICENSE](LICENSE).