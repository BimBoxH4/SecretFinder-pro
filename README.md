# SecretFinder-pro v1

**Author:** [BimBoxH4](https://github.com/BimBoxH4)  
**Repository:** <https://github.com/BimBoxH4/SecretFinder-pro>  
**Release:** Version 1 (v1)

![SecretFinder-pro banner](assets/banner.svg)

SecretFinder-pro is a Python 3 tool for discovering exposed secrets, API keys, tokens, credentials, and configuration values in JavaScript files, JSON files, HTML pages, local files, URL lists, and Burp Suite exports. It preserves the original SecretFinder idea while adding batch processing, threaded requests, recursive JS/JSON discovery, modern reports, lower-noise matching, and a local authenticated report viewer.

> Use this tool only on systems and assets you own or are explicitly authorized to test.

## Key Advantages

- Batch URL input through `-i urls.txt`, including mixed `.js`, `.json`, HTML, and arbitrary URL extensions.
- Direct remote analysis without manually downloading JavaScript files first.
- Automatic traversal of non-JS pages to extract embedded JavaScript and JSON assets.
- Multi-threaded scanning with `--threads`, request timeouts, retries, and random User-Agent support.
- Low-noise pattern matching for cloud keys, AI provider keys, OAuth tokens, JWTs, product keys, passwords, and generic secrets.
- Rich terminal output with optional colors and a real-time percentage progress indicator.
- Modern HTML reports with source-level attribution, search, configuration filters, pin-to-top, and pin-to-bottom controls.
- One-click `Top` and `Bottom` navigation in reports, with selected configuration results automatically pinned for faster triage.
- Fixed left-side search and configuration tabs; the configuration tab area scrolls only when the number of tabs exceeds the visible viewport.
- Optional authenticated local server for reviewing generated HTML reports in a browser.
- Large dataset controls such as response byte limits, batch size limits, context window tuning, and minified reports.

## Workflow

![SecretFinder-pro workflow](assets/workflow.svg)

SecretFinder-pro follows a practical pipeline:

1. Load input from a URL, file, wildcard, URL list, or Burp XML export.
2. Fetch each source directly, optionally using cookies, custom headers, a proxy, retries, random UA, and timeout settings.
3. If the source is an HTML page or a non-direct asset URL, extract associated JavaScript and JSON links.
4. Scan each response with a curated pattern library and noise-reduction heuristics.
5. Render findings to the terminal or a searchable HTML report.

## Installation

```bash
git clone https://github.com/your-org/SecretFinder-pro.git
cd SecretFinder-pro/v1
python -m pip install -r requirements.txt
```

Python 3.9 or later is recommended.

## Quick Start

Scan one JavaScript file and print concise terminal output:

```bash
python SecretFinder-pro.py -i https://example.com/static/app.js -o cli --view simple
```

Scan a website page, extract associated JavaScript and JSON files, and write an HTML report:

```bash
python SecretFinder-pro.py -i https://example.com/ -e -o report.html --progress
```

Scan a URL list with concurrency, retry failed requests, and keep the report compact:

```bash
python SecretFinder-pro.py -i urls.txt -o report.html -t 10 --timeout 10 --retries 2 --progress --context-window 80 --max-contexts 2
```

Serve a generated report locally with browser login:

```bash
python SecretFinder-pro.py --serve report.html --serve-host 127.0.0.1 --serve-port 8000
```

The server prints a random username and strong password when it starts.

## Input Modes

| Input Type | Example | Notes |
| --- | --- | --- |
| Single URL | `-i https://example.com/app.js` | Directly fetches and scans the URL. |
| HTML page | `-i https://example.com/ -e` | Extracts JS and JSON links, then scans them. |
| URL list | `-i urls.txt` | One URL per line. Blank lines and `#` comments are ignored. |
| Local file | `-i ./app.js` | Scans the local file directly. |
| Wildcard | `-i "./dist/*.js"` | Scans all matching local files. |
| Burp XML | `-i burp.xml -b` | Scans base64-encoded Burp response entries. |

## Common Options

| Option | Description |
| --- | --- |
| `-o cli` | Print findings to the terminal only. |
| `-o report.html` | Save an HTML report. |
| `-t, --threads` | Number of worker threads. Default: `5`. |
| `--timeout` | Per-request timeout in seconds. |
| `--retries` | Number of retry attempts for failed requests. |
| `--random-ua` | Use a random User-Agent per request. |
| `-H, --headers` | Add custom headers, for example `"Name:Value\nName2:Value2"`. |
| `-c, --cookie` | Add a Cookie header for authenticated assets. |
| `-p, --proxy` | Use an HTTP/HTTPS proxy, for example `http://127.0.0.1:8080`. |
| `--progress` | Show a highlighted real-time progress indicator. |
| `--no-color` | Disable colored terminal output. |
| `--beautify` | Beautify JS before matching. Slower but produces nicer context. |
| `--show-secrets` | Show full secret values in CLI, HTML, and JSONL output. By default values are masked. |
| `--batch-size` | Limit the number of queued tasks per executor batch. |
| `--max-response-bytes` | Limit response bytes read per URL. `0` means unlimited. |
| `--max-depth` | Limit recursive JS/JSON extraction depth. Default: `1`. |
| `--max-extracted-urls` | Cap the number of extracted URLs enqueued. `0` means unlimited. |
| `--same-origin-only` | Only enqueue extracted assets from the same origin as the source page. |
| `--output-jsonl` | Write findings and errors to a JSONL file for large-scan pipelines. |
| `--context-window` | Characters retained around a finding. |
| `--max-contexts` | Context snippets rendered per finding in HTML. |
| `--no-report-minify` | Disable HTML minification. |

## HTML Report

![SecretFinder-pro report UI](assets/report-ui.svg)

The report is designed for review, not just raw output. Each finding is grouped by source URL or local file, and the source reference is clickable. The report includes:

- Summary cards for initial input count, extracted links, scanned sources, findings, configuration types, and errors.
- URL and filename search.
- Configuration type filters.
- Clickable configuration names that pin related findings to the top.
- Bottom-right `Top` and `Bottom` controls for one-click page navigation and selected-configuration pinning.
- A fixed left-side search and configuration panel; only the configuration tabs scroll when they overflow.
- Highlighted context around each matched value.
- Secret values are masked by default in CLI, HTML, and JSONL output. Use `--show-secrets` only when full values are required and the output will be protected.
- HTML escaping to avoid executing scanned content inside the report.

## Pattern Coverage

SecretFinder-pro v1 includes patterns for:

- Google API keys, Google OAuth tokens, Firebase tokens, and captcha keys.
- AWS Access Key IDs, AWS Secret Access Key candidates, and S3 URLs.
- GitHub, GitLab, Slack, Discord, Stripe, Twilio, Mailgun, Square, PayPal/Braintree, and Heroku values.
- AI provider keys such as OpenAI, Anthropic, Groq, Hugging Face, Replicate, Cohere, Pinecone, Mistral, and DeepSeek-style keys.
- JWTs, authorization headers, generic access tokens, refresh tokens, client secrets, passwords, private key markers, product keys, and license keys.

The generic rules intentionally run after provider-specific rules so high-confidence matches win first. Obvious placeholders and low-variety values such as `test`, `changeme`, `example`, `undefined`, and repeated dummy strings are filtered to reduce noise.

## Performance Guidance

For normal web applications:

```bash
python SecretFinder-pro.py -i urls.txt -o report.html -t 10 --progress --retries 2
```

For low-resource systems or very large input files:

```bash
python SecretFinder-pro.py -i urls.txt -o report.html -t 3 --batch-size 50 --max-response-bytes 2000000 --max-depth 1 --max-extracted-urls 5000 --same-origin-only --context-window 70 --max-contexts 1 --progress --output-jsonl findings.jsonl
```

For more readable context at the cost of speed:

```bash
python SecretFinder-pro.py -i https://example.com/app.js -o report.html --beautify --view detailed
```

## Local Report Server

Start a report server:

```bash
python SecretFinder-pro.py --serve report.html --serve-host 127.0.0.1 --serve-port 8000
```

Open the printed URL in a browser. The login page displays:

```text
SecretFinder Login Required
Use the credentials printed in the terminal.
```

Enter the generated username and password printed in the terminal. After successful login, the server sets a session cookie for the report viewer.

## Example URL List

```text
# urls.txt
https://example.com/
https://example.com/static/app.js
https://example.com/config.json
https://cdn.example.net/assets/main.mjs
```

## Legal and Safety Notes

SecretFinder-pro is intended for authorized security testing, asset review, and defensive auditing. Findings are leads and should be manually verified. A detected key-like value does not always mean the key is live or exploitable.

## License

SecretFinder-pro v1 is released under the MIT License. See [`LICENSE`](LICENSE).

Author: [BimBoxH4](https://github.com/BimBoxH4)  
Repository: <https://github.com/BimBoxH4/SecretFinder-pro>
