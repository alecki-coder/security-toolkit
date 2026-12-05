# security-toolkit

All five of my recon tools in **one CLI**, as subcommands. One clone gets you subdomain enumeration, port scanning, header auditing, CVE lookup, and the full chained pipeline, no need to clone five separate repos.

> **Legal disclaimer:** This tool is for educational use and authorized security testing only. Only run it against domains you own or have explicit permission to test. The author is not responsible for misuse.

## Standalone repos

Each tool also exists as its own focused repo, if you only want one:
[subdomain-enumerator](https://github.com/alecki-coder/subdomain-enumerator) ·
[async-port-scanner](https://github.com/alecki-coder/async-port-scanner) ·
[headers-auditor](https://github.com/alecki-coder/headers-auditor) ·
[cve-lookup](https://github.com/alecki-coder/cve-lookup) ·
[recon-pipeline](https://github.com/alecki-coder/recon-pipeline)

This repo bundles the same logic into one file with subcommands, for convenience.

## Installation

```bash
git clone https://github.com/alecki-coder/security-toolkit.git
cd security-toolkit
```

No dependencies to install, it's pure Python standard library.

## Requirements

- Python 3.8 or newer

## Usage

```bash
python toolkit.py <command> [options]
```

### Commands

| Command | What it does |
|---------|---------------|
| `subdomains` | crt.sh + DNS brute force with wildcard detection |
| `scan` | Async TCP port scanner with banners, stealth/aggressive modes, OS guess |
| `headers` | HTTP security header + cookie audit with an A-F grade |
| `cve` | Matches a banner/product against NVD for known CVEs |
| `pipeline` | Chains all four into one Markdown report |

### Examples

```bash
# Find subdomains
python toolkit.py subdomains scanme.nmap.org --no-brute

# Port scan
python toolkit.py scan scanme.nmap.org --aggressive

# Header audit
python toolkit.py headers scanme.nmap.org

# CVE lookup from a banner
python toolkit.py cve "SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13"

# Full chained pipeline
python toolkit.py pipeline scanme.nmap.org --max-hosts 10
```

Run `python toolkit.py <command> -h` for a command's full option list.

## Why one CLI instead of five repos

Cloning five repos to use five tools is friction. This bundles the same logic behind one entry point, so a fresh machine only needs:

```bash
git clone https://github.com/alecki-coder/security-toolkit.git
cd security-toolkit
python toolkit.py pipeline example.com
```

## Limitations

- CVE matches are **leads to verify manually**, not confirmed vulnerabilities.
- Same limitations as each standalone tool: full TCP connections aren't invisible, OS guessing isn't proof, and the pipeline's wordlist/port list are kept small for speed.

## Roadmap

- [ ] Shared config file for API keys, timeouts, defaults
- [ ] JSON output across all commands
- [ ] Packaging as a pip-installable CLI (`pip install .`)

## License

MIT