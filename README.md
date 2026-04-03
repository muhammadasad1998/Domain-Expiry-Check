# Bulk Domain Expiry Checker

A simple Python CLI tool to check domain expiry dates in bulk.

It accepts domains from:

- command-line arguments
- a text file
- piped input

The tool tries `RDAP` first and falls back to `WHOIS` for common TLDs when needed.

## Features

- Bulk domain checking
- Date-only expiry output
- CSV export
- JSON export
- Duplicate domain removal
- Basic domain normalization

## Requirements

- Python 3.10 or newer recommended
- Internet access, because expiry data is fetched from live RDAP/WHOIS servers

## Usage

Run with domains directly:

```bash
python domain_expiry_checker.py google.com openai.com example.pk
```

Run with an input file:

```bash
python domain_expiry_checker.py --input domains.example.txt
```

Pipe domains into it:

```bash
type domains.example.txt | python domain_expiry_checker.py
```

Save output to CSV or JSON:

```bash
python domain_expiry_checker.py --input domains.example.txt --csv results.csv --json results.json
```

## Example Input File

See [domains.example.txt](d:/p/python/domain_expiry_check/domains.example.txt):

```text
google.com
openai.com
example.pk
```

Blank lines and lines starting with `#` are ignored.

## Output

Example JSON output:

```json
[
  {
    "domain": "google.com",
    "expiry_date": "2028-09-14",
    "source": "rdap",
    "status": "ok",
    "message": ""
  }
]
```

## Notes

- Some registries do not expose expiry dates consistently, so a few domains may return an error.
- WHOIS fallback is currently configured for common TLDs only.
- Local input/output files such as `domains.txt`, `results.csv`, and `results.json` are ignored by Git.

## License

This project is licensed under the MIT License. See [LICENSE](d:/p/python/domain_expiry_check/LICENSE).
