<p align="center">
  <img src="assets/banner.svg" alt="Ransomware Leak Exposure Analyzer banner" width="1280">
</p>

<h1 align="center">Ransomware Leak Exposure Analyzer</h1>

<p align="center"><strong>Score double-extortion leak risk before attackers publish it. Dependency-free Python CLI that scores double-extortion data-leak risk from a declared external exposure inventory (no scraping or probing): exposure, data classification, record volume, encryption, logging, DLP, retention and ownership, with ranked fixes.</strong></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10 or newer">
  <img src="https://img.shields.io/badge/dependencies-none-brightgreen.svg" alt="No dependencies">
</p>

## Why this exists

**Problem:** Modern ransomware is double extortion: encrypt and threaten to publish. Backups defeat the first half; only knowing where publishable data sits, how reachable it is, and whether bulk theft would even be noticed defeats the second.

**Solution:** You declare an exposure inventory in JSON (no scraping, no probing, no network code): each asset's exposure (internet, partner, internal), data classification, record count, encryption at rest, access logging, DLP monitoring, retention, owner and last review. Each asset gets a leak-risk score; the overall safety score weights the worst asset at 60 percent, because one publishable regulated store is all the leverage an extortionist needs.

**Result:** One number for leadership, and a ranked fix list that removes leak leverage asset by asset.

> Only assess systems you own or have permission to assess. This tool only
> reads a JSON file you declare: it never connects to a system, probes an
> endpoint, scrapes a site, runs an agent, or changes anything, and has no
> network code at all. All shipped samples are synthetic.

## Quick start

```bash
python3 ransomware_leak_exposure_analyzer.py examples/sample-low.json
python3 ransomware_leak_exposure_analyzer.py examples/sample-low.json --format json
python3 ransomware_leak_exposure_analyzer.py examples/sample-low.json --format csv --output report.csv
python3 ransomware_leak_exposure_analyzer.py examples/sample-low.json --fail-below 75
```

Exit codes: 0 on success, 1 when `--fail-below` trips, 2 on usage, file or
validation errors.

Sample verdicts:

- `examples/sample-low.json` scores 80.2/B/GUARDED with 0 finding(s).
- `examples/sample-exposed.json` scores 48.5/D/HIGH-LEAK-RISK with 5 finding(s).
- `examples/sample-critical.json` scores 7.6/F/CRITICAL with 13 finding(s).

Expected outputs for every sample are shipped beside the inputs in
`examples/` as `-output.txt`, `-output.json` and `-output.csv`.

## Input format

```json
{
  "organization": "Example Organisation",
  "assets": [
    {"id": "customer-portal-db", "exposure": "internet",
     "data_classification": "confidential", "records": 50000,
     "encryption_at_rest": true, "access_logging": true,
     "dlp_monitored": false, "retention_days": 1095,
     "owner": "product", "last_reviewed_days_ago": 45}
  ]
}
```

Omitted controls count as absent, so an incomplete inventory can never inflate the score. Unknown exposure or classification values, duplicate ids and negative counts are rejected with a clear error.

## Docs

- [Scoring model](docs/scoring.md)
- [Double-extortion leak model](docs/leak-model.md)
- [Lab guide](docs/lab-guide.md)

## Tests

```bash
python3 -m unittest discover -s tests
```

25 tests, standard library only. CI runs them on Python 3.10-3.12.

## Author

Sajid Hussain Raza, cybersecurity lecturer, AI security engineer and red
teamer, Director and Co-Founder of Cyber Legends, Lahore, Pakistan.
Part of a daily open-source security tooling series on AI-agent and
ransomware defense. Project #62 in the series.

## License

MIT. See [LICENSE](LICENSE).
