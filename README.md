# RedirectRadar (`redirectradar`)

A small, **safe** helper to find redirect parameters and observe application behavior.

It does **not** exploit anything. It simply:
- injects a harmless canary URL into common redirect parameters
- checks if the application reflects it into a `Location` header (no auto-follow)

## Install (Kali)

```bash
python3 -m pip install -e .
```

## Usage

`urls.txt`
```txt
https://target.tld/login
https://target.tld/logout
https://target.tld/auth/callback
```

Run:

```bash
redirectradar --urls urls.txt --canary https://example.com/ --json report.json
```

Output example:

- `[REDIRECT] param=next https://target.tld/login?next=https%3A%2F%2Fexample.com%2F -> https://example.com/`

## Why

Open-redirect style behavior is common in real apps.
This tool helps you quickly map where redirect parameters exist so you can validate:
- allowlist rules
- encoding bypasses
- relative vs absolute handling

## Safety / legal

Only test targets you are authorized to test.

## License

MIT
