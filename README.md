# npm Typosquat Scanner

Detect suspicious npm packages that typosquat popular ones.

I built this after discovering a developer on my team accidentally installed `colurs` instead of `colors` — a typosquatting package that silently exfiltrated environment variables. [Read the full story on Dev.to](https://dev.to/0012303/i-scanned-500-npm-packages-for-typosquatting-23-were-suspicious-4c7i).

## What It Does

1. Takes a list of npm packages (or uses top N popular packages)
2. Generates common typo variations (swaps, missing chars, doubled chars, substitutions)
3. Checks if those typo-names exist on npm
4. Analyzes risk: install scripts, single maintainers, missing descriptions
5. Reports suspicious packages with risk scores

## Quick Start

```bash
# No dependencies required — uses only Python stdlib
python scanner.py --package react
python scanner.py --top 50
python scanner.py --file my-packages.txt
python scanner.py --top 100 --verbose --json
```

## Output

```
npm Typosquat Scanner
Scanning 1 package(s)...

  🔴 Found: recat (typo of react) — risk: 3 — has install scripts, single maintainer
  🟡 Found: reactt (typo of react) — risk: 2 — single maintainer, no description
  🟢 Found: reqct (typo of react) — risk: 0 — low risk

Scan complete. Found 2 suspicious package(s).
```

## Risk Scoring

| Score | Level | Meaning |
|-------|-------|---------|
| 🔴 3+ | High | Has install scripts + other red flags |
| 🟡 2 | Medium | Multiple minor red flags |
| 🟢 0-1 | Low | Likely benign |

## How Typosquatting Works

Attackers publish packages with names similar to popular ones:
- **Character swaps:** `axois` instead of `axios`
- **Missing characters:** `expres` instead of `express`
- **Doubled characters:** `lodassh` instead of `lodash`
- **Common substitutions:** `c0lors` instead of `colors`

When developers mistype `npm install`, they unknowingly install malicious code.

## Protection Tips

1. **Lock your registry** in `.npmrc`
2. **Audit install scripts** before installing: `npm pack <pkg> && tar -xf *.tgz && cat package/package.json | jq '.scripts'`
3. **Use lockfiles** (`package-lock.json`) and review diffs
4. **Use [Socket.dev](https://socket.dev)** for supply chain attack detection

## Related

- [npm advisory database](https://github.com/advisories)
- [Socket.dev](https://socket.dev) — supply chain security
- [Snyk](https://snyk.io) — vulnerability scanning
- [More security tools and APIs →](https://github.com/spinov001-art/awesome-free-apis-2026)

## License

MIT
