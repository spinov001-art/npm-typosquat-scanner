"""
npm Typosquat Scanner — Detect suspicious npm packages that typosquat popular ones.

Usage:
    python scanner.py --top 100        # Scan typos of top 100 npm packages
    python scanner.py --package react   # Scan typos of a specific package
    python scanner.py --file packages.txt  # Scan from a file (one package per line)
"""

import argparse
import json
import itertools
import sys
import urllib.request
import urllib.error
from typing import List, Dict, Optional


def generate_typos(name: str) -> List[str]:
    """Generate common typosquat variations of a package name."""
    typos = set()
    
    # Character swaps (adjacent)
    for i in range(len(name) - 1):
        swapped = list(name)
        swapped[i], swapped[i+1] = swapped[i+1], swapped[i]
        typos.add(''.join(swapped))
    
    # Missing characters
    for i in range(len(name)):
        typos.add(name[:i] + name[i+1:])
    
    # Doubled characters
    for i in range(len(name)):
        typos.add(name[:i] + name[i] + name[i:])
    
    # Common substitutions
    subs = {'a': ['e','o'], 'e': ['a','i'], 'i': ['e','y'], 'o': ['0','a'], 
            's': ['z','5'], 'l': ['1','i'], '0': ['o'], '1': ['l','i']}
    for i, ch in enumerate(name):
        for replacement in subs.get(ch, []):
            typos.add(name[:i] + replacement + name[i+1:])
    
    # Hyphen variations
    if '-' in name:
        typos.add(name.replace('-', ''))
        typos.add(name.replace('-', '_'))
        parts = name.split('-')
        for i in range(len(parts) - 1):
            typos.add('-'.join(parts[:i] + [parts[i]+parts[i+1]] + parts[i+2:]))
    
    # Remove the original name
    typos.discard(name)
    return list(typos)


def check_package(name: str) -> Optional[Dict]:
    """Check if a package exists on npm and return its metadata."""
    try:
        url = f"https://registry.npmjs.org/{name}"
        req = urllib.request.Request(url, headers={'Accept': 'application/json'})
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read())
            latest = data.get('dist-tags', {}).get('latest', '')
            version_data = data.get('versions', {}).get(latest, {})
            scripts = version_data.get('scripts', {})
            return {
                'name': name,
                'description': data.get('description', ''),
                'latest_version': latest,
                'has_install_scripts': bool(scripts.get('preinstall') or scripts.get('postinstall') or scripts.get('install')),
                'scripts': {k: v for k, v in scripts.items() if k in ('preinstall', 'postinstall', 'install')},
                'maintainers': len(data.get('maintainers', [])),
                'modified': data.get('time', {}).get('modified', ''),
            }
    except (urllib.error.HTTPError, urllib.error.URLError):
        return None
    except Exception:
        return None


def get_top_packages(count: int = 100) -> List[str]:
    """Get top npm packages by download count."""
    try:
        url = f"https://api.npmjs.org/downloads/point/last-week/@popular"
        # Fallback: use a well-known list
        popular = [
            'lodash', 'chalk', 'react', 'express', 'axios', 'moment', 'commander',
            'debug', 'uuid', 'dotenv', 'colors', 'webpack', 'typescript', 'yargs',
            'fs-extra', 'glob', 'rimraf', 'mkdirp', 'minimist', 'inquirer',
            'semver', 'async', 'request', 'bluebird', 'underscore', 'classnames',
            'prop-types', 'body-parser', 'cors', 'jsonwebtoken', 'bcrypt',
            'mongoose', 'socket.io', 'nodemon', 'eslint', 'prettier', 'jest',
            'mocha', 'chai', 'sinon', 'supertest', 'puppeteer', 'cheerio',
            'next', 'nuxt', 'vue', 'angular', 'svelte', 'tailwindcss'
        ]
        return popular[:count]
    except Exception:
        return ['react', 'express', 'lodash', 'axios', 'dotenv']


def scan(packages: List[str], verbose: bool = False) -> List[Dict]:
    """Scan for typosquatting packages."""
    suspicious = []
    
    for pkg in packages:
        typos = generate_typos(pkg)
        if verbose:
            print(f"\n[*] Scanning {len(typos)} typo variants of '{pkg}'...")
        
        for typo in typos:
            result = check_package(typo)
            if result:
                risk_score = 0
                reasons = []
                
                if result['has_install_scripts']:
                    risk_score += 3
                    reasons.append('has install scripts')
                
                if result['maintainers'] <= 1:
                    risk_score += 1
                    reasons.append('single maintainer')
                
                if not result['description']:
                    risk_score += 1
                    reasons.append('no description')
                
                result['original_package'] = pkg
                result['risk_score'] = risk_score
                result['risk_reasons'] = reasons
                
                flag = '🔴' if risk_score >= 3 else '🟡' if risk_score >= 2 else '🟢'
                print(f"  {flag} Found: {typo} (typo of {pkg}) — risk: {risk_score} — {', '.join(reasons) if reasons else 'low risk'}")
                
                if risk_score >= 2:
                    suspicious.append(result)
    
    return suspicious


def main():
    parser = argparse.ArgumentParser(description='npm Typosquat Scanner')
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--top', type=int, help='Scan typos of top N npm packages')
    group.add_argument('--package', type=str, help='Scan typos of a specific package')
    group.add_argument('--file', type=str, help='Scan from a file (one package per line)')
    parser.add_argument('--verbose', '-v', action='store_true', help='Verbose output')
    parser.add_argument('--json', action='store_true', help='Output results as JSON')
    
    args = parser.parse_args()
    
    if args.top:
        packages = get_top_packages(args.top)
    elif args.package:
        packages = [args.package]
    elif args.file:
        with open(args.file) as f:
            packages = [line.strip() for line in f if line.strip()]
    
    print(f"npm Typosquat Scanner")
    print(f"Scanning {len(packages)} package(s)...\n")
    
    results = scan(packages, verbose=args.verbose)
    
    print(f"\n{'='*60}")
    print(f"Scan complete. Found {len(results)} suspicious package(s).")
    
    if args.json and results:
        print(json.dumps(results, indent=2))
    elif results:
        print("\nSuspicious packages:")
        for r in sorted(results, key=lambda x: x['risk_score'], reverse=True):
            print(f"  - {r['name']} (typo of {r['original_package']}) — risk: {r['risk_score']} — {', '.join(r['risk_reasons'])}")


if __name__ == '__main__':
    main()
