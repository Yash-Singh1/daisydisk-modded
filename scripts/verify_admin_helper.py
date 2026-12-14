#!/usr/bin/env python3
"""Verify the repacked admin helper of an installed DaisyDisk Custom.

Headless. Reads the requirements embedded in the app and its bundled helper
and checks both trust directions the way smd and the helper daemon do.
Nothing is installed, launched, or modified outside a temporary directory.

Usage: python3 scripts/verify_admin_helper.py [path-to-app]
"""
import plistlib
import re
import subprocess
import sys
import tempfile
from pathlib import Path

SPAN = re.compile(rb'<\?xml[\s\S]*?</plist>')
STOCK = Path('/Applications/DaisyDisk.app')
HELPERS = Path('/Library/PrivilegedHelperTools')


def embedded_plists(binary):
    return [plistlib.loads(span) for span in SPAN.findall(binary)]


def smauthorized_clients(helper):
    rules = []
    for plist in embedded_plists(helper.read_bytes()):
        rules.extend(plist.get('SMAuthorizedClients', []))
    return rules


def verify(code, requirement=None, deep=False):
    args = ['/usr/bin/codesign', '--verify', '--strict']
    if deep:
        args.append('--deep')
    if requirement:
        args.append('-R=' + requirement)
    result = subprocess.run(args + [str(code)], capture_output=True, text=True)
    return result.returncode == 0, (result.stderr or result.stdout).strip()


def main():
    app = Path(sys.argv[1]) if len(sys.argv) > 1 else Path.home() / 'Applications/DaisyDisk Custom.app'
    info = plistlib.loads((app / 'Contents/Info.plist').read_bytes())
    privileged = info.get('SMPrivilegedExecutables') or {}
    failures = []

    def expect(ok, description, detail=''):
        print(f'  {"PASS" if ok else "FAIL"}  {description}' + (f' ({detail})' if detail and not ok else ''))
        if not ok:
            failures.append(description)

    if not privileged:
        raise SystemExit(f'{app}: no SMPrivilegedExecutables; the admin helper is not wired up')
    helper = None
    for candidate in sorted((app / 'Contents/Library/LaunchServices').iterdir()):
        if any(plist.get('CFBundleIdentifier') in privileged for plist in embedded_plists(candidate.read_bytes())):
            helper = candidate
            break
    if helper is None:
        raise SystemExit(f'{app}: no bundled helper matches {sorted(privileged)}')

    label, helper_rule = next(iter(privileged.items()))
    rules = smauthorized_clients(helper)
    client_rule = rules[0] if rules else '(none)'
    print(f'app: {app}')
    print(f'helper: {helper.name}')
    print(f'helper requires clients: {client_rule}')
    print(f'app requires helper: {helper_rule}')

    expect(len(rules) == 2 and len(set(rules)) == 1,
           'client rule is identical in both slices', str(rules))
    expect(verify(app, deep=True)[0], 'app bundle verifies deep strict')
    expect(verify(helper)[0], 'bundled helper verifies strict')
    expect(verify(app, client_rule)[0], 'app satisfies the helper client requirement')
    expect(verify(helper, helper_rule)[0], 'helper satisfies the app requirement')

    # Negative control: the same code ad-hoc signed must fail the client rule,
    # proving the certificate clause binds and not just the identifier.
    with tempfile.TemporaryDirectory(prefix='.daisydisk-verify-') as temp:
        probe = Path(temp) / helper.name
        probe.write_bytes((app / 'Contents/MacOS/DaisyDisk').read_bytes())
        subprocess.run(['/usr/bin/codesign', '--force', '--sign', '-', '--timestamp=none',
                        str(probe)], capture_output=True)
        ok, _ = verify(probe, client_rule)
        expect(not ok, 'ad-hoc copy of the app is rejected by the client rule')

    installed = HELPERS / label
    print(f'  {"INSTALLED" if installed.is_file() else "PENDING"}  '
          f'{installed} exists={installed.is_file()}')

    if STOCK.is_dir():
        expect(verify(STOCK, deep=True)[0], 'stock app still verifies deep strict')
        stock_rules = smauthorized_clients(
            STOCK / 'Contents/Library/LaunchServices/com.daisydiskapp.DaisyDiskStandAlone.AdminHelper')
        expect(not stock_rules or all('Software Ambience' in rule for rule in stock_rules)
               and bool(stock_rules), 'stock helper client rule is unchanged', str(stock_rules))
        print(f'  INFO  stock helper at {HELPERS / "com.daisydiskapp.DaisyDiskStandAlone.AdminHelper"} '
              f'exists={(HELPERS / "com.daisydiskapp.DaisyDiskStandAlone.AdminHelper").is_file()}; '
              f'custom label path exists={installed.is_file()}')

    if failures:
        print(f'{len(failures)} check(s) failed')
        raise SystemExit(1)
    print('ALL CHECKS PASSED')


if __name__ == '__main__':
    main()
