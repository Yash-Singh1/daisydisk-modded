#!/usr/bin/env python3
"""Build a locally signed DaisyDisk Custom from the installed DaisyDisk."""
import argparse
from datetime import datetime
import hashlib
import json
from pathlib import Path
import platform
import plistlib
import shutil
import subprocess
import tempfile

from macho import (add_library, patch_fifo, patch_signature_check, remove_team_identifier_branch,
                   replace_requirement_templates, repack_helper, retarget_helper_client_checks)

ROOT = Path(__file__).resolve().parent
SOURCE = Path('/Applications/DaisyDisk.app')
BUILD = ROOT / 'build'
APP_NAME = 'DaisyDisk Custom'
OUTPUT = BUILD / f'{APP_NAME}.app'
INSTALL = Path.home() / 'Applications' / OUTPUT.name
SOURCE_ID = 'com.daisydiskapp.DaisyDiskStandAlone'
MAS_ID = 'com.daisydiskapp.DaisyDisk'
CUSTOM_ID = 'local.daisydisk.Custom'
HELPER = f'{SOURCE_ID}.AdminHelper'
# The custom helper runs under its own launchd label so it never replaces the
# vendor helper the stock app uses. SMJobBless derives the install path and
# the XPC service name from the label, and the app binary embeds both as
# plain strings, so the replacement must keep the exact same length.
CUSTOM_HELPER = f'dev.{SOURCE_ID.split(".", 1)[1]}.AdminHelper'
VENDOR_CLIENT_RULE = (f'identifier {SOURCE_ID} and certificate leaf[subject.CN] = '
                      '"Developer ID Application: Software Ambience Corp. (4CBU3JHV97)"')
# The helper validates the connecting app at run time against these two
# Apple-anchored requirement templates (the Mac App Store profile and the
# Developer ID profile with the vendor's team id). No local build can
# satisfy either, so the repack rewrites both into a constant requirement
# bound to the local signing identity.
VENDOR_REQUIREMENT_TEMPLATES = (
    'anchor apple generic and identifier "%@" and certificate 1[field.1.2.840.113635.100.6.2.1]'
    ' /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.9] /* exists */',
    'anchor apple generic and identifier "%@" and certificate 1[field.1.2.840.113635.100.6.2.6]'
    ' /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */'
    ' and certificate leaf[subject.OU] = "%@"',
)
assert len(HELPER) == len(CUSTOM_HELPER) and HELPER != CUSTOM_HELPER
IDENTITY_DIR = Path.home() / 'Library/Application Support/DaisyDiskLocal'
KEYCHAIN = Path.home() / 'Library/Keychains/DaisyDiskLocal.keychain-db'
IDENTITY = 'DaisyDisk Local Signing'
CLIENT_REQUIREMENT = f'identifier {CUSTOM_ID} and certificate leaf[subject.CN] = "{IDENTITY}"'
CLIENT_REQUIREMENT_QUOTED = f'identifier "{CUSTOM_ID}" and certificate leaf[subject.CN] = "{IDENTITY}"'
HELPER_REQUIREMENT = f'identifier {CUSTOM_HELPER} and certificate leaf[subject.CN] = "{IDENTITY}"'
# The helper validates the connecting app AND itself through the same
# templates. The helper's expected-bundle-id strings are NUL-padded in
# place (the SDK reads them with the original 36-byte length), so the
# rewritten template must use an UNQUOTED identifier: the padding then
# parses as trailing whitespace instead of corrupting the identifier.
HELPER_REQUIREMENT_TEMPLATE = f'identifier %@ and certificate leaf[subject.CN] = "{IDENTITY}"'
# The app runs the same licensing SDK as the helper: it re-validates the
# installed helper at run time against an Apple-anchored template, the
# helper's team identifier, and its bundle identifier. The template keeps
# its "%@" placeholder so one rewrite serves both the app's own validation
# and the helper validation with their different identifiers.
APP_REQUIREMENT_REPLACEMENT = f'identifier "%@" and certificate leaf[subject.CN] = "{IDENTITY}"'
LIBRARY_NAME = 'DaisyDiskLocal.dylib'
LIBRARY_PATH = f'@executable_path/../Frameworks/{LIBRARY_NAME}'
BUILD_GUIDE = ROOT / 'README.md'


def run(*args, capture=False, timeout=None):
    result = subprocess.run([str(arg) for arg in args], check=True, text=True,
                            capture_output=capture, timeout=timeout)
    if capture:
        return result.stdout.strip()


def preflight_identity():
    password_file = IDENTITY_DIR / 'keychain-password.txt'
    if not KEYCHAIN.is_file() or not password_file.is_file():
        raise SystemExit(f'The local signing identity is missing. Use --ad-hoc or see {BUILD_GUIDE}.')

    # Keep the keychain search list intact. codesign looks up this identity
    # in the search list even when --keychain specifies the private keychain.
    listing = run('/usr/bin/security', 'list-keychains', '-d', 'user', capture=True)
    if str(KEYCHAIN) not in [line.strip().strip('"') for line in listing.splitlines()]:
        raise SystemExit(f'Add {KEYCHAIN} to your keychain search list before building.')
    run('/usr/bin/security', 'unlock-keychain', '-p', password_file.read_text().strip(), KEYCHAIN)
    listing = run('/usr/bin/security', 'find-identity', '-v', '-p', 'codesigning', KEYCHAIN,
                  capture=True)
    if IDENTITY not in listing:
        raise SystemExit(f'The local signing identity is unavailable for code signing. Use --ad-hoc or see {BUILD_GUIDE}.')


def sign(target, *options, ad_hoc):
    signing = ('--sign', '-') if ad_hoc else ('--keychain', KEYCHAIN, '--sign', IDENTITY)
    run('/usr/bin/codesign', '--force', *signing, *options, target)


def patch_executable(executable, work, architectures, require_fifo):
    # Thin the slices with Apple's tool, then rebuild the universal container
    # after editing. Derive everything from the staged source, including digests.
    patched_slices = []
    fifo_status = {}
    signature_status = {}
    template_status = {}
    for arch in architectures:
        thin = work / f'DaisyDisk-{arch}'
        if len(architectures) == 1:
            shutil.copyfile(executable, thin)
        else:
            run('xcrun', 'lipo', executable, '-thin', arch, '-output', thin)
        binary = bytearray(thin.read_bytes())
        text = add_library(binary, LIBRARY_PATH)
        fifo_status[arch] = patch_fifo(binary, text, arch)
        if not fifo_status[arch]:
            message = f'{arch}: no unique recognized named-pipe deletion routine'
            if require_fifo:
                raise SystemExit(message)
            print(f'{message}; this slice keeps the original deletion behavior.', flush=True)
        # The vendor binary verifies its own code signature at startup and
        # exits before AppKit starts when it does not match. No local build
        # can satisfy that check, so the branch that makes it fatal goes.
        if not patch_signature_check(binary, text, arch):
            raise SystemExit(f'{arch}: unrecognized startup signature-check layout')
        signature_status[arch] = True
        # The same SDK re-validates the installed helper at run time against
        # the Apple-anchored templates and a team-identifier comparison that
        # no local build or helper can satisfy. Rebind the templates to the
        # local identity and drop the team comparison.
        patched, template_counts = replace_requirement_templates(
            bytes(binary), [template.encode() for template in VENDOR_REQUIREMENT_TEMPLATES],
            APP_REQUIREMENT_REPLACEMENT.encode())
        if set(template_counts.values()) != {1}:
            raise SystemExit(f'{arch}: unfamiliar requirement-template layout: {template_counts}')
        binary = bytearray(patched)
        template_status[arch] = dict(template_counts)
        try:
            template_status[arch]['team_check_removed'] = remove_team_identifier_branch(binary, arch)
        except ValueError as error:
            raise SystemExit(f'{arch}: {error}') from None
        thin.write_bytes(binary)
        patched_slices.append(thin)
    if len(patched_slices) == 1:
        shutil.copyfile(patched_slices[0], executable)
    else:
        run('xcrun', 'lipo', '-create', *patched_slices, '-output', executable)
    executable.chmod(0o755)
    return fifo_status, signature_status, template_status


def check_requirement(code, requirement, description):
    result = subprocess.run(['/usr/bin/codesign', '--verify', '--strict', '-R=' + requirement,
                             str(code)], capture_output=True, text=True)
    if result.returncode:
        raise SystemExit(f'{description}: {code} fails the requirement '
                         f'({result.stderr.strip() or result.returncode})')


def wire_admin_helper(contents, architectures, ad_hoc):
    """Give the build its own retargeted copy of DaisyDisk's privileged helper.

    The vendor helper accepts only clients signed by Software Ambience, so no
    local build can ever pass its check. Instead the build carries its own
    copy of the same helper with the client requirement re-bound to the local
    signing identity, under a different launchd label so the stock app's
    helper is never touched.
    """
    helper = contents / 'Library/LaunchServices' / HELPER
    if not helper.is_file():
        return {'status': 'omitted: the source app has no bundled helper'}
    if ad_hoc:
        helper.unlink()
        return {'status': 'omitted: ad-hoc builds cannot satisfy a certificate requirement'}
    executable = contents / 'MacOS/DaisyDisk'
    data = executable.read_bytes()
    expected = 2 * len(architectures)  # install path and XPC service name per slice
    found = data.count(HELPER.encode())
    if found != expected:
        helper.unlink()
        return {'status': f'omitted: {found} helper label references instead of {expected}'}
    executable.write_bytes(data.replace(HELPER.encode(), CUSTOM_HELPER.encode()))
    patched, counts = repack_helper(helper.read_bytes(), HELPER.encode(), CUSTOM_HELPER.encode(),
                                    VENDOR_CLIENT_RULE.encode(), CLIENT_REQUIREMENT.encode(),
                                    SOURCE_ID.encode(), CUSTOM_ID.encode())
    if counts != {'client_rules': len(architectures), 'associated_ids': len(architectures),
                  'padded_spans': 2 * len(architectures)}:
        raise SystemExit(f'Unfamiliar helper layout, nothing installed: {counts}')
    patched, gate_counts = retarget_helper_client_checks(
        patched, [template.encode() for template in VENDOR_REQUIREMENT_TEMPLATES],
        HELPER_REQUIREMENT_TEMPLATE.encode(), (SOURCE_ID.encode(), MAS_ID.encode()),
        CUSTOM_ID.encode())
    helper.write_bytes(patched)
    custom = helper.with_name(CUSTOM_HELPER)
    helper.rename(custom)
    return {'helper_id': CUSTOM_HELPER, 'client_requirement': CLIENT_REQUIREMENT,
            'helper_requirement': HELPER_REQUIREMENT, **counts, **gate_counts}


def build(app, work, source, require_fifo, ad_hoc):
    run('/usr/bin/ditto', '--noqtn', source, app)
    # --noqtn still copies the source's quarantine stamp on current macOS, and
    # Gatekeeper blocks a quarantined local build at first launch.
    subprocess.run(['/usr/bin/xattr', '-dr', 'com.apple.quarantine', str(app)],
                   capture_output=True)
    contents = app / 'Contents'
    info_path = contents / 'Info.plist'
    info = plistlib.loads(info_path.read_bytes())
    if info.get('CFBundleIdentifier') != SOURCE_ID or info.get('CFBundleExecutable') != 'DaisyDisk':
        raise SystemExit(f'Expected the original standalone DaisyDisk app at {source}')

    executable = contents / 'MacOS/DaisyDisk'
    digest = hashlib.sha256(executable.read_bytes()).hexdigest()
    architectures = run('xcrun', 'lipo', '-archs', executable, capture=True).split()
    if not architectures or set(architectures) - {'arm64', 'x86_64'}:
        raise SystemExit(f'Unsupported DaisyDisk architectures: {architectures}')
    min_os = str(info.get('LSMinimumSystemVersion', '10.13'))
    library = contents / 'Frameworks' / LIBRARY_NAME
    arch_flags = [flag for arch in architectures for flag in ('-arch', arch)]
    run('xcrun', 'clang', *arch_flags, f'-mmacosx-version-min={min_os}',
        '-fobjc-arc', '-fblocks', '-dynamiclib', '-Wall', '-Wextra', '-Werror',
        '-Wno-unused-parameter', '-framework', 'Cocoa', '-framework', 'QuartzCore',
        '-weak_framework', 'UniformTypeIdentifiers', '-install_name', LIBRARY_PATH,
        ROOT / 'native/DaisyDiskLocal.m', ROOT / 'native/Reports.m', '-o', library)
    fifo_status, signature_status, template_status = patch_executable(executable, work, architectures, require_fifo)

    admin_helper = wire_admin_helper(contents, architectures, ad_hoc)
    info.update(CFBundleIdentifier=CUSTOM_ID, CFBundleDisplayName=APP_NAME,
                CFBundleName=APP_NAME, SUEnableAutomaticChecks=False, SUAutomaticallyUpdate=False)
    info.pop('SUFeedURL', None)
    info.pop('CFBundleURLTypes', None)
    if 'helper_id' in admin_helper:
        info['SMPrivilegedExecutables'] = {CUSTOM_HELPER: HELPER_REQUIREMENT}
    info_path.write_bytes(plistlib.dumps(info))

    # The local executable loads its bundled extension and the vendor's Sparkle
    # framework. Library validation stays disabled for both.
    entitlements = work / 'entitlements.plist'
    entitlements.write_bytes(plistlib.dumps({'com.apple.security.cs.disable-library-validation': True}))
    if not ad_hoc:
        preflight_identity()
    sign(library, '--options', 'runtime', '--timestamp=none', ad_hoc=ad_hoc)
    if 'helper_id' in admin_helper:
        sign(contents / 'Library/LaunchServices' / CUSTOM_HELPER, '--identifier', CUSTOM_HELPER,
             '--options', 'runtime', '--timestamp=none', ad_hoc=ad_hoc)
    sign(app, '--options', 'runtime', '--entitlements', entitlements, '--timestamp=none', ad_hoc=ad_hoc)
    run('/usr/bin/codesign', '--verify', '--deep', '--strict', app)
    if 'helper_id' in admin_helper:
        # The same checks smd performs during SMJobBless, run before install.
        check_requirement(app, CLIENT_REQUIREMENT, 'helper client authorization')
        check_requirement(contents / 'Library/LaunchServices' / CUSTOM_HELPER,
                          HELPER_REQUIREMENT, 'app helper authorization')

    checks = {}
    for arch in architectures:
        if arch != platform.machine():
            probe = subprocess.run(['/usr/bin/arch', f'-{arch}', '/usr/bin/true'], capture_output=True)
            if probe.returncode:
                checks[arch] = 'Architecture unavailable on this Mac'
                continue
        report = run('/usr/bin/arch', f'-{arch}', executable, '--daisydisk-local-check', capture=True, timeout=15)
        checks[arch] = json.loads(report)
    return {'source': str(source), 'source_sha256': digest,
            'version': info['CFBundleShortVersionString'], 'architectures': architectures,
            'signing': 'ad hoc' if ad_hoc else IDENTITY, 'named_pipe_fix': fifo_status,
            'signature_check': signature_status, 'requirement_templates': template_status,
            'admin_helper': admin_helper, 'ui_hooks': checks}


def publish(app, output, install):
    if not install:
        if output.exists():
            raise SystemExit(f'Output already exists: {output}')
        app.rename(output)
        return None

    custom_executable = str(output / 'Contents/MacOS/DaisyDisk')
    running = [line.strip() for line in run('/bin/ps', '-axww', '-o', 'comm=', capture=True).splitlines()]
    if custom_executable in running:
        raise SystemExit(f'Quit {APP_NAME} before replacing {output}')

    if not output.exists():
        app.rename(output)
        return None

    old_id = plistlib.loads((output / 'Contents/Info.plist').read_bytes()).get('CFBundleIdentifier')
    if old_id not in {SOURCE_ID, CUSTOM_ID}:
        raise SystemExit(f'The existing app at {output} has an unexpected identity: {old_id}')
    stamp = datetime.now().strftime('%Y-%m-%d-%H%M%S-%f')
    backup = BUILD / 'backups' / f'{stamp}-DaisyDisk-Custom.app.disabled'
    backup.parent.mkdir(parents=True, exist_ok=True)
    if output.parent.stat().st_dev != backup.parent.stat().st_dev:
        raise SystemExit(f'Backup directory must be on the same volume as {output}')
    output.rename(backup)
    try:
        app.rename(output)
    except OSError:
        backup.rename(output)
        raise
    return backup


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, default=SOURCE)
    target = parser.add_mutually_exclusive_group()
    target.add_argument('--output', type=Path, help='Destination for a new app copy')
    target.add_argument('--install', action='store_true', help=f'Replace {INSTALL} and keep a backup')
    parser.add_argument('--require-fifo', action='store_true',
                        help='Fail if any architecture has an unfamiliar deletion routine')
    parser.add_argument('--ad-hoc', action='store_true',
                        help='Build on a Mac without the optional persistent signing identity')
    args = parser.parse_args()
    source = args.source.expanduser().resolve()
    output = (INSTALL if args.install else args.output or OUTPUT).expanduser().absolute()
    if output.suffix != '.app' or output.is_symlink() or output.resolve() == source:
        raise SystemExit('Specify a separate .app destination')
    if not args.install and output.exists():
        raise SystemExit(f'Output already exists: {output}')
    BUILD.mkdir(exist_ok=True)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.daisydisk-', dir=output.parent) as temp:
        work = Path(temp)
        app = work / output.name
        manifest = build(app, work, source, args.require_fifo, args.ad_hoc)
        backup = publish(app, output, args.install)

    manifest.update(output=str(output), backup=str(backup) if backup else None)
    manifest_dir = BUILD if args.install else output.parent
    (manifest_dir / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise SystemExit(f'Build failed: {error}') from None
