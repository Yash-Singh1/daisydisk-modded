# DaisyDisk Custom patcher

Builds a separate, locally signed copy of standalone DaisyDisk. The custom app has its own bundle identifier and preferences.

Support ends at **DaisyDisk 4.34.5**. Build and report checks cover the standalone 4.34.5 release on Apple silicon and Intel.

## Features

- **Copy the current folder path** with Cmd+Shift+C.
- **Copy the path under the pointer** with Ctrl+Shift+C, or right-click an item in the pie chart or sidebar and choose **Copy File Path**.
- **Export and import reports** from the Local menu. Save a full scan on one Mac and browse it on another Mac running DaisyDisk Custom.
- **Maximize the window** to fill the available screen space.
- **Delete folders containing special files** in the Collector. Named pipes, sockets, and symlinks are removed along with the rest of the folder.

## Build for review

On macOS, install the standalone DaisyDisk app, Python 3.8 or newer, and Apple's command-line developer tools. Run from this directory:

```sh
python3 build.py --ad-hoc --require-fifo
```

The build uses `/Applications/DaisyDisk.app` and writes `build/DaisyDisk Custom.app`. Use `--source` for another input or `--output` for a different destination. The builder refuses to overwrite an existing staging destination.

Review `build/manifest.json` for the source version and hash, named-pipe patch status for each architecture, and the Objective-C hooks the probe detected. Open the staged app to try the changes.

Add `--install` to install in `~/Applications`. Quit DaisyDisk Custom before replacing it. A replacement saves the previous app under `build/backups/`. To roll back, quit the custom app, move it aside, and restore the backup with an `.app` suffix. The repo and installation must be on the same volume for that backup.

Use `--ad-hoc` for a fresh setup. Without that flag, the builder expects an existing `DaisyDisk Local Signing` identity in `~/Library/Keychains/DaisyDiskLocal.keychain-db` on the user search list. That mode reads the keychain password from `~/Library/Application Support/DaisyDiskLocal/keychain-password.txt`. Keep signing keys and passwords outside the repo.

## Evaluate

```sh
python3 -m unittest discover -s tests -v
sh tests/run-native.sh
```

The Python tests use synthetic Mach-O fixtures. The native test compiles the extension and checks report export data, import validation, path reconstruction, and byte counts. Both test commands work without a DaisyDisk installation.

For a hands-on check, scan a disposable folder. Try the shortcuts from the chart and sidebar, export the scan while a subfolder is open, then import the file and browse back to the scan root. Check Collector deletion with a disposable directory containing a named pipe, a socket, and a symlink. Confirm they disappear with the directory and the symlink target survives.

After installing a certificate-signed build, verify the admin helper wiring:

```sh
python3 scripts/verify_admin_helper.py
```

The script reads the requirements embedded in the installed app and helper, checks both trust directions with codesign, and confirms an ad-hoc copy of the app is rejected. It runs headless and changes nothing.

## Administrator scans

The vendor helper accepts only clients signed by Software Ambience, so no local build can pass its check. The builder instead repacks the helper the vendor app bundles:

- The repacked copy ships inside DaisyDisk Custom under the launchd label `dev.daisydiskapp.DaisyDiskStandAlone.AdminHelper`. The stock app keeps using its own helper at the original label, so the two never overwrite each other.
- The client requirement in the helper's embedded plist is re-bound from Software Ambience's Developer ID certificate to the local signing identity, and the app's `SMPrivilegedExecutables` requirement accepts only that repacked helper. An ad-hoc copy of the app is rejected, which `scripts/verify_admin_helper.py` checks.
- The helper also validates the connecting app at run time through the licensing SDK: two Apple-anchored requirement templates, a team-identifier comparison, and the client bundle identifier. The builder rewrites both templates in place to `identifier %@ and certificate leaf[subject.CN] = "DaisyDisk Local Signing"`, rewrites the expected bundle-identifier strings and fixes the character count stored in their constant `CFString` structs (the SDK compares the requirement's bundle id with the signed identifier, so the shorter id must not keep the old length), and removes the team-identifier branch, since a self-signed build has no team id. The app runs the same SDK in reverse on the helper, so the builder applies the template rewrite and team-branch removal to the app binary too.
- Every edit preserves byte lengths, because the plists live in fixed-size sections of the helper binary. The label swap is the same length by construction; shorter replacement values are padded with whitespace the plist parser ignores.

The first Scan as Administrator shows one administrator password prompt to install the helper. Later scans connect without a prompt, and privileged deletion uses the same helper. To remove it:

```sh
sudo launchctl bootout system/dev.daisydiskapp.DaisyDiskStandAlone.AdminHelper
sudo rm /Library/PrivilegedHelperTools/dev.daisydiskapp.DaisyDiskStandAlone.AdminHelper
```

`--ad-hoc` builds omit the helper, because an ad-hoc signature cannot satisfy a certificate requirement. The manifest records that.

## Compatibility

The 4.34.5 build passed strict signature and hook checks. Report data passed a round trip using DaisyDisk's own scan objects on both architectures. The imported tree and path selection passed an offscreen check. On 4.33.3, the Intel named-pipe pattern was verified separately. Coverage for other earlier releases is unverified.

Runtime hooks check the private method signatures they call. The binary patch locates the named-pipe branch by instruction pattern and relative branch targets. `--require-fifo` stops a build when any slice has an unfamiliar or ambiguous pattern. With that flag omitted, an unmatched slice keeps the upstream deletion behavior and the manifest records it.

The local build uses the Hardened Runtime with the library-validation exception for the bundled extension and framework. Administrator scans work through the repacked helper described above; the vendor app and its helper are not modified. The custom app needs its own Full Disk Access grant if you choose to grant it.

The vendor binary checks its own code signature at startup and exits when the check fails, and no local build can satisfy Apple-anchored requirements. The builder removes the one branch that makes that check fatal, on both architectures, so a locally signed copy can start. The check itself still runs; the registration window may still show a signature warning. The builder also strips the quarantine flag the source download carries, because Gatekeeper blocks a quarantined local build.

The builder removes the vendor appcast URL from Info.plist so the custom app cannot update itself to the vendor release. Because Sparkle raises when it is asked to check for updates without a feed URL, the injected extension turns off the automatic-check preferences at launch and makes Sparkle's update entry points inert.

The custom extension also makes `ClickItemVisitor` release its previous `directoryToMoveTo` on a background queue instead of the main thread. That object can be a huge scan subtree detached by a deletion; freeing it synchronously in the click path would stall the UI for minutes.

## Source layout

| Path | Purpose |
| --- | --- |
| `build.py` | Bundle staging, helper repacking, signing, installation, and compatibility checks |
| `macho.py` | Load-command, named-pipe, signature-check, and helper plist changes for each Mach-O slice |
| `native/DaisyDiskLocal.m` | AppKit commands and private API adapters |
| `native/Reports.m` | Scan snapshots, report validation, and report viewer |
| [`docs/report-format.md`](docs/report-format.md) | Report file format |
| `scripts/verify_admin_helper.py` | Headless check of the installed helper trust matrix |
| `tests/` | Synthetic binary fixtures and native report checks |
