# Report file format

A `.daisydisk-report` file is a UTF-8 JSON object with this structure:

```json
{
  "format": "local.daisydisk.report",
  "version": 1,
  "rootPath": "/Volumes/Example",
  "host": "example-mac",
  "exportedAt": "2026-01-01T09:00:00Z",
  "items": [
    [null, "Example", 4096, 1],
    [0, "notes.txt", 4096, 0]
  ]
}
```

Each row stores a parent index, name, size in bytes, and kind. The root row has a null parent. Other rows must point to an earlier directory or virtual row. Kind `0` is a file, `1` a directory, and `2` a virtual entry such as hidden space. Names of filesystem children are single path components. Sizes are unsigned integers supplied by the scan.

The viewer reconstructs displayed paths from the scan's root and row names. Paths under virtual entries are unavailable. The report contains scan metadata and names. It omits file contents and can be opened without access to the source disk.

The importer accepts format version 1 and reads files up to 512 MiB with up to four million items. Review exported names, the root path, and the hostname before sharing a report.
