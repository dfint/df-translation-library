# Backups, restoration, and recovery

In-place operations in `df-translation-library` use `BackupManager`
([`BackupManager.zig`](../src/common/BackupManager.zig)) to preserve original files, track installed builds with
SHA-256 digests, serialize concurrent operations, and publish replacements atomically.

## Scope

The backup and recovery mechanism applies to:

- In-place executable patching (`patch_executable`, `restore_executable`, and `clean`).
- In-place external file translation (`translate_external_files`, `restore_external_files`, and `clean`).

Copy mode (`patch_executable --output <path>`) writes a separate output file and does not create or read backups,
locks, identity files, or recovery directories.

`BackupManager` supports two naming modes:

- `initKeepingExtension` appends suffixes directly to the full target filename (for example, `Dwarf Fortress.exe` ->
  `Dwarf Fortress.exe.bak`, `creature.txt` -> `creature.txt.bak`). All CLI and C ABI commands use this mode.
- `init` strips the last `.extension` before appending `.bak` (for example, `file.txt` -> `file.bak`, `.somefile` ->
  `.somefile.bak`).

## Auxiliary (sidecar) files

For a target file `<target>` in its containing directory, in-place operations use up to four adjacent entries:

| Entry | Kind | Lifetime | Purpose |
| --- | --- | --- | --- |
| `<target>.bak` | Regular file | Created on first backup; kept by `restore`; removed by `clean` | Byte-for-byte copy of the original unpatched file, with original permissions preserved. |
| `<target>.bak.patch-id` | Regular file (96 bytes) | Created on first backup; updated on each publish; removed by `clean` | Binary `PatchIdentity` record of SHA-256 digests for the original, previous, and next file contents. |
| `<target>.bak.lock` | Regular file (empty) | Created on demand; kept permanently | Persistent exclusive lock file shared across patching/translation, restoration, and cleanup. |
| `<target>.patch-recovery/` | Directory | Temporary during atomic replacement | Holds the displaced `<target>` as `executable` while linking the replacement file. |

### Hash algorithm and `.bak.patch-id` binary format

Content digests use **SHA-256** (`std.crypto.hash.sha2.Sha256`, 32-byte raw binary digests, not hex-encoded). Large files
are streamed in 64 KiB chunks (`fileDigest`).

`<target>.bak.patch-id` stores a single `PatchIdentity` struct of **96 bytes** total (`@sizeOf(PatchIdentity)`),
containing three consecutive 32-byte SHA-256 digests with no header or padding:

| Offset | Length | Field | Meaning |
| --- | --- | --- | --- |
| `0` | 32 bytes | `original` | SHA-256 of the original unpatched file (from `<target>.bak` or initial `<target>`). |
| `32` | 32 bytes | `previous` | SHA-256 of the installed `<target>` immediately before the latest patch or translation attempt. |
| `64` | 32 bytes | `next` | SHA-256 of the new patched or translated bytes being published. |

On first backup (`createTranslationBackup`), all three fields are initialized to the SHA-256 digest of the original
`<target>`.

`readIdentity` requires `<target>.bak.patch-id` to be a regular file (without following symlinks) of exact size
`96` bytes; otherwise it fails with `InvalidBackupFile` or `ExecutableBackupMismatch`.

### Persistent lock file (`.bak.lock`)

`<target>.bak.lock` is opened with `createFile(..., .{ .truncate = false, .lock = .exclusive })` and held for the
duration of each in-place patch, external file translation, `restoreAdjacent`, or `clean` call. The lock file is
intentionally never deleted by `restore` or `clean` so that waiting processes and new callers always synchronize on the
same file inode.

## Backup and publication lifecycle

```mermaid
flowchart TD
    A[Acquire exclusive .bak.lock] --> K1[Ensure no .patch-recovery dir]
    K1 --> B{Backup .bak exists?}
    B -- Yes --> M1{target matches PatchIdentity?}
    M1 -- Yes --> M2{.bak matches identity.original?}
    M2 -- Yes --> C[Read original bytes from .bak]
    M2 -- No --> M3{target equals identity.original?}
    M3 -- Yes --> M4[Repair .bak from target]
    M4 --> C
    M3 -- No --> Z[Fail with ExecutableBackupMismatch]
    M1 -- No --> R1[Stage target snapshot, replace .bak.patch-id and .bak]
    R1 --> C
    B -- No --> D[Stage target snapshot and compute SHA-256]
    D --> E{Valid .bak.patch-id exists?}
    E -- Yes --> F{original digest matches?}
    F -- No --> Z
    F -- Yes --> H[Link staged .bak]
    E -- No --> G[Atomically write .bak.patch-id]
    G --> H
    H --> C
    C --> I{target matches PatchIdentity?}
    I -- No --> Z
    I -- Yes --> J[Apply translation or executable patches]
    J --> K[Ensure no .patch-recovery dir]
    K --> L[Verify target still matches previous]
    L --> M[Atomically replace .bak.patch-id with next]
    M --> N{previous == next?}
    N -- Yes --> O[Done without replacing target]
    N -- No --> P[Move target into .patch-recovery/executable]
    P --> Q[Verify displaced file matches previous]
    Q --> R[Link atomic output to target]
    R --> S[Delete .patch-recovery/executable and dir]
```

1. **Locking and recovery check**: The operation acquires `<target>.bak.lock` and checks via `ensureNoRecovery` that
   `<target>.patch-recovery` does not exist (`ExecutableRecoveryPending`).
2. **Backup creation and refresh (`createTranslationBackup`)**:
   - Checks `ensureNoRecovery` first (`ExecutableRecoveryPending`).
   - If `<target>.bak` already exists as a regular file:
     - Checks whether `<target>` matches `PatchIdentity` (or `<target>.bak` when `.bak.patch-id` is absent).
     - If it matches and `<target>.bak` matches `identity.original`, the existing `.bak` is reused.
     - If it matches `PatchIdentity` but `<target>.bak` is damaged or out of sync: if `<target>` equals
       `identity.original`, `.bak` is repaired from a verified snapshot of `<target>`; if `<target>` is a recorded
       translated version (`previous` or `next`), it fails with `ExecutableBackupMismatch` rather than adopting
       translated contents as the original.
     - If `<target>` does not match `PatchIdentity` (for example, after a game update), `<target>` is staged into an
       atomic snapshot, its SHA-256 is computed from the staged bytes, `.bak.patch-id` is replaced with that snapshot
       digest, and the staged `.bak` is published.
   - Otherwise (no `.bak`), `<target>` is staged into an atomic snapshot and hashed. If `<target>.bak.patch-id` already
     exists (from an interrupted first backup), `identity.original` must match the snapshot (`ExecutableBackupMismatch`
     otherwise). If no `.bak.patch-id` exists, one is atomically created with `original = previous = next = digest`, and
     the staged `.bak` is linked (`replace = false`), preserving file permissions.
3. **Identity verification (`identify` / `verifyCurrent`)**:
   - Reads the current `<target>` SHA-256 as `previous`.
   - If `<target>.bak.patch-id` is absent, `previous` must equal `original` (derived from the backup bytes).
   - If `<target>.bak.patch-id` is present, `saved.original` must equal `original`, and `previous` must match one of
     `saved.original`, `saved.previous`, or `saved.next`. Any mismatch fails with `ExecutableBackupMismatch`.
4. **Atomic publication (`publish` / `publishTranslation` -> `publishPrepared` -> `publishFile`)**:
   - Sets `identity.next` to the SHA-256 of the new bytes.
   - In `publishTranslation` (external files), if `previous` equals `next`, no replacement file is written; `.bak.patch-id`
     is still verified and updated after confirming `<target>` is unchanged.
   - Ensures `<target>.patch-recovery` does not exist, writes the updated `PatchIdentity` to a temporary atomic file,
     verifies `<target>` still has digest `identity.previous` (`verifyUnchanged` -> `ExecutableChangedDuringPatch` on
     mismatch), and atomically replaces `<target>.bak.patch-id`.
   - Creates `<target>.patch-recovery/`, renames `<target>` to `<target>.patch-recovery/executable`, verifies its digest
     matches `identity.previous`, links the atomic replacement into `<target>`, and deletes
     `<target>.patch-recovery/executable` and `<target>.patch-recovery/`.
   - If verification or linking fails after moving `<target>`, `restoreDisplaced` hard-links
     `<target>.patch-recovery/executable` back to `<target>` (only if `<target>` is still vacant) and deletes the saved
     copy. If a new file arrived at `<target>` in the meantime (`PathAlreadyExists`), `publishFile` preserves the new file
     and fails with `ExecutableChangedDuringPatch`.

## Restoration and cleanup

### Restoration (`restore_executable`, `restore_external_files`)

- Uses `BackupManager.restoreAdjacent`, which acquires `<target>.bak.lock` and calls `restoreReplacing`.
- Fails with `ExecutableRecoveryPending` if `<target>.patch-recovery` exists.
- Opens `<target>.bak` with `follow_symlinks = false` and `allow_directory = false`, verifying it is a regular file.
- If `<target>` exists, verifies it is a regular file (`InvalidRestoreTarget` otherwise).
- When `<target>.bak.patch-id` exists, verifies that `<target>.bak` matches `identity.original` and (if `<target>`
  exists) that `<target>` matches `original`, `previous`, or `next` in `PatchIdentity` (`ExecutableBackupMismatch`
  otherwise, protecting game updates and manual edits).
- Atomically copies the contents and permissions of `<target>.bak` to `<target>` (`replace = true`). If `<target>` is
  missing, it is recreated.
- **Keeps** `<target>.bak`, `<target>.bak.patch-id`, and `<target>.bak.lock` so subsequent operations still have the
  original backup.
- `restore_external_files` walks `data/vanilla` (for `.lua` and `vanilla_*/objects/*.txt`) and `data/init` (for `.lua`),
  skipping `language.lua` and `generators.lua`, continuing past individual file errors and returning the first error.

### Cleanup (`clean` / `cleanGame`)

- Scans the game root for `*.bak.patch-id` entries and walks `data/vanilla` and `data/init` using the same file
  eligibility rules as `translate_external_files` (looking for `.bak.patch-id` sidecars).
- For each managed target (`BackupManager.clean`):
  1. Acquires `<target>.bak.lock` and fails with `ExecutableRecoveryPending` if `<target>.patch-recovery` exists.
  2. Reads `<target>.bak.patch-id` (if missing, `clean` is a no-op and returns).
  3. If `<target>` exists, computes its SHA-256 and verifies it matches `original`, `previous`, or `next` in
     `PatchIdentity` (`ExecutableBackupMismatch` otherwise, protecting game updates and manual edits).
  4. Reads `<target>.bak` and verifies its SHA-256 equals `identity.original` (`ExecutableBackupMismatch` otherwise).
  5. Atomically restores `<target>` with the permissions from `<target>.bak` (using `publishFile` if `<target>` exists,
     or `output.link` if `<target>` was missing).
  6. Deletes `<target>.bak` and `<target>.bak.patch-id`, while keeping `<target>.bak.lock`.
- Continues across all targets if an individual target fails and returns the first error encountered.

## Special and edge cases

- **Game update or manual edit**: If `<target>` was replaced by a game update or edited manually after patching, its
  SHA-256 no longer matches `PatchIdentity`:
  - `patch_executable` and `translate_external_files` treat the modified `<target>` as the new source file, atomically
    replace `<target>.bak` and `<target>.bak.patch-id` from it, and patch/translate the new contents. (For external files,
    file type detection also uses the updated `<target>` rather than the stale backup.)
  - `restore_executable`, `restore_external_files`, and `clean` fail with `ExecutableBackupMismatch` without
    overwriting the updated `<target>` or deleting the backup.
- **Symlinks and non-regular files**: Source files, `.bak` files, `.bak.patch-id` files, and restore targets are
  inspected with `follow_symlinks = false` and must be regular files; symlinks or directories are rejected with
  `InvalidBackupFile`, `InvalidRestoreTarget`, or `InvalidExecutableFile`.
- **Interrupted first backup**: If `.bak.patch-id` was created before a crash prevented writing `.bak`, the next
  `createTranslationBackup` validates `<target>` against `identity.original` and completes creating `.bak`.
- **Interrupted publication**: Because `.bak.patch-id` is updated with both `previous` and `next` before `<target>` is
  replaced, an interrupted replacement can be retried once any leftover `.patch-recovery` directory is resolved:
  `verifyCurrent` accepts `original`, `previous`, and `next`.
- **Pending recovery directory (`.patch-recovery`)**: If `<target>.patch-recovery` remains on disk after an interrupted
  publication or failed rollback, subsequent patching, translation, and `clean` calls fail with
  `ExecutableRecoveryPending` to prevent overwriting an unresolved state. To recover, inspect `<target>` and
  `<target>.patch-recovery/executable`, move the recovery file back to `<target>` if `<target>` is missing (or move it
  aside after identifying which build should remain installed), and remove the empty `<target>.patch-recovery` directory
  before retrying. In `translate_external_files`, `processRecoveryDirectory` also detects `<target>.patch-recovery` when
  `<target>` itself is missing (as long as the backup's detected file type has a selected dictionary).
- **Missing target file**: Both `restoreReplacing` and `clean` recreate a missing `<target>` from `<target>.bak` with
  its original permissions.
- **Interrupted cleanup**: If a previous `clean` restored `<target>` and deleted `<target>.bak` before failing to delete
  `<target>.bak.patch-id`, the next `clean` sees that `.bak` is missing, verifies `<target>` already matches
  `identity.original`, and removes the leftover `<target>.bak.patch-id`.
- **External file scope exclusions**: `translate_external_files`, `restore_external_files`, and `clean` only manage
  `.lua` files under `data/vanilla` and `data/init` (excluding `language.lua` and `generators.lua`, case-insensitive)
  and `.txt` files under `data/vanilla/vanilla_*/objects/` (for translation, `[OBJECT:LANGUAGE]` files are included when `strip_language_diacritics` is enabled; `restore_external_files` and `clean` process eligible backups regardless of this flag).
