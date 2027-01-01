# katenc

[![CI](https://github.com/devinthemtn/katenc/actions/workflows/ci.yml/badge.svg)](https://github.com/devinthemtn/katenc/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/devinthemtn/katenc)](https://github.com/devinthemtn/katenc/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**One command to turn any file or folder into a single compressed, encrypted file, and to get it back.**

```sh
katenc encrypt ~/Documents/taxes -R ~/.ssh/id_ed25519.pub   # → taxes.tar.zst.age
katenc decrypt taxes.tar.zst.age -i ~/.ssh/id_ed25519      # → ./taxes/
```

```
file/dir → tar → zstd → age → name.tar.zst.age
```

## Why I made this

I wanted to put files anywhere (cloud storage, a USB stick, an email attachment, etc.) without having to trust the place I put it. I want to be being able to open them years from now, even if katenc no longer exists.

The pieces already existed: `tar` for folders, `zstd` for compression, and [age](https://age-encryption.org) for modern, well-reviewed encryption. But stringing them together by hand is easy to get subtly wrong. A failed run leaves a half-written file behind, a typo overwrites an existing backup, and extracting an archive someone sent you can write outside the target folder or loosen permissions. The tools I tried each covered only part of what I wanted: some were password-only, some needed their own format to restore, some read everything into memory, and none accepted the SSH keys I (and everyone on GitHub) already have.

### **The gap katenc fills:** a single, safe, streaming command for "encrypt this folder into one file" 

- **produces a completely standard file:** plain tar + zstd + age. If katenc disappears, `age -d | zstd -d | tar x` still opens it. No lock-in.
- **uses the keys you already have:** age keys, SSH keys (including anyone's `github.com/<user>.keys`), post-quantum age keys, or a passphrase, with as many recipients as you like.
- **is safe by default:** atomic writes, no overwriting without `-f`, and extraction hardened against malicious archives.
- **handles any size:** everything streams, so a 100 GB folder needs no more memory than a 1 KB file, and no unencrypted temp files ever touch the disk.
- **can securely delete the original** after encrypting, and only after checking the encrypted copy (`-shred`).
- **adds no cryptography of its own.** All encryption is done by age, a small, audited, standardized format.

See [how it compares](#how-it-compares) to similar tools.

## Features

- **Encryption: [age](https://age-encryption.org).** Modern, widely reviewed, standardized crypto (X25519 / ChaCha20-Poly1305); see [why age](#why-age-for-encryption). Encrypt to age keys, SSH keys or a passphrase.
- **Compression: [zstd](https://facebook.github.io/zstd/).** Fast, with a strong ratio, and multithreaded.
- **Streams everything.** No unencrypted temp files touch the disk.
- **Standard format.** Output can be opened with the regular `age`, `zstd` and `tar` tools; katenc isn't required.
- **One static binary** for Linux, macOS, Windows and FreeBSD. No dependencies, no cgo.

## Install

**Prebuilt binaries:** download one from the [Releases](https://github.com/devinthemtn/katenc/releases) page and check it against `SHA256SUMS`.

**From source:** you need Go 1.21 or newer. katenc requires Go 1.26, but Go 1.21 and later download the right toolchain automatically the first time you build.

```sh
go install github.com/devinthemtn/katenc@latest
# or, from a checkout:
go build -trimpath -o katenc .
```

`katenc version` prints the installed version.

## Quick start

### With a passphrase

```sh
katenc encrypt ~/Documents/taxes        # prompts for a passphrase (twice)
# → wrote taxes.tar.zst.age

katenc decrypt taxes.tar.zst.age        # prompts for the passphrase
# → extracted into .   (recreates ./taxes/)
```

### With an age key

```sh
katenc keygen -o key.txt
# Public key: age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs...

katenc encrypt photos/ -r age1qyqszqgpqyqs...
katenc decrypt photos.tar.zst.age -i key.txt
```

Keep `key.txt` safe: anyone with it can decrypt your files, and without it you can't. It's written with `0600` permissions.

### With an SSH key

You can use the SSH key you already have (ed25519 or RSA):

```sh
katenc encrypt project/ -R ~/.ssh/id_ed25519.pub
katenc decrypt project.tar.zst.age -i ~/.ssh/id_ed25519
```

If the private key is passphrase-protected, katenc prompts for its passphrase, but only when the file was actually encrypted to that key.

## Usage

```
katenc encrypt [-r KEY]... [-R FILE]... [-o OUT] [-l LEVEL] [-f] [-shred [-i FILE]... [-passes N] [-y]] <file|dir>
katenc decrypt [-i FILE]... [-o DIR] [-f] <file.tar.zst.age>
katenc list    [-i FILE]... <file.tar.zst.age>
katenc verify  [-i FILE]... <file.tar.zst.age>
katenc keygen  [-o FILE] [-f] [-pq]
katenc shred   [-passes N] [-y] <file|dir>...
katenc version
```

Flags can go before or after the path. Short aliases: `enc`/`e`, `dec`/`d` and `ls`.

### `encrypt`

| Flag | Description |
|------|-------------|
| `-r KEY` | Recipient public key: `age1…`, post-quantum `age1pq1…`, `ssh-ed25519 …` or `ssh-rsa …`. Repeatable. |
| `-R FILE` | File of recipient keys, one per line (`#` comments allowed). A `.pub` file works as-is. Repeatable. |
| `-o OUT` | Output file. Default: `<name>.tar.zst.age` in the current directory. |
| `-l LEVEL` | zstd level: `fastest`, `default`, `better` (default) or `best`. |
| `-f` | Overwrite the output file if it exists. |
| `-shred` | After encrypting, securely delete the source. See [Secure deletion](#secure-deletion). |
| `-i FILE` | With `-shred` and `-r`/`-R`: identity to test-decrypt the output with before deleting anything. Repeatable. |
| `-passes N` | With `-shred`: random overwrite passes (default 1). |
| `-y` | With `-shred`: don't ask for confirmation. |

With no `-r`/`-R`, katenc encrypts with a passphrase instead.

### `decrypt`

| Flag | Description |
|------|-------------|
| `-i FILE` | Identity file: an age key file or an SSH private key. Repeatable. |
| `-o DIR` | Directory to extract into. Default: `.` |
| `-f` | Overwrite existing files when extracting. |

With no `-i`, katenc prompts for a passphrase if the file was passphrase-encrypted.

### `list` and `verify`

```sh
katenc list photos.tar.zst.age -i key.txt     # show what's inside
katenc verify photos.tar.zst.age -i key.txt   # check a backup
```

Both take `-i FILE` like `decrypt`, or prompt for a passphrase. They read the whole file and write nothing to disk. Non-printing characters in names are escaped.

`verify` exits with an error if the file is damaged, truncated or not openable with your key. It doesn't prove who made the file, or that it matches any particular source.

### `keygen`

| Flag | Description |
|------|-------------|
| `-o FILE` | Write the key here (mode `0600`). Default: stdout. |
| `-f` | Overwrite an existing key file. |
| `-pq` | Generate a post-quantum key (ML-KEM-768 + X25519 hybrid). |

The public key is printed to stderr.

### `shred`

Securely deletes files or directories without encrypting anything.

| Flag | Description |
|------|-------------|
| `-passes N` | Random overwrite passes (default 1). |
| `-y` | Don't ask for confirmation. Required when there's no terminal. |

### Post-quantum keys

Ordinary age and SSH keys could in principle be broken by a large future quantum computer, which matters if someone stores your encrypted files today and decrypts them years from now. `keygen -pq` creates a hybrid key, which stays secure as long as *either* ML-KEM-768 or X25519 holds:

```sh
katenc keygen -pq -o pq-key.txt          # public key starts with age1pq1…
katenc encrypt archive/ -r age1pq1...
katenc decrypt archive.tar.zst.age -i pq-key.txt
```

Post-quantum public keys are much longer (about 2 KB). A file encrypted to them can't also be encrypted to classic age or SSH keys, because a classic key would undo the protection; katenc tells you if you try. Passphrase-encrypted files are not affected by quantum attacks in the same way. To open post-quantum files without katenc you need age 1.3 or newer.

## More examples

**Several recipients.** Anyone in the list can decrypt:

```sh
katenc encrypt shared/ \
  -r age1alice... \
  -R ~/.ssh/id_ed25519.pub \
  -R team-keys.txt
```

`team-keys.txt`:

```
# Alice
age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs...
# Bob (SSH)
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... bob@laptop
```

**Encrypt to GitHub users' SSH keys:**

```sh
curl -s https://github.com/someuser.keys > someuser.keys
katenc encrypt report.pdf -R someuser.keys
```

Only `ssh-ed25519` and `ssh-rsa` keys are supported (an age limitation). Other SSH key types in a `-R` file, such as ECDSA or `sk-` security keys, are skipped with a warning:

```
katenc: warning: someuser.keys:2: skipping unsupported sk-ssh-ed25519@openssh.com key
```

It's still an error if a file has no usable keys at all, if a line isn't a valid key, or if an unsupported key is passed directly with `-r`.

**Single file, custom output name, max compression:**

```sh
katenc encrypt db-dump.sql -o backups/db-$(date +%F).age -l best
```

**Extract somewhere else:**

```sh
katenc decrypt backup.tar.zst.age -i key.txt -o /tmp/restore
```

**Scripting / cron.** Supply the passphrase through the environment:

```sh
KATENC_PASSPHRASE="$(cat /run/secrets/backup-pass)" katenc encrypt /srv/data -o /backups/data.age -f
```

Prefer keys over `KATENC_PASSPHRASE` where you can, since environment variables can leak (for example through process listings and shell history). Encrypting to a public key also means the machine making backups never needs the secret.

**Decrypt without katenc** (just the standard tools):

```sh
age -d -i key.txt backup.tar.zst.age | zstd -d | tar -x
```

## Secure deletion

`encrypt -shred` encrypts, then destroys the original. `shred` just destroys:

```sh
katenc encrypt taxes/ -shred                 # encrypt, verify, confirm, then shred taxes/
katenc encrypt taxes/ -R ~/.ssh/id_ed25519.pub -shred -i ~/.ssh/id_ed25519   # same, with a key
katenc encrypt taxes/ -R ~/.ssh/id_ed25519.pub -shred -y   # no check, no prompt (scripts)
katenc shred old-notes.txt drafts/           # shred only, no encryption
```

Each regular file is overwritten with random data (`-passes` times), flushed to disk, truncated, renamed to a random name and removed. Symlinks are removed, never followed. Directories are removed once empty.

**Safeguards:**

- **Verify first.** With a passphrase, katenc test-decrypts the whole output and checks it against what was archived before deleting anything. The check covers names, link targets and a SHA-256 of every file's contents. With public keys, pass the matching private key with `-i` to get the same check; without it katenc can't test-decrypt, and it reminds you to make sure someone holds the key. **If you encrypt to someone else's key and shred, only they can recover the data.**
- **Only what was archived.** Files added during encryption are never touched. Files that changed afterwards are kept, with a warning.
- **Confirmation.** You're asked before anything is destroyed. Without a terminal, `-y` is required.
- **No collateral damage.** Symlinks are never followed. A file with other hard links is unlinked but not overwritten, since overwriting would destroy the other copies' data. `shred` doesn't cross into other mounted filesystems, and it refuses `/`, your home directory and any directory containing it.
- If encryption fails, nothing is deleted.

> **⚠️ Overwriting is best-effort on modern storage.** It reliably destroys data only where the filesystem rewrites the same disk blocks, typically ext4 or XFS on a spinning hard drive. Old copies can survive on **SSDs and flash** (wear levelling remaps writes), **copy-on-write filesystems** (btrfs, ZFS, APFS), **snapshots and backups** (Time Machine, btrfs and LVM snapshots, cloud sync), **swap**, and **virtual disks** (VMs, WSL). This is true of every overwrite tool, including GNU `shred` and `srm`. The robust protection is **full-disk encryption** (LUKS, FileVault, BitLocker), ideally with data that was never stored unencrypted. One pass is enough on modern hard drives; more passes don't help on SSDs.

## Design and comparisons

The motivation is [above](#why-i-made-this). This section goes deeper into the design choices and how katenc compares to other tools.

### Design goals

1. **No lock-in.** The output is plain tar + zstd + age. If katenc disappears, `age -d | zstd -d | tar x` still opens every file it ever made.
2. **Well-reviewed crypto only.** Encryption is age; katenc adds no cryptography of its own.
3. **Use the keys you have.** age keys, SSH keys (ed25519/RSA) or a plain password, with as many recipients as you like.
4. **Safe by default.** Atomic writes, no overwriting without `-f`, and extraction hardened against malicious archives.
5. **Any size.** Everything streams, so a 100 GB folder needs no more memory than a 1 KB file.

### Why age for encryption

The cardinal rule of building encryption tools is *don't invent your own cryptography*. So the real decision was which existing, well-reviewed design to build on. I chose [age](https://age-encryption.org) for these reasons:

- **It was designed for exactly this job.** age encrypts files, and nothing else: no email, no signing, no web of trust. That narrow scope means a small, readable [specification](https://age-encryption.org/v1) and little that can go wrong.
- **There are no settings to get wrong.** age offers no choice of ciphers, modes or key sizes. Every file uses the same modern primitives: X25519 for keys, ChaCha20-Poly1305 for data, HKDF-SHA-256 and HMAC for the header, and scrypt for passwords. Tools that let you choose, like GPG, make it possible to choose badly. With age, the safe choice is the only one.
- **Streaming authentication is built in.** Data is encrypted and authenticated in 64 KiB chunks, and the last chunk is specially marked. Tampering with or truncating any part of the file is detected, and decryption never releases unauthenticated data, even for files far larger than memory. Getting this right by hand with raw AES-GCM or ChaCha20 (nonce handling, chunk ordering, truncation) is where homemade tools usually fail.
- **It uses the keys people already have.** Besides its own short keys (`age1…`), age natively accepts SSH ed25519 and RSA public keys. That's what lets katenc encrypt to anyone's GitHub `.keys`.
- **It's ready for post-quantum.** age now supports hybrid ML-KEM-768 + X25519 keys (`katenc keygen -pq`), which stay secure if *either* algorithm holds.
- **It's an open standard with several implementations.** The format is specified independently of any one program and implemented in Go (the reference), Rust ([rage](https://github.com/str4d/rage)) and TypeScript, among others. Files katenc writes today can be decrypted by any of them, even if katenc itself is gone. This is the "no lock-in" goal in practice.
- **It's a native Go library.** The reference implementation is a Go package by Filippo Valsorda, formerly a lead on Go's cryptography libraries. katenc links it directly: no external binaries, no cgo, one static executable.

**Why not the alternatives?**

- **GPG/OpenPGP** is powerful but enormous: decades of legacy algorithms and formats, complex key management, and a long history of usability problems. For "encrypt this file to this key", it's far more machinery, and attack surface, than needed.
- **Raw AES-GCM or ChaCha20** means designing your own file format: nonce management, chunking, authentication of each chunk, protection against truncation, and wrapping keys for multiple recipients. Each is a place to make a subtle, catastrophic mistake. age already solved these and published the design for review.
- **ZIP or 7-Zip passwords** support passwords only, have no public-key encryption, and older ZIP encryption is outright broken.

**What age doesn't do,** and why it's acceptable here: age doesn't sign files, so it can't prove who created one. See [Security](#security), and sign separately if you need that. It also doesn't hide the approximate file size. Neither matters for katenc's job of keeping a file's contents private and intact.

### How it compares

| | katenc | [bottle](https://github.com/sts10/bottle-rs) | [agevault](https://github.com/ndavd/agevault) | [gfc](https://github.com/soyart/gfc) | `tar \| age` pipeline | [restic](https://restic.net) / [kopia](https://kopia.io) |
|---|---|---|---|---|---|---|
| Language | Go | Rust | Go | Go | shell | Go |
| Folder → one portable encrypted file | ✅ | ✅ | ✅ locks the folder into `<vault>.age` | via a separate `tar` step | ✅ | ❌ backup repository |
| Encryption | age | age | age (incl. post-quantum keys) | AES-256-GCM / ChaCha20-Poly1305 / RSA-OAEP | age | own format |
| Compression | zstd (4 levels) | gzip | — | zstd (`-c`) | your choice | zstd |
| Password | ✅ | ❌ | key file protected by a passphrase | ✅ | ✅ | ✅ |
| age keys | ✅ any | one fixed key | ✅ | ❌ (RSA PEM keys instead) | ✅ | — |
| SSH keys / GitHub `.keys` | ✅ | ❌ (planned) | ❌ | — | ✅ (manual) | — |
| Multiple recipients | ✅ | ❌ | ✅ | — | ✅ | — |
| Post-quantum keys | ✅ `keygen -pq` | — | ✅ | — | ✅ (age ≥ 1.3) | — |
| Secure-delete the source | ✅ `-shred`, verified first | — | — | — | manual (`shred`) | — |
| Streams large data | ✅ | ❌ reads everything into memory | — | — | ✅ | ✅ |
| Hardened extraction of untrusted archives | ✅ | not documented | — | — | depends on your `tar` | n/a |
| Opens without the tool | ✅ `age`/`zstd`/`tar` | ✅ `age`/`tar` | — | — | ✅ | ❌ needs the tool |
| Deduplication, snapshots, incremental backups | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ |

"—" means it isn't applicable, or the project doesn't document it. Comparisons reflect each project's README as of December 2026.

### Where katenc fits

- **Use katenc** to encrypt a file or folder into one self-contained file to store, send or archive, especially to someone's SSH or age public key.
- **Use bottle** if you want the same idea with zero setup and a single fixed key, and you're working with small data. Its author describes it as a personal "toy" and recommends restic for real backups.
- **Use agevault** for a lock/unlock workflow on a folder you keep coming back to: it encrypts the folder to a list of age recipients and unlocks it with a passphrase-protected key, with optional post-quantum keys.
- **Use gfc** if you want a choice of ciphers (AES-256, ChaCha20, RSA) rather than age's format.
- **Use the raw `tar | zstd | age` pipeline** when you're already in a script and trust the archive. katenc's output is identical in format, so the two are interchangeable.
- **Use restic or kopia** for ongoing backups of the same data: they deduplicate and keep snapshot history, which katenc doesn't try to do. The trade-off is that you need the tool itself to restore.

## Security

### What katenc protects

- **Confidentiality and integrity** of the contents, file names and directory structure, via [age](https://age-encryption.org/v1) (X25519 or scrypt → ChaCha20-Poly1305, authenticated in 64 KiB chunks). Any modification or truncation is detected. Only the approximate total size is visible.
- **No unencrypted temp files.** Data streams through memory, and only ciphertext touches the disk.
- **Privacy.** Local user and group names and IDs aren't stored in the archive.

### What it doesn't

- **The sender isn't authenticated.** Like age itself, anyone who has your *public* key can create a file that you'll be able to decrypt. Treat archives from unknown sources as untrusted input. katenc is hardened for that (see below), but it doesn't prove who made a file. Sign files separately (for example with `ssh-keygen -Y sign` or minisign) if you need that.
- **Weak passphrases can be guessed offline.** scrypt slows this down but can't stop it. katenc warns below 12 characters. Prefer keys, or long random passphrases.
- **`KATENC_PASSPHRASE`** is visible to other processes running as the same user and to child processes. Use it only in controlled automation.

### Decrypting untrusted files

Extraction assumes the archive may be malicious:

- Entries with absolute paths, `..`, or paths naming the destination itself are rejected.
- Nothing is ever written through a symlink. Pre-existing symlinks in the destination are refused, and archive symlinks are created last.
- Symlinks whose targets leave the destination are removed, **including through chains of other symlinks** (for example `a -> b/..` where `b -> ..`).
- Only regular files, directories and symlinks are created; devices, FIFOs and hard links are skipped. Modes are limited to `0777` (setuid, setgid and sticky bits are dropped) and your umask is applied.
- Permissions of directories that already existed (for example `~/.ssh`) are never changed.
- Memory use is bounded: zstd windows are capped at 128 MiB, and scrypt work factors above age's default limit (2^22) are refused.
- Existing files are never overwritten without `-f`.

Decryption streams: files are written as authenticated data arrives. **If the file is truncated or corrupted part-way, extraction stops with an error and files already written may be an incomplete set.** Every byte written has been authenticated, but the set may be incomplete. Extract into an empty directory if that matters.

### Encrypting

- Output is written to a temp file in the target directory, then moved into place only on success. Ctrl-C removes it, and also restores terminal echo if you were at a prompt.
- The output file is never archived into itself, even when reached through a symlinked path.
- Symlinks inside a directory are stored as links, not followed. If the path you pass is itself a symlink, its target is archived. Special files (devices, sockets, FIFOs) are skipped with a warning.
- A file that changes size while being archived aborts the run instead of producing a corrupt archive.

Report security issues privately using GitHub's "Report a vulnerability" button on this repository.

## Development

```sh
go vet ./...
go test -race ./...
```

CI runs formatting, vet and race-enabled tests on Linux, macOS and Windows against both the minimum and the latest Go, plus a cross-build of every release target and `govulncheck`.

Releases: push a tag such as `v1.0.0`. The release workflow builds static binaries for Linux, macOS, Windows and FreeBSD with the latest Go, then publishes them with `SHA256SUMS`.

## License

[MIT](LICENSE) © 2026 Thomas Koefod
