# katenc

Compress and encrypt a file or directory into a single file, and get it back.

```
file/dir → tar → zstd → age → name.tar.zst.age
```

- **Encryption: [age](https://age-encryption.org).** Modern, audited crypto (X25519 / ChaCha20-Poly1305). Encrypt to age keys, SSH keys or a passphrase.
- **Compression: [zstd](https://facebook.github.io/zstd/).** Fast, with a strong ratio, and multithreaded.
- **Streams everything.** No unencrypted temp files touch the disk.
- **Standard format.** Output can be opened with the regular `age`, `zstd` and `tar` tools; katenc isn't required.

## Install

**Prebuilt binaries:** download one from the [Releases](https://github.com/devinthemtn/katenc/releases) page and check it against `SHA256SUMS`.

**From source** (Go 1.22+; use the latest Go release for builds you depend on, since it carries security fixes for the standard library's tar reader):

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
katenc encrypt [-r KEY]... [-R FILE]... [-o OUT] [-l LEVEL] [-f] <file|dir>
katenc decrypt [-i FILE]... [-o DIR] [-f] <file.tar.zst.age>
katenc keygen  [-o FILE] [-f]
katenc version
```

Flags can go before or after the path. Short aliases: `enc`/`e` and `dec`/`d`.

### `encrypt`

| Flag | Description |
|------|-------------|
| `-r KEY` | Recipient public key: `age1…`, `ssh-ed25519 …` or `ssh-rsa …`. Repeatable. |
| `-R FILE` | File of recipient keys, one per line (`#` comments allowed). A `.pub` file works as-is. Repeatable. |
| `-o OUT` | Output file. Default: `<name>.tar.zst.age` in the current directory. |
| `-l LEVEL` | zstd level: `fastest`, `default`, `better` (default) or `best`. |
| `-f` | Overwrite the output file if it exists. |

With no `-r`/`-R`, katenc encrypts with a passphrase instead.

### `decrypt`

| Flag | Description |
|------|-------------|
| `-i FILE` | Identity file: an age key file or an SSH private key. Repeatable. |
| `-o DIR` | Directory to extract into. Default: `.` |
| `-f` | Overwrite existing files when extracting. |

With no `-i`, katenc prompts for a passphrase if the file was passphrase-encrypted.

### `keygen`

| Flag | Description |
|------|-------------|
| `-o FILE` | Write the key here (mode `0600`). Default: stdout. |
| `-f` | Overwrite an existing key file. |

The public key is printed to stderr.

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

CI runs formatting, vet and race-enabled tests on Linux and macOS against both the minimum and the latest Go, plus a cross-build of every release target and `govulncheck`.

Releases: push a tag such as `v1.0.0`. The release workflow builds static binaries for Linux, macOS, Windows and FreeBSD with the latest Go, then publishes them with `SHA256SUMS`.
