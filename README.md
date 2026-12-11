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

Requires Go 1.22+.

```sh
go install .            # from this directory, installs to $(go env GOPATH)/bin
# or
go build -o katenc .
```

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

## Safety notes

- **No partial or clobbered output.** The encrypted file is written to a temp file and only renamed into place on success. Existing files are never overwritten without `-f`.
- **Hardened extraction.** Archive entries with absolute paths or `..` are rejected. katenc never writes through symlinks. Symlinks pointing outside the output folder are skipped. setuid/setgid bits are dropped.
- **Integrity checked.** age authenticates every chunk, and katenc reads the stream to the end, so truncated or tampered files fail loudly.
- **Privacy.** Local user and group names and IDs aren't stored in the archive.
- **Symlinks** inside a directory are stored as links, not followed. If the path you pass is itself a symlink, its target is archived.
- Special files (devices, sockets, FIFOs) are skipped with a warning.

## Development

```sh
go test ./...
```
