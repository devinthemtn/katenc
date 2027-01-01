// Command katenc compresses (zstd) and encrypts (age) files and directories.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"

	"filippo.io/age"
	"github.com/klauspost/compress/zstd"
)

const usage = `katenc - compress (zstd) and encrypt (age) files and directories

Usage:
  katenc encrypt [-r KEY]... [-R recipients.txt]... [-o out] [-l level] [-f]
                 [-shred [-i key.txt]... [-passes N] [-y]] <file|dir>
  katenc decrypt [-i key.txt]... [-o outdir] [-f] <file.tar.zst.age>
  katenc list    [-i key.txt]... <file.tar.zst.age>
  katenc verify  [-i key.txt]... <file.tar.zst.age>
  katenc keygen  [-o key.txt] [-f] [-pq]
  katenc shred   [-passes N] [-y] <file|dir>...
  katenc version

Recipients (-r, or one per line in -R files) can be age keys (age1...),
post-quantum age keys (age1pq1..., from keygen -pq) or SSH public keys
(ssh-ed25519 / ssh-rsa), e.g. -R ~/.ssh/id_ed25519.pub.
Identities (-i) can be age key files or SSH private keys, e.g.
-i ~/.ssh/id_ed25519 (passphrase-protected keys are prompted for).

With no -r/-R, encrypt uses a passphrase. Decrypt prompts for one if the
file was passphrase-encrypted. Set KATENC_PASSPHRASE to skip the prompt.

Levels: fastest, default, better (default), best

-shred deletes the source only after the output is written (and, with a
passphrase or -i, test-decrypted). Secure deletion is best effort: SSDs,
copy-on-write filesystems, snapshots and backups can keep copies.

Run 'katenc -h' for full help.
`

// fullHelp is the long help page shown by -h, --help and help.
func fullHelp() string {
	return `katenc ` + version() + `
Compress (zstd) and encrypt (age) files and directories into one file,
and get them back.

  file/dir -> tar -> zstd -> age -> name.tar.zst.age

The output is a standard format: it can also be opened with the regular
age, zstd and tar tools.

USAGE
  katenc <command> [flags] <args>

  Flags can go before or after the path.

COMMANDS
  encrypt, enc, e   Archive, compress and encrypt a file or directory
  decrypt, dec, d   Decrypt and extract an archive
  list, ls          List an archive's contents without extracting
  verify            Check that an archive is intact and your key opens it
  keygen            Generate an age key pair
  shred             Securely delete files or directories
  version           Print the version
  help, -h, --help  Show this help

ENCRYPT
  katenc encrypt [flags] <file|dir>

  -r KEY        Recipient public key: age1..., post-quantum age1pq1...,
                ssh-ed25519 ... or ssh-rsa .... Repeatable.
  -R FILE       File of recipient keys, one per line (# comments allowed).
                A .pub file works as-is. Repeatable.
  -o OUT        Output file (default: <name>.tar.zst.age)
  -l LEVEL      zstd level: fastest, default, better (default), best
  -f            Overwrite the output file if it exists
  -shred        After encrypting, securely delete the source
  -i FILE       With -shred and -r/-R: identity to test-decrypt the output
                with before deleting anything. Repeatable.
  -passes N     With -shred: random overwrite passes (default 1)
  -y            With -shred: don't ask for confirmation

  With no -r/-R, the file is encrypted with a passphrase instead.

DECRYPT
  katenc decrypt [flags] <file.tar.zst.age>

  -i FILE       Identity: an age key file or SSH private key. Repeatable.
                Passphrase-protected SSH keys are prompted for.
  -o DIR        Directory to extract into (default: .)
  -f            Overwrite existing files when extracting

  With no -i, a passphrase is prompted for if the file needs one.

LIST, VERIFY
  katenc list   [-i FILE]... <file.tar.zst.age>
  katenc verify [-i FILE]... <file.tar.zst.age>

  -i FILE       Identity, as for decrypt. Repeatable.

  Both read the whole file and write nothing to disk. verify shows that the
  file is undamaged and that you can open it, not who made it.

KEYGEN
  katenc keygen [flags]

  -o FILE       Write the key to FILE, mode 0600 (default: stdout)
  -f            Overwrite an existing key file
  -pq           Post-quantum key (ML-KEM-768 + X25519 hybrid)

  The public key is printed to stderr.

SHRED
  katenc shred [flags] <file|dir>...

  -passes N     Random overwrite passes (default 1)
  -y            Don't ask for confirmation (required with no terminal)

  Secure deletion is best effort: SSDs, copy-on-write filesystems,
  snapshots and backups can keep copies. With encrypt -shred, the source
  is deleted only after the output is written (and, with a passphrase or
  -i, test-decrypted).

ENVIRONMENT
  KATENC_PASSPHRASE   Passphrase to use instead of prompting. Prefer keys
                      where you can: environment variables can leak.

EXAMPLES
  Passphrase:
    katenc encrypt ~/Documents/taxes
    katenc decrypt taxes.tar.zst.age

  age key:
    katenc keygen -o key.txt
    katenc encrypt photos/ -r age1...
    katenc decrypt photos.tar.zst.age -i key.txt

  SSH key:
    katenc encrypt project/ -R ~/.ssh/id_ed25519.pub
    katenc decrypt project.tar.zst.age -i ~/.ssh/id_ed25519

  Max compression, custom name, extract elsewhere:
    katenc encrypt db.sql -o backups/db.age -l best
    katenc decrypt backups/db.age -i key.txt -o /tmp/restore

  Encrypt, then shred the original:
    katenc encrypt taxes/ -shred
    katenc encrypt taxes/ -r age1... -shred -i key.txt

  Check a backup:
    katenc verify photos.tar.zst.age -i key.txt

  Without katenc:
    age -d -i key.txt backup.tar.zst.age | zstd -d | tar -x

More: https://github.com/devinthemtn/katenc
`
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	// On Ctrl-C/SIGTERM: drop any partial output, restore terminal echo.
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigs
		cleanupOnInterrupt()
		fmt.Fprintln(os.Stderr, "\nkatenc: interrupted")
		os.Exit(130)
	}()

	var err error
	switch os.Args[1] {
	case "encrypt", "enc", "e":
		err = cmdEncrypt(os.Args[2:])
	case "decrypt", "dec", "d":
		err = cmdDecrypt(os.Args[2:])
	case "list", "ls":
		err = cmdList(os.Args[2:])
	case "verify":
		err = cmdVerify(os.Args[2:])
	case "keygen":
		err = cmdKeygen(os.Args[2:])
	case "shred":
		err = cmdShred(os.Args[2:])
	case "version", "-version", "--version":
		fmt.Println("katenc", version())
		return
	case "-h", "--help", "help":
		fmt.Print(fullHelp())
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "katenc:", escapeControl(err.Error()))
		os.Exit(1)
	}
}

// parseInterspersed lets flags appear before or after positional args.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		// After "--", everything left is positional.
		if consumed := len(args) - len(rest); consumed > 0 && args[consumed-1] == "--" {
			return append(pos, rest...), nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

func cmdEncrypt(args []string) error {
	fs := flag.NewFlagSet("encrypt", flag.ExitOnError)
	var recips, recipFiles, idFiles multiFlag
	fs.Var(&recips, "r", "recipient public key (age1..., age1pq1... or ssh-ed25519/ssh-rsa ...), repeatable")
	fs.Var(&recipFiles, "R", "file of recipient public keys (age or SSH, e.g. ~/.ssh/id_ed25519.pub), repeatable")
	fs.Var(&idFiles, "i", "with -shred: identity file to test-decrypt the output with before deleting, repeatable")
	out := fs.String("o", "", "output file (default <name>.tar.zst.age)")
	lvl := fs.String("l", "better", "compression level: fastest|default|better|best")
	force := fs.Bool("f", false, "overwrite existing output")
	shred := fs.Bool("shred", false, "securely delete the source after encrypting (best effort, see README)")
	passes := fs.Int("passes", 1, "overwrite passes when shredding")
	yes := fs.Bool("y", false, "with -shred: don't ask for confirmation")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return fmt.Errorf("encrypt needs exactly one file or directory")
	}
	if *passes < 1 {
		return fmt.Errorf("-passes must be at least 1")
	}
	if len(idFiles) > 0 {
		if !*shred {
			return fmt.Errorf("encrypt uses -i only with -shred, to check the output before deleting (recipients go in -r or -R)")
		}
		if len(recips)+len(recipFiles) == 0 {
			return fmt.Errorf("-i needs -r or -R; passphrase files are always checked before shredding")
		}
	}
	src := pos[0]
	if _, err := os.Stat(src); err != nil {
		return err
	}

	level, ok := map[string]zstd.EncoderLevel{
		"fastest": zstd.SpeedFastest,
		"default": zstd.SpeedDefault,
		"better":  zstd.SpeedBetterCompression,
		"best":    zstd.SpeedBestCompression,
	}[*lvl]
	if !ok {
		return fmt.Errorf("unknown level %q", *lvl)
	}

	if *out == "" {
		abs, err := filepath.Abs(src)
		if err != nil {
			return err
		}
		*out = filepath.Base(abs) + ".tar.zst.age"
	}

	if *shred {
		if err := refuseDangerousTarget(src); err != nil {
			return err
		}
	}
	recipients, verifyIDs, err := buildRecipientsVerify(recips, recipFiles)
	if err != nil {
		return err
	}
	if len(idFiles) > 0 {
		if verifyIDs, err = buildIdentities(idFiles); err != nil {
			return err
		}
	}
	archived, err := encrypt(src, *out, recipients, level, *force)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "wrote %s\n", *out)
	if !*shred {
		return nil
	}

	// Only delete once the output is known good.
	if verifyIDs != nil {
		if err := verifyArchive(*out, verifyIDs, archived); err != nil {
			return fmt.Errorf("verification of %s failed, source NOT deleted: %w", *out, err)
		}
		fmt.Fprintln(os.Stderr, "verified: output decrypts and matches the source")
	} else {
		fmt.Fprintln(os.Stderr, "note: encrypted to public keys, so katenc can't test-decrypt it without -i; "+
			"make sure you (or the recipient) hold a matching private key before deleting")
	}
	files, bytes := summarizeEntries(archived)
	if !*yes {
		ok, err := confirm(fmt.Sprintf("Permanently destroy %s (%d file(s), %s)? This cannot be undone.",
			src, files, humanBytes(bytes)))
		if err != nil {
			return fmt.Errorf("%w (the encrypted file was written; source kept)", err)
		}
		if !ok {
			fmt.Fprintln(os.Stderr, "source kept")
			return nil
		}
	}
	res, err := shredEntries(archived, shredOptions{passes: *passes})
	if res != nil {
		reportShred(res)
	}
	return err
}

func cmdShred(args []string) error {
	fs := flag.NewFlagSet("shred", flag.ExitOnError)
	passes := fs.Int("passes", 1, "overwrite passes")
	yes := fs.Bool("y", false, "don't ask for confirmation")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return fmt.Errorf("shred needs at least one file or directory")
	}
	if *passes < 1 {
		return fmt.Errorf("-passes must be at least 1")
	}
	var all []entry
	for _, p := range pos {
		if err := refuseDangerousTarget(p); err != nil {
			return err
		}
		es, err := collectForShred(p)
		if err != nil {
			return err
		}
		all = append(all, es...)
	}
	files, bytes := summarizeEntries(all)
	if !*yes {
		ok, err := confirm(fmt.Sprintf("Permanently destroy %s (%d file(s), %s)? This cannot be undone.",
			strings.Join(pos, ", "), files, humanBytes(bytes)))
		if err != nil {
			return err
		}
		if !ok {
			fmt.Fprintln(os.Stderr, "nothing deleted")
			return nil
		}
	}
	res, err := shredEntries(all, shredOptions{passes: *passes})
	if res != nil {
		reportShred(res)
	}
	return err
}

func cmdDecrypt(args []string) error {
	fs := flag.NewFlagSet("decrypt", flag.ExitOnError)
	var idFiles multiFlag
	fs.Var(&idFiles, "i", "identity file: age key or SSH private key, repeatable")
	out := fs.String("o", ".", "directory to extract into")
	force := fs.Bool("f", false, "overwrite existing files")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return fmt.Errorf("decrypt needs exactly one input file")
	}
	ids, err := buildIdentities(idFiles)
	if err != nil {
		return err
	}
	if err := Decrypt(pos[0], *out, ids, *force); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "extracted into %s\n", *out)
	return nil
}

func cmdList(args []string) error {
	path, ids, err := parseInspect("list", args)
	if err != nil {
		return err
	}
	return listArchive(os.Stdout, path, ids)
}

func cmdVerify(args []string) error {
	path, ids, err := parseInspect("verify", args)
	if err != nil {
		return err
	}
	files, bytes, err := checkArchive(path, ids)
	if err != nil {
		return fmt.Errorf("verification of %s failed: %w", path, err)
	}
	fmt.Fprintf(os.Stderr, "%s is intact: %d file(s), %s\n", path, files, humanBytes(bytes))
	return nil
}

// parseInspect parses the arguments list and verify share.
func parseInspect(cmd string, args []string) (string, []age.Identity, error) {
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	var idFiles multiFlag
	fs.Var(&idFiles, "i", "identity file: age key or SSH private key, repeatable")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return "", nil, err
	}
	if len(pos) != 1 {
		return "", nil, fmt.Errorf("%s needs exactly one input file", cmd)
	}
	ids, err := buildIdentities(idFiles)
	return pos[0], ids, err
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("o", "", "write key to file (default stdout)")
	force := fs.Bool("f", false, "overwrite existing key file")
	pq := fs.Bool("pq", false, "generate a post-quantum (ML-KEM-768 + X25519) key")
	if _, err := parseInterspersed(fs, args); err != nil {
		return err
	}
	if *out == "" {
		pub, err := keygen(os.Stdout, *pq)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Public key: %s\n", pub)
		return nil
	}
	if *force {
		// Remove rather than truncate: don't follow a symlink, and don't
		// inherit an old file's (possibly too-open) permissions.
		if err := os.Remove(*out); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists (use -f to overwrite)", *out)
		}
		return err
	}
	pub, err := keygen(f, *pq)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(*out)
		return err
	}
	fmt.Fprintf(os.Stderr, "Public key: %s\n", pub)
	return nil
}

// Version is set at build time with -ldflags "-X main.Version=v1.2.3";
// otherwise it comes from the module version (go install ...@vX.Y.Z).
var Version = ""

func version() string {
	if Version != "" {
		return Version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}
