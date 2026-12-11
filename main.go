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

	"github.com/klauspost/compress/zstd"
)

const usage = `katenc - compress (zstd) and encrypt (age) files and directories

Usage:
  katenc encrypt [-r KEY]... [-R recipients.txt]... [-o out] [-l level] [-f] <file|dir>
  katenc decrypt [-i key.txt]... [-o outdir] [-f] <file.tar.zst.age>
  katenc keygen  [-o key.txt] [-f] [-pq]
  katenc version

Recipients (-r, or one per line in -R files) can be age keys (age1...),
post-quantum age keys (age1pq1..., from keygen -pq) or SSH public keys
(ssh-ed25519 / ssh-rsa), e.g. -R ~/.ssh/id_ed25519.pub.
Identities (-i) can be age key files or SSH private keys, e.g.
-i ~/.ssh/id_ed25519 (passphrase-protected keys are prompted for).

With no -r/-R, encrypt uses a passphrase. Decrypt prompts for one if the
file was passphrase-encrypted. Set KATENC_PASSPHRASE to skip the prompt.

Levels: fastest, default, better (default), best
`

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
	case "keygen":
		err = cmdKeygen(os.Args[2:])
	case "version", "-version", "--version":
		fmt.Println("katenc", version())
		return
	case "-h", "--help", "help":
		fmt.Print(usage)
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "katenc:", err)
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
	var recips, recipFiles multiFlag
	fs.Var(&recips, "r", "recipient public key (age1..., age1pq1... or ssh-ed25519/ssh-rsa ...), repeatable")
	fs.Var(&recipFiles, "R", "file of recipient public keys (age or SSH, e.g. ~/.ssh/id_ed25519.pub), repeatable")
	out := fs.String("o", "", "output file (default <name>.tar.zst.age)")
	lvl := fs.String("l", "better", "compression level: fastest|default|better|best")
	force := fs.Bool("f", false, "overwrite existing output")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return fmt.Errorf("encrypt needs exactly one file or directory")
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

	recipients, err := buildRecipients(recips, recipFiles)
	if err != nil {
		return err
	}
	if err := Encrypt(src, *out, recipients, level, *force); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "wrote %s\n", *out)
	return nil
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
