package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"
)

// passkeysCmd moves passkeys off the phone (docs/protocol.md §5
// passkeys.export, §10 "Exportable passkeys"). The file holds private keys in
// plain text, so it goes to a pipe or a file only the user can read, never
// to a terminal or a log.
func passkeysCmd(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "export" {
		return errors.New("usage: phonekey passkeys export [-o FILE]   (e.g. | pwmgr import --format bitwarden /dev/stdin)")
	}
	fs := flag.NewFlagSet("passkeys export", flag.ExitOnError)
	var cf connFlags
	cf.register(fs)
	out := fs.String("o", "", "write to FILE (mode 0600) instead of stdout")
	fs.Parse(args[1:])

	if *out == "" {
		if fi, err := os.Stdout.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
			return errors.New("the export holds private keys: pipe it (| pwmgr import --format bitwarden /dev/stdin) or use -o FILE")
		}
	}
	s, err := cf.session(ctx)
	if err != nil {
		return err
	}
	defer s.Close()
	fmt.Fprintln(os.Stderr, "Pick the passkeys on the phone and confirm with Touch ID.")
	// The phone waits 60 s for the user.
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	e, err := s.ExportPasskeys(ctx)
	if err != nil {
		return err
	}
	if *out == "" {
		_, err = os.Stdout.Write(e.Data)
	} else {
		err = os.WriteFile(*out, e.Data, 0o600)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "%d passkeys exported (Bitwarden JSON with private keys: import it, then delete it).\n", e.Count)
	return nil
}
