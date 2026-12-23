package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"

	"github.com/zqpmv/Berth/internal/auth"
	"github.com/zqpmv/Berth/internal/store"
)

// Without look-alike characters: the password is read off a terminal.
const passwordAlphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"

func randomPassword(n int) (string, error) {
	var b strings.Builder
	for i := 0; i < n; i++ {
		k, err := rand.Int(rand.Reader, big.NewInt(int64(len(passwordAlphabet))))
		if err != nil {
			return "", err
		}
		b.WriteByte(passwordAlphabet[k.Int64()])
	}
	return b.String(), nil
}

type resetOpts struct {
	Username   string
	Disable2FA bool
	Enable     bool
}

// parseReset reads the arguments of "panel reset-password".
func parseReset(args []string) (resetOpts, error) {
	var o resetOpts
	for _, a := range args {
		switch {
		case a == "--disable-2fa":
			o.Disable2FA = true
		case a == "--enable":
			o.Enable = true
		case strings.HasPrefix(a, "-"):
			return o, fmt.Errorf("unknown option %s", a)
		case o.Username != "":
			return o, errors.New("one username at a time")
		default:
			o.Username = a
		}
	}
	return o, nil
}

// resetPassword gives a user a new random password and signs them out
// everywhere. It is the way back in for an administrator who lost the
// password (and, with Disable2FA, the second factor): whoever can run it
// already has the database and the panel key.
func resetPassword(ctx context.Context, st *store.Store, o resetOpts, out io.Writer) error {
	if o.Username == "" {
		users, err := st.Users(ctx)
		if err != nil {
			return err
		}
		fmt.Fprintln(out, "usage: panel reset-password <username> [--disable-2fa] [--enable]")
		fmt.Fprintln(out, "users:")
		for _, u := range users {
			var notes []string
			if u.Disabled {
				notes = append(notes, "disabled")
			}
			if u.TOTPEnabled {
				notes = append(notes, "2FA")
			}
			if u.PasswordHash == "" {
				notes = append(notes, "SSO only")
			}
			fmt.Fprintf(out, "  %s (%s) %s\n", u.Username, u.Role, strings.Join(notes, ", "))
		}
		return errors.New("no username given")
	}
	u, err := st.UserByName(ctx, o.Username)
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("no user named %q (run without a username to list them)", o.Username)
	}
	if err != nil {
		return err
	}
	pw, err := randomPassword(20)
	if err != nil {
		return err
	}
	if u.PasswordHash, err = auth.HashPassword(pw); err != nil {
		return err
	}
	var done []string
	if o.Disable2FA && u.TOTPEnabled {
		u.TOTPEnabled, u.TOTPSecret, u.RecoveryCodes = false, nil, nil
		done = append(done, "2FA disabled")
	}
	if o.Enable && u.Disabled {
		u.Disabled = false
		done = append(done, "account enabled")
	}
	if err := st.UpdateUser(ctx, u); err != nil {
		return err
	}
	if err := st.DeleteUserSessions(ctx, u.ID); err != nil {
		return err
	}
	if err := st.Audit(ctx, store.AuditEntry{Username: "(command line)", Action: "user.password_reset",
		Target: u.Username, Details: strings.Join(done, ", ")}); err != nil {
		return err
	}
	fmt.Fprintf(out, "New password for %s: %s\n", u.Username, pw)
	fmt.Fprintln(out, "All sessions of this user are signed out. Change the password after signing in.")
	for _, d := range done {
		fmt.Fprintln(out, d+".")
	}
	if u.TOTPEnabled {
		fmt.Fprintln(out, "2FA is still on; add --disable-2fa if the second factor is lost too.")
	}
	if u.Disabled {
		fmt.Fprintln(out, "The account is disabled; add --enable to allow signing in.")
	}
	return nil
}
