package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/Gerry3010/phonekey/linux/internal/proto"
	"github.com/Gerry3010/phonekey/linux/internal/testphone"
)

// pairedSession pairs a new host with f and returns its session.
func pairedSession(t *testing.T, f *testphone.Phone) *Session {
	t.Helper()
	c := newClient(t, f)
	hostKey, _ := c.Store.HostKey()
	psk := make([]byte, 32)
	rand.Read(psk)
	f.SetPending(psk, hostKey.Public)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, err := c.Pair(ctx, psk)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestExportPasskeys(t *testing.T) {
	f := testphone.New(t)
	// Larger than one chunk, so the file spans several.
	f.Passkeys = bytes.Repeat([]byte(`{"items":[]}`), 10000)
	f.PasskeyCount = 2
	s := pairedSession(t, f)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	e, err := s.ExportPasskeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if e.Count != 2 || !bytes.Equal(e.Data, f.Passkeys) {
		t.Fatalf("export: %d passkeys, %d bytes", e.Count, len(e.Data))
	}
}

func TestExportPasskeysRefused(t *testing.T) {
	for _, c := range []struct {
		name string
		set  func(*testphone.Phone)
		code string
	}{
		{"declined", func(f *testphone.Phone) { f.Decline = true; f.Passkeys = []byte("{}") }, "declined"},
		{"nothing", func(f *testphone.Phone) {}, "no_passkeys"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := testphone.New(t)
			c.set(f)
			s := pairedSession(t, f)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var re *proto.RemoteError
			if _, err := s.ExportPasskeys(ctx); !errors.As(err, &re) || re.Code != c.code {
				t.Fatalf("got %v, want %s", err, c.code)
			}
		})
	}
}

func TestExportPasskeysChecksTheHash(t *testing.T) {
	f := testphone.New(t)
	f.Passkeys = []byte(`{"items":[]}`)
	f.BadSHA = true
	s := pairedSession(t, f)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := s.ExportPasskeys(ctx); err == nil {
		t.Fatal("corrupt export accepted")
	}
}
