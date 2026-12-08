package xmc

import (
	"net"
	"strings"
	"testing"
	"time"
)

// The allow list follows vanilla's whitelist.json: matched by UUID, name only
// for logs, an absent or empty list keeps the API open, and a non-empty one is
// strict. It is checked after hasJoined so that a player who is not listed
// still cannot probe whether a server uses a whitelist.

func mustNormalizeUUID(t *testing.T, value string) UUID {
	t.Helper()
	id, err := normalizeMinecraftUUID(value)
	if err != nil {
		t.Fatalf("normalize %q: %v", value, err)
	}
	return id
}

func TestYggdrasilAllowFromConfig(t *testing.T) {
	first := mustNormalizeUUID(t, "01234567-89ab-cdef-0123-456789abcdef")
	second := mustNormalizeUUID(t, "fedcba98-7654-3210-fedc-ba9876543210")

	allow, err := yggdrasilAllowFromConfig([]*YggdrasilAllow{
		{Uuid: first[:], Name: "TestUser"},
		{Uuid: first[:], Name: "Duplicate"},
		{Uuid: second[:]},
	})
	if err != nil {
		t.Fatalf("build allow list: %v", err)
	}
	if len(allow) != 2 {
		t.Fatalf("allow entries = %d, want 2 (duplicate collapsed)", len(allow))
	}
	if allow[first] != "TestUser" {
		t.Fatalf("first entry name = %q, want TestUser", allow[first])
	}
	if _, ok := allow[second]; !ok || allow[second] != "" {
		t.Fatalf("second entry = %q, want an empty name", allow[second])
	}

	if allow, err := yggdrasilAllowFromConfig(nil); err != nil || allow != nil {
		t.Fatalf("absent list = %v, %v; want nil, nil", allow, err)
	}

	if _, err := yggdrasilAllowFromConfig([]*YggdrasilAllow{{Uuid: []byte{1, 2, 3}}}); err == nil {
		t.Fatal("a short UUID was accepted")
	}
}

func TestFormatMinecraftUUID(t *testing.T) {
	id := mustNormalizeUUID(t, "0123456789abcdef0123456789abcdef")
	if got, want := formatMinecraftUUID(id), "01234567-89ab-cdef-0123-456789abcdef"; got != want {
		t.Fatalf("formatted UUID = %q, want %q", got, want)
	}
}

// runYggdrasilLoginWithAllow drives one full Yggdrasil login through the fake
// API and returns what the client saw. A rejection shows up as the Login
// Disconnect the client reads instead of Login Finished.
func runYggdrasilLoginWithAllow(t *testing.T, allow map[UUID]string) error {
	t.Helper()

	_, api := newFakeYggdrasilServer(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	password := "yggdrasil-allow-list"
	privateKey, publicKey := deriveTestRSAKey(t, password)
	serverDone := make(chan struct{})

	go func() {
		defer close(serverDone)

		rawConn, err := ln.Accept()
		if err != nil {
			return
		}
		defer rawConn.Close()

		verifier, err := newYggdrasilVerifier(api)
		if err != nil {
			t.Errorf("new verifier: %v", err)
			return
		}
		server, err := wrapConnServer(rawConn, latestProtocolVersion, nil, password, privateKey, publicKey, nil, verifier, allow, DefaultDataChannel, DefaultPaddingChannel)
		if err != nil {
			t.Errorf("wrap server: %v", err)
			return
		}
		defer server.Close()

		buf := make([]byte, 8)
		_, _ = server.Read(buf)
	}()

	rawClient, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer rawClient.Close()

	client, err := newClientConn(rawClient, latestProtocolVersion, nil, password, publicKey, "localhost", nil, newTestYggdrasilAuth(t, api, "SkinUser"), DefaultDataChannel, DefaultPaddingChannel)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	defer client.Close()

	if err := client.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	_, writeErr := client.Write([]byte("ping"))

	select {
	case <-serverDone:
	case <-time.After(10 * time.Second):
		t.Fatal("the server login did not finish")
	}
	return writeErr
}

func TestYggdrasilAllowListLogin(t *testing.T) {
	// The fake API verifies this player, which is what the client logs in as.
	skinUser := mustNormalizeUUID(t, "0123456789abcdef0123456789abcdef")
	other := mustNormalizeUUID(t, "fedcba98-7654-3210-fedc-ba9876543210")

	t.Run("absent list keeps the api open", func(t *testing.T) {
		if err := runYggdrasilLoginWithAllow(t, nil); err != nil {
			t.Fatalf("login without an allow list failed: %v", err)
		}
	})

	t.Run("listed player passes", func(t *testing.T) {
		if err := runYggdrasilLoginWithAllow(t, map[UUID]string{skinUser: "SkinUser"}); err != nil {
			t.Fatalf("a listed player was rejected: %v", err)
		}
	})

	t.Run("unlisted player is rejected", func(t *testing.T) {
		err := runYggdrasilLoginWithAllow(t, map[UUID]string{other: "Other"})
		if err == nil {
			t.Fatal("an unlisted player was accepted")
		}
		if !strings.Contains(err.Error(), "multiplayer.disconnect.not_whitelisted") {
			t.Fatalf("rejection reason = %v", err)
		}
	})
}
