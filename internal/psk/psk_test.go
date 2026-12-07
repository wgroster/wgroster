package psk

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func testCipher(t *testing.T, fill byte) *Cipher {
	t.Helper()
	c, err := NewCipher(bytes.Repeat([]byte{fill}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestGenerateHasTheFormatOfWgGenpsk(t *testing.T) {
	a, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Generate()
	if !Valid(a) || !Valid(b) {
		t.Fatalf("generated keys are not valid: %q %q", a, b)
	}
	if a == b {
		t.Fatal("two generated keys are equal")
	}
}

func TestValid(t *testing.T) {
	good := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	for s, want := range map[string]bool{
		good:                                   true,
		"":                                     false,
		good[:43]:                              false,
		base64.StdEncoding.EncodeToString(nil): false,
		strings.Repeat("A", 43) + "\n":         false,
		"x\nPostUp = id":                       false,
	} {
		if got := Valid(s); got != want {
			t.Errorf("Valid(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestSealOpenRoundTrip(t *testing.T) {
	c := testCipher(t, 1)
	key, _ := Generate()
	sealed, err := c.Seal(key, "machine_endpoint:1:2")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sealed, key) {
		t.Fatal("the sealed value contains the key in clear")
	}
	again, _ := c.Seal(key, "machine_endpoint:1:2")
	if again == sealed {
		t.Error("sealing twice gave the same ciphertext: the nonce is not random")
	}
	got, err := c.Open(sealed, "machine_endpoint:1:2")
	if err != nil || got != key {
		t.Fatalf("Open = %q, %v; want the key back", got, err)
	}
}

func TestOpenRefusesTheWrongKeyContextOrData(t *testing.T) {
	c := testCipher(t, 1)
	key, _ := Generate()
	sealed, _ := c.Seal(key, "machine_endpoint:1:2")

	if _, err := testCipher(t, 2).Open(sealed, "machine_endpoint:1:2"); err == nil {
		t.Error("opened with the wrong encryption key")
	}
	// A ciphertext moved onto another link must not open there.
	if _, err := c.Open(sealed, "machine_endpoint:1:3"); err == nil {
		t.Error("opened under another link's context")
	}
	for _, bad := range []string{"", "v1:", "v1:!!", "v2:" + strings.TrimPrefix(sealed, "v1:"), sealed[:len(sealed)-4] + "AAAA"} {
		if _, err := c.Open(bad, "machine_endpoint:1:2"); err == nil {
			t.Errorf("opened damaged value %q", bad)
		}
	}
	if _, err := c.Seal("not a key", "ctx"); err == nil {
		t.Error("sealed a malformed key")
	}
}

func TestParseKey(t *testing.T) {
	raw := bytes.Repeat([]byte{0xab}, 32)
	for _, s := range []string{
		strings.Repeat("ab", 32),
		base64.StdEncoding.EncodeToString(raw),
		" " + strings.Repeat("ab", 32) + "\n",
	} {
		k, err := ParseKey(s)
		if err != nil || !bytes.Equal(k, raw) {
			t.Errorf("ParseKey(%q) = %x, %v", s, k, err)
		}
	}
	for _, s := range []string{"", "short", strings.Repeat("ab", 16), base64.StdEncoding.EncodeToString(raw[:16])} {
		if _, err := ParseKey(s); err == nil {
			t.Errorf("ParseKey(%q) accepted a key that is not 32 bytes", s)
		}
	}
}
