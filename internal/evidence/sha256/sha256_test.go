package sha256

import (
	std "crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// The digests of FIPS 180-4's examples and of the lengths at which the
// padding takes a second block, each as crypto/sha256 gives it.
func TestSum256Vectors(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
		{"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
		{"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"},
		{"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"},
		{strings.Repeat("a", 1000000), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"},
	}
	for _, c := range cases {
		got := Sum256([]byte(c.in))
		if hex.EncodeToString(got[:]) != c.want {
			t.Errorf("Sum256 of %d bytes = %x, want %s", len(c.in), got, c.want)
		}
	}
	checked := 0
	for n := 0; n <= 200; n++ {
		in := []byte(strings.Repeat("x", n))
		if got, want := Sum256(in), std.Sum256(in); got != want {
			t.Errorf("Sum256 of %d bytes = %x, crypto/sha256 gives %x", n, got, want)
		}
		checked++
	}
	if checked != 201 {
		t.Fatalf("checked %d lengths, want 201", checked)
	}
}

// Every input digests as crypto/sha256 digests it.
func TestSum256IsCryptoSHA256(t *testing.T) {
	draws := 0
	rapid.Check(t, func(t *rapid.T) {
		in := rapid.SliceOfN(rapid.Byte(), 0, 300).Draw(t, "in")
		if got, want := Sum256(in), std.Sum256(in); got != want {
			t.Fatalf("Sum256(%x) = %x, crypto/sha256 gives %x", in, got, want)
		}
		draws++
	})
	if draws == 0 {
		t.Fatal("no input was drawn")
	}
}

func TestSize(t *testing.T) {
	if Size != std.Size {
		t.Fatalf("Size = %d, crypto/sha256's is %d", Size, std.Size)
	}
}
