package allow

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	keyA = "Igge9KzRytKNwrgkzDE/8hrLu6Ly0OqVdvOPWhA5KR4="
	keyB = "YDCttCs9e1J52/g9vEnwJJa+2x6RqaayAYMpSVQfGEY="
)

func TestParse(t *testing.T) {
	keys, err := Parse(strings.NewReader("# mesh hosts\n" + keyA + "\n\n  " + keyB + "  \n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 {
		t.Fatalf("got %d keys, expected 2", len(keys))
	}
	if _, err := Parse(strings.NewReader(keyA + "\nnot-a-key\n")); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("invalid key not reported with its line: %v", err)
	}
}

func TestLoader(t *testing.T) {
	file := filepath.Join(t.TempDir(), "allow")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := Loader([]string{"bogus"}, ""); err == nil {
		t.Error("invalid --allow key accepted")
	}

	load, err := Loader([]string{keyA}, file)
	if err != nil {
		t.Fatal(err)
	}
	write(keyB + "\n")
	if keys, err := load(); err != nil || len(keys) != 2 {
		t.Errorf("flag + file: got %d keys, err %v; expected 2", len(keys), err)
	}

	// Read afresh each time.
	write(keyB + "\n" + keyA + "\n")
	if keys, err := load(); err != nil || len(keys) != 3 {
		t.Errorf("after rewrite: got %d keys, err %v; expected 3", len(keys), err)
	}

	write("# nobody\n")
	if _, err := load(); err == nil {
		t.Error("file with no keys accepted")
	}

	os.Remove(file)
	if _, err := load(); err == nil {
		t.Error("missing file accepted")
	}

	// Without a file, flags alone (as before).
	load, _ = Loader([]string{keyA}, "")
	if keys, err := load(); err != nil || len(keys) != 1 {
		t.Errorf("flags only: got %d keys, err %v", len(keys), err)
	}
}
