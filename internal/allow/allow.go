// Package allow loads the WireGuard public keys wpex accepts handshakes for.
package allow

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"strings"
)

// ParseKey decodes one base64 WireGuard public key.
func ParseKey(s string) ([]byte, error) {
	k, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(k) != 32 {
		return nil, fmt.Errorf("invalid wireguard public key: '%s'", s)
	}
	return k, nil
}

// Parse reads one key per line. Blank lines and lines starting with '#'
// are ignored. Any invalid key fails the whole read, so a half-written or
// mistyped file never replaces a working key set.
func Parse(r io.Reader) ([][]byte, error) {
	var keys [][]byte
	scanner := bufio.NewScanner(r)
	line := 0
	for scanner.Scan() {
		line++
		s := strings.TrimSpace(scanner.Text())
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		k, err := ParseKey(s)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		keys = append(keys, k)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return keys, nil
}

// Loader returns the keys from --allow flags plus, if file is set, the
// keys in that file, read afresh on every call (wpex calls it at startup
// and on SIGHUP).
//
// A file that yields no keys is an error: with no keys wpex relays for
// anyone (an open amplifier), so emptying the file must not silently
// switch an allowlisted relay to that.
func Loader(flagKeys []string, file string) (func() ([][]byte, error), error) {
	var fixed [][]byte
	for _, s := range flagKeys {
		k, err := ParseKey(s)
		if err != nil {
			return nil, err
		}
		fixed = append(fixed, k)
	}
	return func() ([][]byte, error) {
		keys := append([][]byte(nil), fixed...)
		if file == "" {
			return keys, nil
		}
		f, err := os.Open(file)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		fromFile, err := Parse(f)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		if len(fromFile) == 0 {
			return nil, fmt.Errorf("%s: no keys (refusing to relay for anyone)", file)
		}
		return append(keys, fromFile...), nil
	}, nil
}
