package mailboxinput

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
)

func publicHeader(n string) []byte {
	return []byte(`{"binding_digest":"` + strings.Repeat("b", 64) + `","intent_ref":"` + strings.Repeat("a", 64) + `","password_bytes":` + n + `,"protocol":"` + Protocol + `"}`)
}
func TestPublicMailboxHeader(t *testing.T) {
	expected := Expected{strings.Repeat("a", 64), strings.Repeat("b", 64)}
	for _, n := range []string{"1", "8", "512"} {
		t.Run("valid-"+n, func(t *testing.T) {
			raw := publicHeader(n)
			before := bytes.Clone(raw)
			row, err := ParsePublicHeader(expected, raw)
			if err != nil || row.DeclaredPasswordBytes < 1 || !bytes.Equal(before, raw) {
				t.Fatal("public header rejected or mutated")
			}
			frame := make([]byte, 4+len(raw))
			binary.BigEndian.PutUint32(frame, uint32(len(raw)))
			copy(frame[4:], raw)
			if other, err := ParsePublicFrame(expected, frame); err != nil || other != row {
				t.Fatal("frame mismatch")
			}
		})
	}
	for _, n := range []string{"0", "513", "-1", "true", "false", "null", "1.0", "1e0", "\"8\"", "[]", "{}", "01", "100000000000000000000000000"} {
		t.Run("invalid-count-"+n, func(t *testing.T) {
			if row, err := ParsePublicHeader(expected, publicHeader(n)); err != ErrInvalid || row != (Observation{}) {
				t.Fatal("invalid count accepted")
			}
		})
	}
	base := publicHeader("8")
	bad := map[string][]byte{
		"empty": nil, "array": []byte(`[]`), "missing": []byte(`{}`), "oversize": bytes.Repeat([]byte(" "), MaxHeaderBytes+1),
		"trailing-value": append(bytes.Clone(base), []byte(` {}`)...), "trailing-bytes": append(bytes.Clone(base), []byte("untrusted-data")...),
		"invalid-utf8":      append(bytes.Clone(base), 0xff),
		"unknown":           []byte(strings.Replace(string(base), `"password_bytes":8`, `"extra":0,"password_bytes":8`, 1)),
		"duplicate":         []byte(strings.Replace(string(base), `"password_bytes":8`, `"password_bytes":8,"password_bytes":8`, 1)),
		"escaped-duplicate": []byte(strings.Replace(string(base), `"password_bytes":8`, `"password_bytes":8,"password\u005fbytes":8`, 1)),
		"wrong-intent":      []byte(strings.Replace(string(base), strings.Repeat("a", 64), strings.Repeat("c", 64), 1)),
		"wrong-binding":     []byte(strings.Replace(string(base), strings.Repeat("b", 64), strings.Repeat("c", 64), 1)),
		"wrong-protocol":    []byte(strings.Replace(string(base), Protocol, "imortal-uniswap-input-v1", 1)),
	}
	for name, raw := range bad {
		t.Run(name, func(t *testing.T) {
			if row, err := ParsePublicHeader(expected, raw); err != ErrInvalid || row != (Observation{}) {
				t.Fatal("malformed public header accepted")
			}
		})
	}
	t.Run("untrusted-expectation", func(t *testing.T) {
		for _, e := range []Expected{{"", expected.BindingDigest}, {strings.Repeat("A", 64), expected.BindingDigest}, {expected.IntentRef, ";command"}} {
			if _, err := ParsePublicHeader(e, base); err != ErrInvalid {
				t.Fatal("malformed expected metadata accepted")
			}
		}
	})
	t.Run("exact-public-frame", func(t *testing.T) {
		for _, n := range []uint32{0, 1, MaxHeaderBytes + 1, ^uint32(0)} {
			f := make([]byte, 4+len(base))
			binary.BigEndian.PutUint32(f, n)
			copy(f[4:], base)
			if _, err := ParsePublicFrame(expected, f); err != ErrInvalid {
				t.Fatal("wrong frame size accepted")
			}
		}
		f := make([]byte, 4+len(base)+1)
		binary.BigEndian.PutUint32(f, uint32(len(base)))
		copy(f[4:], base)
		if _, err := ParsePublicFrame(expected, f); err != ErrInvalid {
			t.Fatal("payload mixed into public frame")
		}
	})
	t.Run("existing-python-json-order", func(t *testing.T) {
		var fields map[string]any
		if json.Unmarshal(base, &fields) != nil {
			t.Fatal("fixture")
		}
		raw, _ := json.Marshal(fields)
		if row, err := ParsePublicHeader(expected, raw); err != nil || row.DeclaredPasswordBytes != 8 {
			t.Fatal("canonical Python shape rejected")
		}
	})
}
