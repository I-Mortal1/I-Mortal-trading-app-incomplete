// Package mailboxinput validates I_Mortal PUBLIC mailbox frame headers only.
// It supplies no credential reader, transport, authority, storage or signer.
package mailboxinput

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

const Protocol = "imortal-mailbox-input-v1"
const MaxHeaderBytes = 65536

var ErrInvalid = errors.New("MAILBOX_PUBLIC_HEADER_REJECTED")

// Expected is independently supplied public scope metadata, never authority.
// Comparing these digests does not authenticate a caller, root or runtime.
type Expected struct {
	IntentRef     string
	BindingDigest string
}

// Observation is untrusted parsed metadata. No success flag grants permission
// to read credentials: the admitted factory must separately recheck root,
// peer/session, purpose, one-use grant, lifetime and worker identity first.
type Observation struct {
	DeclaredPasswordBytes int
}

func digest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// ParsePublicHeader accepts the existing Python receiver's exact four-field
// schema. Raw must contain ONLY public JSON, not a password or combined stream.
// Callers keep the input stable for this call; no caller bytes are retained.
func ParsePublicHeader(expected Expected, raw []byte) (Observation, error) {
	deny := func() (Observation, error) { return Observation{}, ErrInvalid }
	if !digest(expected.IntentRef) || !digest(expected.BindingDigest) || len(raw) < 2 || len(raw) > MaxHeaderBytes || !utf8.Valid(raw) {
		return deny()
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return deny()
	}
	seen := make(map[string]bool, 4)
	count := 0
	for d.More() {
		keyToken, err := d.Token()
		if err != nil {
			return deny()
		}
		key, ok := keyToken.(string)
		if !ok || seen[key] || len(seen) >= 4 {
			return deny()
		}
		seen[key] = true
		value, err := d.Token()
		if err != nil {
			return deny()
		}
		switch key {
		case "protocol":
			if text, ok := value.(string); !ok || text != Protocol {
				return deny()
			}
		case "intent_ref":
			if text, ok := value.(string); !ok || text != expected.IntentRef {
				return deny()
			}
		case "binding_digest":
			if text, ok := value.(string); !ok || text != expected.BindingDigest {
				return deny()
			}
		case "password_bytes":
			number, ok := value.(json.Number)
			if !ok {
				return deny()
			}
			// Python rejects bool/float: accept decimal integers only, 1..512.
			text := number.String()
			if len(text) < 1 || len(text) > 3 {
				return deny()
			}
			for _, c := range text {
				if c < '0' || c > '9' {
					return deny()
				}
				count = count*10 + int(c-'0')
			}
			if count < 1 || count > 512 {
				return deny()
			}
		default:
			return deny()
		}
	}
	token, err = d.Token()
	if err != nil || token != json.Delim('}') || len(seen) != 4 {
		return deny()
	}
	if _, err = d.Token(); err != io.EOF {
		return deny()
	}
	return Observation{DeclaredPasswordBytes: count}, nil
}

// ParsePublicFrame requires exactly one four-byte-length-prefixed PUBLIC header.
// Extra bytes (including any appended credential payload) are always rejected.
// A real transport must bound the length BEFORE allocating or reading a header.
func ParsePublicFrame(expected Expected, frame []byte) (Observation, error) {
	if len(frame) < 4 || len(frame) > MaxHeaderBytes+4 {
		return Observation{}, ErrInvalid
	}
	n := binary.BigEndian.Uint32(frame[:4])
	if n < 1 || n > MaxHeaderBytes || int(n) != len(frame)-4 {
		return Observation{}, ErrInvalid
	}
	return ParsePublicHeader(expected, frame[4:])
}
