package teechannel

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

// I_Mortal public JSON/digest fixtures only: no keys, certificates, providers or sockets.
func publicRegistryRequest(t *testing.T) (registryRequest, [32]byte) {
	t.Helper()
	var engine [32]byte
	for i := range engine {
		engine[i] = 0x11
	}
	digest := func(value string) string { return strings.Repeat(value, 32) }
	r := registryRequest{Action: "current", Engine: hex.EncodeToString(engine[:]), Nonce: digest("22"), Protocol: "imortal-native-reference-request-v1"}
	r.Record = registryRecord{Authorization: digest("33"), Engine: r.Engine, Enrollment: digest("44"), Key: digest("55"), Version: 1, Public: digest("66"), Purpose: 1, Receipt: digest("77"), ReceiptPublic: digest("88"), Envelope: digest("99"), Scope: digest("aa")}
	return r, engine
}

func TestI_MortalRegistryCanonicalPublicCases(t *testing.T) {
	for _, action := range []string{"current", "commit"} {
		for _, purpose := range []int{1, 2} {
			r, engine := publicRegistryRequest(t)
			r.Action = action
			r.Record.Purpose = purpose
			raw, err := json.Marshal(r)
			if err != nil || !registryRequestValid(raw, engine) {
				t.Fatal("canonical public request denied")
			}
		}
	}
}

func TestI_MortalRegistryRejectsAmbiguousWire(t *testing.T) {
	r, engine := publicRegistryRequest(t)
	raw, _ := json.Marshal(r)
	cases := map[string][]byte{
		"empty": nil, "oversize": bytes.Repeat([]byte("x"), 2049),
		"leading-space": append([]byte(" "), raw...), "trailing-space": append(bytes.Clone(raw), ' '),
		"second-document": append(bytes.Clone(raw), []byte("{}")...), "nul": append(bytes.Clone(raw), 0),
		"bom":               append([]byte{0xef, 0xbb, 0xbf}, raw...),
		"unknown-field":     bytes.Replace(raw, []byte(`{"action":`), []byte(`{"shell":"ignored-data","action":`), 1),
		"duplicate-field":   bytes.Replace(raw, []byte(`{"action":`), []byte(`{"action":"commit","action":`), 1),
		"nested-unknown":    bytes.Replace(raw, []byte(`"record":{`), []byte(`"record":{"script":"ignored-data",`), 1),
		"nested-duplicate":  bytes.Replace(raw, []byte(`"purpose":1`), []byte(`"purpose":2,"purpose":1`), 1),
		"escaped-action":    bytes.Replace(raw, []byte(`"current"`), []byte(`"\u0063urrent"`), 1),
		"wrong-string-type": bytes.Replace(raw, []byte(`"current"`), []byte(`true`), 1),
		"null-record":       []byte(`{"record":null}`),
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if registryRequestValid(body, engine) {
				t.Fatal("ambiguous wire accepted")
			}
		})
	}
}

func TestI_MortalRegistryRejectsWrongBinding(t *testing.T) {
	mutations := map[string]func(*registryRequest){
		"action":               func(r *registryRequest) { r.Action = "sign" },
		"protocol":             func(r *registryRequest) { r.Protocol = "other" },
		"version":              func(r *registryRequest) { r.Record.Version = 2 },
		"purpose":              func(r *registryRequest) { r.Record.Purpose = 3 },
		"record-engine":        func(r *registryRequest) { r.Record.Engine = strings.Repeat("bb", 32) },
		"same-key-and-receipt": func(r *registryRequest) { r.Record.Key = r.Record.Receipt },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			r, engine := publicRegistryRequest(t)
			mutate(&r)
			raw, _ := json.Marshal(r)
			if registryRequestValid(raw, engine) {
				t.Fatal("wrong binding accepted")
			}
		})
	}
	r, engine := publicRegistryRequest(t)
	raw, _ := json.Marshal(r)
	engine[0] ^= 1
	if registryRequestValid(raw, engine) {
		t.Fatal("wrong expected engine accepted")
	}
}

func TestI_MortalRegistryRejectsEveryInvalidDigest(t *testing.T) {
	fields := []string{"engine", "nonce", "authorization", "enrollment", "key", "public", "receipt", "receipt-public", "envelope", "scope"}
	for _, field := range fields {
		for _, value := range []string{strings.Repeat("00", 32), strings.Repeat("ff", 31), strings.Repeat("FF", 32), strings.Repeat("gg", 32)} {
			t.Run(field+"/"+value[:2], func(t *testing.T) {
				r, engine := publicRegistryRequest(t)
				switch field {
				case "engine":
					r.Engine = value
					r.Record.Engine = value
				case "nonce":
					r.Nonce = value
				case "authorization":
					r.Record.Authorization = value
				case "enrollment":
					r.Record.Enrollment = value
				case "key":
					r.Record.Key = value
				case "public":
					r.Record.Public = value
				case "receipt":
					r.Record.Receipt = value
				case "receipt-public":
					r.Record.ReceiptPublic = value
				case "envelope":
					r.Record.Envelope = value
				case "scope":
					r.Record.Scope = value
				}
				raw, _ := json.Marshal(r)
				if registryRequestValid(raw, engine) {
					t.Fatal("invalid digest accepted")
				}
			})
		}
	}
}
