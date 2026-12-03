package teechannel

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
)

// Fields are declared in canonical JSON order. Re-encoding must equal the exact
// native request: duplicate/unknown fields, whitespace and escaped data deny.
type registryRecord struct {
	Authorization string `json:"authorization_digest"`
	Engine        string `json:"engine_binding"`
	Enrollment    string `json:"enrollment_operation_digest"`
	Key           string `json:"key_ref"`
	Version       int    `json:"protocol_version"`
	Public        string `json:"public_key"`
	Purpose       int    `json:"purpose"`
	Receipt       string `json:"receipt_key_ref"`
	ReceiptPublic string `json:"receipt_public_key_digest"`
	Envelope      string `json:"reference_envelope_digest"`
	Scope         string `json:"scope_digest"`
}
type registryRequest struct {
	Action   string         `json:"action"`
	Engine   string         `json:"engine_binding"`
	Nonce    string         `json:"nonce"`
	Protocol string         `json:"protocol"`
	Record   registryRecord `json:"record"`
}

func registryRequestValid(raw []byte, engine [32]byte) bool {
	if len(raw) == 0 || len(raw) > 2048 {
		return false
	}
	var request registryRequest
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&request) != nil || request.Protocol != "imortal-native-reference-request-v1" ||
		(request.Action != "commit" && request.Action != "current") || request.Engine != hex.EncodeToString(engine[:]) ||
		request.Record.Engine != request.Engine || request.Record.Version != 1 || (request.Record.Purpose != 1 && request.Record.Purpose != 2) || request.Record.Key == request.Record.Receipt {
		return false
	}
	for _, value := range []string{request.Engine, request.Nonce, request.Record.Authorization, request.Record.Enrollment, request.Record.Key,
		request.Record.Public, request.Record.Receipt, request.Record.ReceiptPublic, request.Record.Envelope, request.Record.Scope} {
		decoded, err := hex.DecodeString(value)
		if err != nil || len(decoded) != 32 || hex.EncodeToString(decoded) != value || bytes.Equal(decoded, make([]byte, 32)) {
			return false
		}
	}
	encoded, err := json.Marshal(request)
	return err == nil && bytes.Equal(encoded, raw)
}
