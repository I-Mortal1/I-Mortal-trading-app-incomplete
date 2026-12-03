//go:build linux && !android

package stagedreplay

import "crypto/sha256"

// NonceKey matches the native staged coordinator. The namespace is an enrolled,
// stable authority identifier, not a rotating signing key or wire-chosen value.
// No epoch/PID/request digest/expiry is included; burns are never reusable.
func NonceKey(namespace, nonce [32]byte) ([32]byte, error) {
	if namespace == ([32]byte{}) || nonce == ([32]byte{}) {
		return [32]byte{}, ErrDenied
	}
	message := append([]byte("I_MORTAL:STAGED-RECEIVER-NONCE-BURN:V1\x00"), namespace[:]...)
	message = append(message, nonce[:]...)
	return sha256.Sum256(message), nil
}
