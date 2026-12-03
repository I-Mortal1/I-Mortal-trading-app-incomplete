//go:build !linux || android

package teechannel

// The SNP service backend targets Linux. Other hosts fail closed; client
// platform support does not imply a software or foreign-TPM signing fallback.
func platformBackend() backend { return nil }
