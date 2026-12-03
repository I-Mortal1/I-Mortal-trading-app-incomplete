//go:build linux && !android

// Public TPM2_TestParms queries only. No key handles, create/sign/export calls,
// enrollment, policy approval, network listener or activation capability.
// RSA2048 is a diagnostic control only, never a permitted production profile.
// Exponent zero is TPM's default encoding; compare with explicit 65537 without
// changing the production verifier or signer requirements.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"syscall"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func main() {
	fd, err := syscall.Open("/dev/tpmrm0", syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		fail()
		return
	}
	file := os.NewFile(uintptr(fd), "/dev/tpmrm0")
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		fail()
		return
	}
	device := transport.FromReadWriter(file)
	tests := map[string]bool{}
	diagnostics := map[string]any{}
	for _, bits := range []uint16{2048, 3072, 4096} {
		for _, exponent := range []uint32{0, 65537} {
			for _, scheme := range []tpm2.TPMAlgID{tpm2.TPMAlgRSAPSS, tpm2.TPMAlgRSASSA} {
				var details tpm2.TPMUAsymScheme
				if scheme == tpm2.TPMAlgRSAPSS {
					details = tpm2.NewTPMUAsymScheme(scheme, &tpm2.TPMSSigSchemeRSAPSS{HashAlg: tpm2.TPMAlgSHA256})
				} else {
					details = tpm2.NewTPMUAsymScheme(scheme, &tpm2.TPMSSigSchemeRSASSA{HashAlg: tpm2.TPMAlgSHA256})
				}
				_, err := (tpm2.TestParms{Parameters: tpm2.TPMTPublicParms{Type: tpm2.TPMAlgRSA,
					Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgRSA, &tpm2.TPMSRSAParms{
						Symmetric: tpm2.TPMTSymDefObject{Algorithm: tpm2.TPMAlgNull},
						Scheme:    tpm2.TPMTRSAScheme{Scheme: scheme, Details: details}, KeyBits: tpm2.TPMIRSAKeyBits(bits), Exponent: exponent})}}).Execute(device)
				name := fmt.Sprintf("rsa%d-exp%d", bits, exponent)
				if scheme == tpm2.TPMAlgRSAPSS {
					name += "-pss-sha256"
				} else {
					name += "-rsassa-sha256"
				}
				tests[name] = err == nil
				if err != nil {
					var rc tpm2.TPMRC
					if errors.As(err, &rc) {
						diagnostics[name] = map[string]any{"kind": "tpm-response", "code": uint32(rc), "description": rc.Error()}
					} else {
						diagnostics[name] = map[string]any{"kind": "transport-or-decoding-failure"}
					}
				}
			}
		}
	}
	for _, candidate := range []struct {
		name  string
		curve tpm2.TPMECCCurve
		hash  tpm2.TPMAlgID
	}{
		{"ecdsa-p256-sha256", tpm2.TPMECCNistP256, tpm2.TPMAlgSHA256},
		{"ecdsa-p384-sha384", tpm2.TPMECCNistP384, tpm2.TPMAlgSHA384},
		{"ecdsa-p521-sha512", tpm2.TPMECCNistP521, tpm2.TPMAlgSHA512},
	} {
		_, err := (tpm2.TestParms{Parameters: tpm2.TPMTPublicParms{Type: tpm2.TPMAlgECC,
			Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
				Symmetric: tpm2.TPMTSymDefObject{Algorithm: tpm2.TPMAlgNull},
				Scheme:    tpm2.TPMTECCScheme{Scheme: tpm2.TPMAlgECDSA, Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: candidate.hash})},
				CurveID:   candidate.curve, KDF: tpm2.TPMTKDFScheme{Scheme: tpm2.TPMAlgNull},
			})}}).Execute(device)
		tests[candidate.name] = err == nil
		if err != nil {
			var rc tpm2.TPMRC
			if errors.As(err, &rc) {
				diagnostics[candidate.name] = map[string]any{"kind": "tpm-response", "code": uint32(rc), "description": rc.Error()}
			} else {
				diagnostics[candidate.name] = map[string]any{"kind": "transport-or-decoding-failure"}
			}
		}
	}
	json.NewEncoder(os.Stdout).Encode(map[string]any{"scope": "public-TPM2-TestParms-observation-only", "parameter_tests_accepted": tests,
		"diagnostic_controls_only": true, "diagnostics": diagnostics, "false_means_rejected_or_unverified": true, "keys_created": false, "signing_performed": false,
		"hardware_attestation_verified": false, "production_authorized": false, "live_signing_enabled": false})
}

func fail() {
	json.NewEncoder(os.Stdout).Encode(map[string]any{"error": "TPM_PUBLIC_PARAMETER_PROBE_UNAVAILABLE", "production_authorized": false})
	os.Exit(2)
}
