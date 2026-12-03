//go:build linux && !android

package teechannel

// This test uses the upstream IBM SOFTWARE TPM only. It creates no cloud or
// hardware key and supplies no production enrollment or trust decision.
import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tpm "github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/tpmutil"
)

func TestSoftwareTPMP384PolicyAndTLS(t *testing.T) {
	path := os.Getenv("IMORTAL_SOFTWARE_TPM_SOCKET")
	if path == "" {
		t.Skip("explicit disposable software TPM fixture not supplied")
	}
	directory := filepath.Dir(path)
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || filepath.Dir(directory) != "/var/tmp" ||
		!strings.HasPrefix(filepath.Base(directory), "imortal-channel-swtpm-") || filepath.Base(path) != "tpm.sock" {
		t.Fatal("private disposable fixture required")
	}
	marker, err := os.ReadFile(filepath.Join(directory, "fixture-kind.txt"))
	if err != nil || string(marker) != "disposable-software-tpm-only\n" {
		t.Fatal("fixture marker required")
	}
	device, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	device.SetDeadline(time.Now().Add(30 * time.Second))
	defer device.Close()
	b := Binding{Profile: P384CreationProfile, Handle: 0x81010003, Workload: [32]byte{1}, Bootstrap: [32]byte{2}}
	for i := 0; i < 10; i++ {
		value, err := tpm.ReadPCR(device, i, tpm.AlgSHA256)
		if err != nil {
			t.Fatal(err)
		}
		copy(b.BootPCRs[i][:], value)
	}
	b.Policy = PolicyDigest(b.BootPCRs)
	template := tpm.Public{Type: tpm.AlgECC, NameAlg: tpm.AlgSHA256, Attributes: tpm.KeyProp(0x400b2), AuthPolicy: b.Policy[:],
		ECCParameters: &tpm.ECCParams{Sign: &tpm.SigScheme{Alg: tpm.AlgECDSA, Hash: tpm.AlgSHA384}, CurveID: tpm.CurveNISTP384}}
	handle, _, creationData, creationHash, creationTicket, _, err := tpm.CreatePrimaryEx(device, tpm.HandleOwner, tpm.PCRSelection{}, "", "", template)
	if err != nil {
		t.Fatal(err)
	}
	defer tpm.FlushContext(device, handle)
	if err = tpm.EvictControl(device, "", tpm.HandleOwner, handle, tpmutil.Handle(b.Handle)); err != nil {
		t.Fatal(err)
	}
	public, name, _, err := tpm.ReadPublic(device, tpmutil.Handle(b.Handle))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := public.Encode()
	if err != nil {
		t.Fatal(err)
	}
	key, err := public.Key()
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	b.SPKI = sha256.Sum256(der)
	copy(b.Name[:], name)
	// Exercise a real P-384 AK quote on the disposable software TPM as well.
	// This is test-only origin and must never become independent enrollment.
	akTemplate := tpm.Public{Type: tpm.AlgECC, NameAlg: tpm.AlgSHA256, Attributes: tpm.KeyProp(0x50072),
		ECCParameters: &tpm.ECCParams{Sign: &tpm.SigScheme{Alg: tpm.AlgECDSA, Hash: tpm.AlgSHA384}, CurveID: tpm.CurveNISTP384}}
	akHandle, _, err := tpm.CreatePrimary(device, tpm.HandleOwner, tpm.PCRSelection{}, "", "", akTemplate)
	if err != nil {
		t.Fatal("software AK creation:", err)
	}
	akPublic, _, akQualified, err := tpm.ReadPublic(device, akHandle)
	if err != nil {
		t.Fatal(err)
	}
	akKey, err := akPublic.Key()
	if err != nil {
		t.Fatal(err)
	}
	akDER, err := x509.MarshalPKIXPublicKey(akKey)
	if err != nil {
		t.Fatal(err)
	}
	qualifier := sha256.Sum256([]byte("software-p384-quote-only"))
	quote, quoteSig, err := tpm.QuoteRaw(device, akHandle, "", "", qualifier[:], tpm.PCRSelection{Hash: tpm.AlgSHA256, PCRs: []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10}}, tpm.AlgNull)
	if err != nil {
		t.Fatal("software AK quote:", err)
	}
	// Ordinary Certify requires object authorization. A Sign-only channel policy
	// must not acquire a password bypass merely to make enrollment work.
	_, _, certifyErr := tpm.CertifyEx(device, "", "", tpmutil.Handle(b.Handle), akHandle, qualifier[:], tpm.SigScheme{Alg: tpm.AlgECDSA, Hash: tpm.AlgSHA384})
	if certifyErr == nil {
		t.Fatal("Sign-only channel accepted password Certify")
	}
	creationAttest, creationSig, err := tpm.CertifyCreation(device, "", tpmutil.Handle(b.Handle), akHandle, qualifier[:], creationHash, tpm.SigScheme{Alg: tpm.AlgECDSA, Hash: tpm.AlgSHA384}, creationTicket)
	if err != nil {
		t.Fatal("policy-only channel creation certification:", err)
	}
	badHash := append([]byte(nil), creationHash...)
	badHash[0] ^= 1
	if _, _, err = tpm.CertifyCreation(device, "", tpmutil.Handle(b.Handle), akHandle, qualifier[:], badHash, tpm.SigScheme{Alg: tpm.AlgECDSA, Hash: tpm.AlgSHA384}, creationTicket); err == nil {
		t.Fatal("altered creation hash accepted")
	}
	if path := os.Getenv("IMORTAL_TPM_PUBLIC_VECTOR"); path != "" {
		vector := map[string]any{"scope": "disposable-software-ak-only", "ak_spki_b64": base64.StdEncoding.EncodeToString(akDER), "qualified_name_hex": fmtHex(akQualified), "nonce_hex": fmtHex(qualifier[:]), "quote_b64": base64.StdEncoding.EncodeToString(quote), "signature_b64": base64.StdEncoding.EncodeToString(quoteSig), "password_certify_denied": true, "creation_data_b64": base64.StdEncoding.EncodeToString(creationData), "creation_hash_hex": fmtHex(creationHash), "creation_attestation_b64": base64.StdEncoding.EncodeToString(creationAttest), "creation_signature_b64": base64.StdEncoding.EncodeToString(creationSig), "hardware_acceptance": false}
		output, err := os.OpenFile(path+".p384-ak", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal(err)
		}
		err = json.NewEncoder(output).Encode(vector)
		output.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	if err = tpm.FlushContext(device, akHandle); err != nil {
		t.Fatal(err)
	}
	if err = tpm.FlushContext(device, handle); err != nil {
		t.Fatal(err)
	}
	device.Close()
	a := &authorityFixture{allowed: true, expected: b}
	backend := &deviceBackend{open: func() (io.ReadWriteCloser, error) {
		connection, err := net.DialTimeout("unix", path, 5*time.Second)
		if err == nil {
			connection.SetDeadline(time.Now().Add(5 * time.Second))
		}
		return connection, err
	}}
	signer, err := newSigner(context.Background(), b, a, backend)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("software-tpm-channel-interoperability-only")
	digest := sha512.Sum384(message)
	for _, options := range []crypto.SignerOpts{nil, crypto.SHA256, crypto.SHA512} {
		if _, err := signer.Sign(nil, digest[:], options); err != ErrDenied {
			t.Fatal("unsupported hash/options accepted")
		}
	}
	if _, err := signer.Sign(nil, digest[:32], crypto.SHA384); err != ErrDenied {
		t.Fatal("short digest accepted")
	}
	copyKey := signer.Public().(*ecdsa.PublicKey)
	copyKey.X.SetInt64(0)
	if signer.Public().(*ecdsa.PublicKey).X.Sign() == 0 {
		t.Fatal("public key alias escaped")
	}
	a.allowed = false
	if _, err := signer.Sign(nil, digest[:], crypto.SHA384); err != ErrDenied {
		t.Fatal("revoked channel accepted")
	}
	a.allowed = true
	signature, err := signer.Sign(nil, digest[:], crypto.SHA384)
	if err != nil {
		t.Fatal("actual TPM policy/sign command failed:", err)
	}
	server, client, _, _ := tlsConfigFixture(t, signer)
	se, ce, _ := handshake(server, client)
	if se != nil || ce != nil {
		t.Fatalf("TPM-backed fixture handshake failed: %v / %v", se, ce)
	}
	if path := os.Getenv("IMORTAL_TPM_PUBLIC_VECTOR"); path != "" {
		pcrs := map[string]string{}
		for i, pcr := range b.BootPCRs {
			pcrs[string(rune('0'+i))] = fmtHex(pcr[:])
		}
		vector := map[string]any{"scope": "software-tpm-public-interoperability-only", "profile": P384CreationProfile, "public_b64": base64.StdEncoding.EncodeToString(raw),
			"spki_sha256": fmtHex(b.SPKI[:]), "name_hex": fmtHex(b.Name[:]), "policy_sha256": fmtHex(b.Policy[:]), "boot_pcrs": pcrs,
			"message_b64": base64.StdEncoding.EncodeToString(message), "signature_b64": base64.StdEncoding.EncodeToString(signature), "hardware_acceptance": false}
		output, err := os.OpenFile(path+".p384", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal(err)
		}
		if err = json.NewEncoder(output).Encode(vector); err != nil {
			output.Close()
			t.Fatal(err)
		}
		output.Close()
	}
	mutation, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err = tpm.PCRExtend(mutation, 7, tpm.AlgSHA256, make([]byte, 32), ""); err != nil {
		mutation.Close()
		t.Fatal(err)
	}
	mutation.Close()
	if _, err = signer.Sign(nil, digest[:], crypto.SHA384); err != ErrDenied {
		t.Fatal("changed PCRs were accepted")
	}
}
