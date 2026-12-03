//go:build linux && !android

package teechannel

// This test uses the upstream IBM SOFTWARE TPM only. It creates no cloud or
// hardware key and supplies no production enrollment or trust decision.
import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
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

type retainedSimulator struct{ io.ReadWriter }

func (retainedSimulator) Close() error { return nil }

func TestSoftwareTPMPolicySessionAndActualTLSHandshake(t *testing.T) {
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
	b := Binding{Profile: Profile, Handle: 0x81010002, Workload: [32]byte{1}, Bootstrap: [32]byte{2}}
	for i := 0; i < 10; i++ {
		value, err := tpm.ReadPCR(device, i, tpm.AlgSHA256)
		if err != nil {
			t.Fatal(err)
		}
		copy(b.BootPCRs[i][:], value)
	}
	b.Policy = PolicyDigest(b.BootPCRs)
	template := tpm.Public{Type: tpm.AlgRSA, NameAlg: tpm.AlgSHA256, Attributes: tpm.KeyProp(0x400b2), AuthPolicy: b.Policy[:],
		RSAParameters: &tpm.RSAParams{Sign: &tpm.SigScheme{Alg: tpm.AlgRSAPSS, Hash: tpm.AlgSHA256}, KeyBits: 3072, ExponentRaw: 65537}}
	handle, _, err := tpm.CreatePrimary(device, tpm.HandleOwner, tpm.PCRSelection{}, "", "", template)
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
	digest := sha256.Sum256(message)
	signature, err := signer.Sign(nil, digest[:], &rsa.PSSOptions{SaltLength: 32, Hash: crypto.SHA256})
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
		vector := map[string]any{"scope": "software-tpm-public-interoperability-only", "profile": Profile, "public_b64": base64.StdEncoding.EncodeToString(raw),
			"spki_sha256": fmtHex(b.SPKI[:]), "name_hex": fmtHex(b.Name[:]), "policy_sha256": fmtHex(b.Policy[:]), "boot_pcrs": pcrs,
			"message_b64": base64.StdEncoding.EncodeToString(message), "signature_b64": base64.StdEncoding.EncodeToString(signature), "hardware_acceptance": false}
		output, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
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
	if _, err = signer.Sign(nil, digest[:], &rsa.PSSOptions{SaltLength: 32, Hash: crypto.SHA256}); err != ErrDenied {
		t.Fatal("changed PCRs were accepted")
	}
}

func fmtHex(raw []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(raw)*2)
	for i, v := range raw {
		out[2*i] = digits[v>>4]
		out[2*i+1] = digits[v&15]
	}
	return string(out)
}
