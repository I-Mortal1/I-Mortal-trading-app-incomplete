//go:build linux && !android

package teechannel

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"io"
	"math/big"
	"os"
	"syscall"

	tpm "github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/tpmutil"
)

// Kernel TPM I/O must additionally be supervised by the deployed worker's
// process lifetime limit. Context cancellation withholds late output; it cannot
// promise to cancel a stalled kernel TPM command. There is no installed worker.
type deviceBackend struct {
	open    func() (io.ReadWriteCloser, error)
	acquire func(context.Context) (io.ReadWriteCloser, error)
}

func (d *deviceBackend) connection(ctx context.Context) (io.ReadWriteCloser, error) {
	if d == nil || ctx == nil || ctx.Err() != nil {
		return nil, ErrDenied
	}
	if d.acquire != nil {
		return d.acquire(ctx)
	}
	if d.open == nil {
		return nil, ErrDenied
	}
	return d.open()
}
func platformBackend() backend { return &deviceBackend{open: openTPM} }

func openTPM() (io.ReadWriteCloser, error) {
	fd, err := syscall.Open("/dev/tpmrm0", syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrDenied
	}
	file := os.NewFile(uintptr(fd), "/dev/tpmrm0")
	info, err := file.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		file.Close()
		return nil, ErrDenied
	}
	return file, nil
}

func (d *deviceBackend) public(ctx context.Context, handle uint32) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, ErrDenied
	}
	connection, err := d.connection(ctx)
	if err != nil {
		return nil, ErrDenied
	}
	defer connection.Close()
	public, name, _, err := tpm.ReadPublic(connection, tpmutil.Handle(handle))
	if err != nil {
		return nil, ErrDenied
	}
	raw, err := public.Encode()
	sum := sha256.Sum256(raw)
	if err != nil || ctx.Err() != nil || !bytes.Equal(name, append([]byte{0, 0x0b}, sum[:]...)) {
		return nil, ErrDenied
	}
	return raw, nil
}

func (d *deviceBackend) sign(ctx context.Context, b Binding, digest [32]byte, authorize func() error) ([]byte, error) {
	if requireTreasuryJITSigningAdmission() != nil {
		return nil, ErrDenied
	}
	if b.Profile != Profile {
		return nil, ErrDenied
	}
	return d.signDigest(ctx, b, digest[:], authorize)
}
func (d *deviceBackend) signP384(ctx context.Context, b Binding, digest []byte, authorize func() error) ([]byte, error) {
	if requireTreasuryJITSigningAdmission() != nil {
		return nil, ErrDenied
	}
	if !isP384(b.Profile) || len(digest) != 48 {
		return nil, ErrDenied
	}
	return d.signDigest(ctx, b, bytes.Clone(digest), authorize)
}
func (d *deviceBackend) signDigest(ctx context.Context, b Binding, digest []byte, authorize func() error) ([]byte, error) {
	if requireTreasuryJITSigningAdmission() != nil {
		return nil, ErrDenied
	}
	if ctx.Err() != nil || authorize == nil {
		return nil, ErrDenied
	}
	connection, err := d.connection(ctx)
	if err != nil {
		return nil, ErrDenied
	}
	defer connection.Close()
	public, _, _, err := tpm.ReadPublic(connection, tpmutil.Handle(b.Handle))
	if err != nil {
		return nil, ErrDenied
	}
	raw, err := public.Encode()
	if err != nil {
		return nil, ErrDenied
	}
	if _, err = checkAnyPublic(raw, b); err != nil {
		return nil, ErrDenied
	}
	nonce := make([]byte, 32)
	if _, err = rand.Read(nonce); err != nil {
		return nil, ErrDenied
	}
	session, _, err := tpm.StartAuthSession(connection, tpm.HandleNull, tpm.HandleNull, nonce, nil, tpm.SessionPolicy, tpm.AlgNull, tpm.AlgSHA256)
	if err != nil {
		return nil, ErrDenied
	}
	defer tpm.FlushContext(connection, session)
	var pcrs []byte
	for _, value := range b.BootPCRs {
		pcrs = append(pcrs, value[:]...)
	}
	expected := sha256.Sum256(pcrs)
	if err = tpm.PolicyPCR(connection, session, expected[:], tpm.PCRSelection{Hash: tpm.AlgSHA256, PCRs: []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}}); err != nil {
		return nil, ErrDenied
	}
	if err = tpm.PolicyCommandCode(connection, session, tpm.CmdSign); err != nil {
		return nil, ErrDenied
	}
	policy, err := tpm.PolicyGetDigest(connection, session)
	if err != nil || !bytes.Equal(policy, b.Policy[:]) || ctx.Err() != nil || authorize() != nil || ctx.Err() != nil {
		return nil, ErrDenied
	}
	scheme := &tpm.SigScheme{Alg: tpm.AlgRSAPSS, Hash: tpm.AlgSHA256}
	if isP384(b.Profile) {
		scheme = &tpm.SigScheme{Alg: tpm.AlgECDSA, Hash: tpm.AlgSHA384}
	}
	signature, err := tpm.SignWithSession(connection, session, tpmutil.Handle(b.Handle), "", digest[:], nil, scheme)
	if isP384(b.Profile) {
		if err != nil || ctx.Err() != nil || signature == nil || signature.Alg != tpm.AlgECDSA || signature.ECC == nil || signature.ECC.HashAlg != tpm.AlgSHA384 || signature.ECC.R == nil || signature.ECC.S == nil {
			return nil, ErrDenied
		}
		return asn1.Marshal(struct{ R, S *big.Int }{signature.ECC.R, signature.ECC.S})
	}
	if err != nil || ctx.Err() != nil || signature == nil || signature.Alg != tpm.AlgRSAPSS || signature.RSA == nil || signature.RSA.HashAlg != tpm.AlgSHA256 {
		return nil, ErrDenied
	}
	return bytes.Clone(signature.RSA.Signature), nil
}
