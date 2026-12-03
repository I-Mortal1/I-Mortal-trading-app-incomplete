//go:build linux && !android

package teechannel

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

type capabilityIOFixture struct {
	closed atomic.Int32
	reads  atomic.Int32
	writes atomic.Int32
	fail   bool
	short  bool
}

func (f *capabilityIOFixture) Read(p []byte) (int, error) {
	f.reads.Add(1)
	if f.fail {
		return 0, io.ErrUnexpectedEOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	p[0] = 7
	return 1, nil
}
func (f *capabilityIOFixture) Write(p []byte) (int, error) {
	f.writes.Add(1)
	if f.fail {
		return 0, errors.New("fixture")
	}
	if f.short {
		return 0, nil
	}
	return len(p), nil
}
func (f *capabilityIOFixture) Close() error { f.closed.Add(1); return nil }
func capabilityFixture() (*ownedTPMDevice, *capabilityIOFixture) {
	f := &capabilityIOFixture{}
	return &ownedTPMDevice{file: f, check: func(context.Context) error { return nil }, slot: make(chan struct{}, 1)}, f
}
func TestTPMCapabilityLeaseLifetime(t *testing.T) {
	d, f := capabilityFixture()
	ctx := context.Background()
	a, err := d.acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.acquire(ctx); err == nil {
		t.Fatal("overlapping lease")
	}
	if _, err := a.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := a.Read(b[:]); err != nil || b[0] != 7 {
		t.Fatal("read failed")
	}
	a.Close()
	a.Close()
	if f.closed.Load() != 0 {
		t.Fatal("lease closed capability")
	}
	if _, err := a.Write([]byte{1}); err == nil {
		t.Fatal("closed lease used")
	}
	next, err := d.acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	next.Close()
	d.Close()
	d.Close()
	if f.closed.Load() != 1 {
		t.Fatal("close not exactly once")
	}
	if _, err := d.acquire(ctx); err == nil {
		t.Fatal("retired reopened")
	}
}
func TestTPMCapabilityUncertainIORetires(t *testing.T) {
	for _, mode := range []string{"read-error", "write-error", "short-write"} {
		t.Run(mode, func(t *testing.T) {
			d, f := capabilityFixture()
			a, _ := d.acquire(context.Background())
			f.fail = mode != "short-write"
			f.short = mode == "short-write"
			var err error
			if mode == "read-error" {
				_, err = a.Read(make([]byte, 1))
			} else {
				_, err = a.Write([]byte{1})
			}
			if err == nil || f.closed.Load() != 1 {
				t.Fatal("uncertain I/O retained")
			}
			a.Close()
			if _, err = d.acquire(context.Background()); err == nil {
				t.Fatal("reopened")
			}
		})
	}
}
func TestTPMCapabilityRevocationAndCancellation(t *testing.T) {
	for _, mode := range []string{"revoked", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			d, f := capabilityFixture()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			a, _ := d.acquire(ctx)
			if mode == "revoked" {
				d.check = func(context.Context) error { return ErrDenied }
			} else {
				cancel()
			}
			if _, err := a.Write([]byte{1}); err == nil {
				t.Fatal("invalid capability used")
			}
			if f.writes.Load() != 0 {
				t.Fatal("I/O after denial")
			}
			a.Close()
			d.Close()
		})
	}
}
func TestTPMCapabilityNoPathFallback(t *testing.T) {
	var fallback atomic.Int32
	d := &deviceBackend{acquire: func(context.Context) (io.ReadWriteCloser, error) { return nil, ErrDenied }, open: func() (io.ReadWriteCloser, error) { fallback.Add(1); return nil, ErrDenied }}
	if _, err := d.public(context.Background(), 0x81000001); err == nil || fallback.Load() != 0 {
		t.Fatal("ambient fallback")
	}
}
func TestTPMCapabilityRejectsAndConsumesRegularDescriptor(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "public-fixture")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	fd, err := unix.FcntlInt(file.Fd(), unix.F_DUPFD, 5)
	if err != nil {
		t.Fatal(err)
	}
	admission := &deviceAdmissionFixture{}
	signer, closer, err := NewWithTPMDevice(context.Background(), Binding{}, &authorityFixture{allowed: true}, fd, TPMDeviceIdentity{1, 1, 1}, admission)
	if admission.calls.Load() != 0 {
		t.Fatal("invalid descriptor reached device admission")
	}
	if err == nil || signer != nil || closer != nil {
		t.Fatal("unapproved descriptor accepted")
	}
	if _, err = unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != unix.EBADF {
		t.Fatal("denied descriptor not consumed")
	}
}
func TestTPMCapabilityProtectsReservedDescriptors(t *testing.T) {
	for fd := 0; fd < 5; fd++ {
		if signer, closer, err := NewWithTPMDevice(context.Background(), Binding{}, nil, fd, TPMDeviceIdentity{}, nil); err == nil || signer != nil || closer != nil {
			t.Fatal("reserved descriptor accepted")
		}
	}
}

type blockingCapabilityIOFixture struct {
	entered, release chan struct{}
	closed           atomic.Int32
}

func (f *blockingCapabilityIOFixture) Read([]byte) (int, error) { return 0, io.EOF }
func (f *blockingCapabilityIOFixture) Write(p []byte) (int, error) {
	close(f.entered)
	<-f.release
	return len(p), nil
}
func (f *blockingCapabilityIOFixture) Close() error { f.closed.Add(1); return nil }
func TestTPMCapabilityCloseWaitsForActiveIO(t *testing.T) {
	f := &blockingCapabilityIOFixture{entered: make(chan struct{}), release: make(chan struct{})}
	d := &ownedTPMDevice{file: f, check: func(context.Context) error { return nil }, slot: make(chan struct{}, 1)}
	lease, err := d.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	written := make(chan error, 1)
	go func() { _, err := lease.Write([]byte{1}); written <- err }()
	<-f.entered
	closed := make(chan struct{})
	go func() { lease.Close(); close(closed) }()
	select {
	case <-closed:
		t.Fatal("lease released while I/O active")
	case <-time.After(20 * time.Millisecond):
	}
	if _, err = d.acquire(context.Background()); err == nil {
		t.Fatal("second lease interleaved active I/O")
	}
	close(f.release)
	if err = <-written; err != nil {
		t.Fatal(err)
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("lease failed to release")
	}
	next, err := d.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	next.Close()
	d.Close()
	if f.closed.Load() != 1 {
		t.Fatal("resource close count")
	}
}
func TestTPMCapabilityAdmissionPanicRetires(t *testing.T) {
	d, f := capabilityFixture()
	d.check = func(context.Context) error { panic("public fixture") }
	if _, err := d.acquire(context.Background()); err == nil || f.closed.Load() != 1 {
		t.Fatal("panic did not retire")
	}
}

type deviceAdmissionFixture struct{ calls atomic.Int32 }

func (a *deviceAdmissionFixture) AuthorizeTPMDevice(context.Context, Binding, TPMDeviceIdentity) error {
	a.calls.Add(1)
	return nil
}
func TestTPMCapabilityDescriptorMetadata(t *testing.T) {
	good := unix.Stat_t{Dev: 1, Ino: 2, Rdev: 3, Mode: unix.S_IFCHR | 0660, Uid: 0, Nlink: 1}
	expected := TPMDeviceIdentity{1, 2, 3}
	if !tpmDescriptorMetadataMatches(good, unix.O_RDWR, 0, expected, true) || !tpmDescriptorMetadataMatches(good, unix.O_RDWR, unix.FD_CLOEXEC, expected, false) {
		t.Fatal("synthetic valid metadata rejected")
	}
	for _, name := range []string{"regular", "symlink", "fifo", "owner", "world-write", "setuid", "setgid", "sticky", "unlinked", "hardlink", "object-device", "inode", "device-number", "zero-object-pin", "zero-inode-pin", "zero-device-pin", "readonly", "writeonly", "append", "async", "direct", "nonblock", "path", "early-cloexec", "missing-cloexec", "unknown-fd-flag"} {
		t.Run(name, func(t *testing.T) {
			st, pins, flags, fdflags, inherited := good, expected, unix.O_RDWR, 0, true
			switch name {
			case "regular":
				st.Mode = unix.S_IFREG | 0660
			case "symlink":
				st.Mode = unix.S_IFLNK | 0660
			case "fifo":
				st.Mode = unix.S_IFIFO | 0660
			case "owner":
				st.Uid = 1
			case "world-write":
				st.Mode |= 0002
			case "setuid":
				st.Mode |= unix.S_ISUID
			case "setgid":
				st.Mode |= unix.S_ISGID
			case "sticky":
				st.Mode |= unix.S_ISVTX
			case "unlinked":
				st.Nlink = 0
			case "hardlink":
				st.Nlink = 2
			case "object-device":
				st.Dev++
			case "inode":
				st.Ino++
			case "device-number":
				st.Rdev++
			case "zero-object-pin":
				pins.ObjectDevice = 0
			case "zero-inode-pin":
				pins.Inode = 0
			case "zero-device-pin":
				pins.DeviceNumber = 0
			case "readonly":
				flags = unix.O_RDONLY
			case "writeonly":
				flags = unix.O_WRONLY
			case "append":
				flags |= unix.O_APPEND
			case "async":
				flags |= unix.O_ASYNC
			case "direct":
				flags |= unix.O_DIRECT
			case "nonblock":
				flags |= unix.O_NONBLOCK
			case "path":
				flags |= unix.O_PATH
			case "early-cloexec":
				fdflags = unix.FD_CLOEXEC
			case "missing-cloexec":
				inherited = false
			case "unknown-fd-flag":
				fdflags = 2
			}
			if tpmDescriptorMetadataMatches(st, flags, fdflags, pins, inherited) {
				t.Fatal("invalid metadata accepted")
			}
		})
	}
}

type deviceApprovalFunc func(context.Context, Binding, TPMDeviceIdentity) error

func (f deviceApprovalFunc) AuthorizeTPMDevice(ctx context.Context, b Binding, id TPMDeviceIdentity) error {
	return f(ctx, b, id)
}
func waitDeviceApprovalsEmpty(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for len(tpmDeviceApprovalSlots) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("device approval did not exit")
		}
		time.Sleep(time.Millisecond)
	}
}
func TestTPMCapabilityDeviceApprovalOutcomes(t *testing.T) {
	for _, mode := range []string{"approve", "deny", "panic", "bounded-deadline"} {
		t.Run(mode, func(t *testing.T) {
			a := deviceApprovalFunc(func(ctx context.Context, b Binding, id TPMDeviceIdentity) error {
				if mode == "panic" {
					panic("public fixture")
				}
				if mode == "deny" {
					return ErrDenied
				}
				if mode == "bounded-deadline" {
					deadline, ok := ctx.Deadline()
					if !ok || time.Until(deadline) > 5*time.Second {
						return ErrDenied
					}
				}
				return nil
			})
			err := authorizeTPMDevice(context.Background(), a, Binding{}, TPMDeviceIdentity{})
			if (mode == "approve" || mode == "bounded-deadline") != (err == nil) {
				t.Fatal("unexpected approval result")
			}
			waitDeviceApprovalsEmpty(t)
		})
	}
	if authorizeTPMDevice(nil, nil, Binding{}, TPMDeviceIdentity{}) != ErrDenied {
		t.Fatal("nil admitted")
	}
}
func TestTPMCapabilityDeviceApprovalCapacityAndLateDenial(t *testing.T) {
	waitDeviceApprovalsEmpty(t)
	release := make(chan struct{})
	entered := make(chan struct{}, tpmDeviceApprovalCapacity)
	returned := make(chan error, tpmDeviceApprovalCapacity)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := deviceApprovalFunc(func(context.Context, Binding, TPMDeviceIdentity) error { entered <- struct{}{}; <-release; return nil })
	defer func() { close(release); waitDeviceApprovalsEmpty(t) }()
	for i := 0; i < tpmDeviceApprovalCapacity; i++ {
		go func() { returned <- authorizeTPMDevice(ctx, a, Binding{}, TPMDeviceIdentity{}) }()
	}
	for i := 0; i < tpmDeviceApprovalCapacity; i++ {
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("callback failed to enter")
		}
	}
	cancel()
	for i := 0; i < tpmDeviceApprovalCapacity; i++ {
		select {
		case err := <-returned:
			if err != ErrDenied {
				t.Fatal("late callback accepted")
			}
		case <-time.After(time.Second):
			t.Fatal("caller stuck")
		}
	}
	if len(tpmDeviceApprovalSlots) != tpmDeviceApprovalCapacity {
		t.Fatal("running callback capacity recycled")
	}
	var calls atomic.Int32
	if authorizeTPMDevice(context.Background(), deviceApprovalFunc(func(context.Context, Binding, TPMDeviceIdentity) error { calls.Add(1); return nil }), Binding{}, TPMDeviceIdentity{}) != ErrDenied || calls.Load() != 0 {
		t.Fatal("overflow invoked callback")
	}
	if len(trustCallbackSlots) != 0 {
		t.Fatal("device pool consumed trust capacity")
	}
}
func TestTPMCapabilityDeviceApprovalDeadlineRetiresWithoutIO(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	defer func() { close(release); waitDeviceApprovalsEmpty(t) }()
	a := deviceApprovalFunc(func(context.Context, Binding, TPMDeviceIdentity) error { close(entered); <-release; return nil })
	d, f := capabilityFixture()
	d.check = func(ctx context.Context) error { return authorizeTPMDevice(ctx, a, Binding{}, TPMDeviceIdentity{}) }
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := d.acquire(ctx); done <- err }()
	<-entered
	select {
	case err := <-done:
		if err != ErrDenied {
			t.Fatal("deadline admitted")
		}
	case <-time.After(time.Second):
		t.Fatal("deadline blocked")
	}
	if !d.retired.Load() || f.closed.Load() != 1 || f.reads.Load() != 0 || f.writes.Load() != 0 {
		t.Fatal("deadline did not retire before I/O")
	}
}

type capabilityChannelApprovalFunc func(context.Context, Binding) error

func (f capabilityChannelApprovalFunc) AuthorizeChannel(ctx context.Context, b Binding) error {
	return f(ctx, b)
}
func TestTPMCapabilityCompositeChannelCapacity(t *testing.T) {
	waitTrustEmpty(t)
	d, f := capabilityFixture()
	defer d.Close()
	entered := make(chan struct{}, trustCallbackCapacity)
	release := make(chan struct{})
	var checks, calls atomic.Int32
	d.check = func(ctx context.Context) error {
		if checks.Add(1) <= trustCallbackCapacity {
			entered <- struct{}{}
			select {
			case <-release:
			case <-ctx.Done():
				return ErrDenied
			}
		}
		return nil
	}
	authority := deviceBoundAuthority{channel: capabilityChannelApprovalFunc(func(context.Context, Binding) error { calls.Add(1); return nil }), device: d}
	results := make(chan error, trustCallbackCapacity)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for i := 0; i < trustCallbackCapacity; i++ {
		go func() { results <- authorizeChannel(ctx, authority, Binding{}) }()
	}
	for i := 0; i < trustCallbackCapacity; i++ {
		select {
		case <-entered:
		case <-ctx.Done():
			close(release)
			t.Fatal("outer capacity not admitted")
		}
	}
	if len(trustCallbackSlots) != trustCallbackCapacity {
		close(release)
		t.Fatal("outer pool not saturated")
	}
	close(release)
	for i := 0; i < trustCallbackCapacity; i++ {
		select {
		case err := <-results:
			if err != nil {
				t.Fatal("nested slot caused denial")
			}
		case <-ctx.Done():
			t.Fatal("combined callback stalled")
		}
	}
	waitTrustEmpty(t)
	if calls.Load() != trustCallbackCapacity || f.reads.Load() != 0 || f.writes.Load() != 0 {
		t.Fatal("unexpected underlying calls or I/O")
	}
}
func TestTPMCapabilityCompositeChannelStallKeepsOuterSlot(t *testing.T) {
	waitTrustEmpty(t)
	d, f := capabilityFixture()
	defer d.Close()
	entered, release := make(chan struct{}), make(chan struct{})
	defer func() { close(release); waitTrustEmpty(t) }()
	authority := deviceBoundAuthority{channel: capabilityChannelApprovalFunc(func(context.Context, Binding) error { close(entered); <-release; return nil }), device: d}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- authorizeChannel(ctx, authority, Binding{}) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("channel not entered")
	}
	cancel()
	select {
	case err := <-result:
		if err != ErrDenied {
			t.Fatal("late channel approved")
		}
	case <-time.After(time.Second):
		t.Fatal("caller blocked")
	}
	if len(trustCallbackSlots) != 1 || f.reads.Load() != 0 || f.writes.Load() != 0 {
		t.Fatal("stalled slot released or I/O performed")
	}
}

func TestTPMCapabilitySignerAssociation(t *testing.T) {
	s, channelAuthority, backend, b := signerFixture(t)
	id := TPMDeviceIdentity{1, 2, 3}
	if s.HasTPMDevice(b, id) || s.CheckTPMDevice(context.Background(), b, id) != ErrDenied {
		t.Fatal("generic signer claimed device association")
	}
	d, f := capabilityFixture()
	defer d.Close()
	// Private software seam only: production installs this after actual TPM construction.
	s.deviceBinding = &signerTPMDeviceBinding{identity: id, retired: &d.retired, current: d.current}
	var checks atomic.Int32
	d.check = func(context.Context) error { checks.Add(1); return nil }
	if !s.HasTPMDevice(b, id) || checks.Load() != 0 {
		t.Fatal("association check performed callbacks")
	}
	if err := s.CheckTPMDevice(context.Background(), b, id); err != nil {
		t.Fatal(err)
	}
	altered := b
	altered.Workload[0] ^= 1
	if s.HasTPMDevice(altered, id) || s.HasTPMDevice(b, TPMDeviceIdentity{1, 2, 4}) || s.HasTPMDevice(b, TPMDeviceIdentity{}) {
		t.Fatal("mismatched association accepted")
	}
	channelAuthority.allowed = false
	if s.CheckTPMDevice(context.Background(), b, id) != ErrDenied {
		t.Fatal("channel revocation ignored")
	}
	channelAuthority.allowed = true
	d.Close()
	if s.HasTPMDevice(b, id) || s.CheckTPMDevice(context.Background(), b, id) != ErrDenied {
		t.Fatal("retired device accepted")
	}
	if backend.calls != 0 || f.reads.Load() != 0 || f.writes.Load() != 0 {
		t.Fatal("association signed or performed device I/O")
	}
}
