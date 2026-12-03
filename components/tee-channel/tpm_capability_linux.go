//go:build linux && !android

package teechannel

import (
	"context"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"sync"
	"sync/atomic"
)

type ownedTPMDevice struct {
	file    io.ReadWriteCloser
	check   func(context.Context) error
	slot    chan struct{}
	retired atomic.Bool
	once    sync.Once
}

func (d *ownedTPMDevice) Close() error {
	if d == nil {
		return ErrDenied
	}
	d.retired.Store(true)
	var err error
	d.once.Do(func() { err = d.file.Close() })
	return err
}
func (d *ownedTPMDevice) current(ctx context.Context) (err error) {
	defer func() {
		if recover() != nil {
			d.Close()
			err = ErrDenied
		}
	}()
	if d == nil || ctx == nil || ctx.Err() != nil || d.retired.Load() || d.check == nil {
		return ErrDenied
	}
	if d.check(ctx) != nil || ctx.Err() != nil || d.retired.Load() {
		d.Close()
		return ErrDenied
	}
	return nil
}
func (d *ownedTPMDevice) acquire(ctx context.Context) (io.ReadWriteCloser, error) {
	if d == nil || ctx == nil || ctx.Err() != nil {
		return nil, ErrDenied
	}
	select {
	case d.slot <- struct{}{}:
	default:
		return nil, ErrDenied
	}
	if d.current(ctx) != nil {
		<-d.slot
		return nil, ErrDenied
	}
	return &ownedTPMLease{owner: d, ctx: ctx}, nil
}

type ownedTPMLease struct {
	mu     sync.Mutex
	owner  *ownedTPMDevice
	ctx    context.Context
	closed atomic.Bool
}

func (l *ownedTPMLease) Close() error {
	if l == nil || l.owner == nil {
		return ErrDenied
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed.CompareAndSwap(false, true) {
		<-l.owner.slot
	}
	return nil
}
func (l *ownedTPMLease) Read(p []byte) (int, error) {
	if l == nil || l.owner == nil {
		return 0, ErrDenied
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed.Load() || l.owner.current(l.ctx) != nil {
		return 0, ErrDenied
	}
	n, err := l.owner.file.Read(p)
	if err != nil || len(p) > 0 && n == 0 || l.owner.current(l.ctx) != nil {
		l.owner.Close()
		return 0, ErrDenied
	}
	return n, nil
}
func (l *ownedTPMLease) Write(p []byte) (int, error) {
	if l == nil || l.owner == nil {
		return 0, ErrDenied
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed.Load() || l.owner.current(l.ctx) != nil {
		return 0, ErrDenied
	}
	n, err := l.owner.file.Write(p)
	if err != nil || n != len(p) || l.owner.current(l.ctx) != nil {
		l.owner.Close()
		return 0, ErrDenied
	}
	return n, nil
}

type deviceBoundAuthority struct {
	channel Authority
	device  *ownedTPMDevice
}

// Only installed as Signer.authority: authorizeChannel supplies the outer bounded
// trust slot. Calling the underlying authority here must not reserve it again.
func (a deviceBoundAuthority) AuthorizeChannel(ctx context.Context, b Binding) error {
	if a.channel == nil || a.device.current(ctx) != nil || a.channel.AuthorizeChannel(ctx, b) != nil || a.device.current(ctx) != nil {
		return ErrDenied
	}
	return nil
}

// Pure predicate for adversarial metadata tests; production obtains every value
// from the kernel, never from caller-supplied stat/flag structures.
func tpmDescriptorMetadataMatches(st unix.Stat_t, flags, descriptorFlags int, expected TPMDeviceIdentity, inherited bool) bool {
	requiredDescriptorFlags := unix.FD_CLOEXEC
	if inherited {
		requiredDescriptorFlags = 0
	}
	return expected.ObjectDevice != 0 && expected.Inode != 0 && expected.DeviceNumber != 0 &&
		flags&unix.O_ACCMODE == unix.O_RDWR && flags&(unix.O_PATH|unix.O_NONBLOCK|unix.O_APPEND|unix.O_ASYNC|unix.O_DIRECT) == 0 &&
		descriptorFlags == requiredDescriptorFlags && st.Mode&unix.S_IFMT == unix.S_IFCHR && st.Uid == 0 && st.Nlink == 1 &&
		st.Mode&(unix.S_ISUID|unix.S_ISGID|unix.S_ISVTX|0002) == 0 &&
		uint64(st.Dev) == expected.ObjectDevice && st.Ino == expected.Inode && uint64(st.Rdev) == expected.DeviceNumber
}
func validateTPMDescriptor(fd int, expected TPMDeviceIdentity, inherited bool) error {
	var st unix.Stat_t
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	descriptorFlags, e := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil || e != nil || unix.Fstat(fd, &st) != nil || !tpmDescriptorMetadataMatches(st, flags, descriptorFlags, expected, inherited) {
		return ErrDenied
	}
	return nil
}
func newWithTPMDevice(ctx context.Context, b Binding, a Authority, fd int, expected TPMDeviceIdentity, admission TPMDeviceAuthority) (*Signer, io.Closer, error) {
	if fd < 5 {
		return nil, nil, ErrDenied
	}
	file := os.NewFile(uintptr(fd), "inherited-tpm-capability")
	if file == nil {
		return nil, nil, ErrDenied
	}
	ok := false
	defer func() {
		if !ok {
			file.Close()
		}
	}()
	if ctx == nil || ctx.Err() != nil || a == nil || admission == nil || validateTPMDescriptor(fd, expected, true) != nil {
		return nil, nil, ErrDenied
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC); err != nil {
		return nil, nil, ErrDenied
	}
	device := &ownedTPMDevice{file: file, slot: make(chan struct{}, 1)}
	device.check = func(ctx context.Context) error {
		if validateTPMDescriptor(fd, expected, false) != nil || authorizeTPMDevice(ctx, admission, b, expected) != nil || ctx.Err() != nil || validateTPMDescriptor(fd, expected, false) != nil {
			return ErrDenied
		}
		return nil
	}
	signer, err := newSigner(ctx, b, deviceBoundAuthority{a, device}, &deviceBackend{acquire: device.acquire})
	if err != nil {
		device.Close()
		return nil, nil, ErrDenied
	}
	signer.deviceBinding = &signerTPMDeviceBinding{identity: expected, retired: &device.retired, current: device.current}
	ok = true
	return signer, device, nil
}
