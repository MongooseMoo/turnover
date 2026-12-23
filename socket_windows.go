package turnover

import (
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// prepareSocket makes direct sends nonblocking. It does not change how package
// net reads, which uses overlapped operations.
func prepareSocket(rc syscall.RawConn) error {
	const fionbio = 0x8004667e
	var ioctlErr error
	err := rc.Control(func(fd uintptr) {
		on, returned := uint32(1), uint32(0)
		ioctlErr = windows.WSAIoctl(windows.Handle(fd), fionbio,
			(*byte)(unsafe.Pointer(&on)), uint32(unsafe.Sizeof(on)), nil, 0, &returned, nil, 0)
	})
	return errors.Join(err, os.NewSyscallError("wsaioctl", ioctlErr))
}

// send writes b to the socket and reports exactly how much the system took.
//
// Package net writes with overlapped sends and cancels them at a deadline, after
// which nobody knows how much of the data was sent. A connection that moves has
// to know, so this sends without blocking and waits by polling when the peer is
// slower than we are; Windows gives Go no way to wait until a socket is writable.
func (c *Conn) send(b []byte) (int, error) {
	const longestWait = 50 * time.Millisecond
	wait := time.Millisecond
	total := 0
	for total < len(b) {
		if err := c.writeExpired(); err != nil {
			return total, err
		}
		chunk := b[total:min(len(b), total+1<<20)]
		var sent uint32
		var sendErr error
		err := c.rc.Control(func(fd uintptr) {
			buf := windows.WSABuf{Len: uint32(len(chunk)), Buf: &chunk[0]}
			sendErr = windows.WSASend(windows.Handle(fd), &buf, 1, &sent, 0, nil, nil)
		})
		if err != nil {
			return total, err
		}
		if sendErr == nil {
			total += int(sent)
			wait = time.Millisecond
			continue
		}
		if sendErr != windows.WSAEWOULDBLOCK {
			return total, &net.OpError{
				Op: "write", Net: c.LocalAddr().Network(), Source: c.LocalAddr(), Addr: c.RemoteAddr(),
				Err: os.NewSyscallError("wsasend", sendErr),
			}
		}
		time.Sleep(wait)
		wait = min(2*wait, longestWait)
	}
	return total, nil
}

func (c *Conn) writeExpired() error {
	c.dl.Lock()
	defer c.dl.Unlock()
	if c.moving.Load() || !c.writeEnd.IsZero() && !time.Now().Before(c.writeEnd) {
		return os.ErrDeadlineExceeded
	}
	return nil
}

// A socket is a received duplicate that is not in use yet.
type socket struct{ handle windows.Handle }

func (s *socket) discard() {
	if s != nil && s.handle != windows.InvalidHandle {
		_ = windows.Closesocket(s.handle)
		s.handle = windows.InvalidHandle
	}
}

// use calls open with the socket as an os.File, from which package net makes its
// own duplicate, and then closes the socket.
func (s *socket) use(open func(*os.File) error) error {
	if s == nil || s.handle == windows.InvalidHandle {
		return errors.New("no socket was sent")
	}
	defer s.discard()
	// The socket still reports to the completion port of the process that sent
	// it. The sender has no operation in progress, so it can be detached here.
	var none struct {
		port windows.Handle
		key  uintptr
	}
	var status windows.IO_STATUS_BLOCK
	if err := windows.NtSetInformationFile(s.handle, &status, (*byte)(unsafe.Pointer(&none)),
		uint32(unsafe.Sizeof(none)), windows.FileReplaceCompletionInformation); err != nil {
		return os.NewSyscallError("NtSetInformationFile", err)
	}
	// An os.File closes its handle with CloseHandle. Winsock would then keep what
	// it knows about the socket and apply it to the next one with the same
	// number. So the file is kept from closing the handle, and discard does it.
	const protect = 2 // HANDLE_FLAG_PROTECT_FROM_CLOSE
	if err := windows.SetHandleInformation(s.handle, protect, protect); err != nil {
		return os.NewSyscallError("SetHandleInformation", err)
	}
	f := os.NewFile(uintptr(s.handle), "turnover")
	err := open(f)
	for range maxStale {
		if !errors.Is(err, windows.WSAEINVAL) {
			break
		}
		err = open(f) // the duplicate that package net made was stale
	}
	_ = f.Close() // reports that it could not
	if e := windows.SetHandleInformation(s.handle, protect, 0); err == nil && e != nil {
		err = os.NewSyscallError("SetHandleInformation", e)
	}
	return err
}

// maxStale is how often a stale duplicate is replaced.
//
// A socket that is closed with CloseHandle, and not with closesocket, leaves
// records behind in Winsock. The next duplicate that gets the same handle number
// takes them for its own, and fails with WSAEINVAL as if it were not bound. When
// such a duplicate is closed the records are gone. A Go program leaves some at
// least once, when it first dials: see LoadConnectEx in package syscall.
const maxStale = 16

// openDuplicate opens a duplicate of a socket made for this process.
func openDuplicate(info *windows.WSAProtocolInfo) (windows.Handle, error) {
	for try := 0; ; try++ {
		const fromProtocolInfo = -1
		handle, err := windows.WSASocket(fromProtocolInfo, fromProtocolInfo, fromProtocolInfo, info, 0,
			windows.WSA_FLAG_OVERLAPPED|windows.WSA_FLAG_NO_HANDLE_INHERIT)
		if err != nil {
			return windows.InvalidHandle, os.NewSyscallError("wsasocket", err)
		}
		if _, err := windows.Getsockname(handle); try == maxStale || !errors.Is(err, windows.WSAEINVAL) {
			return handle, nil
		}
		// A duplicate of a stale one is sound, unless its own number is stale too.
		again := new(windows.WSAProtocolInfo)
		err = windows.WSADuplicateSocket(handle, windows.GetCurrentProcessId(), again)
		if err != nil {
			_ = windows.Closesocket(handle)
			return windows.InvalidHandle, os.NewSyscallError("wsaduplicatesocket", err)
		}
		defer windows.Closesocket(handle) // info names it until it is opened
		info = again
	}
}

const protocolInfoLen = int(unsafe.Sizeof(windows.WSAProtocolInfo{}))

// writeOffer sends an offer followed by a duplicate of the socket that only the
// receiving process can open.
func (l *Link) writeOffer(kind byte, rc syscall.RawConn, body []byte) error {
	var info windows.WSAProtocolInfo
	var dupErr error
	err := rc.Control(func(fd uintptr) {
		dupErr = windows.WSADuplicateSocket(windows.Handle(fd), l.peer, &info)
	})
	if err = errors.Join(err, os.NewSyscallError("wsaduplicatesocket", dupErr)); err != nil {
		return err
	}
	m := message(kind, body)
	defer clear(m)
	raw := unsafe.Slice((*byte)(unsafe.Pointer(&info)), protocolInfoLen)
	m = append(m[:messageHeaderLen:messageHeaderLen], append(append([]byte(nil), raw...), body...)...)
	defer clear(m)
	_, err = l.s.Write(m)
	return err
}

func (l *Link) readHeader() ([]byte, *socket, error) {
	header := make([]byte, messageHeaderLen)
	n, err := io.ReadFull(l.s, header)
	if err != nil || header[0] != msgOffer && header[0] != msgListener {
		return header[:n], nil, err
	}
	var info windows.WSAProtocolInfo
	raw := unsafe.Slice((*byte)(unsafe.Pointer(&info)), protocolInfoLen)
	if _, err := io.ReadFull(l.s, raw); err != nil {
		return header, nil, noEOF(err)
	}
	handle, err := openDuplicate(&info)
	if err != nil {
		return header, nil, err
	}
	return header, &socket{handle}, nil
}

func isDisconnect(err error) bool {
	for _, code := range []error{
		windows.ERROR_BROKEN_PIPE, windows.ERROR_NO_DATA, windows.ERROR_PIPE_NOT_CONNECTED,
		windows.WSAECONNRESET, windows.WSAECONNABORTED,
	} {
		if errors.Is(err, code) {
			return true
		}
	}
	return false
}

// Start starts cmd as the process that takes over, with a link to it that no
// other process can reach. The new process gets its end from [Parent].
//
// Do not call cmd.Start as well. The caller still has to call cmd.Wait, unless
// it exits first; the new process then keeps running.
func Start(cmd *exec.Cmd) (*Link, error) {
	ours, theirs, err := pipePair()
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(theirs)
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = new(syscall.SysProcAttr)
	}
	cmd.SysProcAttr.AdditionalInheritedHandles = append(cmd.SysProcAttr.AdditionalInheritedHandles, syscall.Handle(theirs))
	cmd.Env = append(cmd.Environ(), linkEnv+"="+strconv.FormatUint(uint64(theirs), 10))
	if err := cmd.Start(); err != nil {
		_ = ours.Close()
		return nil, err
	}
	return newLink(ours), nil
}

// pipePair returns the two ends of a new pipe. theirs can be inherited.
func pipePair() (ours *os.File, theirs windows.Handle, err error) {
	name, err := windows.UTF16PtrFromString(`\\.\pipe\turnover-` + rand.Text())
	if err != nil {
		return nil, 0, err
	}
	// One instance, created first and opened at once: the open below fails if
	// any other process got to the pipe before it.
	server, err := windows.CreateNamedPipe(name,
		windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_OVERLAPPED|windows.FILE_FLAG_FIRST_PIPE_INSTANCE,
		windows.PIPE_TYPE_BYTE|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 1<<16, 1<<16, 0, nil)
	if err != nil {
		return nil, 0, os.NewSyscallError("CreateNamedPipe", err)
	}
	inherit := windows.SecurityAttributes{InheritHandle: 1}
	inherit.Length = uint32(unsafe.Sizeof(inherit))
	theirs, err = windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, &inherit,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_ANONYMOUS, 0)
	if err != nil {
		_ = windows.CloseHandle(server)
		return nil, 0, os.NewSyscallError("CreateFile", err)
	}
	return os.NewFile(uintptr(server), "turnover link"), theirs, nil
}

// Parent returns the link to the process that started this one with [Start], or
// [ErrNoLink]. It works once.
func Parent() (*Link, error) {
	value, ok := os.LookupEnv(linkEnv)
	if !ok {
		return nil, ErrNoLink
	}
	if err := os.Unsetenv(linkEnv); err != nil {
		return nil, err
	}
	handle, err := strconv.ParseUint(value, 10, strconv.IntSize)
	if err != nil {
		return nil, err
	}
	if err := windows.SetHandleInformation(windows.Handle(handle), windows.HANDLE_FLAG_INHERIT, 0); err != nil {
		return nil, os.NewSyscallError("SetHandleInformation", err)
	}
	return newLink(os.NewFile(uintptr(handle), "turnover link")), nil
}
