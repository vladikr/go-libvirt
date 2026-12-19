package libvirt

import (
	"encoding/binary"
	"net"
	"os"
	"syscall"
	"testing"
)

func TestDefineStateLookupAndXML(t *testing.T) {
	_, client := dialFake(t, func(proc uint32, payload []byte) (uint32, []byte) {
		switch proc {
		case procAuthList:
			return statusOK, xdrU32(1, authNone)
		case procConnectOpen:
			return statusOK, nil
		case procDomainDefineXMLFlags:
			return statusOK, domainRecord("test", 7)
		case procDomainGetState:
			return statusOK, xdrU32(1, 2)
		case procDomainGetXMLDesc:
			return statusOK, xdrString("<domain type='qemu'><name>test</name></domain>")
		case procDomainLookupByName:
			name := mustString(t, payload)
			if name == "missing" {
				return statusError, xdrRemoteError(errNoDomain, "Domain not found")
			}
			return statusOK, domainRecord("test", 7)
		default:
			t.Errorf("unexpected procedure %d", proc)
			return statusError, xdrRemoteError(errNoDomain, "unexpected")
		}
	})
	defer client.Close()

	dom, err := client.DefineXML("<domain type='qemu'><name>test</name></domain>")
	if err != nil {
		t.Fatal(err)
	}
	if dom.Name != "test" || dom.ID != 7 {
		t.Fatalf("domain = %+v", dom)
	}
	state, reason, err := client.State(dom)
	if err != nil {
		t.Fatal(err)
	}
	if state != 1 || reason != 2 {
		t.Fatalf("state %d reason %d", state, reason)
	}
	xml, err := client.XML(dom, 0)
	if err != nil || xml == "" {
		t.Fatalf("xml %q err %v", xml, err)
	}
	if _, err := client.LookupDomain("missing"); err == nil {
		t.Fatal("missing domain returned success")
	} else if libvirtErr, ok := err.(*Error); !ok || libvirtErr.Code != errNoDomain {
		t.Fatalf("error = %#v", err)
	}
}

func TestScreenshotReadsReplyPackets(t *testing.T) {
	server, clientConn := net.Pipe()
	go func() {
		defer server.Close()
		for {
			pkt, err := readPacket(server)
			if err != nil {
				return
			}
			switch pkt.proc {
			case procAuthList:
				_ = writePacket(server, Program, typeReply, pkt.proc, pkt.serial, statusOK, xdrU32(1, authNone), nil)
			case procConnectOpen:
				_ = writePacket(server, Program, typeReply, pkt.proc, pkt.serial, statusOK, nil, nil)
			case procDomainScreenshot:
				mime := "image/png"
				var payload buf
				payload.optStr(&mime)
				_ = writePacket(server, Program, typeReply, pkt.proc, pkt.serial, statusOK, payload.b, nil)
				_ = writePacket(server, Program, typeReply, pkt.proc, pkt.serial, statusContinue, []byte("PNG"), nil)
				_ = writePacket(server, Program, typeReply, pkt.proc, pkt.serial, statusOK, nil, nil)
				return
			default:
				t.Errorf("unexpected procedure %d", pkt.proc)
				return
			}
		}
	}()
	client, err := New(clientConn, "qemu:///system")
	if err != nil {
		server.Close()
		t.Fatal(err)
	}
	defer client.Close()

	gotMime, image, err := client.Screenshot(Domain{Name: "test", ID: 1}, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if gotMime != "image/png" || string(image) != "PNG" {
		t.Fatalf("screenshot mime %q image %q", gotMime, image)
	}
}

func TestLifecycleEvent(t *testing.T) {
	server, client := dialFake(t, func(proc uint32, payload []byte) (uint32, []byte) {
		switch proc {
		case procAuthList:
			return statusOK, xdrU32(1, authNone)
		case procConnectOpen:
			return statusOK, nil
		case procConnectDomainEventCallbackRegister:
			return statusOK, xdrU32(9)
		case procDomainScreenshot:
			return statusOK, nil
		default:
			t.Errorf("unexpected procedure %d", proc)
			return statusError, xdrRemoteError(errNoDomain, "unexpected")
		}
	})
	defer client.Close()

	id, err := client.RegisterEvent(EventLifecycle, nil)
	if err != nil {
		t.Fatal(err)
	}
	if id != 9 {
		t.Fatalf("callback id %d", id)
	}
	sendEvent(t, server, procDomainEventCallbackLifecycle, lifecyclePayload())
	ev := <-client.Events()
	life, ok := ev.(LifecycleEvent)
	if !ok || life.Domain.Name != "test" || life.Event != 5 || life.Detail != 1 {
		t.Fatalf("event = %#v", ev)
	}
}

func TestTypedParamsRoundTrip(t *testing.T) {
	var encoded buf
	params := []Param{{Field: "state", Value: int32(1)}, {Field: "name", Value: "fedora"}}
	if err := encoded.params(params); err != nil {
		t.Fatal(err)
	}
	decoded, err := (&buf{b: encoded.b}).paramsd()
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded) != 2 || decoded[0].Value != int32(1) || decoded[1].Value != "fedora" {
		t.Fatalf("params = %#v", decoded)
	}
}

func TestFDAssociateSendsRights(t *testing.T) {
	fds, err := syscallSocketpair()
	if err != nil {
		t.Fatal(err)
	}
	server := fds[0]
	rawClient := fds[1]
	defer server.Close()
	defer rawClient.Close()

	done := make(chan int, 1)
	go func() {
		n := serveUntil(t, server, func(proc uint32, kind uint32, nfd int) (uint32, []byte, bool) {
			if proc == procAuthList {
				return statusOK, xdrU32(1, authNone), false
			}
			if proc == procConnectOpen {
				return statusOK, nil, false
			}
			if proc == procDomainFdAssociate {
				if kind != typeCallWithFD || nfd != 1 {
					t.Errorf("fd associate kind %d fds %d", kind, nfd)
				}
				done <- nfd
				return statusOK, nil, true
			}
			t.Errorf("unexpected procedure %d", proc)
			return statusError, nil, true
		})
		if n == 0 {
			done <- 0
		}
	}()

	client, err := New(rawClient, "qemu:///system")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	file, err := os.CreateTemp(t.TempDir(), "fd")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	dom := Domain{Name: "test", ID: 1}
	if err := client.FDAssociate(dom, "iommu", 0, []*os.File{file}); err != nil {
		t.Fatal(err)
	}
	if got := <-done; got != 1 {
		t.Fatalf("received %d descriptors", got)
	}
}

const errNoDomain int32 = 42

func dialFake(t *testing.T, reply func(proc uint32, payload []byte) (uint32, []byte)) (net.Conn, *Client) {
	t.Helper()
	server, clientConn := net.Pipe()
	go serve(t, server, reply)
	client, err := New(clientConn, "qemu:///system")
	if err != nil {
		server.Close()
		t.Fatal(err)
	}
	return server, client
}

func serve(t *testing.T, conn net.Conn, reply func(proc uint32, payload []byte) (uint32, []byte)) {
	t.Helper()
	defer conn.Close()
	for {
		pkt, err := readPacket(conn)
		if err != nil {
			return
		}
		status, payload := reply(pkt.proc, pkt.payload)
		if err := writePacket(conn, Program, typeReply, pkt.proc, pkt.serial, status, payload, nil); err != nil {
			return
		}
	}
}

func serveUntil(t *testing.T, conn *net.UnixConn, reply func(proc, kind uint32, nfd int) (uint32, []byte, bool)) int {
	t.Helper()
	buf := make([]byte, 64*1024)
	oob := make([]byte, 1024)
	for {
		n, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
		if err != nil {
			return 0
		}
		if n < 4 {
			t.Errorf("short read %d", n)
			return 0
		}
		length := binary.BigEndian.Uint32(buf[:4])
		if int(length) > n {
			t.Errorf("split packet")
			return 0
		}
		rest := buf[4:length]
		proc := binary.BigEndian.Uint32(rest[8:12])
		kind := binary.BigEndian.Uint32(rest[12:16])
		serial := int32(binary.BigEndian.Uint32(rest[16:20]))
		scms, err := syscallParse(oob[:oobn])
		if err != nil {
			t.Error(err)
			return 0
		}
		status, payload, stop := reply(proc, kind, len(scms))
		if err := writePacket(conn, Program, typeReply, proc, serial, status, payload, nil); err != nil {
			return 0
		}
		if stop {
			return len(scms)
		}
	}
}

func sendEvent(t *testing.T, conn net.Conn, proc uint32, payload []byte) {
	t.Helper()
	if err := writePacket(conn, Program, typeMessage, proc, 0, statusOK, payload, nil); err != nil {
		t.Fatal(err)
	}
}

func lifecyclePayload() []byte {
	var b buf
	b.i32(9)
	b.domain(Domain{Name: "test", ID: 7})
	b.i32(5)
	b.i32(1)
	return b.b
}

func domainRecord(name string, id int32) []byte {
	var b buf
	b.domain(Domain{Name: name, ID: id})
	return b.b
}

func xdrU32(values ...uint32) []byte {
	var b buf
	for _, v := range values {
		b.u32(v)
	}
	return b.b
}

func xdrString(s string) []byte {
	var b buf
	b.str(s)
	return b.b
}

func xdrRemoteError(code int32, message string) []byte {
	var b buf
	b.i32(code)
	b.i32(0)
	b.optStr(&message)
	b.i32(0)
	return b.b
}

func mustString(t *testing.T, payload []byte) string {
	t.Helper()
	s, err := (&buf{b: payload}).strd()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func syscallSocketpair() ([2]*net.UnixConn, error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return [2]*net.UnixConn{}, err
	}
	var out [2]*net.UnixConn
	for i, fd := range fds {
		f := os.NewFile(uintptr(fd), "socket")
		conn, err := net.FileConn(f)
		f.Close()
		if err != nil {
			return [2]*net.UnixConn{}, err
		}
		out[i] = conn.(*net.UnixConn)
	}
	return out, nil
}

func syscallParse(oob []byte) ([]int, error) {
	if len(oob) == 0 {
		return nil, nil
	}
	scms, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, err
	}
	var fds []int
	for _, scm := range scms {
		got, err := syscall.ParseUnixRights(&scm)
		if err != nil {
			return nil, err
		}
		fds = append(fds, got...)
	}
	return fds, nil
}
