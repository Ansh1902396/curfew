package gateway

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// These requests come from a program that ignores git's manners, so they skip
// the first step, where git would already have been told no.
func TestPushesSentWithoutAsking(t *testing.T) {
	t.Parallel()
	reached := make(chan string, 10)
	github := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { reached <- r.URL.Path }))
	defer github.Close()
	addr, _ := start(t, testConfig(), func(g *Gateway) { g.gitBase = github.URL })

	line := strings.Repeat("1", 40) + " " + strings.Repeat("2", 40) + " refs/heads/curfew/abcdefgh"
	good := packet(line+"\x00report-status\n") + "0000PACK"
	if code, _ := get(t, "POST", "http://"+addr+"/git/acme/app.git/git-receive-pack", good); code != 200 || len(reached) != 1 {
		t.Fatalf("an ordinary push got %d, so the rest proves nothing", code)
	}
	<-reached

	signed := packet("push-cert\x00report-status push-cert=x\n") + packet("certificate version 0.1\n") + packet(line+"\n") + "0000PACK"
	for name, c := range map[string][2]string{
		"a read-only repo": {"acme/lib", good}, "a signed push": {"acme/app", signed},
	} {
		_, body := get(t, "POST", "http://"+addr+"/git/"+c[0]+".git/git-receive-pack", c[1])
		if len(reached) > 0 {
			t.Errorf("%s: it reached GitHub", name)
			<-reached
		}
		if !strings.Contains(body, "Curfew refused") && !strings.Contains(body, "unpack ok") {
			t.Errorf("%s: no reason given: %q", name, body)
		}
	}
}

func TestACompressedModelRequestIsRefused(t *testing.T) {
	t.Parallel()
	addr, _ := start(t, testConfig(), nil)
	if code, _ := get(t, "POST", "http://"+addr+"/model/anthropic/v1/messages", "{}", "Content-Encoding", "gzip"); code != 415 {
		t.Errorf("got %d", code)
	}
}

// With an encrypted greeting, the name everyone can read may be a listed site
// while the real one, hidden inside, is any other site at the same address.
func TestAHiddenSiteNameIsRefused(t *testing.T) {
	t.Parallel()
	hello := &bytes.Buffer{}
	tls.Client(helloRecorder{b: hello}, &tls.Config{ServerName: "hidden.test", MinVersion: tls.VersionTLS13,
		EncryptedClientHelloConfigList: helloConfig(t, "pypi.org")}).Handshake()
	info, _, err := readHello(bytes.NewReader(hello.Bytes()))
	if err != nil || info.ServerName != "pypi.org" || !slices.Contains(info.Extensions, extEncryptedHello) {
		t.Fatalf("the test's greeting is wrong: %+v, %v", info, err)
	}

	near, far := net.Pipe() // the connection to the site
	sent := make(chan int, 1)
	go func() { b := make([]byte, 1024); n, _ := far.Read(b); far.Close(); sent <- n }()
	addr, log := start(t, testConfig(), func(g *Gateway) {
		g.dialer.lookup = func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
		}
		g.dialer.dial = func(context.Context, string, string) (net.Conn, error) { return near, nil }
	})
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(conn, "CONNECT pypi.org:443 HTTP/1.1\r\nHost: pypi.org:443\r\n\r\n")
	conn.Write(hello.Bytes())
	if n := <-sent; n != 0 {
		t.Errorf("the site was sent %d bytes", n)
	}
	if !strings.Contains(log.String(), "hides which site it wants") {
		t.Errorf("log: %s", log)
	}
}

// helloRecorder keeps what a program says first and gives no answer.
type helloRecorder struct {
	helloConn
	b *bytes.Buffer
}

func (h helloRecorder) Read([]byte) (int, error)    { return 0, io.EOF }
func (h helloRecorder) Write(p []byte) (int, error) { return h.b.Write(p) }

// helloConfig is what a site would publish so that programs can hide its name
// behind another one (RFC 9849, section 4).
func helloConfig(t *testing.T, outer string) []byte {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	two := func(b []byte) []byte { return append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...) }
	body := slices.Concat([]byte{1, 0, 0x20}, two(key.PublicKey().Bytes()), two([]byte{0, 1, 0, 1}),
		[]byte{32, byte(len(outer))}, []byte(outer), two(nil))
	return two(slices.Concat([]byte{0xfe, 0x0d}, two(body)))
}
