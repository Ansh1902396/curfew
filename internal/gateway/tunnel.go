package gateway

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Ansh1902396/curfew/internal/event"
)

var sitePattern = regexp.MustCompile(`^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)

// CleanSite checks one entry of the site list: a name, or *.name for everything
// under it. Addresses made of numbers are not accepted.
func CleanSite(s string) (string, error) {
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	if !sitePattern.MatchString(s) {
		return "", fmt.Errorf("%q is not a site name; write it like pypi.org or *.example.com", s)
	}
	return s, nil
}

func (g *Gateway) siteAllowed(host string) bool {
	return slices.ContainsFunc(g.cfg.Sites, func(s string) bool {
		if rest, ok := strings.CutPrefix(s, "*"); ok {
			return strings.HasSuffix(host, rest)
		}
		return host == s
	})
}

// serveTunnel handles CONNECT, which is how programs ask a proxy for https.
func (g *Gateway) serveTunnel(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		http.Error(w, "Curfew needs a site name and a port.", http.StatusBadRequest)
		return
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if _, err := netip.ParseAddr(host); err == nil {
		g.refuse(w, "site:"+host, "%s, because it is a bare address and not a site name", host)
		return
	}
	if !g.siteAllowed(host) {
		g.refuse(w, "site:"+host, "%s, because it is not on the site list", event.Clip(host, 253))
		return
	}
	if port != "443" {
		g.refuse(w, "site:"+host+":"+port, "%s on port %s; only 443 works", host, event.Clip(port, 8))
		return
	}

	select {
	case g.slots <- struct{}{}:
		defer func() { <-g.slots }()
	default:
		http.Error(w, "Too many connections at once.", http.StatusServiceUnavailable)
		return
	}

	up, err := g.dialer.DialContext(r.Context(), "tcp", net.JoinHostPort(host, port))
	if errors.Is(err, errPrivate) {
		g.refuse(w, "private:"+host, "%s, because it leads to a private address", host)
		return
	}
	if err != nil {
		http.Error(w, "Curfew could not reach "+host+".", http.StatusBadGateway)
		return
	}
	defer up.Close()

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "This connection cannot carry a tunnel.", http.StatusInternalServerError)
		return
	}
	down, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer down.Close()
	// The server's own deadline no longer applies after a hijack, so tie the
	// tunnel to it by hand: when the gateway closes, so does every tunnel.
	go func() { <-r.Context().Done(); down.Close(); up.Close() }()

	if _, err := io.WriteString(down, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}

	// The program now greets the site. The name in that greeting has to be the
	// one it asked for: many sites share an address, so otherwise permission for
	// one of them would open all of them.
	down.SetReadDeadline(time.Now().Add(15 * time.Second))
	hello, sent, err := readHello(buf)
	if err != nil {
		g.once("hello:"+host, event.Refused, "a connection to "+host+" that was not https")
		return
	}
	if name := strings.ToLower(strings.TrimSuffix(hello.ServerName, ".")); name != host {
		g.once("hello:"+host+":"+name, event.Refused, fmt.Sprintf("a connection to %s that asked for %q instead", host, event.Clip(name, 253)))
		return
	}
	if slices.Contains(hello.Extensions, extEncryptedHello) {
		g.once("ech:"+host, event.Refused, "a connection to "+host+" that hides which site it wants")
		return
	}
	down.SetReadDeadline(time.Time{})

	if _, err := up.Write(sent); err != nil {
		return
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); io.Copy(up, buf); closeWrite(up) }()
	go func() { defer wg.Done(); io.Copy(down, up); closeWrite(down) }()
	wg.Wait()
}

// extEncryptedHello marks a greeting whose real site name is encrypted.
const extEncryptedHello = 0xfe0d

var errGotHello = errors.New("read the greeting")

// readHello reads the opening message of an https connection and returns it
// with the exact bytes, which still have to be sent on.
func readHello(r io.Reader) (*tls.ClientHelloInfo, []byte, error) {
	var sent bytes.Buffer
	var hello *tls.ClientHelloInfo
	err := tls.Server(helloConn{r: io.TeeReader(io.LimitReader(r, 64<<10), &sent)}, &tls.Config{
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			hello = h
			return nil, errGotHello
		},
	}).Handshake()
	if hello == nil {
		return nil, nil, err
	}
	return hello, sent.Bytes(), nil
}

// helloConn lets the TLS code read a greeting without being able to answer it.
type helloConn struct{ r io.Reader }

func (c helloConn) Read(p []byte) (int, error)     { return c.r.Read(p) }
func (helloConn) Write(p []byte) (int, error)      { return 0, io.ErrClosedPipe }
func (helloConn) Close() error                     { return nil }
func (helloConn) LocalAddr() net.Addr              { return nil }
func (helloConn) RemoteAddr() net.Addr             { return nil }
func (helloConn) SetDeadline(time.Time) error      { return nil }
func (helloConn) SetReadDeadline(time.Time) error  { return nil }
func (helloConn) SetWriteDeadline(time.Time) error { return nil }

func closeWrite(c net.Conn) {
	if t, ok := c.(interface{ CloseWrite() error }); ok {
		t.CloseWrite()
		return
	}
	c.Close()
}
