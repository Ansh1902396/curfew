//go:build !linux

package keeper

import (
	"errors"
	"net"
)

// Whois only works on Linux, which is the only place the keeper runs.
func Whois(*net.UnixConn) (int, error) { return 0, errors.New("the keeper only runs on Linux") }
