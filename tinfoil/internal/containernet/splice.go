package containernet

import (
	"io"
	"net"
	"sync"
)

type closeWriter interface {
	CloseWrite() error
}

// Splice copies a and b into each other until both directions end, then closes both.
func Splice(a, b net.Conn) {
	var wg sync.WaitGroup
	copyHalf := func(to, from net.Conn) {
		defer wg.Done()
		io.Copy(to, from)
		if half, ok := to.(closeWriter); ok {
			half.CloseWrite()
		} else {
			to.Close()
		}
	}
	wg.Add(2)
	go copyHalf(a, b)
	go copyHalf(b, a)
	wg.Wait()
	a.Close()
	b.Close()
}
