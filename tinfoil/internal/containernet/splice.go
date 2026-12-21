package containernet

import (
	"io"
	"net"
	"sync"
)

type closeWriter interface {
	CloseWrite() error
}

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
