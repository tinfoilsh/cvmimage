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
		_, err := io.Copy(to, from)
		// Only a stream that ended is ended for the other side alone: after a failure neither has more to say.
		if err != nil {
			from.Close()
		}
		if half, ok := to.(closeWriter); ok && err == nil {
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
