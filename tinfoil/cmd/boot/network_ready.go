package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
	"tinfoil/internal/boot"
)

const (
	networkReadyTimeout = 90 * time.Second
	networkPollInterval = 100 * time.Millisecond
	resolverPath        = "/etc/resolv.conf"
	fixedResolver       = "nameserver 1.1.1.1\nnameserver 1.0.0.1\n"
)

// awaitRelay waits for the relay, the CVM's only way out: the CVM has no network device.
func awaitRelay(ctx context.Context) (string, error) {
	if err := verifyFixedResolver(resolverPath); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, networkReadyTimeout)
	defer cancel()
	ticker := time.NewTicker(networkPollInterval)
	defer ticker.Stop()
	for {
		conn, err := net.Dial("unix", boot.EgressSocket)
		if err == nil {
			conn.Close()
			return "outbound through the relay at " + boot.EgressSocket, nil
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("waiting for the relay: %w", err)
		case <-ticker.C:
		}
	}
}

func verifyFixedResolver(path string) error {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("open fixed resolver %s: %w", path, err)
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("stat fixed resolver %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("fixed resolver %s is not a regular file", path)
	}
	contents, err := io.ReadAll(file)
	if err != nil {
		return fmt.Errorf("read fixed resolver %s: %w", path, err)
	}
	if !bytes.Equal(contents, []byte(fixedResolver)) {
		return fmt.Errorf("fixed resolver %s does not match measured contents", path)
	}
	return nil
}
