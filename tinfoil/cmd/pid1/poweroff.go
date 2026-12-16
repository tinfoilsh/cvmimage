package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"tinfoil/internal/boot"
)

const (
	flushLimit       = 60 * time.Second
	mountInfoPath    = "/proc/self/mountinfo"
	mountPointField  = 4
	mountInfoMinimum = mountPointField + 1
)

type powerOffOps struct {
	sync    func()
	mounts  func() ([]string, error)
	unmount func(string) error
	reset   func() error
	limit   time.Duration
}

func defaultPowerOffOps() powerOffOps {
	return powerOffOps{
		sync:    unix.Sync,
		mounts:  func() ([]string, error) { return volumeMounts(mountInfoPath, boot.VolumeDataDir) },
		unmount: func(target string) error { return unix.Unmount(target, 0) },
		reset:   func() error { return unix.Reboot(unix.LINUX_REBOOT_CMD_RESTART) },
		limit:   flushLimit,
	}
}

// powerOff flushes the filesystems, unmounts the writable volumes that are
// still mounted, and resets the guest. A hung device must not keep the guest
// alive, so the reset follows after limit even if flushing has not finished.
func powerOff(ops powerOffOps) error {
	flushed := make(chan struct{})
	go func() {
		defer close(flushed)
		ops.sync()
		targets, err := ops.mounts()
		if err != nil {
			initLogf("listing volume mounts: %v", err)
			return
		}
		for _, target := range targets {
			if err := ops.unmount(target); err != nil {
				initLogf("unmounting %s: %v", target, err)
			}
		}
	}()
	select {
	case <-flushed:
	case <-time.After(ops.limit):
		initLogf("flushing filesystems took longer than %s; resetting anyway", ops.limit)
	}
	return ops.reset()
}

// volumeMounts lists the mount points at or below root, innermost first so
// overlays come off before the volume beneath them.
func volumeMounts(path, root string) ([]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return parseVolumeMounts(file, root)
}

func parseVolumeMounts(mountInfo io.Reader, root string) ([]string, error) {
	var targets []string
	scanner := bufio.NewScanner(mountInfo)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < mountInfoMinimum {
			return nil, fmt.Errorf("malformed mountinfo line %q", scanner.Text())
		}
		target := unescapeMountPath(fields[mountPointField])
		if target == root || strings.HasPrefix(target, root+"/") {
			targets = append(targets, target)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	slices.Reverse(targets)
	return targets, nil
}

// unescapeMountPath decodes the octal escapes the kernel writes for space,
// tab, newline and backslash in mountinfo paths.
func unescapeMountPath(path string) string {
	var out strings.Builder
	for index := 0; index < len(path); index++ {
		if path[index] == '\\' && index+3 < len(path) {
			if value, err := strconv.ParseUint(path[index+1:index+4], 8, 8); err == nil {
				out.WriteByte(byte(value))
				index += 3
				continue
			}
		}
		out.WriteByte(path[index])
	}
	return out.String()
}
