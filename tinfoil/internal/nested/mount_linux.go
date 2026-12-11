package nested

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	// HoldVerb is the first argument of the process that only holds a user
	// namespace open until its input ends.
	HoldVerb = "tinfoil-hold-namespace"

	overlay = "overlay"
	// mountDataLimit is the most the kernel takes as a mount's options.
	mountDataLimit = 4096
	// reachMode lets the container's root, an ordinary user to the guest,
	// walk to its root and nothing more.
	reachMode = 0o711
)

// mountedOverlay returns what overlayOf does for this process's mounts.
func mountedOverlay(root string) (lowers []string, upper, work string, err error) {
	mounts, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, "", "", err
	}
	defer mounts.Close()
	return overlayOf(mounts, root)
}

// overlayOf returns the layers of the overlay that mounts, in the form of
// /proc/<pid>/mountinfo, has at root, the lowest last, and its upper and work
// directories.
func overlayOf(mounts io.Reader, root string) (lowers []string, upper, work string, err error) {
	lines := bufio.NewScanner(mounts)
	lines.Buffer(make([]byte, 0, 1<<16), 1<<24)
	for lines.Scan() {
		fields := strings.Fields(lines.Text())
		separator := slices.Index(fields, "-")
		if separator < 0 || len(fields) < separator+4 || fields[4] != root || fields[separator+1] != overlay {
			continue
		}
		for option := range strings.SplitSeq(fields[separator+3], ",") {
			switch name, value, _ := strings.Cut(option, "="); name {
			case "lowerdir":
				lowers = strings.Split(value, ":")
			case "upperdir":
				upper = value
			case "workdir":
				work = value
			}
		}
	}
	if err := lines.Err(); err != nil {
		return nil, "", "", err
	}
	if len(lowers) == 0 {
		return nil, "", "", fmt.Errorf("%s is not an overlay mount with layers", root)
	}
	return lowers, upper, work, nil
}

// namespace returns a user namespace that maps the ids from 0 on to the
// range that starts at first. release ends the process that holds it.
func namespace(first uint32) (held *os.File, release func(), err error) {
	self, err := os.Executable()
	if err != nil {
		return nil, nil, err
	}
	mapping := []syscall.SysProcIDMap{{ContainerID: 0, HostID: int(first), Size: IDs}}
	holder := exec.Command(self, HoldVerb)
	holder.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER, UidMappings: mapping, GidMappings: mapping, GidMappingsEnableSetgroups: true}
	input, err := holder.StdinPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := holder.Start(); err != nil {
		return nil, nil, err
	}
	end := func() {
		input.Close()
		holder.Wait()
	}
	held, err = os.Open(filepath.Join("/proc", strconv.Itoa(holder.Process.Pid), "ns", "user"))
	if err != nil {
		end()
		return nil, nil, err
	}
	return held, func() { held.Close(); end() }, nil
}

// Hold waits for the end of its input. It is all the process of HoldVerb does.
func Hold() {
	io.Copy(io.Discard, os.Stdin)
}

// mapped mounts source at target with the ids of what it holds mapped by the
// user namespace.
func mapped(source, target string, namespace *os.File) error {
	tree, err := unix.OpenTree(unix.AT_FDCWD, source, unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC)
	if err != nil {
		return fmt.Errorf("copy the mount of %s: %w", source, err)
	}
	defer unix.Close(tree)
	attributes := unix.MountAttr{Attr_set: unix.MOUNT_ATTR_IDMAP, Userns_fd: uint64(namespace.Fd())}
	if err := unix.MountSetattr(tree, "", unix.AT_EMPTY_PATH, &attributes); err != nil {
		return fmt.Errorf("map the ids of %s: %w", source, err)
	}
	return unix.MoveMount(tree, "", unix.AT_FDCWD, target, unix.MOVE_MOUNT_F_EMPTY_PATH)
}

// remountRoot mounts the overlay at root again, in place, over id-mapped
// mounts of its layers. An overlay mount cannot be id-mapped itself; its
// layers can. What the container writes lands in the upper directory under
// the container's ids as the guest sees them, so that directory goes to the
// container's root. Docker unmounts root as it would its own mount.
func remountRoot(root string, first uint32, dir string) error {
	lowers, upper, work, err := mountedOverlay(root)
	if err != nil {
		return err
	}
	held, release, err := namespace(first)
	if err != nil {
		return fmt.Errorf("make a user namespace for the id range: %w", err)
	}
	defer release()
	if err := os.MkdirAll(dir, reachMode); err != nil {
		return err
	}
	scratch, err := os.MkdirTemp(dir, "l")
	if err != nil {
		return err
	}
	var layers []string
	// The new overlay keeps the id-mapped mounts alive; their places in the
	// file system go at once.
	defer func() {
		for _, layer := range layers {
			unix.Unmount(layer, unix.MNT_DETACH)
		}
		os.RemoveAll(scratch)
	}()
	for index, lower := range lowers {
		layer := filepath.Join(scratch, strconv.Itoa(index))
		if err := os.Mkdir(layer, 0o700); err != nil {
			return err
		}
		if err := mapped(lower, layer, held); err != nil {
			return err
		}
		layers = append(layers, layer)
	}
	if upper == "" && len(layers) == 1 {
		if err := unix.Unmount(root, 0); err != nil {
			return err
		}
		return unix.Mount(layers[0], root, "", unix.MS_BIND, "")
	}
	options := "lowerdir=" + strings.Join(layers, ":")
	if upper != "" {
		if err := os.Chown(upper, int(first), int(first)); err != nil {
			return err
		}
		options += ",upperdir=" + upper + ",workdir=" + work
	}
	if len(options) >= mountDataLimit {
		return errors.New("the image has more layers than one mount call can name")
	}
	if err := unix.Unmount(root, 0); err != nil {
		return err
	}
	return unix.Mount(overlay, root, overlay, 0, options)
}

// reach binds root at place, below directories the container's root may walk,
// and returns place. Docker keeps root itself where only the guest's root
// gets to.
func reach(root, place string) (string, error) {
	if err := os.MkdirAll(place, reachMode); err != nil {
		return "", err
	}
	if err := unix.Mount(root, place, "", unix.MS_BIND, ""); err != nil {
		return "", err
	}
	return place, nil
}

const (
	cgroupRoot = "/sys/fs/cgroup"
	// delegatedFiles is the kernel's list of the files of a cgroup that go to
	// whoever the cgroup is handed to.
	delegatedFiles = "/sys/kernel/cgroup/delegate"
	// unified starts the line of /proc/<pid>/cgroup that names a process's
	// cgroup in the one hierarchy of cgroup version 2.
	unified = "0::"
)

// Delegate hands the cgroup of process pid, a container's first, to the user
// with id owner: the directory, so that the user may make child cgroups, and
// the files the kernel lists for a delegation. The cgroup's limits stay with
// the guest.
func Delegate(pid int, owner uint32) error {
	membership, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cgroup"))
	if err != nil {
		return err
	}
	files, err := os.ReadFile(delegatedFiles)
	if err != nil {
		return err
	}
	return delegate(cgroupRoot, string(membership), strings.Fields(string(files)), owner)
}

func delegate(root, membership string, files []string, owner uint32) error {
	var cgroup string
	for line := range strings.Lines(membership) {
		if path, found := strings.CutPrefix(strings.TrimSpace(line), unified); found {
			cgroup = path
		}
	}
	if cgroup == "" || cgroup == "/" {
		return errors.New("the container has no cgroup of its own")
	}
	directory := filepath.Join(root, cgroup)
	if err := os.Chown(directory, int(owner), -1); err != nil {
		return err
	}
	for _, file := range files {
		if err := os.Chown(filepath.Join(directory, filepath.Base(file)), int(owner), -1); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Unmount takes away a place made by reach. The mount goes when its last
// user has let go of it.
func Unmount(place string) error {
	if err := unix.Unmount(place, unix.MNT_DETACH); err != nil {
		return err
	}
	return os.Remove(place)
}
