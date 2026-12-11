package nested

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

const mountinfo = `29 1 259:2 / / rw,relatime shared:1 - ext4 /dev/root rw
612 29 0:71 / /docker/rootfs/overlayfs/abc rw,relatime shared:310 - overlay overlay rw,lowerdir=/snap/3/fs:/snap/2/fs:/snap/1/fs,upperdir=/snap/9/fs,workdir=/snap/9/work,uuid=on,nouserxattr
613 29 0:72 / /docker/rootfs/overlayfs/def ro,relatime - overlay overlay ro,lowerdir=/snap/5/fs:/snap/4/fs
614 29 0:73 / /plain rw - tmpfs tmpfs rw
`

func TestOverlayOf(t *testing.T) {
	lowers, upper, work, err := overlayOf(strings.NewReader(mountinfo), "/docker/rootfs/overlayfs/abc")
	if err != nil || !reflect.DeepEqual(lowers, []string{"/snap/3/fs", "/snap/2/fs", "/snap/1/fs"}) || upper != "/snap/9/fs" || work != "/snap/9/work" {
		t.Errorf("layers %v, upper %q, work %q, %v", lowers, upper, work, err)
	}
	lowers, upper, _, err = overlayOf(strings.NewReader(mountinfo), "/docker/rootfs/overlayfs/def")
	if err != nil || len(lowers) != 2 || upper != "" {
		t.Errorf("an overlay without an upper directory: layers %v, upper %q, %v", lowers, upper, err)
	}
	for _, root := range []string{"/plain", "/nowhere"} {
		if _, _, _, err := overlayOf(strings.NewReader(mountinfo), root); err == nil {
			t.Errorf("%s was taken for an overlay", root)
		}
	}
}

// Handing a cgroup over changes owners, which an ordinary user may do only
// towards itself; the test then still shows which files are touched.
func TestDelegateHandsOverTheDirectoryAndTheListedFilesOnly(t *testing.T) {
	root := t.TempDir()
	cgroup := filepath.Join(root, "docker", "abc")
	if err := os.MkdirAll(cgroup, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"cgroup.procs", "cgroup.subtree_control", "memory.max"} {
		if err := os.WriteFile(filepath.Join(cgroup, name), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	owner := uint32(os.Getuid())
	membership := "0::/docker/abc\n"
	// cgroup.threads is on the kernel's list and not in this cgroup.
	if err := delegate(root, membership, []string{"cgroup.procs", "cgroup.threads", "cgroup.subtree_control"}, owner); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(cgroup); err != nil || info.Sys().(*syscall.Stat_t).Uid != owner {
		t.Errorf("the cgroup directory does not belong to %d: %v", owner, err)
	}
	if os.Getuid() != 0 {
		// An id the test may not give files to shows that only listed files are tried.
		if err := delegate(root, membership, []string{"cgroup.procs"}, owner+1); err == nil {
			t.Error("a change of owner an ordinary user may not make went unnoticed")
		}
	}
	for _, none := range []string{"", "0::/\n", "12:memory:/docker/abc\n"} {
		if err := delegate(root, none, nil, owner); err == nil {
			t.Errorf("membership %q named a cgroup to hand over", none)
		}
	}
}
