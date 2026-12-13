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

func TestRemountedKnowsARootOfAnEarlierStart(t *testing.T) {
	const dir = "/run/tinfoil/nested"
	for _, test := range []struct {
		lowers []string
		want   bool
	}{
		{[]string{"/run/tinfoil/nested/l123/0", "/run/tinfoil/nested/l123/1"}, true},
		{[]string{"/var/lib/containerd/snapshots/12/fs", "/var/lib/containerd/snapshots/3/fs"}, false},
		{[]string{"/run/tinfoil/nested/l123/0", "/var/lib/containerd/snapshots/3/fs"}, false},
		// Beside the directory, not below it.
		{[]string{"/run/tinfoil/nested-other/l123/0"}, false},
	} {
		if got := remounted(test.lowers, dir); got != test.want {
			t.Errorf("remounted(%v) = %v, want %v", test.lowers, got, test.want)
		}
	}
}

func TestDelegationNamesTheCgroupAndTheListedFilesOnly(t *testing.T) {
	directory, files, err := delegation("/sys/fs/cgroup", "0::/docker/abc\n", []string{"cgroup.procs", "cgroup.subtree_control", "../memory.max"})
	if err != nil {
		t.Fatal(err)
	}
	if directory != "/sys/fs/cgroup/docker/abc" {
		t.Errorf("directory = %q", directory)
	}
	// A listed name cannot lead out of the cgroup, and a limit is never listed.
	want := []string{"/sys/fs/cgroup/docker/abc/cgroup.procs", "/sys/fs/cgroup/docker/abc/cgroup.subtree_control", "/sys/fs/cgroup/docker/abc/memory.max"}
	if !reflect.DeepEqual(files, want) {
		t.Errorf("files = %v, want %v", files, want)
	}
	for _, none := range []string{"", "0::/\n", "12:memory:/docker/abc\n"} {
		if directory, _, err := delegation("/sys/fs/cgroup", none, nil); err == nil {
			t.Errorf("membership %q named the cgroup %q to hand over", none, directory)
		}
	}
}

// Changing an owner takes root; an ordinary user may only name itself. A pipe
// the test may not give away shows that pipes are what changes hands.
func TestOwnPipesChangesPipesAndNothingElse(t *testing.T) {
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	defer write.Close()
	file, err := os.Create(filepath.Join(t.TempDir(), "output"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	user, group := os.Getuid(), os.Getgid()
	if err := ownPipes(user, group, int(write.Fd()), int(file.Fd())); err != nil {
		t.Fatal(err)
	}
	if user == 0 {
		const other = 1000
		if err := ownPipes(other, other, int(write.Fd()), int(file.Fd())); err != nil {
			t.Fatal(err)
		}
		var pipe, plain syscall.Stat_t
		if err := syscall.Fstat(int(write.Fd()), &pipe); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Fstat(int(file.Fd()), &plain); err != nil {
			t.Fatal(err)
		}
		if pipe.Uid != other || pipe.Gid != other || plain.Uid != 0 {
			t.Errorf("pipe %d:%d, file %d; want the pipe alone with %d", pipe.Uid, pipe.Gid, plain.Uid, other)
		}
		return
	}
	if err := ownPipes(user+1, group, int(file.Fd())); err != nil {
		t.Errorf("a file was given away: %v", err)
	}
	if err := ownPipes(user+1, group, int(write.Fd())); err == nil {
		t.Error("a pipe an ordinary user may not give away was not tried")
	}
}
