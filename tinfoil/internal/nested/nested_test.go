package nested

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// docker is a specification as Docker writes it, cut to what matters here.
const docker = `{
  "ociVersion": "1.3.0",
  "annotations": {"sh.tinfoil.nested.first-id": "2000000"},
  "root": {"path": "/docker/rootfs/overlayfs/abc", "readonly": true},
  "mounts": [
    {"destination": "/proc", "type": "proc", "source": "proc", "options": ["nosuid"]},
    {"destination": "/sys/fs/cgroup", "type": "cgroup", "source": "cgroup", "options": ["ro", "nosuid", "noexec", "nodev"]},
    {"destination": "/etc/hosts", "type": "bind", "source": "/docker/containers/abc/hosts", "options": ["rbind", "rprivate"]}
  ],
  "linux": {
    "namespaces": [{"type": "mount"}, {"type": "network"}, {"type": "pid"}, {"type": "cgroup"}],
    "resources": {"memory": {"limit": 9223372036854771712}},
    "sysctl": {"net.ipv4.ip_unprivileged_port_start": "0", "net.ipv4.ping_group_range": "0 2147483647"}
  }
}`

func rewritten(t *testing.T, source string) map[string]any {
	t.Helper()
	var spec map[string]any
	decoder := json.NewDecoder(strings.NewReader(source))
	decoder.UseNumber()
	if err := decoder.Decode(&spec); err != nil {
		t.Fatal(err)
	}
	first, wanted, err := Range(object(spec, "annotations"))
	if err != nil || !wanted {
		t.Fatalf("first id: wanted %v, %v", wanted, err)
	}
	rewrite(spec, first, "/run/tinfoil/nested/abc", "/usr/bin/tinfoil-nested-runtime")
	// Through JSON, as runc reads it.
	encoded, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	var read map[string]any
	if err := json.Unmarshal(encoded, &read); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"limit":9223372036854771712`) {
		t.Errorf("a large number did not survive the rewrite: %s", encoded)
	}
	return read
}

func TestRewriteGivesTheContainerItsRangeAndItsCgroup(t *testing.T) {
	spec := rewritten(t, docker)
	linux := spec["linux"].(map[string]any)
	mapping := []any{map[string]any{"containerID": 0.0, "hostID": 2000000.0, "size": 65536.0}}
	if !reflect.DeepEqual(linux["uidMappings"], mapping) || !reflect.DeepEqual(linux["gidMappings"], mapping) {
		t.Errorf("mappings = %v and %v, want %v", linux["uidMappings"], linux["gidMappings"], mapping)
	}
	var kinds []string
	for _, namespace := range linux["namespaces"].([]any) {
		kinds = append(kinds, namespace.(map[string]any)["type"].(string))
	}
	if want := []string{"mount", "network", "pid", "cgroup", "user"}; !reflect.DeepEqual(kinds, want) {
		t.Errorf("namespaces = %v, want %v", kinds, want)
	}
	if root := spec["root"].(map[string]any); root["path"] != "/run/tinfoil/nested/abc" || root["readonly"] != true {
		t.Errorf("root = %v, want the reachable place and the rest kept", root)
	}
	for _, entry := range spec["mounts"].([]any) {
		mount := entry.(map[string]any)
		switch mount["destination"] {
		case "/sys/fs/cgroup":
			if options := mount["options"].([]any); options[0] != "rw" || len(options) != 4 {
				t.Errorf("cgroup mount options = %v, want them writable and otherwise kept", options)
			}
		case "/etc/hosts":
			if !reflect.DeepEqual(mount["uidMappings"], mapping) || !reflect.DeepEqual(mount["gidMappings"], mapping) {
				t.Errorf("a bind mount is not id-mapped: %v", mount)
			}
		case "/proc":
			if mount["uidMappings"] != nil {
				t.Errorf("a mount that is no bind got a mapping: %v", mount)
			}
		}
	}
	sysctl := linux["sysctl"].(map[string]any)
	if sysctl["net.ipv4.ping_group_range"] != "0 65535" || sysctl["net.ipv4.ip_unprivileged_port_start"] != "0" {
		t.Errorf("sysctl = %v, want the ping range cut to the container's ids and the rest kept", sysctl)
	}
	hooks := spec["hooks"].(map[string]any)
	self := "/usr/bin/tinfoil-nested-runtime"
	for when, arguments := range map[string][]any{"createRuntime": {self, DelegateVerb, "2000000"}, "poststop": {self, UnmountVerb, "/run/tinfoil/nested/abc"}} {
		want := map[string]any{"path": self, "args": arguments}
		if got := hooks[when].([]any); len(got) != 1 || !reflect.DeepEqual(got[0], want) {
			t.Errorf("%s hooks = %v, want %v", when, got, want)
		}
	}
}

func TestRewriteKeepsHooksAndDoesNotAddASecondUserNamespace(t *testing.T) {
	source := strings.Replace(docker, `{"type": "cgroup"}]`, `{"type": "cgroup"}, {"type": "user", "path": "/proc/1/ns/user"}]`, 1)
	source = strings.Replace(source, `"root":`, `"hooks": {"poststop": [{"path": "/bin/other"}]}, "root":`, 1)
	spec := rewritten(t, source)
	users := 0
	for _, namespace := range spec["linux"].(map[string]any)["namespaces"].([]any) {
		if entry := namespace.(map[string]any); entry["type"] == "user" {
			users++
			if entry["path"] != nil {
				t.Errorf("the container joins a user namespace that exists: %v", entry)
			}
		}
	}
	if users != 1 {
		t.Errorf("%d user namespaces, want one", users)
	}
	if hooks := spec["hooks"].(map[string]any)["poststop"].([]any); len(hooks) != 2 || hooks[0].(map[string]any)["path"] != "/bin/other" {
		t.Errorf("hooks after the container = %v, want Docker's first and then the unmount", hooks)
	}
}

func TestRange(t *testing.T) {
	for value, valid := range map[string]bool{"2000000": true, "1": true, "0": false, "-5": false, "x": false, "2147483648": false, "2147418113": false, "2147418112": true} {
		spec := map[string]any{"annotations": map[string]any{FirstIDAnnotation: value}}
		first, wanted, err := Range(object(spec, "annotations"))
		if !wanted || (err == nil) != valid {
			t.Errorf("first id %q: wanted %v, error %v, want valid %v", value, wanted, err, valid)
		}
		if valid && uint64(first)+IDs > 1<<31 {
			t.Errorf("first id %q gives a range that ends above 2^31", value)
		}
	}
	if _, wanted, err := Range(map[string]any{}); wanted || err != nil {
		t.Errorf("a specification without the annotation: wanted %v, %v", wanted, err)
	}
}

func TestEveryContainerOfAConfigGetsARangeOfItsOwn(t *testing.T) {
	previous := uint64(0)
	for index := range 64 {
		text, err := FirstID(index)
		if err != nil {
			t.Fatal(err)
		}
		first, wanted, err := Range(map[string]any{FirstIDAnnotation: text})
		if err != nil || !wanted {
			t.Fatalf("the range of container %d is not one the runtime takes: %q, %v", index, text, err)
		}
		if uint64(first) < previous+IDs {
			t.Fatalf("the range of container %d starts at %d, inside the one before", index, first)
		}
		previous = uint64(first)
	}
	for _, index := range []int{-1, (rangesEnd - firstRange) / IDs} {
		if text, err := FirstID(index); err == nil {
			t.Errorf("container %d got the range from %s", index, text)
		}
	}
}
