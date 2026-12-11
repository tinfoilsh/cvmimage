// Package nested gives a container a user namespace of its own: its root is
// root over what belongs to the container and an ordinary user to the rest of
// the guest. Such a container may make namespaces, mounts and child cgroups
// for what it runs, and holds no privilege over the guest.
//
// Docker remaps user ids for every container or for none, so the guest's
// runtime for these containers is this package in front of runc. When Docker
// asks for a container whose annotation names an id range, the bundle Docker
// wrote is changed before runc reads it:
//
//   - a user namespace that maps the container's ids to the range;
//   - the root file system mounted again, over id-mapped mounts of the image's
//     layers, so that the image's files belong to the container's ids;
//   - what Docker binds into the container id-mapped in the same way;
//   - the cgroup file system writable, and a hook that hands the container's
//     cgroup to the container's root, which runc does itself only where
//     systemd manages cgroups.
//
// The pipes that carry the container's output are made by Docker's shim and
// belong to the guest's root. They go to the container's root as well, so that
// a program may open /dev/stdout or /dev/stderr by name.
package nested

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
)

const (
	// Runtime is the name Docker's configuration gives this runtime.
	Runtime = "nested"
	// IDs is how many user ids, and group ids, a container has.
	IDs = 65536
	// firstRange and rangesEnd bound the ranges of a config's containers:
	// above the ids of images and volumes, and below the ids that workloads
	// give the workers they start under ids of their own.
	firstRange = 0x40000000
	rangesEnd  = 0x50000000
	// idLimit is the first id no range may hold: a program that reads an id
	// as a signed number mishandles the ids from 2^31 on.
	idLimit = 1 << 31
	// FirstIDAnnotation names the first id of a container's range as the
	// guest sees it. A bundle without it is left as Docker wrote it.
	FirstIDAnnotation = "sh.tinfoil.nested.first-id"
	// UnmountVerb is the first argument of the hook that takes away the
	// place under which a container reached its root.
	UnmountVerb = "tinfoil-unmount"
	// DelegateVerb is the first argument of the hook that hands a new
	// container's cgroup to the container's root. The first id of the
	// container's range follows it.
	DelegateVerb = "tinfoil-delegate-cgroup"

	specFile          = "config.json"
	pingRangeSetting  = "net.ipv4.ping_group_range"
	cgroupDestination = "/sys/fs/cgroup"
	userNamespace     = "user"
	bindMount         = "bind"
	readOnly, writing = "ro", "rw"
)

// FirstID returns the first id of the range of the config's container at
// index, as the annotation states it. Every container has a range of its own.
func FirstID(index int) (string, error) {
	if index < 0 || index >= (rangesEnd-firstRange)/IDs {
		return "", fmt.Errorf("no id range for container %d", index)
	}
	return strconv.Itoa(firstRange + index*IDs), nil
}

// Prepare turns the bundle's container into one with a user namespace of its
// own when the bundle asks for one. dir is where the roots of such containers
// are reached, and self the program that runs as the hook. The calling
// process's standard streams are those of the container's first process.
func Prepare(bundle, id, dir, self string) error {
	path := filepath.Join(bundle, specFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var spec map[string]any
	if err := decoder.Decode(&spec); err != nil {
		return fmt.Errorf("read the container's specification: %w", err)
	}
	first, wanted, err := Range(object(spec, "annotations"))
	if err != nil || !wanted {
		return err
	}
	root, _ := object(spec, "root")["path"].(string)
	if root == "" {
		return errors.New("the container's specification names no root")
	}
	if err := remountRoot(root, first, dir); err != nil {
		return fmt.Errorf("mount the root over id-mapped layers: %w", err)
	}
	reached, err := reach(root, filepath.Join(dir, id))
	if err != nil {
		return fmt.Errorf("make the root reachable for the container: %w", err)
	}
	rewrite(spec, first, reached, self)
	changed, err := json.Marshal(spec)
	if err == nil {
		err = os.WriteFile(path, changed, 0o600)
	}
	if err == nil {
		err = OwnPipes(first)
	}
	if err != nil {
		// No hook of this container will take the place away.
		Unmount(reached)
	}
	return err
}

// Range returns the first id of the range that a container's annotations ask
// for.
func Range(annotations map[string]any) (first uint32, wanted bool, err error) {
	value, wanted := annotations[FirstIDAnnotation].(string)
	if !wanted {
		return 0, false, nil
	}
	parsed, err := strconv.ParseUint(value, 10, 32)
	if err != nil || parsed == 0 || parsed+IDs > idLimit {
		return 0, true, fmt.Errorf("annotation %s is %q, want the first of %d ids above 0 and below 2^31", FirstIDAnnotation, value, IDs)
	}
	return uint32(parsed), true, nil
}

// object returns the object at key, creating it when the parent has none.
func object(parent map[string]any, key string) map[string]any {
	child, _ := parent[key].(map[string]any)
	if child == nil {
		child = map[string]any{}
		parent[key] = child
	}
	return child
}

// rewrite changes spec as the package comment says. root is where the
// container reaches its root, and self runs as the hook that takes that
// place away when the container is deleted.
func rewrite(spec map[string]any, first uint32, root, self string) {
	mapping := []any{map[string]any{"containerID": 0, "hostID": first, "size": IDs}}
	linux := object(spec, "linux")
	namespaces, _ := linux["namespaces"].([]any)
	kept := make([]any, 0, len(namespaces)+1)
	for _, namespace := range namespaces {
		if entry, _ := namespace.(map[string]any); entry["type"] != userNamespace {
			kept = append(kept, namespace)
		}
	}
	linux["namespaces"] = append(kept, map[string]any{"type": userNamespace})
	linux["uidMappings"], linux["gidMappings"] = mapping, mapping

	object(spec, "root")["path"] = root

	mounts, _ := spec["mounts"].([]any)
	for _, entry := range mounts {
		mount, _ := entry.(map[string]any)
		if mount["type"] == bindMount {
			mount["uidMappings"], mount["gidMappings"] = mapping, mapping
		}
		if mount["destination"] == cgroupDestination {
			options, _ := mount["options"].([]any)
			for index, option := range options {
				if option == readOnly {
					options[index] = writing
				}
			}
		}
	}

	// Docker opens ping to every group id; inside the namespace only the
	// container's ids exist, and the kernel refuses a wider range.
	if sysctl, _ := linux["sysctl"].(map[string]any); sysctl[pingRangeSetting] != nil {
		sysctl[pingRangeSetting] = "0 " + strconv.Itoa(IDs-1)
	}

	hooks := object(spec, "hooks")
	created, _ := hooks["createRuntime"].([]any)
	hooks["createRuntime"] = append(created, map[string]any{"path": self, "args": []any{self, DelegateVerb, strconv.FormatUint(uint64(first), 10)}})
	poststop, _ := hooks["poststop"].([]any)
	hooks["poststop"] = append(poststop, map[string]any{"path": self, "args": []any{self, UnmountVerb, root}})
}
