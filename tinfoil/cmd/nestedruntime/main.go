// Command tinfoil-nested-runtime is the runtime Docker starts for containers
// that get a user namespace of their own. It is runc with one step before
// "create" and one before "exec"; every other call goes to runc unchanged.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"tinfoil/internal/boot"
	"tinfoil/internal/nested"
)

const (
	createVerb = "create"
	execVerb   = "exec"
	stateVerb  = "state"
	rootOption = "--root"
	runcName   = "runc"
)

// valued are runc's options before the verb that take a value of their own.
var valued = []string{"--root", "--log", "--log-format", "--criu", "--rootless"}

func main() {
	arguments := os.Args[1:]
	switch {
	case len(arguments) == 1 && arguments[0] == nested.HoldVerb:
		nested.Hold()
		return
	case len(arguments) == 2 && arguments[0] == nested.UnmountVerb:
		exit(nested.Unmount(arguments[1]))
	case len(arguments) == 2 && arguments[0] == nested.DelegateVerb:
		exit(delegate(arguments[1]))
	}
	self, err := os.Executable()
	if err == nil {
		// runc lies beside this program.
		runc := filepath.Join(filepath.Dir(self), runcName)
		switch verb, rest := command(arguments); {
		case verb == createVerb && len(rest) > 0:
			err = nested.Prepare(bundle(rest), rest[len(rest)-1], boot.NestedDir, self)
		case verb == execVerb:
			if id, found := target(rest); found {
				err = ownPipes(runc, option(arguments, rootOption), id)
			}
		}
		if err == nil {
			err = syscall.Exec(runc, append([]string{runcName}, arguments...), os.Environ())
		}
	}
	report(arguments, err)
	os.Exit(1)
}

// target returns the container of an exec call as Docker's shim makes it:
// the process comes in a file, and the container's id is all that follows
// the options.
func target(rest []string) (id string, found bool) {
	if len(rest) == 0 || option(rest, "--process", "-p") == "" {
		return "", false
	}
	return rest[len(rest)-1], true
}

// ownPipes gives the pipes of a process that joins a container to the
// container's root when the container has a user namespace of its own. What
// is wrong with a container that runc does not know is runc's to say.
func ownPipes(runc, root, id string) error {
	query := []string{stateVerb, id}
	if root != "" {
		query = append([]string{rootOption, root}, query...)
	}
	output, err := exec.Command(runc, query...).Output()
	if err != nil {
		return nil
	}
	var state struct {
		Annotations map[string]any `json:"annotations"`
	}
	if err := json.Unmarshal(output, &state); err != nil {
		return fmt.Errorf("read the state of container %s: %w", id, err)
	}
	first, wanted, err := nested.Range(state.Annotations)
	if err != nil || !wanted {
		return err
	}
	return nested.OwnPipes(first)
}

// exit ends a call that is no runc call.
func exit(failure error) {
	if failure != nil {
		fmt.Fprintf(os.Stderr, "tinfoil-nested-runtime: %v\n", failure)
		os.Exit(1)
	}
	os.Exit(0)
}

// delegate is the hook of nested.DelegateVerb: runc gives a hook the state of
// its container, of which the first process is what matters here.
func delegate(first string) error {
	owner, err := strconv.ParseUint(first, 10, 32)
	if err != nil {
		return err
	}
	var state struct {
		Pid int `json:"pid"`
	}
	if err := json.NewDecoder(os.Stdin).Decode(&state); err != nil || state.Pid <= 0 {
		return fmt.Errorf("read the container's state: pid %d, %v", state.Pid, err)
	}
	return nested.Delegate(state.Pid, uint32(owner))
}

// command returns runc's verb and what follows it.
func command(arguments []string) (verb string, rest []string) {
	for index := 0; index < len(arguments); index++ {
		switch argument := arguments[index]; {
		case slices.Contains(valued, argument):
			index++
		case !strings.HasPrefix(argument, "-"):
			return argument, arguments[index+1:]
		}
	}
	return "", nil
}

// option returns the value of the first of names among arguments.
func option(arguments []string, names ...string) string {
	for index, argument := range arguments {
		for _, name := range names {
			if argument == name && index+1 < len(arguments) {
				return arguments[index+1]
			}
			if value, found := strings.CutPrefix(argument, name+"="); found {
				return value
			}
		}
	}
	return ""
}

// bundle returns the bundle of a create call: the one it names, else the
// directory the call runs in.
func bundle(rest []string) string {
	if named := option(rest, "--bundle", "-b"); named != "" {
		return named
	}
	directory, _ := os.Getwd()
	return directory
}

// report tells Docker why the container was not created, in the file and the
// form runc would have used.
func report(arguments []string, failure error) {
	fmt.Fprintf(os.Stderr, "tinfoil-nested-runtime: %v\n", failure)
	path := option(arguments, "--log")
	if path == "" {
		return
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return
	}
	defer file.Close()
	json.NewEncoder(file).Encode(map[string]string{"level": "error", "msg": "nested runtime: " + failure.Error(), "time": time.Now().UTC().Format(time.RFC3339)})
}
