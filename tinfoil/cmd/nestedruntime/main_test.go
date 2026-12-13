package main

import (
	"reflect"
	"testing"
)

func TestCommandFindsRuncsVerbBehindItsOptions(t *testing.T) {
	// As containerd's shim calls a runtime.
	create := []string{"--root", "/run/docker/runtime-runc/moby", "--log", "/run/x/log.json", "--log-format", "json", "--systemd-cgroup", "create", "--bundle", "/run/x", "--pid-file", "/run/x/init.pid", "abc"}
	verb, rest := command(create)
	if verb != "create" || !reflect.DeepEqual(rest, create[8:]) {
		t.Fatalf("verb %q, rest %v", verb, rest)
	}
	if got := bundle(rest); got != "/run/x" {
		t.Errorf("bundle = %q", got)
	}
	if got := option(create, "--log"); got != "/run/x/log.json" {
		t.Errorf("log = %q", got)
	}
	if verb, _ := command([]string{"--root=/r", "--debug", "delete", "--force", "abc"}); verb != "delete" {
		t.Errorf("verb = %q, want delete", verb)
	}
	if verb, rest := command([]string{"--version"}); verb != "" || rest != nil {
		t.Errorf("a call without a verb gave %q, %v", verb, rest)
	}
	if got := bundle([]string{"--bundle=/run/y", "abc"}); got != "/run/y" {
		t.Errorf("bundle given with an equals sign = %q", got)
	}
}

func TestTargetIsTheContainerOfAnExecCallWithAProcessFile(t *testing.T) {
	// As containerd's shim calls a runtime.
	call := []string{"--root", "/run/docker/runtime-runc/moby", "--log", "/run/x/log.json", "--log-format", "json", "exec", "--process", "/run/x/process.json", "--detach", "--pid-file", "/run/x/exec.pid", "abc"}
	verb, rest := command(call)
	if id, found := target(rest); verb != "exec" || !found || id != "abc" {
		t.Fatalf("verb %q, container %q, found %v", verb, id, found)
	}
	// By hand the command follows the container, and the last word is no id.
	if id, found := target([]string{"abc", "sh", "-c", "true"}); found {
		t.Errorf("an exec call without a process file named the container %q", id)
	}
	if _, found := target(nil); found {
		t.Error("an exec call without arguments named a container")
	}
}
