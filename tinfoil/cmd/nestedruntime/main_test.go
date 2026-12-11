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
