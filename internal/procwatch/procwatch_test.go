package procwatch

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Verifies: spec 005 AC-7 (process recording from the host)
func TestWatchRecordsProcesses(t *testing.T) {
	dir := t.TempDir()
	cmd := exec.Command("sleep", "0.5")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Wait()
	os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(strconv.Itoa(cmd.Process.Pid)+"\n999999999\n"), 0o644)
	w := Watch(dir, 10*time.Millisecond)
	time.Sleep(100 * time.Millisecond)
	procs, capped := w.Stop()
	if capped || len(procs) != 1 || procs[0].Comm != "sleep" || procs[0].Cmdline != "sleep 0.5" || procs[0].PPID != os.Getpid() {
		t.Fatalf("%+v", procs)
	}
}

func TestCgroupDir(t *testing.T) {
	root := t.TempDir()
	defer func(r string) { CgroupRoot = r }(CgroupRoot)
	CgroupRoot = root
	id := strings.Repeat("ab", 32)
	if _, err := CgroupDir(id); err == nil {
		t.Fatal("found a cgroup that doesn't exist")
	}
	d := filepath.Join(root, "system.slice", "docker-"+id+".scope")
	os.MkdirAll(d, 0o755)
	os.WriteFile(filepath.Join(d, "cgroup.procs"), nil, 0o644)
	if got, err := CgroupDir(id); err != nil || got != d {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := CgroupDir("../../etc"); err == nil {
		t.Fatal("path-like ID accepted")
	}
}
