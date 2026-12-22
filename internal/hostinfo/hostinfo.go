// Package hostinfo collects the machine facts a node reports.
package hostinfo

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/nvtohq/node/internal/hostspec"
)

const gib = 1 << 30

// Collect reads the host's specs. Fields it cannot determine are left at
// their runtime-derived defaults.
func Collect() hostspec.HostSpecs {
	h := hostspec.HostSpecs{CPUCores: runtime.NumCPU(), Arch: runtime.GOARCH, Chip: runtime.GOARCH}
	if runtime.GOOS == "darwin" {
		h.Model = sysctl("hw.model")
		// Report the hardware, not the binary: an amd64 build under Rosetta
		// still runs on Apple silicon.
		if sysctl("hw.optional.arm64") == "1" {
			h.Arch = "arm64"
		}
		h.HasBattery = strings.Contains(output("pmset", "-g", "batt"), "InternalBattery")
		if chip := sysctl("machdep.cpu.brand_string"); chip != "" {
			h.Chip = chip
		}
		if mem, err := strconv.ParseUint(sysctl("hw.memsize"), 10, 64); err == nil {
			h.MemoryGB = int((mem + gib/2) / gib)
		}
		h.MacOS = output("sw_vers", "-productVersion")
		h.GPUCores = gpuCores(output("ioreg", "-rc", "AGXAccelerator", "-d", "1"))
	}
	var fs syscall.Statfs_t
	// The data volume is where VM images live; "/" is the sealed system volume.
	path := "/"
	if runtime.GOOS == "darwin" {
		path = "/System/Volumes/Data"
	}
	if err := syscall.Statfs(path, &fs); err == nil {
		h.DiskTotalGB = int(fs.Blocks * uint64(fs.Bsize) / gib)
		h.DiskFreeGB = int(fs.Bavail * uint64(fs.Bsize) / gib)
	}
	return h
}

// gpuCorePattern finds the GPU core count in ioreg's description of the
// Apple GPU: a line such as `"gpu-core-count" = 10`.
var gpuCorePattern = regexp.MustCompile(`"gpu-core-count"\s*=\s*(\d+)`)

// gpuCores reads the GPU core count from ioreg output, or 0.
func gpuCores(ioreg string) int {
	m := gpuCorePattern.FindStringSubmatch(ioreg)
	if m == nil {
		return 0
	}
	n, err := strconv.Atoi(m[1])
	if err != nil || n < 0 || n > 1024 {
		return 0
	}
	return n
}

func sysctl(name string) string { return output("sysctl", "-n", name) }

func output(name string, args ...string) string {
	out, err := exec.Command(name, args...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// Load1 is the one-minute load average, or 0 if it cannot be read.
func Load1() float64 {
	var text string
	if runtime.GOOS == "darwin" {
		// Prints "{ 1.25 1.30 1.34 }".
		text = strings.Trim(sysctl("vm.loadavg"), "{} ")
	} else if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		text = string(b)
	}
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return 0
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || v < 0 {
		return 0
	}
	return v
}

// Machine identifies the Mac this runs on without revealing it: a hash of its
// hardware UUID (IOPlatformUUID), the same across reinstalls and pairings,
// so that pairing the same Mac again replaces its old enrollment. "" where
// it cannot be read.
func Machine() string {
	if runtime.GOOS != "darwin" {
		return ""
	}
	return machineHash(platformUUID(output("ioreg", "-rd1", "-c", "IOPlatformExpertDevice")))
}

// platformUUIDPattern finds the UUID in ioreg's description of the platform:
// a line such as `"IOPlatformUUID" = "0A1B2C3D-..."`.
var platformUUIDPattern = regexp.MustCompile(`"IOPlatformUUID"\s*=\s*"([0-9A-Fa-f-]{36})"`)

func platformUUID(ioreg string) string {
	m := platformUUIDPattern.FindStringSubmatch(ioreg)
	if m == nil {
		return ""
	}
	return strings.ToUpper(m[1])
}

func machineHash(uuid string) string {
	if uuid == "" {
		return ""
	}
	h := sha256.Sum256([]byte("nvto-machine-v1\x00" + uuid))
	return hex.EncodeToString(h[:])
}
