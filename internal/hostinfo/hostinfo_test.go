package hostinfo

import (
	"runtime"
	"strings"
	"testing"
)

func TestGPUCores(t *testing.T) {
	ioreg := `+-o AGXAcceleratorG16X  <class AGXAcceleratorG16X, id 0x100000a2c, registered, matched, active, busy 0 (0 ms), retain 47>
    {
      "IOClass" = "AGXAcceleratorG16X"
      "gpu-core-count" = 10
      "IOMatchCategory" = "IOAcceleratorES"
    }`
	for in, want := range map[string]int{ioreg: 10, "": 0, `"gpu-core-count" = 99999`: 0, `"gpu-core-count"=40`: 40} {
		if got := gpuCores(in); got != want {
			t.Errorf("gpuCores(%.40q) = %d, want %d", in, got, want)
		}
	}
	if runtime.GOOS == "darwin" && runtime.GOARCH == "arm64" {
		// A virtual Mac (such as a CI runner, model VirtualMac2,1) has no
		// GPU of its own to count; nodes are real Macs.
		if h := Collect(); h.GPUCores <= 0 && !strings.HasPrefix(h.Model, "VirtualMac") {
			t.Errorf("no GPU cores read on this Mac: %+v", h)
		}
	}
}

func TestMachine(t *testing.T) {
	ioreg := `+-o J473AP  <class IOPlatformExpertDevice, id 0x100000202, registered, matched, active, busy 0 (0 ms), retain 34>
    {
      "IOPlatformSerialNumber" = "XXXXXXXXXX"
      "IOPlatformUUID" = "0a1b2c3d-4e5f-6789-abcd-ef0123456789"
    }`
	uuid := platformUUID(ioreg)
	if uuid != "0A1B2C3D-4E5F-6789-ABCD-EF0123456789" {
		t.Fatalf("uuid %q", uuid)
	}
	m := machineHash(uuid)
	if len(m) != 64 || strings.ToLower(m) != m || strings.Contains(m, "0A1B") {
		t.Fatalf("hash %q", m)
	}
	if machineHash(platformUUID(strings.Replace(ioreg, "0a1b2c3d-4e5f-6789-abcd-ef0123456789", "0A1B2C3D-4E5F-6789-ABCD-EF0123456789", 1))) != m {
		t.Fatal("the hash depends on the UUID's case")
	}
	if platformUUID("no uuid here") != "" || machineHash("") != "" {
		t.Fatal("a missing UUID gave a machine")
	}
	if got := Machine(); runtime.GOOS == "darwin" && len(got) != 64 {
		t.Fatalf("this Mac's machine: %q", got)
	}
}
