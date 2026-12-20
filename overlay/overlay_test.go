package overlay

import "testing"

func TestCongestionControl(t *testing.T) {
	t.Setenv("NVTO_TCP_CC", "")
	if got := CongestionControl(); got != "reno" {
		t.Errorf("default = %q, want reno", got)
	}
	t.Setenv("NVTO_TCP_CC", "cubic")
	if got := CongestionControl(); got != "cubic" {
		t.Errorf("with NVTO_TCP_CC=cubic = %q", got)
	}
}
