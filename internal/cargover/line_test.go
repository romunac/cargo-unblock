package cargover

import "testing"

func TestCompatibleLine(t *testing.T) {
	for v, want := range map[string]string{
		"1.4.2": "1", "0.3.7": "0.3", "0.0.5": "0.0.5",
		"0.14.7+wasi-0.2.4": "0.14", "1.0.0-rc.1": "", "1.2": "",
	} {
		if got := CompatibleLine(v); got != want {
			t.Errorf("CompatibleLine(%q) = %q, want %q", v, got, want)
		}
	}
}
