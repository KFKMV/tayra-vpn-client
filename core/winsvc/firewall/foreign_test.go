package firewall

import "testing"

// TestMicrosoftName — provider Windows по имени не считаются чужими; имена программ — считаются.
func TestMicrosoftName(t *testing.T) {
	for name, want := range map[string]bool{
		"@bfe.dll,-1217": true,
		`@%SystemRoot%\system32\mpssvc.dll,-1234`:      true,
		"Microsoft Windows WFP Built-in TCP Templates": true,
		"Windows Defender Firewall":                    true,
		"NordVPN":                                      false,
		"Tayra VPN kill switch":                        false,
		"(no provider)":                                false,
		"@home":                                        false,
	} {
		if got := microsoftName(name); got != want {
			t.Errorf("%q: %t, want %t", name, got, want)
		}
	}
}
