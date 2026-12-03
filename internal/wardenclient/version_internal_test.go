package wardenclient

import "testing"

func TestCheckVersion(t *testing.T) {
	tests := []struct {
		reported string
		want     versionCheck
	}{
		{reported: "0.23.0", want: versionOK},
		{reported: "0.24.1", want: versionOK},
		{reported: "1.0.0", want: versionOK},
		{reported: "0.100.0", want: versionOK},
		// A candidate compares as its release.
		{reported: "0.23.0-rc.1", want: versionOK},
		{reported: "0.23.0-beta.2", want: versionOK},
		{reported: "0.22.9", want: versionTooOld},
		{reported: "0.22.0-rc.1", want: versionTooOld},
		// Only a server from before sys/health reported a version sends none.
		{reported: "", want: versionTooOld},
		{reported: "dev", want: versionDev},
		// Strict: anything else is a custom build, never read as the release
		// it starts with.
		{reported: "v0.23.0", want: versionCustom},
		{reported: "v0.22.0-41-g8fb6013", want: versionCustom},
		{reported: "0.22.0-41-g8fb6013", want: versionCustom},
		{reported: "0.23", want: versionCustom},
		{reported: "0.23.0.1", want: versionCustom},
		{reported: "00.23.0", want: versionCustom},
		{reported: "0.23.0-rc1", want: versionCustom},
		{reported: "0.23.0+build.5", want: versionCustom},
		{reported: " 0.23.0", want: versionCustom},
	}
	for _, tt := range tests {
		t.Run(tt.reported, func(t *testing.T) {
			if got := checkVersion(tt.reported); got != tt.want {
				t.Errorf("checkVersion(%q) = %d, want %d", tt.reported, got, tt.want)
			}
		})
	}
}

func TestServerAtLeastPanicsOnABadMinimum(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("no panic for a minimum that is not a release version")
		}
	}()
	serverAtLeast("0.23.0", "v0.24")
}
