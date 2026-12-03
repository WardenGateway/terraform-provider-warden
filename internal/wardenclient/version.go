package wardenclient

import (
	"regexp"
	"strconv"
)

// MinServer is the oldest Warden release the provider works with: the first
// whose sys/introspect/self answers for a role, and whose api it is built
// against.
const MinServer = "0.23.0"

// devVersion is what an unreleased build of Warden reports.
const devVersion = "dev"

// releaseVersion is a release's version as Warden's sys/health reports it:
// no leading "v", and at most a release candidate's suffix. Anything else
// (a leading "v", a git describe suffix) is a custom build, not a release.
var releaseVersion = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-(?:alpha|beta|rc)\.(?:0|[1-9][0-9]*))?$`)

// version is a release's major.minor.patch. A pre-release compares as its
// release: the floor release's candidates have its features, and CI needs
// them before the release exists.
type version [3]int

// parseVersion reads a release's version, strictly. false for anything
// else: "", "dev", a custom build.
func parseVersion(s string) (version, bool) {
	m := releaseVersion.FindStringSubmatch(s)
	if m == nil {
		return version{}, false
	}
	var v version
	for i := range v {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return version{}, false
		}
		v[i] = n
	}
	return v, true
}

func (v version) less(w version) bool {
	for i := range v {
		if v[i] != w[i] {
			return v[i] < w[i]
		}
	}
	return false
}

// versionCheck is what Configure does with the version a server reports.
type versionCheck int

const (
	// versionOK: a release at or above the floor.
	versionOK versionCheck = iota
	// versionDev: an unreleased build, taken as the newest.
	versionDev
	// versionCustom: a version the provider can't compare, accepted with a
	// warning. The floor exists for clear messages, not for safety: a missing
	// endpoint still fails with its own error.
	versionCustom
	// versionTooOld: a release below the floor, or no version at all, which
	// only a server from before sys/health reported one sends.
	versionTooOld
)

// checkVersion places a server's reported version against MinServer.
func checkVersion(reported string) versionCheck {
	switch reported {
	case "":
		return versionTooOld
	case devVersion:
		return versionDev
	}
	v, ok := parseVersion(reported)
	if !ok {
		return versionCustom
	}
	if v.less(minServer) {
		return versionTooOld
	}
	return versionOK
}

var minServer = mustParseVersion(MinServer)

func mustParseVersion(s string) version {
	v, ok := parseVersion(s)
	if !ok {
		panic("wardenclient: not a release version: " + s)
	}
	return v
}

// serverAtLeast reports whether a server reporting reported is at least min,
// a release version. It answers true for a version Configure accepted
// without comparing it (dev, a custom build), so a gate never refuses what
// Configure let through.
func serverAtLeast(reported, minimum string) bool {
	want, ok := parseVersion(minimum)
	if !ok {
		panic("wardenclient: not a release version: " + minimum)
	}
	got, ok := parseVersion(reported)
	if !ok {
		return true
	}
	return !got.less(want)
}
