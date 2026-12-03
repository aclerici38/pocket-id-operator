package common

import (
	"fmt"

	"golang.org/x/mod/semver"

	pocketidv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
)

const (
	// MinimumSupportedPocketIDVersion is the oldest pocket-id version this operator can manage. Detecting anything older on an instance crashloops the operator to prevent unwanted changes via an incompatible api.
	MinimumSupportedPocketIDVersion = "v3.0.0"

	// FirstUnsupportedPocketIDVersion is the lowest pocket-id version that introduces
	// breaking changes this operator cannot manage. Detecting this version or newer
	// on an instance crashloops the operator to prevent unwanted changes via an incompatible api
	FirstUnsupportedPocketIDVersion = "v4.0.0"
)

// NormalizeVersion ensures a "v" prefix, as golang.org/x/mod/semver requires one.
func NormalizeVersion(version string) string {
	if version != "" && version[0] != 'v' {
		return "v" + version
	}
	return version
}

// Both bounds compare at major.minor granularity so pre-releases of a cutoff minor
// (v3.0.0-beta.1, and the rolling `next` builds that carry a pre-release suffix) land
// on the same side as the release itself: plain semver ordering sorts them below
// v3.0.0 even though they already carry that release's API changes.

// IsUnsupportedVersion reports whether the given pocket-id version is at or above
// FirstUnsupportedPocketIDVersion. Invalid/empty versions are treated as supported.
func IsUnsupportedVersion(version string) bool {
	v := NormalizeVersion(version)
	if !semver.IsValid(v) {
		return false
	}
	return semver.Compare(semver.MajorMinor(v), semver.MajorMinor(FirstUnsupportedPocketIDVersion)) >= 0
}

// IsBelowMinimumVersion reports whether the given pocket-id version is older than
// MinimumSupportedPocketIDVersion. Invalid/empty versions are treated as supported.
func IsBelowMinimumVersion(version string) bool {
	v := NormalizeVersion(version)
	// Rolling next builds can report the previous release while serving the new API.
	if !semver.IsValid(v) || semver.Prerelease(v) == "-next" {
		return false
	}
	return semver.Compare(semver.MajorMinor(v), semver.MajorMinor(MinimumSupportedPocketIDVersion)) < 0
}

// InstanceVersionBlocked reports why the instance's API must not be written to yet: its
// version isn't known, or is outside the supported range. The instance controller halts
// the operator on an unsupported version, but only after other controllers may have written.
func InstanceVersionBlocked(instance *pocketidv1alpha1.PocketIDInstance) (reason, message string, blocked bool) {
	version := instance.Status.Version
	switch {
	case version == "":
		return "InstanceVersionUnknown", fmt.Sprintf("Waiting for the Pocket ID version of instance '%s/%s'",
			instance.Namespace, instance.Name), true
	case IsBelowMinimumVersion(version), IsUnsupportedVersion(version):
		return "UnsupportedInstanceVersion", fmt.Sprintf("Instance '%s/%s' runs Pocket ID %s; this operator supports >= %s, < %s",
			instance.Namespace, instance.Name, version, MinimumSupportedPocketIDVersion, FirstUnsupportedPocketIDVersion), true
	}
	return "", "", false
}
