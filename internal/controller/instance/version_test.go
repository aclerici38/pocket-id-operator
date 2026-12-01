package instance

import (
	"testing"

	"golang.org/x/mod/semver"

	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
)

// The two gates must not both fire on the same version, and must leave a non-empty
// supported range between them.
func TestVersionBoundsAreConsistent(t *testing.T) {
	for _, version := range []string{"2.13.0", "2.14.0", "2.99.99", "3.0.0", "4.0.0"} {
		if common.IsBelowMinimumVersion(version) && common.IsUnsupportedVersion(version) {
			t.Errorf("version %q is both below the minimum and unsupported", version)
		}
	}

	if semver.Compare(common.MinimumSupportedPocketIDVersion, common.FirstUnsupportedPocketIDVersion) >= 0 {
		t.Errorf("minimum %q is not below first unsupported %q",
			common.MinimumSupportedPocketIDVersion, common.FirstUnsupportedPocketIDVersion)
	}

	if semver.Compare(latestTestedPocketIDVersion, common.MinimumSupportedPocketIDVersion) < 0 {
		t.Errorf("latest tested %q is below the minimum supported %q",
			latestTestedPocketIDVersion, common.MinimumSupportedPocketIDVersion)
	}
}
