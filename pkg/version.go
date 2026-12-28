package npm

import (
	"strings"

	"github.com/aquasecurity/go-version/pkg/semver"
)

// Version represents a semantic version.
type Version = semver.Version

// NewVersion parses a given version and returns an instance of Version.
// One leading "v" is ignored, as in node-semver.
func NewVersion(s string) (Version, error) {
	v, err := semver.Parse(strings.TrimPrefix(s, "v"))
	if err != nil {
		return Version{}, err
	}
	return v, nil
}
