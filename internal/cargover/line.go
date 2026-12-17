package cargover

import "strconv"

// CompatibleLine names the semver-compatible line of v as a Cargo package ID
// spec takes it: "1" for 1.4.2, "0.3" for 0.3.7 and "0.0.5" for 0.0.5. Cargo
// locks one version per line, so the line still names the package after Cargo
// has moved it. It is empty for a pre-release or a version it cannot read.
func CompatibleLine(v string) string {
	parsed, err := parseVersion(v)
	if err != nil || parsed.pre != "" {
		return ""
	}
	switch {
	case parsed.major != 0:
		return strconv.FormatUint(parsed.major, 10)
	case parsed.minor != 0:
		return "0." + strconv.FormatUint(parsed.minor, 10)
	default:
		return "0.0." + strconv.FormatUint(parsed.patch, 10)
	}
}
