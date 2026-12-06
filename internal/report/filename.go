package report

import (
	"strings"
	"time"
)

// File names of downloaded reports (SPEC §9.6, plan §7.4): letters, digits, '.', '_' and '-'
// only, so a name never needs quoting or filename* in Content-Disposition and cannot carry a
// header injection.

// maxTargetInName bounds the target part of a file name.
const maxTargetInName = 64

// FileName is quantumssl_<target>_<YYYYMMDD-HHMMSS>_<grade>.<ext>. target is the host for a TLS
// result; for a certificate result it is "cert-" and the first 12 hex digits of the leaf's
// SHA-256 (never the subject). finished is the scan's finish time (UTC).
func FileName(target string, certLeafSHA256 string, finished time.Time, grade, ext string) string {
	t := strings.ToLower(target)
	if certLeafSHA256 != "" {
		sha := certLeafSHA256
		if len(sha) > 12 {
			sha = sha[:12]
		}
		t = "cert-" + strings.ToLower(sha)
	}
	return "quantumssl_" + nameTarget(t) + "_" + finished.UTC().Format("20060102-150405") + "_" + gradePart(grade) + "." + fileSafe(ext, 8)
}

// ComparisonFileName is quantumssl_compare_<target>_<time A>_<time B>.<ext>.
func ComparisonFileName(target string, a, b time.Time, ext string) string {
	return "quantumssl_compare_" + nameTarget(strings.ToLower(target)) + "_" + a.UTC().Format("20060102-150405") + "_" +
		b.UTC().Format("20060102-150405") + "." + fileSafe(ext, 8)
}

func nameTarget(t string) string {
	t = fileSafe(t, maxTargetInName)
	if strings.Trim(t, "._-") == "" {
		return "target"
	}
	return t
}

// gradePart is the grade for a file name: "A+" is "Aplus"; no grade is "nograde".
func gradePart(g string) string {
	switch g {
	case "":
		return "nograde"
	case "A+":
		return "Aplus"
	}
	return fileSafe(g, 8)
}
