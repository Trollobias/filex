package immichbridge

import (
	"path"
	"strconv"
	"strings"
)

// LibraryRule maps a filex storage (and optional subpath prefix) to an Immich
// External Library ID and container mount prefix.
type LibraryRule struct {
	StorageKey   string // numeric ID or storage name (lowercased)
	Subpath      string // optional relative prefix inside the storage
	LibraryID    string // Immich External Library UUID
	MountPrefix  string // e.g. /mnt/media
}

// ParseLibraryMap parses FILEX_IMMICH_LIBRARY_MAP entries of the form:
//   <storage_id_or_name>[/<subpath>]=<immich_library_id>:<immich_mount_prefix>
// Comma-separated.
func ParseLibraryMap(raw string) []LibraryRule {
	var rules []LibraryRule
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		lhs, rhs, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		lhs = strings.TrimSpace(lhs)
		rhs = strings.TrimSpace(rhs)
		libID, mountPrefix, ok := strings.Cut(rhs, ":")
		if !ok {
			continue
		}
		libID = strings.TrimSpace(libID)
		mountPrefix = strings.TrimRight(strings.TrimSpace(mountPrefix), "/")
		if lhs == "" || libID == "" || mountPrefix == "" {
			continue
		}
		storageKey, subpath, hasSub := strings.Cut(strings.TrimLeft(lhs, "/"), "/")
		r := LibraryRule{
			StorageKey:  strings.ToLower(strings.TrimSpace(storageKey)),
			LibraryID:   libID,
			MountPrefix: mountPrefix,
		}
		if hasSub {
			r.Subpath = cleanRel(subpath)
		}
		rules = append(rules, r)
	}
	return rules
}

// Resolve maps a filex (storageID, storageName, relPath) to (libraryID, immichPath, true).
// Longer subpath rules win over storage-wide rules.
func Resolve(rules []LibraryRule, storageID int64, storageName, relPath string) (string, string, bool) {
	if len(rules) == 0 {
		return "", "", false
	}
	rel := cleanRel(relPath)
	idStr := strconv.FormatInt(storageID, 10)
	nameKey := strings.ToLower(strings.TrimSpace(storageName))

	var best *LibraryRule
	bestLen := -1
	for i := range rules {
		r := &rules[i]
		if r.StorageKey != idStr && (nameKey == "" || r.StorageKey != nameKey) {
			continue
		}
		if r.Subpath != "" {
			if rel != r.Subpath && !strings.HasPrefix(rel, r.Subpath+"/") {
				continue
			}
		}
		if len(r.Subpath) > bestLen {
			best = r
			bestLen = len(r.Subpath)
		}
	}
	if best == nil {
		return "", "", false
	}
	trimmed := rel
	if best.Subpath != "" {
		trimmed = strings.TrimPrefix(rel, best.Subpath)
		trimmed = strings.TrimPrefix(trimmed, "/")
	}
	if trimmed == "" {
		return best.LibraryID, best.MountPrefix, true
	}
	return best.LibraryID, best.MountPrefix + "/" + trimmed, true
}

func cleanRel(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	p = path.Clean("/" + p)
	return strings.TrimPrefix(p, "/")
}
