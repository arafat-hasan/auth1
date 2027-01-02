package main

import (
	"fmt"
	"maps"
	"slices"
	"strconv"

	"go.yaml.in/yaml/v3"
)

// openList is the keyword of a list of values that may grow: the codes of an error, and the reasons of a refused password (SDD §10).
const openList = "x-extensible-enum"

// goneValues lists the values that an open list of the released contract has and the same list of the current
// one has not. oasdiff lets such a list grow, and says nothing when a value of an answer's goes.
func goneValues(released, current []byte) ([]string, error) {
	var was, is any
	if err := yaml.Unmarshal(released, &was); err != nil {
		return nil, fmt.Errorf("the released contract: %w", err)
	}
	if err := yaml.Unmarshal(current, &is); err != nil {
		return nil, err
	}
	old, now := map[string][]any{}, map[string][]any{}
	openLists("", was, old)
	openLists("", is, now)
	var found []string
	for _, path := range slices.Sorted(maps.Keys(old)) {
		for _, v := range old[path] {
			if !slices.Contains(now[path], v) {
				found = append(found, fmt.Sprintf("%s: %s no longer has %q", path, openList, v))
			}
		}
	}
	return found, nil
}

// openLists adds every open list below v to found, by its path.
func openLists(path string, v any, found map[string][]any) {
	switch v := v.(type) {
	case object:
		for key, value := range v {
			if list, ok := value.([]any); ok && key == openList {
				found[path] = list
				continue
			}
			openLists(path+"/"+key, value, found)
		}
	case []any:
		for i, value := range v {
			openLists(path+"/"+strconv.Itoa(i), value, found)
		}
	}
}
