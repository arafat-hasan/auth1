package main

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// event is a message of the contract: an event type, which is its routing key, at one data version.
type event struct {
	Type        string
	DataVersion int
}

func (e event) String() string { return fmt.Sprintf("%s v%d", e.Type, e.DataVersion) }

// object is a JSON object of the contract.
type object = map[string]any

// breakingEvents lists what a consumer of the released events may fail on in the current ones (SDD D-15):
// an event type, a field or a field's being required that has gone, and a value it was not told of. A new
// field and a new event type break nothing.
func breakingEvents(released, current []byte) ([]string, error) {
	was, err := events(released)
	if err != nil {
		return nil, fmt.Errorf("the released contract: %w", err)
	}
	is, err := events(current)
	if err != nil {
		return nil, err
	}
	var found []string
	for _, e := range slices.SortedFunc(maps.Keys(was), func(a, b event) int {
		return strings.Compare(a.String(), b.String())
	}) {
		payload, ok := is[e]
		if !ok {
			if !replaced(e, was) || !replaced(e, is) {
				found = append(found, e.String()+": gone, and no release had a later version beside it")
			}
			continue
		}
		for _, change := range breakingSchema("", was[e], payload) {
			found = append(found, e.String()+": "+change)
		}
	}
	return found, nil
}

// replaced says whether in has a later version of e.
func replaced(e event, in map[event]object) bool {
	for other := range in {
		if other.Type == e.Type && other.DataVersion > e.DataVersion {
			return true
		}
	}
	return false
}

// annotations are the keywords that say nothing of the value.
var annotations = []string{"title", "description", "summary", "example", "examples", "default", "$comment", "deprecated"}

// breakingSchema compares the schema of a field, whose path is "" for the event itself. A keyword that
// restricts the value must stay as it is. A new one restricts it further, which breaks no consumer. The
// schemas need no reading of the keywords: one that only became tighter is reported too.
func breakingSchema(path string, was, is object) []string {
	var found []string
	add := func(at, format string, args ...any) {
		if at != "" {
			at += ": "
		}
		found = append(found, at+fmt.Sprintf(format, args...))
	}
	for _, key := range slices.Sorted(maps.Keys(was)) {
		switch {
		case slices.Contains(annotations, key), key == "additionalProperties":
			// A new field is no breaking change, whatever the released schema said of unknown ones.
		case key == "properties":
			fields, _ := was[key].(object)
			now, _ := is[key].(object)
			for _, name := range slices.Sorted(maps.Keys(fields)) {
				at := strings.TrimPrefix(path+"."+name, ".")
				field, ok := now[name].(object)
				if !ok {
					add(at, "gone")
					continue
				}
				old, _ := fields[name].(object)
				found = append(found, breakingSchema(at, old, field)...)
			}
		case key == "items":
			old, _ := was[key].(object)
			now, _ := is[key].(object)
			found = append(found, breakingSchema(path+"[]", old, now)...)
		case key == "required":
			for _, name := range without(was[key], is[key]) {
				add(strings.TrimPrefix(fmt.Sprintf("%s.%v", path, name), "."), "no longer required")
			}
		case key == "enum":
			if is[key] == nil {
				add(path, "no enum any more")
				continue
			}
			for _, v := range without(was[key], is[key]) {
				add(path, "enum no longer has %q", v)
			}
			for _, v := range without(is[key], was[key]) {
				add(path, "enum has the new value %q", v)
			}
		case !reflect.DeepEqual(was[key], is[key]):
			add(path, "%s was %v, is %v", key, was[key], is[key])
		}
	}
	return found
}

// without lists the values of the list a that the list b does not have.
func without(a, b any) []any {
	in, _ := a.([]any)
	out, _ := b.([]any)
	return slices.DeleteFunc(slices.Clone(in), func(v any) bool { return slices.Contains(out, v) })
}

// events reads the payload schema of every message that a channel names, with references resolved and allOf
// merged.
func events(contract []byte) (map[event]object, error) {
	var doc object
	if err := yaml.Unmarshal(contract, &doc); err != nil {
		return nil, err
	}
	channels, _ := doc["channels"].(object)
	found := map[event]object{}
	for name := range channels {
		channel, err := resolve(doc, channels[name])
		if err != nil {
			return nil, fmt.Errorf("channel %s: %w", name, err)
		}
		address, _ := channel["address"].(string)
		messages, _ := channel["messages"].(object)
		for key := range messages {
			message, err := resolve(doc, messages[key])
			if err != nil {
				return nil, fmt.Errorf("message %s: %w", key, err)
			}
			payload, err := flatten(doc, message["payload"])
			if err != nil {
				return nil, fmt.Errorf("message %s: %w", key, err)
			}
			properties, _ := payload["properties"].(object)
			dataVersion, _ := properties["dataversion"].(object)
			v, ok := dataVersion["const"].(int)
			if address == "" || !ok {
				return nil, fmt.Errorf("message %s has no address or no const dataversion", key)
			}
			found[event{address, v}] = payload
		}
	}
	if len(found) == 0 {
		return nil, errors.New("no events")
	}
	return found, nil
}

// resolve returns the object at v, or the one its $ref names.
func resolve(doc object, v any) (object, error) {
	o, ok := v.(object)
	if !ok {
		return nil, fmt.Errorf("%v is not an object", v)
	}
	ref, ok := o["$ref"].(string)
	if !ok {
		return o, nil
	}
	path, ok := strings.CutPrefix(ref, "#/")
	if !ok {
		return nil, fmt.Errorf("%s is not in this file", ref)
	}
	at := any(doc)
	for part := range strings.SplitSeq(path, "/") {
		in, _ := at.(object)
		at = in[part]
	}
	if at == nil {
		return nil, fmt.Errorf("%s names nothing", ref)
	}
	return resolve(doc, at)
}

// flatten returns a copy of the schema at v with every reference resolved and every allOf merged into the
// schema that has it.
func flatten(doc object, v any) (object, error) {
	schema, err := resolve(doc, v)
	if err != nil {
		return nil, err
	}
	out := object{}
	for key, value := range schema {
		switch key {
		case "allOf":
		case "properties":
			fields, _ := value.(object)
			flat := object{}
			for name := range fields {
				if flat[name], err = flatten(doc, fields[name]); err != nil {
					return nil, fmt.Errorf("%s: %w", name, err)
				}
			}
			out[key] = flat
		case "items":
			if out[key], err = flatten(doc, value); err != nil {
				return nil, err
			}
		case "oneOf", "anyOf", "not", "if", "then", "else", "patternProperties", "prefixItems":
			return nil, fmt.Errorf("the keyword %s is not compared: teach specdiff to", key)
		default:
			out[key] = value
		}
	}
	parts, _ := schema["allOf"].([]any)
	for _, part := range parts {
		flat, err := flatten(doc, part)
		if err != nil {
			return nil, err
		}
		merge(out, flat)
	}
	return out, nil
}

// merge adds from, which holds as well as into, to into.
func merge(into, from object) {
	for key, value := range from {
		switch have := into[key].(type) {
		case object:
			if more, ok := value.(object); ok {
				merge(have, more)
			}
		case []any:
			if more, ok := value.([]any); ok && key == "required" {
				into[key] = append(slices.Clone(have), without(more, have)...)
			}
		default:
			into[key] = value
		}
	}
}
