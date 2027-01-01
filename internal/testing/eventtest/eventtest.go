package eventtest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"
)

// TB is the part of testing.TB that the validator reports through.
type TB interface {
	Helper()
	Errorf(format string, args ...any)
	Fatalf(format string, args ...any)
}

// Message is one message of the contract: an event type at one data version.
type Message struct {
	Name        string
	DataVersion int
}

// Validator checks event bodies against api/asyncapi.yaml, and refuses a field of data that it does not name. It is safe for concurrent use.
type Validator struct {
	compiler *jsonschema.Compiler
	messages map[string]Message // components.messages key -> message
	examples [][]byte

	mu      sync.Mutex // guards schemas and compiler
	schemas map[string]*jsonschema.Schema
}

// resource is the name the contract is added to the compiler under.
const resource = "asyncapi.json"

// New loads api/asyncapi.yaml, failing t if it does not load.
func New(t TB) *Validator {
	t.Helper()
	v, err := loadContract(true)
	if err != nil {
		t.Fatalf("eventtest: %v", err)
		return nil
	}
	return v
}

// loadContract reads the contract. closed refuses fields of data that it does not name.
func loadContract(closed bool) (*Validator, error) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return nil, fmt.Errorf("cannot locate the source file")
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", "..", "api", "asyncapi.yaml"))
	if err != nil {
		return nil, fmt.Errorf("read the contract: %w", err)
	}
	var y any
	if err := yaml.Unmarshal(raw, &y); err != nil {
		return nil, fmt.Errorf("parse the contract: %w", err)
	}
	if closed {
		if err := closeData(y); err != nil {
			return nil, err
		}
	}
	js, err := json.Marshal(y)
	if err != nil {
		return nil, fmt.Errorf("convert the contract to JSON: %w", err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(js))
	if err != nil {
		return nil, fmt.Errorf("decode the contract: %w", err)
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	if err := c.AddResource(resource, doc); err != nil {
		return nil, fmt.Errorf("add the contract: %w", err)
	}

	// The same document again, plainly typed, to list messages and examples.
	var d struct {
		Components struct {
			Messages map[string]struct {
				Name    string `json:"name"`
				Payload struct {
					AllOf []struct {
						Properties struct {
							DataVersion struct {
								Const int `json:"const"`
							} `json:"dataversion"`
						} `json:"properties"`
					} `json:"allOf"`
				} `json:"payload"`
				Examples []struct {
					Payload json.RawMessage `json:"payload"`
				} `json:"examples"`
			} `json:"messages"`
		} `json:"components"`
	}
	if err := json.Unmarshal(js, &d); err != nil {
		return nil, fmt.Errorf("read the messages: %w", err)
	}
	v := &Validator{compiler: c, messages: map[string]Message{}, schemas: map[string]*jsonschema.Schema{}}
	keys := make([]string, 0, len(d.Components.Messages))
	for k := range d.Components.Messages {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		m := d.Components.Messages[k]
		version := 0
		for _, part := range m.Payload.AllOf {
			if part.Properties.DataVersion.Const != 0 {
				version = part.Properties.DataVersion.Const
			}
		}
		if m.Name == "" || version == 0 {
			return nil, fmt.Errorf("message %s has no name or dataversion const", k)
		}
		if want := messageKey(m.Name, version); want != k {
			return nil, fmt.Errorf("message %s should be named %s", k, want)
		}
		v.messages[k] = Message{Name: m.Name, DataVersion: version}
		for _, ex := range m.Examples {
			v.examples = append(v.examples, ex.Payload)
		}
	}
	return v, nil
}

// closeData makes the schema of every message's data refuse the fields that it does not name. The contract
// itself lets data grow (SDD D-15), but what auth1 publishes now must be in it.
func closeData(contract any) error {
	at := func(v any, key string) any {
		m, _ := v.(map[string]any)
		return m[key]
	}
	messages, _ := at(at(contract, "components"), "messages").(map[string]any)
	for name, message := range messages {
		parts, _ := at(at(message, "payload"), "allOf").([]any)
		closed := false
		for _, part := range parts {
			if data, ok := at(at(part, "properties"), "data").(map[string]any); ok && data["properties"] != nil {
				data["additionalProperties"] = false
				closed = true
			}
		}
		if !closed {
			return fmt.Errorf("message %s has no schema of its data to close", name)
		}
	}
	return nil
}

// messageKey is the components.messages key of an event type at a data version.
func messageKey(eventType string, version int) string {
	return strings.ReplaceAll(eventType, ".", "_") + "_v" + strconv.Itoa(version)
}

// Messages lists every message of the contract, sorted by key.
func (v *Validator) Messages() []Message {
	out := make([]Message, 0, len(v.messages))
	for _, m := range v.messages {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].DataVersion < out[j].DataVersion
	})
	return out
}

// Examples returns every message example's payload.
func (v *Validator) Examples() [][]byte {
	out := make([][]byte, len(v.examples))
	copy(out, v.examples)
	return out
}

// Check fails t unless body is a CloudEvent that validates against the payload of the message its
// type and dataversion name. The failure names the schema errors, never the body.
func (v *Validator) Check(t TB, body []byte) {
	t.Helper()
	if err := v.Validate(body); err != nil {
		t.Errorf("eventtest: %v", err)
	}
}

// Validate is Check's test: nil when body validates.
func (v *Validator) Validate(body []byte) error {
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("body is not JSON: %w", err)
	}
	var head struct {
		Type        string `json:"type"`
		DataVersion int    `json:"dataversion"`
	}
	if err := json.Unmarshal(body, &head); err != nil {
		return fmt.Errorf("read type and dataversion: %w", err)
	}
	key := messageKey(head.Type, head.DataVersion)
	if _, ok := v.messages[key]; !ok {
		return fmt.Errorf("no message for type %q at dataversion %d", head.Type, head.DataVersion)
	}
	sch, err := v.schema(key)
	if err != nil {
		return err
	}
	if err := sch.Validate(inst); err != nil {
		return fmt.Errorf("%s: %w", key, err)
	}
	return nil
}

func (v *Validator) schema(key string) (*jsonschema.Schema, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if s, ok := v.schemas[key]; ok {
		return s, nil
	}
	s, err := v.compiler.Compile(resource + "#/components/messages/" + key + "/payload")
	if err != nil {
		return nil, fmt.Errorf("compile %s: %w", key, err)
	}
	v.schemas[key] = s
	return s, nil
}
