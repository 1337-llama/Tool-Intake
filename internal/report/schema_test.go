package report

import (
	"encoding/json"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
)

type schemaObj struct {
	Required   []string                   `json:"required"`
	Properties map[string]json.RawMessage `json:"properties"`
	Defs       map[string]json.RawMessage `json:"$defs"`
}

func jsonNames(t reflect.Type) []string {
	var names []string
	for i := 0; i < t.NumField(); i++ {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func parse(t *testing.T, raw []byte) schemaObj {
	t.Helper()
	var o schemaObj
	if err := json.Unmarshal(raw, &o); err != nil {
		t.Fatal(err)
	}
	return o
}

// agree checks that the schema object's properties are exactly the struct's
// JSON fields and that every required name exists.
func agree(t *testing.T, where string, o schemaObj, typ reflect.Type) {
	t.Helper()
	var props []string
	for k := range o.Properties {
		props = append(props, k)
	}
	sort.Strings(props)
	if got := jsonNames(typ); !reflect.DeepEqual(props, got) {
		t.Errorf("%s: schema properties %v, Go fields %v", where, props, got)
	}
	for _, r := range o.Required {
		if _, ok := o.Properties[r]; !ok {
			t.Errorf("%s: required %q is not a property", where, r)
		}
	}
}

// Verifies: FR-010 (spec 001 AC-3)
func TestSchemaAgreesWithGoTypes(t *testing.T) {
	b, err := os.ReadFile("../../schemas/report.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	root := parse(t, b)
	agree(t, "report", root, reflect.TypeOf(Report{}))
	for name, typ := range map[string]reflect.Type{
		"host": reflect.TypeOf(Host{}), "subject": reflect.TypeOf(Subject{}), "provenance": reflect.TypeOf(Provenance{}),
		"dependencies": reflect.TypeOf(Dependencies{}), "observed": reflect.TypeOf(Observed{}), "diff": reflect.TypeOf(Diff{}),
	} {
		agree(t, name, parse(t, root.Properties[name]), typ)
	}
	for name, typ := range map[string]reflect.Type{
		"skipped": reflect.TypeOf(Skipped{}), "finding": reflect.TypeOf(Finding{}), "change": reflect.TypeOf(Change{}),
	} {
		agree(t, "$defs/"+name, parse(t, root.Defs[name]), typ)
	}
}
