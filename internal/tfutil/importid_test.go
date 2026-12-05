package tfutil

import (
	"strings"
	"testing"
)

var (
	byName      = ImportFormat{Object: "name", Example: "team-a//deployer"}
	byPath      = ImportFormat{Object: "path", Example: "team-a//databases/pg"}
	byMountName = ImportFormat{Object: "mount/name", Example: "team-a//spiffe/prod.example.org"}
	singleton   = ImportFormat{Example: "team-a//"}
)

func TestImportFormatParse(t *testing.T) {
	tests := []struct {
		name          string
		format        ImportFormat
		id            string
		wantNamespace string
		wantObject    string
	}{
		{"a named object", byName, "team-a/dev//deployer", "team-a/dev", "deployer"},
		{"the provider's namespace, no //", byName, "viewer", "", "viewer"},
		{"the provider's namespace, a leading //", byName, "//viewer", "", "viewer"},
		{"a mount path holds slashes", byPath, "team-a//databases/pg", "team-a", "databases/pg"},
		{"a mount path in the provider's namespace", byPath, "databases/pg", "", "databases/pg"},
		{"a trust domain", byMountName, "team-a//spiffe/prod.example.org", "team-a", "spiffe/prod.example.org"},
		{"a namespace's one object", singleton, "team-a//", "team-a", ""},
		{"the provider's namespace's one object", singleton, "//", "", ""},
		{"a namespace holding colons", byName, "team:a//deployer", "team:a", "deployer"},
		{"an object holding //: split at the first", byPath, "team-a//x//y", "team-a", "x//y"},
		{"a legacy reserved segment is a namespace", byName, "team-a/role//deployer", "team-a/role", "deployer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ns, obj, diags := tt.format.Parse(tt.id)
			if diags.HasError() {
				t.Fatalf("Parse(%q): %v", tt.id, diags)
			}
			if ns != tt.wantNamespace || obj != tt.wantObject {
				t.Errorf("Parse(%q) = %q, %q; want %q, %q", tt.id, ns, obj, tt.wantNamespace, tt.wantObject)
			}
		})
	}
}

func TestImportFormatParseRefuses(t *testing.T) {
	tests := []struct {
		name   string
		format ImportFormat
		id     string
		want   string
	}{
		{"empty", byName, "", "it is empty"},
		{"no object", byName, "team-a//", "it names no name"},
		{"an object for a singleton", singleton, "team-a", "nothing follows the namespace here"},
		{"an absolute namespace", byName, "/team-a//deployer", `its namespace "/team-a" can't be used`},
		{"a dot segment", byName, "team-a/..//deployer", `"." and ".." are not namespaces`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ns, obj, diags := tt.format.Parse(tt.id)
			if !diags.HasError() {
				t.Fatalf("Parse(%q) = %q, %q; want an error", tt.id, ns, obj)
			}
			if detail := diags[0].Detail(); !strings.Contains(detail, tt.want) {
				t.Errorf("detail = %q, want it to contain %q", detail, tt.want)
			}
		})
	}
}

func TestImportFormatParseMessage(t *testing.T) {
	_, _, diags := byName.Parse("team-a//")
	want := `The import ID "team-a//" can't be used: it names no name. Expected <namespace>//<name>, for example ` +
		`team-a//deployer. The namespace is relative to the provider's; leave it out, with the //, for the provider's own.`
	if got := diags[0].Detail(); got != want {
		t.Errorf("detail =\n%s\nwant\n%s", got, want)
	}
	if got := diags[0].Summary(); got != "Invalid import ID" {
		t.Errorf("summary = %q", got)
	}

	_, _, diags = singleton.Parse("team-a")
	want = `The import ID "team-a" can't be used: nothing follows the namespace here: this object is the namespace's ` +
		`only one. Expected <namespace>//, for example team-a//, or // for the provider's own namespace. The ` +
		`namespace is relative to the provider's.`
	if got := diags[0].Detail(); got != want {
		t.Errorf("detail =\n%s\nwant\n%s", got, want)
	}
}

func TestFormatImportID(t *testing.T) {
	tests := []struct {
		namespace, object, want string
		format                  ImportFormat
	}{
		{"team-a/dev", "deployer", "team-a/dev//deployer", byName},
		{"", "viewer", "viewer", byName},
		{"team-a", "databases/pg", "team-a//databases/pg", byPath},
		{"", "databases/pg", "databases/pg", byPath},
		{"team-a", "", "team-a//", singleton},
		{"", "", "//", singleton},
		{"", "x//y", "//x//y", byPath},
	}
	for _, tt := range tests {
		got := FormatImportID(tt.namespace, tt.object)
		if got != tt.want {
			t.Errorf("FormatImportID(%q, %q) = %q, want %q", tt.namespace, tt.object, got, tt.want)
		}
		ns, obj, diags := tt.format.Parse(got)
		if diags.HasError() || ns != tt.namespace || obj != tt.object {
			t.Errorf("Parse(%q) = %q, %q, %v; want %q, %q back", got, ns, obj, diags, tt.namespace, tt.object)
		}
	}
}

func TestGlobalImportParse(t *testing.T) {
	skill := GlobalImport{Object: "name", Example: "deploy-runbook"}
	for id, want := range map[string]string{"deploy-runbook": "deploy-runbook", "//deploy-runbook": "deploy-runbook"} {
		got, diags := skill.Parse(id)
		if diags.HasError() || got != want {
			t.Errorf("Parse(%q) = %q, %v; want %q", id, got, diags, want)
		}
	}
	tests := []struct{ id, want string }{
		{"", `The import ID "" can't be used: it is empty. Expected the name alone, for example deploy-runbook.`},
		{"team-a//deploy-runbook", `The import ID "team-a//deploy-runbook" can't be used: it names namespace ` +
			`"team-a", and this object is global, in no namespace. Expected the name alone, for example deploy-runbook.`},
		{"//", `The import ID "//" can't be used: it names no name. Expected the name alone, for example deploy-runbook.`},
	}
	for _, tt := range tests {
		_, diags := skill.Parse(tt.id)
		if len(diags) != 1 || diags[0].Summary() != "Invalid import ID" || diags[0].Detail() != tt.want {
			t.Errorf("Parse(%q) = %v, want the error\n%s", tt.id, diags, tt.want)
		}
	}
}
