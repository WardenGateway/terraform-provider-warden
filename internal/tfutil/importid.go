package tfutil

import (
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
)

// importSeparator ends an import ID's namespace. A namespace path never has
// an empty segment, so it never holds "//": the first "//" is always the
// separator, whatever follows it.
const importSeparator = "//"

// ImportFormat is the shape of a resource's import ID,
// <namespace>//<object>, for its parser and its messages. The namespace is
// relative to the provider's, as the namespace attribute is.
type ImportFormat struct {
	// Object names what follows the "//": "name", "path", "mount/name". It
	// is "" for a namespace's one object, which takes nothing after it.
	Object string
	// Example is an ID of this shape: "team-a//deployer".
	Example string
}

// Parse splits id into its namespace, "" for the provider's own, and its
// object. With no "//", the whole ID is the object, in the provider's
// namespace; a leading "//" says the same.
func (f ImportFormat) Parse(id string) (namespace, object string, diags diag.Diagnostics) {
	namespace, object, found := strings.Cut(id, importSeparator)
	if !found {
		namespace, object = "", id
	}
	var reason string
	switch {
	case id == "":
		reason = "it is empty"
	case namespace != "":
		if why := relativeNamespaceProblem(namespace); why != "" {
			reason = fmt.Sprintf("its namespace %q can't be used: %s", namespace, why)
		}
	}
	if reason == "" {
		switch {
		case f.Object == "" && object != "":
			reason = "nothing follows the namespace here: this object is the namespace's only one"
		case f.Object != "" && object == "":
			reason = "it names no " + f.Object
		}
	}
	if reason != "" {
		diags.AddError("Invalid import ID", fmt.Sprintf("The import ID %q can't be used: %s. %s", id, reason, f.expected()))
		return "", "", diags
	}
	return namespace, object, nil
}

// expected says what an ID of this shape looks like.
func (f ImportFormat) expected() string {
	if f.Object == "" {
		return fmt.Sprintf("Expected <namespace>//, for example %s, or // for the provider's own namespace. "+
			"The namespace is relative to the provider's.", f.Example)
	}
	return fmt.Sprintf("Expected <namespace>//<%s>, for example %s. The namespace is relative to the "+
		"provider's; leave it out, with the //, for the provider's own.", f.Object, f.Example)
}

// FormatImportID is the import ID of object in namespace, relative to the
// provider's: the ID Parse reads back as the same two.
func FormatImportID(namespace, object string) string {
	if namespace == "" && object != "" && !strings.Contains(object, importSeparator) {
		return object
	}
	return namespace + importSeparator + object
}

// GlobalImport is the shape of a global object's import ID: a skill's name
// or an audit device's path, alone, since the object is in no namespace.
type GlobalImport struct {
	// Object names the ID: "name", "path".
	Object string
	// Example is an ID of this shape: "deploy-runbook".
	Example string
}

// Parse is the object id names. A leading "//", the provider's namespace in
// every import ID, is accepted; a namespace before it is refused.
func (f GlobalImport) Parse(id string) (string, diag.Diagnostics) {
	namespace, object, found := strings.Cut(id, importSeparator)
	if !found {
		namespace, object = "", id
	}
	var reason string
	switch {
	case id == "":
		reason = "it is empty"
	case namespace != "":
		reason = fmt.Sprintf("it names namespace %q, and this object is global, in no namespace", namespace)
	case object == "":
		reason = "it names no " + f.Object
	}
	if reason == "" {
		return object, nil
	}
	var diags diag.Diagnostics
	diags.AddError("Invalid import ID", fmt.Sprintf("The import ID %q can't be used: %s. Expected the %s alone, "+
		"for example %s.", id, reason, f.Object, f.Example))
	return "", diags
}
