package diags

import (
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
)

// Object names the Warden object a resource manages, for the messages about
// it.
type Object struct {
	// Type is the resource type: warden_role.
	Type string
	// Kind is what Warden calls the object, as a sentence goes on: "role",
	// "auth mount".
	Kind string
	// Name is its name, or its path for a mount.
	Name string
	// Namespace is the resource's namespace, relative to the provider's; ""
	// for the provider's own.
	Namespace string
	// ImportID is the ID that imports it: team-a//deployer.
	ImportID string
	// Global is set for an object of Warden's one global set, written from
	// the root namespace, such as a skill: it is in no namespace.
	Global bool
}

// subject is the object as a sentence starts with it: "Role deployer", or
// the kind alone for a namespace's one object, which has no name.
func (o Object) subject() string {
	if o.Name == "" {
		return capitalize(o.Kind)
	}
	return capitalize(o.Kind) + " " + o.Name
}

func (o Object) where() string {
	if o.Global {
		return "in Warden"
	}
	if o.Namespace == "" {
		return "in the provider's namespace"
	}
	return "in namespace " + o.Namespace
}

// AlreadyExists reports a create that found the object already there. Create
// never takes over an object it did not make: destroying the configuration
// would then destroy what someone made by hand.
func AlreadyExists(out *diag.Diagnostics, o Object) {
	out.AddError(fmt.Sprintf("%s %s already exists", capitalize(o.Kind), o.Name),
		fmt.Sprintf("%s %s exists %s, and Terraform doesn't take over an object it didn't create: destroying "+
			"this configuration would destroy it. Import it into this resource to manage it:\n\n"+
			"    terraform import %s.<name> %s\n\n"+
			"where %s.<name> is this resource's address, shown above.",
			capitalize(o.Kind), o.Name, o.where(), o.Type, o.ImportID, o.Type))
}

// InNamespaceBeingDeleted reports a Read Warden refused because namespace,
// the object's or a parent of it, is being deleted: Read removes the object
// from the state, since the deletion removes it from Warden. Both namespaces
// are relative to the provider's.
func InNamespaceBeingDeleted(out *diag.Diagnostics, o Object, namespace string) {
	where := o.where()
	if namespace != o.Namespace {
		where += ", inside namespace " + namespace
	}
	out.AddWarning("Namespace "+namespace+" is being deleted",
		fmt.Sprintf("%s is %s, which Warden is deleting with everything in it. Terraform removes the %s from "+
			"the state, so the plan creates it again. A deletion that lasts has stopped: deleting namespace %s again "+
			"starts it, as the destroy of the warden_namespace that manages it does.",
			o.subject(), where, o.Kind, namespace))
}

// Changed reports a write Warden refused because the object changed after
// Terraform read it: applying the plan would have overwritten a change the
// plan did not show.
func Changed(out *diag.Diagnostics, o Object) {
	out.AddError(fmt.Sprintf("%s %s changed since Terraform read it", capitalize(o.Kind), o.Name),
		fmt.Sprintf("Warden refused this change: %s %s %s was changed after the plan was made, and the change "+
			"would have overwritten it without showing it. Run apply again: the new plan shows what changed. "+
			"A plan made with -refresh=false compares with the last apply, not with Warden: run it without.",
			o.Kind, o.Name, o.where()))
}

// SecretInConfig reports keys of an object's config that Warden masks: a
// read shows the mask, so Terraform can't compare them, and the state would
// hold their values in clear. The plan fails on them when the type says it
// masks them (written false); after a write it is the backstop for what the
// plan could not check, and the values are in the state by then.
func SecretInConfig(out *diag.Diagnostics, o Object, keys []string, written bool) {
	summary, it, held := keys[0]+" is a secret", "it", "the state would hold its value in clear"
	if written {
		held = "its value is now in the state in clear"
	}
	if len(keys) > 1 {
		summary, it, held = andList(keys)+" are secrets", "them", "the state would hold their values in clear"
		if written {
			held = "their values are now in the state in clear"
		}
	}
	next := "Move " + it + " to config_wo, which is never in the plan or the state, with config_wo_version."
	if written {
		next = "Move " + it + " to config_wo, which is never in the plan or the state, with config_wo_version, " +
			"and apply again."
	}
	out.AddAttributeError(path.Root("config"), summary,
		fmt.Sprintf("Warden masks %s in the config of %s %s, so Terraform can't read %s back, and %s. %s",
			andList(keys), o.Kind, o.Name, it, held, next))
}

// UndeclaredInConfig reports keys of an object's config that its type,
// typeName, masks because it doesn't declare them: api_key takes such a key
// for part of the credential. It may be misspelled, so it doesn't read as a
// secret only. The plan fails on them: Terraform couldn't read them back.
func UndeclaredInConfig(out *diag.Diagnostics, o Object, typeName string, keys []string) {
	summary := fmt.Sprintf("%s is not a key of the %s type", keys[0], typeName)
	it, its, is := "it", "its value", "is"
	if len(keys) > 1 {
		summary = fmt.Sprintf("%s are not keys of the %s type", andList(keys), typeName)
		it, its, is = "them", "their values", "are"
	}
	out.AddAttributeError(path.Root("config"), summary,
		fmt.Sprintf("The %s type doesn't declare %s, so Warden takes %s for part of the credential of %s %s, and "+
			"masks %s: Terraform can't read %s back, and the state would hold %s in clear. If %s %s misspelled, "+
			"correct %s. If %s %s part of the credential, move %s to config_wo, with config_wo_version.",
			typeName, andList(keys), it, o.Kind, o.Name, it, it, its, sub(it), is, it, sub(it), is, it))
}

// sub is it or them as the subject of a clause.
func sub(object string) string {
	if object == "them" {
		return "they"
	}
	return object
}
