package diags

import (
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"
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
}

func (o Object) where() string {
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
		fmt.Sprintf("%s %s is %s, which Warden is deleting with everything in it. Terraform removes the %s from "+
			"the state, so the plan creates it again. A deletion that lasts has stopped: deleting namespace %s again "+
			"starts it, as the destroy of the warden_namespace that manages it does.",
			capitalize(o.Kind), o.Name, where, o.Kind, namespace))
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
