package tfutil

import (
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
)

// NamespaceAttribute is the namespace attribute of every resource but the
// root-only ones: optional, relative to the provider's namespace, and
// replacing the object when it changes. Null is the provider's own namespace.
func NamespaceAttribute() schema.StringAttribute {
	return schema.StringAttribute{
		MarkdownDescription: "The namespace the object is in, relative to the provider's: `dev` in a provider " +
			"of namespace `team-a` is `team-a/dev`. Leave it out for the provider's own namespace. Changing it " +
			"replaces the object.",
		Optional:      true,
		Validators:    []validator.String{RelativeNamespace()},
		PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
	}
}
