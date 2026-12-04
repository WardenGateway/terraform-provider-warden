package tfutil

import (
	"github.com/hashicorp/terraform-plugin-framework/resource/identityschema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// IdentitySchema is a resource identity. When namespaced, it starts with
// "namespace", relative to the provider's and optional in an import block;
// then each attribute of attrs, by name with its description, required in
// one.
//
// The framework wants the identity after every Read, Create and Update, on
// every CLI, and takes one whose attributes are all null for none: so a
// resource sets it from its state each time, with IdentityNamespace. Read
// sets it first, before its call: a Read that removes the resource must
// return it too, and Terraform and OpenTofu 1.11 pass none in.
func IdentitySchema(namespaced bool, attrs map[string]string) identityschema.Schema {
	s := identityschema.Schema{Attributes: map[string]identityschema.Attribute{}}
	if namespaced {
		s.Attributes["namespace"] = identityschema.StringAttribute{
			Description:       `The namespace, relative to the provider's: "" or left out for the provider's own.`,
			OptionalForImport: true,
		}
	}
	for name, description := range attrs {
		s.Attributes[name] = identityschema.StringAttribute{
			Description:       description,
			RequiredForImport: true,
		}
	}
	return s
}

// IdentityNamespace is the identity's namespace for a state's: "" for the
// provider's own, never null. An identity of a resource in the provider's
// namespace with a null namespace would be all null, which the framework
// takes for no identity at all.
func IdentityNamespace(ns types.String) types.String {
	if ns.IsNull() || ns.IsUnknown() {
		return types.StringValue("")
	}
	return ns
}

// StateNamespace is the state's namespace for an identity's: null for the
// provider's own, which an import block may write as "" or leave out.
func StateNamespace(ns types.String) types.String {
	if ns.IsNull() || ns.IsUnknown() || ns.ValueString() == "" {
		return types.StringNull()
	}
	return ns
}
