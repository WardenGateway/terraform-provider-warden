package provider

import (
	"context"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var _ datasource.DataSourceWithConfigure = &callerDataSource{}

// NewCallerDataSource returns warden_caller.
func NewCallerDataSource() datasource.DataSource {
	return &callerDataSource{}
}

// callerDataSource reports who this provider configuration acts as, from
// what Configure learned. Its Read sends no request: it can never disagree
// with what Configure checked.
type callerDataSource struct {
	data *wardenclient.Data
}

type callerModel struct {
	Credential     types.String       `tfsdk:"credential"`
	Namespace      types.String       `tfsdk:"namespace"`
	Principal      types.String       `tfsdk:"principal"`
	NativeIdentity types.String       `tfsdk:"native_identity"`
	Kind           types.String       `tfsdk:"kind"`
	Entity         *callerEntityModel `tfsdk:"entity"`
	Role           types.String       `tfsdk:"role"`
	ExpiresAt      types.String       `tfsdk:"expires_at"`
	KeyBound       types.Bool         `tfsdk:"key_bound"`
}

type callerEntityModel struct {
	Name     types.String `tfsdk:"name"`
	ID       types.String `tfsdk:"id"`
	State    types.String `tfsdk:"state"`
	Governed types.Bool   `tfsdk:"governed"`
}

func (d *callerDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_caller"
}

func (d *callerDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Who this provider configuration acts as: the credential, the identity it belongs " +
			"to, and the role every request is sent under. It reports what the provider learned from Warden " +
			"when it was configured, and sends no request of its own.\n\n" +
			"`expires_at` changes at every sign-in: don't feed it into a resource's argument.",
		Attributes: map[string]schema.Attribute{
			"credential": schema.StringAttribute{
				MarkdownDescription: "The credential the provider presents: `ticket`, a `warden login` session's, or " +
					"`jwt`.",
				Computed: true,
			},
			"namespace": schema.StringAttribute{
				MarkdownDescription: "The credential's namespace, where its roles are granted, named from the " +
					"root: `team-a`, or `/` for the root, as `warden_entity`'s `sponsor.namespace` takes it. It may " +
					"be a parent of the provider's namespace. It is absolute, unlike a resource's `namespace`, which " +
					"is relative to the provider's: passing it to a resource would nest it.",
				Computed: true,
			},
			"principal": schema.StringAttribute{
				MarkdownDescription: "The principal the credential was issued for. Null when Warden did not say.",
				Computed:            true,
			},
			"native_identity": schema.StringAttribute{
				MarkdownDescription: "The native identity an entity claims. Null when the auth mount names no " +
					"alias source, or when Warden did not say.",
				Computed: true,
			},
			"kind": schema.StringAttribute{
				MarkdownDescription: "`human` or `agent`. Null when Warden did not say.",
				Computed:            true,
			},
			"entity": schema.SingleNestedAttribute{
				MarkdownDescription: "The entity that claims the native identity. Null when none does, or when " +
					"Warden did not say.",
				Computed: true,
				Attributes: map[string]schema.Attribute{
					"name":     schema.StringAttribute{MarkdownDescription: "The entity's name.", Computed: true},
					"id":       schema.StringAttribute{MarkdownDescription: "The entity's ID.", Computed: true},
					"state":    schema.StringAttribute{MarkdownDescription: "The entity's state.", Computed: true},
					"governed": schema.BoolAttribute{MarkdownDescription: "Whether the entity is governed.", Computed: true},
				},
			},
			"role": schema.StringAttribute{
				MarkdownDescription: "The role every request is sent under. Always set: the provider stops when " +
					"it is not granted.",
				Computed: true,
			},
			"expires_at": schema.StringAttribute{
				MarkdownDescription: "When the credential expires, in RFC 3339 and UTC: `2026-12-03T18:00:00Z`. " +
					"Null for a JWT, which the provider may replace during a run.",
				Computed: true,
			},
			"key_bound": schema.BoolAttribute{
				MarkdownDescription: "Whether each request must prove the credential's key.",
				Computed:            true,
			},
		},
	}
}

func (d *callerDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.data = providerData(req.ProviderData, &resp.Diagnostics)
}

func (d *callerDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	if d.data == nil {
		notConfigured(&resp.Diagnostics, "Reading warden_caller")
		return
	}
	caller := d.data.Caller()
	if !caller.Introspected {
		resp.Diagnostics.AddWarning("Warden did not say who you are", notIntrospected(d.data.SignIn()))
	}
	model := callerFrom(caller, d.data.Role())
	resp.Diagnostics.Append(resp.State.Set(ctx, &model)...)
}

// notIntrospected says why Warden did not say who the caller is.
func notIntrospected(info wardenclient.SignInInfo) string {
	const null = "so principal, kind, native_identity and entity are null. "
	const policy = "The namespace's default-cbp policy may lack the read on it: a namespace from before Warden 0.23 " +
		"does, and an operator may have emptied the policy to turn discovery off."
	ns := rootName(info.Namespace)
	if info.Method == "jwt" {
		// Introspection can also refuse a JWT that the paths resources use
		// take: Connect then goes on without its answer.
		return "sys/introspect/self did not answer for this JWT in namespace " + ns + ", " + null + "Warden takes the " +
			"JWT for everything else. If the role has a provider_path, introspection checks the JWT at that " +
			"provider's auth mount, which may not admit it. " + policy
	}
	return "sys/introspect/self was refused (403) in namespace " + ns + ", " + null + policy
}

// callerFrom is warden_caller's state for caller, who sends role.
func callerFrom(caller wardenclient.Caller, role string) callerModel {
	m := callerModel{
		Credential: types.StringValue(caller.Credential),
		Namespace:  types.StringValue(fromRoot(caller.Namespace)),
		Role:       types.StringValue(role),
		KeyBound:   types.BoolValue(caller.KeyBound),
		// What the server says only: null in the fallback.
		Principal:      types.StringNull(),
		NativeIdentity: types.StringNull(),
		Kind:           types.StringNull(),
		ExpiresAt:      types.StringNull(),
	}
	if caller.Introspected {
		m.Principal = types.StringValue(caller.Principal)
		m.Kind = types.StringValue(caller.Kind)
		if caller.NativeIdentity != "" {
			m.NativeIdentity = types.StringValue(caller.NativeIdentity)
		}
		if e := caller.Entity; e != nil {
			m.Entity = &callerEntityModel{
				Name:     types.StringValue(e.Name),
				ID:       types.StringValue(e.ID),
				State:    types.StringValue(e.State),
				Governed: types.BoolValue(e.Governed),
			}
		}
	}
	if !caller.ExpiresAt.IsZero() {
		m.ExpiresAt = types.StringValue(caller.ExpiresAt.UTC().Format(time.RFC3339))
	}
	return m
}

// fromRoot is a namespace named from the root, ns, in the form the
// provider's attributes give it: ns itself, or "/" for the root.
func fromRoot(ns string) string {
	if ns == "" {
		return "/"
	}
	return ns
}

// rootName names a namespace in a message: "root" for "".
func rootName(ns string) string {
	if ns == "" {
		return "root"
	}
	return ns
}
