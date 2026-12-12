# Terraform provider for Warden

Manage [Warden](https://github.com/stephnangue/warden) with Terraform and OpenTofu.

It needs Warden 0.23.0 or later, and Terraform or OpenTofu 1.11 or later.

```terraform
terraform {
  required_providers {
    warden = {
      source  = "wardengateway/warden"
      version = "~> 0.1"
    }
  }
}
```

- [The provider](docs/index.md): how to sign in, as a person or from a pipeline.
- [Sign in from a pipeline](docs/guides/sign-in-from-a-pipeline.md): GitHub Actions, GitLab CI, Kubernetes, HCP Terraform and others.
- [Namespaces, names and import IDs](docs/guides/namespaces-names-and-import-ids.md).
- [A complete configuration](examples/complete/README.md), which uses every resource.
