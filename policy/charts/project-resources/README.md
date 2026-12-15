# project-resources

The tools the platform sets up for each project (a project record's `resources`;
`docs/design.md` "Project resources"). The project registry publishes this chart with
the projects as its values; Argo CD installs it.

- `vault-static-secrets.yaml`: Secret `<project>-project-resources` from Vault
  `<vault.path>/<project>`, which the registry writes (the Langfuse key pair, the
  bucket's two accounts).
- `langfuse.yaml`: a Job that creates each Langfuse project and its API key (by
  Langfuse's own Prisma client), and deletes the registry's API keys of removed projects.
- `minio.yaml`: a Job that creates each bucket, its quota, its two accounts and their
  policies (the read-write one also covers the bucket's `grants` on platform buckets),
  and removes the accounts of removed projects. It never deletes a bucket.

Both Jobs run on every sync and are idempotent.
