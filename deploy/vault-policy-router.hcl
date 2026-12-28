# Least-privilege HashiCorp Vault policy for the `rust-router` LLM proxy AppRole
# Apply with: vault policy write rust-router deploy/vault-policy-router.hcl

path "secret/data/rust-router/providers/*" {
  capabilities = ["read"]
}

path "secret/data/rust-router/trace-salt" {
  capabilities = ["read"]
}
