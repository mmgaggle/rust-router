# Least-privilege HashiCorp Vault policy for rust-router AppRole
# Apply with: vault policy write rust-router deploy/vault-policy.hcl

path "secret/data/rust-router/providers/*" {
  capabilities = ["read"]
}

path "secret/data/rust-router/trace-salt" {
  capabilities = ["read"]
}

path "secret/data/rust-router/egress/*" {
  capabilities = ["read"]
}

path "secret/data/rust-router/egress-ca" {
  capabilities = ["read"]
}
