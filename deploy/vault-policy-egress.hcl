# Least-privilege HashiCorp Vault policy for the `rust-egress` proxy AppRole
# Apply with: vault policy write rust-egress deploy/vault-policy-egress.hcl

path "secret/data/rust-router/egress/*" {
  capabilities = ["read"]
}

path "secret/data/rust-router/egress-ca" {
  capabilities = ["read"]
}
