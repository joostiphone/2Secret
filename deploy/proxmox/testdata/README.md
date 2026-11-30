# Test signatures for install.sh

`update.json` signed with **test keys only**: Ed25519 from the seed of 32
bytes `0x01`, ML-DSA-65 from the seed of 32 bytes `0x02`. Nothing trusts
them. `crates/core` checks these files with the apps' code, and
`deploy/proxmox/test-verify-signature.sh` checks them with `install.sh` and
OpenSSL (CI runs it on Debian 13, whose OpenSSL 3.5 checks ML-DSA), so the
apps and the server agree on what a valid signature is.
