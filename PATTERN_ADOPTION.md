# PATTERN_ADOPTION

Pattern relationships for keymoat, declared against the WyattAu
pattern canon per references/adoption-format.md. Rows claim what the
code shows at the workspace level; patterns with no relationship here
are omitted.

| Pattern | Status | Evidence |
|---|---|---|
| T23 | adopted | crates/orset-kit/src/lib.rs:3 (OR-Set CRDT core; merge is commutative, associative, and idempotent per crates/orset-kit/src/lib.rs:13) |
| P4 | adopted | crates/secmem-kit/src/lib.rs:44 (secret wrapper renders a fixed redaction marker in Debug and Display, contents never leak through logs or panics) |
| P60 | partial | crates/hlc-kit/src/lib.rs:3 (bounded Hybrid Logical Clock keeps ordering monotonic under skew-bounded peers; identifier exposure lives downstream) |
| T1 | partial | crates/totp-kit/src/otp.rs:12 (parsers never panic and errors are typed across the kits; string parsing at crates/totp-kit/src/text.rs:37) |
| T13 | partial | crates/orset-kit/src/lib.rs:2 (L0 core crates carry no networking; transport concerns live in L3 sibling crates per the workspace plan) |
