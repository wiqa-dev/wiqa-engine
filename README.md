# wiqa-engine

The Wiqa (وِقاء) checks in Rust, with no dependencies: SQL and shell structure, argv options, path escape, SSRF host and address classification, ReDoS and XSS value checks. Pure functions, no I/O.

Built to WebAssembly for the Node library (`../wiqa-node`):

```
cargo test
cargo build --release --target wasm32-unknown-unknown
```

ABI: `wiqa_alloc(len) -> ptr`, `wiqa_free(ptr, len)`, `wiqa_call(op, ptr, len) -> (out_ptr << 32) | out_len`. Input is a list of strings, each a u32 little-endian length plus UTF-8 bytes. Ops are listed in `src/lib.rs` (`dispatch`).
