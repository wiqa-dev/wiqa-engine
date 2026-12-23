# wiqa-engine

The Wiqa (وِقاء) checks in Rust, with no dependencies: SQL and shell structure, argv options, path escape, SSRF host and address classification, ReDoS and XSS value checks. Pure functions, no I/O.

Built to WebAssembly for the Node library (`../wiqa-node`):

```
cargo test
cargo build --release --target wasm32-unknown-unknown
```

ABI: `wiqa_alloc(len) -> ptr`, `wiqa_free(ptr, len)`, `wiqa_call(op, ptr, len) -> (out_ptr << 32) | out_len`. Input is a list of strings, each a u32 little-endian length plus UTF-8 bytes. Ops are listed in `src/lib.rs` (`dispatch`).

## License

[FSL-1.1-ALv2](LICENSE) (Functional Source License). In short, and the license text is what counts:

- **You can** use Wiqa for free in your own apps, commercial ones included, and set it up in your clients' apps.
- **You can** read, change and share the code.
- **You cannot** offer it, or a modified copy, as a commercial product or service that competes with Wiqa.
- Each version also becomes available under Apache-2.0 two years after its release.

Code published before this change was released under Apache-2.0 and stays under it.

<div dir="rtl">

### الرخصة بالعربي

مجانية على مواقعك ومواقع عملائك، حتى لو بتكسب منها. الممنوع إن حد ياخد وِقاء أو نسخة معدلة منها ويبيعها كمنتج منافس. وكل نسخة بتبقى متاحة كمان برخصة Apache-2.0 بعد سنتين من نزولها.

</div>
