# GPUI Kit (vendored subset)

Source: longbridge/gpui-kit (crates kit, base, component, component-macros, assets).
License: Apache-2.0; bundled icons under the Lucide license.

Local changes:
- Keep only the crates required by the Weir desktop shell.
- Drop examples, tests, benches, and narrative documentation.
- Add a `lang-en` feature that embeds an English-only component locale table.
- Resolve mono font availability from the installed family list instead of probing a nonexistent placeholder family, removing the startup font-load warning.
