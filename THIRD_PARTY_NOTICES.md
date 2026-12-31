# Third-Party Notices

This repository (`wehhew/latticelog-mcp`) is licensed under the Apache License, Version 2.0 (see `LICENSE`) and includes adapted third-party code under the compatible open-source license listed below.

---

## `yuxuan-fan/moonmark` (TOML 1.1 Parser Core in `toml.mbt`)

- **Upstream Repository**: https://github.com/yuxuan-fan/moonmark
- **Upstream Source**: `src/config/toml.mbt` (from `v0.37.0`)
- **Modifications**: Adapted as package-private (`priv`) zero-dependency TOML 1.1 parser core (`toml.mbt`) with benchmark/JSON-serialization helpers removed and security DoS bounds added (`MaxTomlDepth = 64`, `MaxDottedKeyDepth = 64`, `MaxTomlEntries = 16_384`, `MaxManifestBytes = 2 MiB`).
- **License**: MIT License

```text
MIT License

Copyright (c) 2026 yuxuan-fan

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
