# Third-party notices for statically bundled upstream components

This file covers third-party components that are compiled into the
distributed binaries and therefore do not appear in the Python package
metadata. The Python-level dependency notices are generated at image
build time into `/app/NOTICES.txt` from the installed distributions'
own metadata; this file adds the statically bundled upstream layer.

Versions below were verified against the actual shipped binaries, not
package metadata alone:

- `sqlcipher3` 0.6.5 embeds **SQLCipher 4.20.0 community**
  (`PRAGMA cipher_version` → `4.20.0 community`) with **OpenSSL 3.6.0**
  as its crypto provider (`PRAGMA cipher_provider_version`).
- `cryptography` 51.0.1 ships a statically linked **OpenSSL 4.1.1**
  inside its Rust extension module.

The Debian base image retains its own license and copyright files at
their standard locations inside the image (`/usr/share/doc/*/copyright`,
`/usr/share/common-licenses/*`); they are neither removed nor duplicated
here.

## SQLCipher 4.20.0 — BSD-style license

Upstream: https://github.com/sqlcipher/sqlcipher (tag v4.20.0, LICENSE.md)

```
Copyright (c) 2025, ZETETIC LLC
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:
    * Redistributions of source code must retain the above copyright
      notice, this list of conditions and the following disclaimer.
    * Redistributions in binary form must reproduce the above copyright
      notice, this list of conditions and the following disclaimer in the
      documentation and/or other materials provided with the distribution.
    * Neither the name of the ZETETIC LLC nor the
      names of its contributors may be used to endorse or promote products
      derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY ZETETIC LLC ''AS IS'' AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL ZETETIC LLC BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## OpenSSL 3.6.0 and 4.1.1 — Apache License 2.0

These OpenSSL releases are distributed under the Apache License 2.0. See
the upstream `LICENSE.txt` at tags `openssl-3.6.0` and `openssl-4.1.1` in
https://github.com/openssl/openssl.

The full Apache License 2.0 text is bundled with this distribution at
`src/password_hub/static/mdi/Apache-2.0` (inside the installed package
and the container image), where it also applies to the Material Design
Icons font tooling. This product includes OpenSSL software copyrighted by
the OpenSSL Project Authors, used under the Apache License 2.0.
