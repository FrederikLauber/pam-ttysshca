# pypam-ttysshca

Python bindings for [pam-ttysshca](https://github.com/FrederikLauber/pam-ttysshca), a PAM module that logs users in with a human-readable challenge–response instead of a password.

Given an OpenSSH private key and the matching CA-signed certificate, this library computes the answer to the challenge shown by the PAM module.

## Installation

```sh
pip install pypam-ttysshca
```

Wheels are built against the stable ABI (abi3), so a single wheel per platform supports Python 3.9 and newer.
They are provided for Linux x86_64 (glibc 2.34 or newer) and Windows x64. On other platforms pip falls back to the source distribution, which needs a Rust toolchain.
The same wheels are attached to every [GitHub release](https://github.com/FrederikLauber/pam-ttysshca/releases).

## Usage

```python
from pypam_ttysshca import PyPrivateKeyAndCertificate

with open("id_ed25519") as f:
    private_key = f.read()
with open("id_ed25519-cert.pub") as f:
    certificate = f.read()

engine = PyPrivateKeyAndCertificate(private_key, certificate)
answer = engine.generate_answer("[[[...challenge shown by the login prompt...]]]")
```

Paste `answer` as the password at the login prompt. A `RuntimeError` is raised if the key, the certificate or the challenge cannot be parsed.

## License

GPL-3.0-or-later
