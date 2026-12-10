<p align="center">
  <a href="https://pypi.org/project/tde/"><img src="https://img.shields.io/pypi/v/tde?color=00C853&style=for-the-badge&logo=pypi&logoColor=white" alt="PyPI Version"/></a>
  <img src="https://img.shields.io/badge/Python-3.7+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python"/>
  <a href="https://github.com/tanishqzope/TDE-Tool/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge" alt="License"/></a>
  <img src="https://img.shields.io/badge/Dependencies-Zero-success?style=for-the-badge" alt="Dependencies"/>
  <img src="https://img.shields.io/badge/Platform-Win%20%7C%20Linux%20%7C%20macOS-blue?style=for-the-badge" alt="Platform"/>
  <a href="https://github.com/tanishqzope/TDE-Tool/actions/workflows/ci.yml"><img src="https://github.com/tanishqzope/TDE-Tool/actions/workflows/ci.yml/badge.svg" alt="CI"/></a>
</p>

<h1 align="center">🔐 TDE — Tanishq Decoder & Encoder</h1>

<p align="center">
  <strong>A fast, modular, zero-dependency CLI toolkit for encoding, decoding, hashing, JWT inspection, compression, secrets generation, pipelines, and data analysis.</strong><br/>
  Built purely with Python's standard libraries — works seamlessly on Windows, Linux, and macOS.
</p>

<p align="center">
  <a href="#-features">Features</a> •
  <a href="#-installation">Installation</a> •
  <a href="#-quick-usage">Usage</a> •
  <a href="#-cli-reference">CLI Reference</a> •
  <a href="#%EF%B8%8F-package-architecture">Architecture</a> •
  <a href="#-changelog">Changelog</a> •
  <a href="#-contributing">Contributing</a> •
  <a href="#-license">License</a>
</p>

---

## ✨ Features

| Category | Capabilities |
|---|---|
| 🔄 **Multi-Format Codecs**            | `base64`, `base64url`, `hex`, `base32`, `base85`, `ascii85`, `binary`, `--url`, `--strict`, `--ignore-garbage`                                               |
| 🔑 **Hashing & Verification**         | Streaming `md5`, `sha1`, `sha224`, `sha256`, `sha384`, `sha512`, `sha3_*`, `blake2b`, `blake2s`, `shake_*`, `crc32`, `adler32`, `--hmac`, `--all`, `--check` |
| 🪪 **JWT Decoder**                    | `tde jwt` decodes headers/payloads, checks `exp`/`iat`/`nbf` validity, verifies `HS256`/`HS384`/`HS512` HMAC signatures                                      |
| 📋 **Clipboard Integration**          | `-C` / `--copy` and `-P` / `--paste` across Windows, macOS, and Linux                                                                                        |
| ✂️ **Escape & Unescape**              | `url`, `html`, `xml`, `json`, `unicode`, `c`, `regex`, `shell`                                                                                               |
| 🆔 **UUID Generator & Inspector**     | UUID `v1`, `v3`, `v4`, `v5`, and RFC 9562 `v7`, plus `--inspect`, `--compact`, `--urn`, `--upper`                                                            |
| ⏱️ **Timestamp Converter**            | Auto-detect `s`/`ms`/`us`/`ns` epochs, ISO-8601, RFC 2822, timezones (`--tz`), relative deltas                                                               |
| 🔍 **Auto-Detect**                    | `tde detect` and `tde decode -f auto` with confidence scoring & magic-byte checks                                                                            |
| 🗜️ **Compression**                    | `gzip`, `zlib`, `deflate`, `bz2`, `lzma` with `--max-size` decompression-bomb protection                                                                     |
| 🔐 **Password & Secret Gen**          | CSPRNG passwords, diceware passphrases, and API tokens (`secrets` module + entropy bits)                                                                     |
| 🧩 **Chain & Batch**                  | `tde chain` multi-step pipelines (`--trace`), `--batch`/`--lines`, multi-file globs, JSON/CSV output                                                         |
| 🖥️ **Interactive REPL** | `tde repl` with `$_` previous output chaining, inline pipe (`\|`) chaining, `set format/algo`, `copy`/`paste` |
| 📊 **Inspect, Diff & Bench**          | `tde inspect` (Shannon entropy, magic bytes, hex dump), `tde diff` (text/hex/JSON/hash), `tde bench`                                                         |
| 📁 **Recursive & Protect**            | `-r` directory encode/decode & checksum manifests (`--verify`); `tde protect` (`.env`/JSON redact, HMAC seal, lock/unlock)                                   |
| 🔌 **Plugins, Aliases & Completions** | `tde alias`, SHA-256 trust-pinned `tde plugin`, and `tde completions` (`bash`, `zsh`, `fish`, `powershell`) |

---

## 📦 Installation

> **Prerequisites:** Python 3.7 or higher

### Quick Install ([PyPI](https://pypi.org/project/tde/))

```bash
pip install tde
```

To upgrade an existing installation:

```bash
pip install --upgrade tde
```

### Install from Source ([GitHub](https://github.com/tanishqzope/TDE-Tool))

```bash
git clone https://github.com/tanishqzope/TDE-Tool.git
cd TDE-Tool
pip install .
```

### Verify Installation

```bash
tde --version
# TDE v2.0.0
```

---

## 🚀 Quick Usage

### Encoding & Decoding

```bash
tde encode "hello world"
tde decode "aGVsbG8gd29ybGQ="
tde encode "hello world" -f hex
tde encode "hello world" -f base64url
tde encode "hello world" -f binary
tde decode "aGVsbG8gd2!9ybGQ=" --strict
tde decode "aGVsbG8  gd 29ybGQ=" --ignore-garbage
tde decode "68656c6c6f" -f auto
```

### Hashing, HMAC & Verification

```bash
tde hash "hello world"
tde hash "hello world" -a md5
tde hash -i release.zip -a sha256 --check <expected_hex>
tde hash "payload" --hmac "my-secret" -a sha256
tde hash "hello" --all
```

### JWT Decoder

```bash
tde jwt "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..." --secret mykey
tde jwt -P --json
```

### Clipboard, Escape, UUID & Timestamp

```bash
tde encode "copy me" -C
tde decode -P
tde escape "hello <world>&1" -t html
tde unescape "hello%20world" -t url
tde uuid -V v7 -n 3
tde uuid --inspect <uuid>
tde time 1700000000 --tz +05:30
tde time "2026-01-01T00:00:00Z" -F unix
```

### Compression, Secrets, Pipelines & Batch

```bash
tde compress -i payload.json -o payload.json.gz -a gzip
tde decompress -i payload.json.gz -o payload.json
tde encode "repeat repeat repeat" -z gzip
tde genpass --length 24 --exclude-ambiguous
tde genpass --words 6 --capitalize
tde genpass --token urlsafe --prefix sk_live_
tde chain "hello world" -s "compress:gzip | encode:base64 --url | escape:url" --trace
tde encode -f hex --batch --format-out json < items.txt
```

### Inspect, Diff, Bench & REPL

```bash
tde inspect -i binary.dat --hexdump
tde diff fileA.json fileB.json --mode json
tde diff "hello" "<sha256_hex>" -a sha256 --check-digest
tde bench --size 256KB -n 10
tde repl
```

### Recursive Directories, Config Protection, Aliases, Plugins & Completions

```bash
# Recursive directory encode/decode & manifest checksums
tde encode -r -i ./src -o ./encoded --ext .b64
tde decode -r -i ./encoded -o ./restored --ext .b64
tde hash -r ./dist -o SHA256SUMS
tde hash --verify SHA256SUMS -i ./dist

# Protect .env / config.json and audit ~/.config/tde
tde protect redact -i .env
tde protect lock -i .env -o .env.locked
tde protect unlock -i .env.locked
tde protect seal .env
tde protect verify .env
tde protect audit

# Aliases, SHA-256 trust-pinned plugins, and shell completions
tde alias add b64u "encode -f base64 --url"
tde b64u "hello"
tde plugin install ./my_plugin.py --trust
tde completions powershell --install
```

---

## 🔧 CLI Reference

| Command               | Summary                                                                                                              |
| --------------------- | -------------------------------------------------------------------------------------------------------------------- |
| `encode`              | Encode input (`base64`, `base64url`, `hex`, `base32`, `base85`, `ascii85`, `binary`), supports `-z`, `--batch`, `-r` |
| `decode`              | Decode input (including `-f auto`, `--strict`, `--ignore-garbage`, `--decompress`, `--batch`, `-r`)                  |
| `hash`                | Stream-hash files/strings, compute HMAC (`--hmac`), `--all`, `--check`, or recursive `--manifest`/`--verify`         |
| `jwt`                 | Decode JWT header/payload, analyze claim validity, and verify `HS256`/`HS384`/`HS512` signatures                     |
| `escape` / `unescape` | Transform `url`, `html`, `xml`, `json`, `unicode`, `c`, `regex`, and `shell` strings                                 |
| `uuid`                | Generate `v1`/`v3`/`v4`/`v5`/`v7` UUIDs or `--inspect` existing UUIDs                                                |
| `time` (`ts`)         | Convert Unix epochs (`s`/`ms`/`us`/`ns`), ISO-8601, RFC 2822, and timezones                                          |
| `detect` | Rank candidate encodings, hashes, and magic headers |
| `compress` / `decompress` | Compress/decompress `gzip`, `zlib`, `deflate`, `bz2`, `lzma` with `--max-size` guard |
| `genpass` (`secret`) | Generate CSPRNG passwords, passphrases, and API tokens with entropy calculation |
| `chain` | Execute multi-step transform pipelines with `--trace` |
| `inspect` | Inspect Shannon entropy, charset, magic bytes, digests, and `--hexdump` |
| `diff` | Compare text, binary hex, JSON structures, or hashes |
| `bench` | Measure throughput (`MB/s`, `ops/s`) across codecs, hashes, and compression |
| `repl` | Launch stateful interactive REPL with `$_` chaining and inline pipe (`\|`) chaining |
| `protect` | Redact, lock/unlock, HMAC-seal `.env`/JSON configs, and audit TDE store |
| `alias` / `plugin` | Manage reusable aliases and SHA-256 trust-pinned plugins |
| `completions` | Generate or `--install` Bash, Zsh, Fish, and PowerShell completions |

Shared flags across I/O commands: `-i/--input`, `-o/--output`, `-C/--copy`, `-P/--paste`, `--json`, `--raw`, `-q/--quiet`.

---

## 🏗️ Package Architecture

```text
TDE-Tool/
├── .github/workflows/
│   ├── ci.yml            # Cross-platform test & install CI
│   └── publish.yml       # PyPI Trusted Publishing on release
├── pyproject.toml        # PEP 517/621 package metadata
├── setup.py              # Backwards-compatible setup shim
├── MANIFEST.in           # Source distribution manifest
├── tde/
│   ├── __init__.py       # Version constant (__version__ = "2.0.0")
│   ├── __main__.py       # python -m tde entrypoint
│   ├── cli.py            # Subcommand parser, shared I/O flags, alias dispatch
│   ├── ui.py             # ANSI colors, TdeError, tables, size parser
│   ├── clipboard.py      # Cross-platform Win32 / macOS / Linux clipboard
│   ├── io_utils.py       # Input/output router (file, clipboard, inline, stdin, JSON)
│   ├── codecs.py         # Base64, Base64URL, Hex, Base32, Base85, Ascii85, Binary, Detect
│   ├── hashing.py        # Streaming cryptographic hashes, HMAC, SHAKE, CRC32, check
│   ├── jwt_tool.py       # JWT parser, claim expiry checks, HMAC verification
│   ├── strings.py        # Escape/unescape, UUID v1/3/4/5/7, timestamp converter
│   ├── secrets_gen.py    # CSPRNG password, passphrase, and API token generator
│   ├── compression.py    # gzip, zlib, deflate, bz2, lzma with bomb protection
│   ├── pipeline.py       # Chain transforms, batch lines/files, recursive directory ops
│   ├── analysis.py       # Data inspection, diff modes, throughput benchmarks
│   ├── repl.py           # Interactive cmd.Cmd REPL with $_ and | piping
│   ├── config.py         # Protected ~/.config/tde persistence + `tde protect`
│   ├── plugins.py        # Alias store + SHA-256 verified plugin loader
│   └── completions.py    # Bash, Zsh, Fish, and PowerShell completion generator
└── tests/
    └── test_*.py         # Zero-dependency stdlib unittest suite
```

---

## 📋 Changelog

### v2.0.0 — Tanishq Decoder & Encoder Toolkit

- **New:** Modular architecture under `tde/` with 18 dedicated standard-library modules
- **New:** `jwt`, `escape`/`unescape`, `uuid` (incl. RFC 9562 v7), `time`, `detect`, `genpass`, `compress`/`decompress`, `chain`, `inspect`, `diff`, `bench`, `repl`, `protect`, `alias`, `plugin`, and `completions`
- **New:** Clipboard integration (`-C`/`--copy`, `-P`/`--paste`), `--batch`/`--lines`, recursive directory `-r` transforms & `--manifest`/`--verify`, HMAC & `--check` hashing, `base64url`/`ascii85`/`binary` codecs
- **Fixed:** Empty-string (`""`) input handling, `stdin` blocking when inline payload is provided, non-ASCII `--strict` checks, lowercase Base32 validation, Base85 strict/garbage handling, and streaming file hashing
- **Testing:** Added 39-test `unittest` suite under `tests/`

### v1.2.0 — Hash Generation

- Added `hash` command with 12+ cryptographic hash algorithms and `-a` / `--algo`

### v1.1.0 — Multi-Format Encoding

- Added `--format` / `-f` flag supporting `hex`, `base32`, and `base85`

### v1.0.0 — Initial Release

- Base64 encoding & decoding with `--url`, `--strict`, `--ignore-garbage`, file I/O, and piping

---

## 🤝 Contributing

Contributions are welcome!

1. Fork [tanishqzope/TDE-Tool](https://github.com/tanishqzope/TDE-Tool)
2. Create a feature branch (`git checkout -b feature/your-feature`)
3. Run the test suite: `python -m unittest discover -s tests -v`
4. Open a Pull Request

### Guidelines

- Use only the **Python standard library** — zero external runtime dependencies
- Maintain **Python 3.7+** and cross-platform compatibility (Windows, Linux, macOS)

---

## 📄 License

MIT License — see [LICENSE](https://github.com/tanishqzope/TDE-Tool/blob/main/LICENSE).

## 👤 Author

**Tanishq Zope** — [@tanishqzope](https://github.com/tanishqzope) · [PyPI (`tde`)](https://pypi.org/project/tde/)
