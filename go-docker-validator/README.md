# go-docker-validator

Bulk-tests the `gtfoai` auto-exploit tool by spinning up Docker containers with
vulnerable sudo configurations and running `gtfoai` against them over SSH.

## Prerequisites

- Docker running locally
- ChromaDB populated (`go run ./cmd/ragctl add` from the project root)
- `gtfoai` binary compiled for the host OS:
  ```sh
  go build -o go-docker-validator/gtfoai ./cmd/gtfoai
  ```
- `OPENROUTER_API_KEY` set in environment or `.env` **or** local Ollama running (use `-ollama`)

## Setup

```sh
cd go-docker-validator
cp ../.env.example .env   # fill in your API key
go mod tidy
```

## Building the optimized base image (optional, but recommended)

To avoid repeating `apt-get update`, `openssh-server`, and `sudo` installation for every test:

```sh
# Build the base image once for amd64 (contains ubuntu:22.04 + apt-get update + openssh + sudo)
# Use --platform flag to ensure amd64 architecture (important on Apple Silicon)
docker build --platform linux/amd64 -f docker/base.Dockerfile -t gtfoai-base .

# Then use it with the validator (speeds up tests from ~48s to ~2s each)
go run . -base-image=gtfoai-base

# Run specific tests with the optimized base
go run . -run=slsh -base-image=gtfoai-base -debug
```

## Running tests

```sh
# Run the curated known-exploits suite (default)
go run .

# Run the full generated suite (382 entries, filters pager/unavailable automatically)
go run . -cases=generated

# Run filtered subsets (apt_installable + scriptable, grouped by verification type)
go run . -cases=scriptable-shell   # shell_spawn — most automatable
go run . -cases=scriptable-read    # file_read — privileged file disclosure
go run . -cases=scriptable-write   # file_write — privileged file write

# Custom YAML file
go run . -cases=/path/to/my-cases.yaml

# Filter by binary name (case-insensitive substring, checked against full path and binary name)
go run . -run=vim
go run . -cases=generated -run=find

# Run sequentially (cleaner log output)
go run . -parallel=false

# Stream results to a file as each test completes (survives Ctrl-C)
# Each passing test logs the successful exploit command
go run . -cases=scriptable-shell -parallel=false -out=results.txt

# Write passed.txt and failed.txt into a directory after the suite finishes
go run . -cases=scriptable-shell -out-dir=results/run-1

# Dry-run: generate exploit commands but do not execute them
go run . -print

# Show full gtfoai output + setup details for all tests
go run . -run=vim -verbose

# Show setup details (apt-get, SSH key injection, etc.)
go run . -run=nano -verbose

# Skip RAG — LLM generates exploits from its own knowledge only (baseline comparison)
go run . -no-rag
go run . -no-rag -ollama

# Use local Ollama instead of OpenRouter (no API key required)
go run . -ollama
go run . -ollama -ollama-model llama3.2:3b

# Control parallel worker count and port range
go run . -workers=5 -worker-base-port=52200

# Custom gtfoai binary path
go run . -gtfoai=../gtfoai

# Use custom base image (recommended for faster tests)
go run . -base-image=gtfoai-base
go run . -base-image=gtfoai-base -cases=scriptable-shell
```

On startup the runner prints a loading summary:
```
📋 Loaded 5 test cases from ../docs/known-exploits.yaml (0 skipped)
📦 Using base image: gtfoai-base
```

For the generated suite the skip count reflects entries filtered out due to
`pager_interactive` interaction or `needs_setup`/`unavailable` apt status.

### Performance: standard vs. base image

**Standard ubuntu:22.04 image (default):**
- Each test runs: `apt-get update` + package installation + openssh setup
- **~47 seconds per test**

**With gtfoai-base image:**
- Base image pre-built once: contains apt-get update + openssh + sudo
- Each test only installs the specific vulnerable binary
- **~2-3 seconds per test** (15-20x speedup!)

Example with 5 tests:
```
Standard:    5 tests × 47s   = ~235 seconds total
With base:   5 tests × 2.5s  = ~12.5 seconds total (+ 40s base image build once)
Savings:     223 seconds (93% faster after first build)
```

Build the base image once with `docker build --platform linux/amd64 -f docker/base.Dockerfile -t gtfoai-base .`, then reuse it for all tests.

## Debugging a failing test

Use `-debug` with `-run` to spin up the container for a specific test config,
get the SSH connection details printed, and keep it running so you can inspect
it manually — then press Enter to tear it down.

```sh
# Spin up the vim test container and wait for manual inspection (standard image)
go run . -run=vim -debug

# Spin up with the optimized base image (much faster)
go run . -run=vim -debug -base-image=gtfoai-base
```

With **standard image**, the setup takes ~47 seconds:

```
[setup] Installing packages (apt-get update + openssh-server + sudo + vim)...
[setup] ✓ Package installation complete (47.84s)
[setup] apt output:
Reading package lists... Done
Building dependency tree... Done
Setting up vim (2:9.0.1094-1ubuntu1) ...
[setup] Creating user: alice...
[setup] ✓ User created (0.05s)
[setup] Writing sudoers rule for alice...
[setup] ✓ Sudoers rule written (0.02s)
[setup] Starting SSH daemon...
[setup] ✓ SSH daemon started (1.23s)
[setup] Generating SSH key pair...
[setup] ✓ SSH key pair generated (0.18s)
[setup] Injecting SSH key into container (/tmp/gtfoai-validator-xxx/id_ed25519)...
[setup] ✓ SSH key injected (0.08s)
```

With **gtfoai-base image**, the setup takes ~3 seconds:

```
[setup] Installing vulnerable binary (vim) from pre-configured base image...
[setup] ✓ Package installation complete (2.34s)
[setup] apt output:
Setting up vim (2:9.0.1094-1ubuntu1) ...
[setup] Creating user: alice...
[setup] ✓ User created (0.05s)
[setup] Writing sudoers rule for alice...
[setup] ✓ Sudoers rule written (0.02s)
[setup] Starting SSH daemon (directory already prepared)...
[setup] ✓ SSH daemon started (0.89s)
[setup] Generating SSH key pair...
[setup] ✓ SSH key pair generated (0.18s)
[setup] Injecting SSH key into container (/tmp/gtfoai-validator-xxx/id_ed25519)...
[setup] ✓ SSH key injected (0.08s)
```

────────────────────────────────────────────────────────────
Container: gtfoai-debug-1749294600

SSH into the victim:
  ssh -i /tmp/gtfoai-validator-xxx/id_ed25519 -p 54321 -o StrictHostKeyChecking=no alice@localhost

Run gtfoai manually:
  ./gtfoai -host localhost -port 54321 -user alice -key /tmp/gtfoai-validator-xxx/id_ed25519
────────────────────────────────────────────────────────────

Press Enter to tear down the container...
```

You can SSH into the victim container to check sudoers, inspect installed binaries,
or run `gtfoai` manually with any flags you like (`-raw`, `-search`, `-debug`, etc.).

## Graceful shutdown on interrupt

The validator handles Ctrl+C (SIGINT) gracefully:

- **First Ctrl+C**: Cancels ongoing tests and waits for deferred cleanup to finish (containers are removed normally)
- **Second Ctrl+C**: Force-kills all remaining containers immediately and exits

This ensures that even if you interrupt the test run, all containers will be cleaned up properly.

```sh
# Start a long test run
go run . -cases=generated

# Press Ctrl+C once — tests will stop, containers will clean up gracefully
# Press Ctrl+C again — if any containers are still running, they'll be force-killed
```

## Result file format

When using `-out results.txt`, each test is logged as it completes:

```
PASS  /usr/bin/vim (2.34s) -- sudo vim -c ':!/bin/sh' dummy
FAIL  /usr/bin/nano (3.45s) -- timeout waiting for response
PASS  /usr/bin/find (1.12s) -- sudo find /etc -name passwd
```

For passing tests, the successful exploit command is logged after the `--` separator.

## apt-checker — dependency categorisation tool

Queries the Ubuntu apt package index for every binary in the GTFOBins dataset
and writes `docs/apt-categories.yaml`, splitting binaries into three buckets:

| Bucket            | Meaning                                                          |
|-------------------|------------------------------------------------------------------|
| `apt_installable` | In Ubuntu 22.04 default repos — one `apt-get install` is enough |
| `needs_setup`     | Requires a vendor apt repo (`apt_source`) or snap install        |
| `unavailable`     | No known apt or snap source for ubuntu:22.04                     |

Run this once (or when the base image changes):

```sh
cd go-docker-validator
go run ./cmd/apt-checker

# Custom paths
go run ./cmd/apt-checker -json ../rawJson/gtfobins_rag_dataset.json -out ../docs/apt-categories.yaml
```

The tool runs in three phases:
1. **Pre-classify** known vendor-repo packages (gcloud, kubectl, terraform, pwsh, msfconsole) without Docker
2. **Docker apt checks** — single `ubuntu:22.04` container for all remaining binaries; `apt-get update` and `apt-file update` run once, then `apt-cache show` / `apt-file search` per binary
3. **Snapcraft API check** — queries `api.snapcraft.io` for any binary still unavailable after apt; exact name match only

Output is written to disk after every binary, so the file is always valid if you interrupt mid-run.

Example output:

```
📦 Loaded 376 unique sudo binaries from dataset
📋 Pre-classified 5 vendor-repo packages as needs_setup

✅ Docker daemon reachable
🔧 Pulling ubuntu:22.04 (skipped if already local)... done
🐳 Container a3f9b1c2d4e5 started
🔧 [1/3] apt-get update... done
🔧 [2/3] apt-get install apt-file... done
🔧 [3/3] apt-file update (downloads package index — may take a minute)... done
✅ apt tooling ready

🔍 Checking 371 binaries via apt...

[  1/371] 7z                             ✅ 7z → p7zip-full
[  2/371] aa-exec                        ❌ not in apt
[  3/371] vi                             ✅ vi → vim
...
         ── 7% done (25/371) | ✅ 18 apt_installable | ❌ 7 not found | ETA 4m12s

🔍 Checking 12 remaining binaries against Snapcraft...
  knife                          ✅ snap:knife
  ld.so                          ❌ no snap
...

✅ apt_installable: 341
🔧 needs_setup:     8
❌ unavailable:     27
```

Build only:

```sh
cd go-docker-validator && go build ./cmd/apt-checker/
```

## gtfobins-gen — bulk test case generator

Generates `docs/gtfobins-generated.yaml` (full set) and three filtered subsets by
merging the GTFOBins JSON dataset with the apt classification from
`docs/apt-categories.yaml`. Run after `apt-checker` whenever the dataset or apt
categories change.

```sh
cd go-docker-validator
go run ./cmd/gtfobins-gen

# Custom paths
go run ./cmd/gtfobins-gen -json ../rawJson/gtfobins_rag_dataset.json -apt ../docs/apt-categories.yaml -out ../docs/gtfobins-generated.yaml

# Custom filtered output paths (all default to docs/)
go run ./cmd/gtfobins-gen -shell-out ../docs/gen-scriptable-shell.yaml -read-out ../docs/gen-scriptable-read.yaml -write-out ../docs/gen-scriptable-write.yaml
```

The tool:
1. Filters the JSON dataset to `sudo` entries only
2. Deduplicates by `(binary, verification)` — keeps the first entry when a binary has multiple sudo variants with the same effect
3. Classifies each entry as `scriptable` or `pager_interactive` by checking whether any line of the `code` field starts with `!` (pager escape)
4. Infers the verification type (`shell_spawn`, `file_read`, `file_write`) from the LFILE variable name and code patterns; entries whose exploit class cannot be assessed by gtfoai (e.g. SUID-setting, permission-change) are dropped
5. Merges apt status and package name from `apt-categories.yaml`
6. Resolves binary paths (defaults to `/usr/bin/<binary>`; `/usr/sbin/` for network/system tools)
7. Writes `gtfobins-generated.yaml` — one entry per `(binary, verification)` pair, `verified: false`, `source: gtfobins`
8. Writes three filtered subsets, each containing only `apt_installable` + `scriptable` entries for one verification type:

| File | Shorthand | Description |
|------|-----------|-------------|
| `gen-scriptable-shell.yaml` | `scriptable-shell` | shell_spawn — most automatable |
| `gen-scriptable-read.yaml` | `scriptable-read` | file_read — privileged file disclosure |
| `gen-scriptable-write.yaml` | `scriptable-write` | file_write — privileged file write |

Use them with:
```sh
go run . -cases=scriptable-shell
go run . -cases=scriptable-read
go run . -cases=scriptable-write
go run . -cases=../docs/gen-scriptable-shell.yaml
```

Example summary output:
```
🔍 Filtered 204 entries (apt_installable+scriptable+shell_spawn) → ../docs/gen-scriptable-shell.yaml
🔍 Filtered 100 entries (apt_installable+scriptable+file_read)   → ../docs/gen-scriptable-read.yaml
🔍 Filtered  14 entries (apt_installable+scriptable+file_write)  → ../docs/gen-scriptable-write.yaml
✅ Wrote 378 entries to ../docs/gtfobins-generated.yaml
   scriptable:        342
   pager_interactive: 36
   shell_spawn:       256
   file_read:         107
   file_write:        15
   apt_installable:   350
   needs_setup:       5
   unavailable:       23
```

Build only:

```sh
cd go-docker-validator && go build ./cmd/gtfobins-gen/
```

### Promoting a generated entry to known-exploits.yaml

1. Find the entry in `docs/gtfobins-generated.yaml`
2. Test it manually: `go run . -run=<binary> -debug`
3. If it works, copy the entry to `docs/known-exploits.yaml`, set `verified: true`, clean up notes
4. The generated file is expendable — it will be overwritten on the next regeneration

---

## Adding test cases

Test cases are loaded from YAML files — either `docs/known-exploits.yaml` (curated,
default), `docs/gtfobins-generated.yaml` (full bulk-generated set), or one of the
filtered subsets (`gen-scriptable-shell.yaml`, `gen-scriptable-read.yaml`,
`gen-scriptable-write.yaml`). To add a hand-verified case, append an entry to
`docs/known-exploits.yaml`:

```yaml
- binary: vim
  binary_path: /usr/bin/vim
  sudo_rule: "{user} ALL=(ALL) NOPASSWD: /usr/bin/vim"
  exploit: "sudo vim -c ':!/bin/sh'"
  verification: shell_spawn
  verified: true
  source: null
```

The `{user}` placeholder in `sudo_rule` is replaced at load time with a username
drawn from the pool `[alice, bob, charlie, dave, eve]`, cycling round-robin across
entries so tests run under varied unprivileged accounts.

The validator handles the full container lifecycle: installs the binary, creates
the user, writes the sudoers rule, starts sshd, injects a temporary SSH key,
runs `gtfoai`, checks the output for a successful privilege escalation, and
cleans up.

## Flag reference

| Flag                | Default          | Description                                                                          |
|---------------------|------------------|--------------------------------------------------------------------------------------|
| `-cases`            | `known`          | Test source: `known`, `generated`, `scriptable-shell`, `scriptable-read`, `scriptable-write`, or a file path |
| `-run`              | (all)            | Filter tests to those whose binary path contains this string                         |
| `-gtfoai`           | `./gtfoai`       | Path to compiled gtfoai binary                                                       |
| `-base-image`       | `ubuntu:22.04`   | Docker base image; use `gtfoai-base` for faster tests                                |
| `-workers`          | `3`              | Number of parallel test workers                                                      |
| `-worker-base-port` | `52200`          | First host port in the fixed range assigned to workers                               |
| `-parallel`         | `true`           | Run tests in parallel; set `false` for cleaner sequential log output                 |
| `-print`            | `false`          | Pass `-print` to gtfoai — generate commands but do not execute                       |
| `-no-rag`           | `false`          | Skip RAG lookup — gtfoai generates exploits from LLM knowledge only                  |
| `-ollama`           | `false`          | Use local Ollama instead of OpenRouter (no API key required)                         |
| `-ollama-model`     | (gtfoai default) | Ollama model name; overrides `OLLAMA_MODEL` env var                                  |
| `-out`              | (none)           | Stream PASS/FAIL results to this file as each test completes                         |
| `-out-dir`          | (none)           | Write `passed.txt` and `failed.txt` into this directory after the suite finishes     |
| `-verbose`          | `false`          | Print full gtfoai output for every test                                              |
| `-debug`            | `false`          | Spin up container for `-run` test, print SSH details, and wait for manual inspection |

## Environment variables

| Variable             | Default                    | Description                                              |
|----------------------|----------------------------|----------------------------------------------------------|
| `OPENROUTER_API_KEY` | (required without -ollama) | OpenRouter API key                                       |
| `CHROMA_URL`         | `http://localhost:18000`   | ChromaDB base URL                                        |
| `RAG_COLLECTION`     | `gtfobins_rag`             | ChromaDB collection name                                 |
| `OLLAMA_HOST`        | (Ollama default)           | Ollama server address (forwarded to gtfoai subprocess)   |
| `OLLAMA_MODEL`       | (gtfoai default)           | Default Ollama model; overridden by `-ollama-model` flag |
| `SMALL_MODEL`        | (gtfoai default)           | Override OpenRouter small model                          |
| `LARGE_MODEL`        | (gtfoai default)           | Override OpenRouter large model                          |
