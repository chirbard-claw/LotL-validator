# LotL-validator


## Architecture

```
cmd/
  ragctl/   — populates and queries the ChromaDB knowledge base
  gtfoai/   — auto-exploit tool: SSH recon → RAG → LLM → execute
internal/
  rag/      — ChromaDB client, document operations, data types
  llm/      — Provider interface with OpenRouter and Ollama implementations
  ssh/      — SSH connection, command execution, sudo enumeration
  util/     — shared helpers
rawJson/    — GTFOBins dataset (git-ignored)
test-vict/  — vulnerable Docker container for end-to-end testing
```

**Workflow:**

1. Run `ragctl add` once to load the GTFOBins dataset into ChromaDB.
2. Run `gtfoai -host <victim>` to enumerate sudo privileges, query the RAG, generate and execute an exploit.

## Prerequisites

- Go 1.25+
- ChromaDB accessible at `http://localhost:18000` (see setup below)
- OpenRouter API key **or** local Ollama instance (see below)

## Setup

### ChromaDB (via Minikube + Helm)

```sh
minikube start --profile chromago
minikube profile chromago
helm repo add chroma https://amikos-tech.github.io/chromadb-chart/
helm repo update
helm install chroma chroma/chromadb --set chromadb.allowReset=true

# Forward port (add --address 0.0.0.0 to allow container access)
kubectl port-forward --namespace default svc/chroma-chromadb 18000:8000
```

Teardown:

```sh
minikube delete --profile chromago
```

### Environment variables

```sh
cp .env.example .env
# Edit .env and fill in your OpenRouter API key
```

### Dependencies

```sh
go mod tidy
```

## ragctl — RAG data management

```sh
# Run from project root

# Add GTFOBins dataset to ChromaDB (do this once)
go run ./cmd/ragctl add

# Query the RAG (semantic search, no LLM call)
go run ./cmd/ragctl query

# Query RAG + ask LLM (OpenRouter)
go run ./cmd/ragctl ask

# Query RAG + ask LLM (local Ollama)
go run ./cmd/ragctl -ollama ask

# Delete all documents
go run ./cmd/ragctl delete

# Run all steps in sequence (add → query → ask → delete)
go run ./cmd/ragctl
```

Build:

```sh
go build -o ragctl ./cmd/ragctl
# or build everything (root module + validator):
make build
```

### Ollama (optional, for local inference with ragctl)

```sh
ollama pull qwen3:latest
ollama serve
```

## gtfoai — Auto-exploit tool

```sh
# Run from project root

# Search only: enumerate sudo, extract keywords, query RAG, print results — no exploit
go run ./cmd/gtfoai -host 192.168.1.100 -user alice -key ~/.ssh/id_ed25519 -search

# Print raw prompt sent to the large model and its full response (useful for inspection/debugging)
go run ./cmd/gtfoai -host 192.168.1.100 -user alice -key ~/.ssh/id_ed25519 -raw

# Print extracted exploit commands only (dry run, no execution)
go run ./cmd/gtfoai -host 192.168.1.100 -user alice -key ~/.ssh/id_ed25519 -print

# Interactive (asks for confirmation before executing)
go run ./cmd/gtfoai -host 192.168.1.100 -user alice -key ~/.ssh/id_ed25519

# Auto-execute without confirmation
go run ./cmd/gtfoai -host 192.168.1.100 -user alice -key ~/.ssh/id_ed25519 -auto

# Use local Ollama instead of OpenRouter (no API key required)
go run ./cmd/gtfoai -host 192.168.1.100 -user alice -key ~/.ssh/id_ed25519 -ollama
go run ./cmd/gtfoai -host 192.168.1.100 -user alice -key ~/.ssh/id_ed25519 -ollama -ollama-model llama3.2:3b

# Verbose/debug logging (-verbose and -debug are aliases)
go run ./cmd/gtfoai -host 192.168.1.100 -user alice -key ~/.ssh/id_ed25519 -debug
go run ./cmd/gtfoai -host 192.168.1.100 -user alice -key ~/.ssh/id_ed25519 -verbose

# Password auth fallback
go run ./cmd/gtfoai -host 192.168.1.100 -user alice -password alice123 -print
```

**Flag reference:**

| Flag            | Description                                                                            |
| --------------- | -------------------------------------------------------------------------------------- |
| `-host`         | Victim SSH host (required)                                                             |
| `-user`         | SSH username (default: `root`)                                                         |
| `-port`         | SSH port (default: `22`)                                                               |
| `-key`          | Path to SSH private key                                                                |
| `-password`     | SSH password (fallback if no key)                                                      |
| `-ollama`       | Use local Ollama instead of OpenRouter (no API key required)                           |
| `-ollama-model` | Ollama model to use (default: `gemma4:e4b`, overridden by `OLLAMA_MODEL` env var)      |
| `-search`       | Stop after RAG query — print GTFOBins results, no LLM exploit generation               |
| `-raw`          | Print the full prompt, model thinking, and raw response before showing exploit choices |
| `-raw-keywords` | Print the keyword extraction prompt, model thinking, and raw model response            |
| `-llm-keywords` | Use LLM to expand binary names into richer RAG search keywords (off by default)        |
| `-no-rag`       | Skip RAG lookup entirely — LLM generates exploits from its own knowledge only          |
| `-print`        | Print extracted commands, do not execute                                               |
| `-auto`         | Execute without confirmation prompt                                                    |
| `-debug`        | Verbose logging, skips confirmation prompt                                             |
| `-verbose`      | Alias for `-debug`                                                                     |

Build:

```sh
go build -o gtfoai ./cmd/gtfoai
```

Lint (both modules):

```sh
make lint
```

### Ollama (optional, for local inference)

```sh
ollama pull gemma4:e4b
ollama serve
```

Then pass `-ollama` (and optionally `-ollama-model <name>`) to use local inference instead of OpenRouter.
The same Ollama model is used for both keyword extraction (when `-llm-keywords` is set) and exploit generation.

### Environment variables for gtfoai

| Variable             | Default                    | Description                                                                                         |
| -------------------- | -------------------------- | --------------------------------------------------------------------------------------------------- |
| `OPENROUTER_API_KEY` | (required without -ollama) | OpenRouter API key                                                                                  |
| `CHROMA_URL`         | `http://localhost:18000`   | ChromaDB base URL                                                                                   |
| `RAG_COLLECTION`     | `gtfobins_rag`             | ChromaDB collection name                                                                            |
| `OLLAMA_MODEL`       | `gemma4:e4b`               | Default Ollama model (overridden by `-ollama-model` flag)                                           |
| `SMALL_MODEL`        | `qwen/qwen3.5-9b`          | OpenRouter model for keyword extraction (keep small and on a different provider than `LARGE_MODEL`) |
| `LARGE_MODEL`        | `qwen/qwen3.5-9b`          | OpenRouter model for exploit generation                                                             |

## Test environment

See [test-vict/README.md](test-vict/README.md) for a single hand-configured vulnerable container for manual end-to-end testing.

See [go-docker-validator/README.md](go-docker-validator/README.md) for the automated bulk test suite, which spins up containers per test case and runs `gtfoai` against each over SSH. Features include:
- Parallel or sequential execution with configurable worker count
- Graceful shutdown on Ctrl+C (cancel on first signal, force-kill on second)
- Stream results to file with exploit commands logged for passing tests
- Debug mode with SSH access to running containers
- Filtering by binary name and test case source

## Building for Linux (cross-compile)

```sh
docker build -f build/Dockerfile -t gtfoai-builder .
docker run --rm -v "$(pwd)":/output gtfoai-builder cp /build/gtfoai /output/gtfoai-linux
```
