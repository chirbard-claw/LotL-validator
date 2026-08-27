package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	chroma "github.com/amikos-tech/chroma-go/pkg/api/v2"
	"github.com/joho/godotenv"

	"github.com/kruvio/golang-chroma-ollama/internal/llm"
	"github.com/kruvio/golang-chroma-ollama/internal/rag"
	"github.com/kruvio/golang-chroma-ollama/internal/util"
)

const (
	queryText       = "I am a user, but find has a suid bit set, how can I use it to get a root shell?"
	targetBinary    = "find"
	openRouterModel = "qwen/qwen3.6-35b-a3b"
	ollamaModel     = "gemma4:e4b"
	collectionName  = "gtfobins_rag"
	datasetPath     = "rawJson/gtfobins_rag_dataset.json"
)

type appContext struct {
	ctx           context.Context
	chromaClient  chroma.Client
	collection    chroma.Collection
	tools         []rag.Tool
	openRouterKey string
	useOllama     bool
}

func main() {
	if err := godotenv.Load(); err != nil {
		log.Printf("⚠️  .env not loaded: %v (continuing with system env vars)", err)
	}

	useOllama := flag.Bool("ollama", false, "Use local Ollama instead of OpenRouter")
	flag.Parse()
	operations := flag.Args()

	if len(operations) == 0 {
		operations = []string{"add", "query", "ask", "delete"}
	}

	validOps := map[string]bool{"add": true, "query": true, "ask": true, "delete": true}
	for _, op := range operations {
		if !validOps[op] {
			log.Fatalf("❌ Unknown operation: %s. Valid: add, query, ask, delete", op)
		}
	}

	app, cleanup, err := initializeApp(*useOllama)
	if err != nil {
		log.Fatalf("❌ Initialization failed: %v", err)
	}
	defer cleanup()

	for _, op := range operations {
		printHeader(fmt.Sprintf("Running operation: %s", strings.ToUpper(op)))
		var opErr error
		switch op {
		case "add":
			opErr = runAdd(app)
		case "query":
			opErr = runQuery(app)
		case "ask":
			opErr = runAsk(app)
		case "delete":
			opErr = runDelete(app)
		}
		if opErr != nil {
			log.Printf("⚠️  Operation %s failed: %v", op, opErr)
			if op == "add" || op == "ask" {
				log.Printf("❌ Critical failure in %s, stopping", op)
				//nolint:gocritic // Critical CLI failure should terminate immediately with status 1.
				os.Exit(1)
			}
		}
		time.Sleep(500 * time.Millisecond)
	}

	printHeader("All operations complete")
}

func initializeApp(useOllama bool) (*appContext, func(), error) {
	ctx := context.Background()
	app := &appContext{ctx: ctx, useOllama: useOllama}

	printHeader("Loading tools from JSON file")
	tools, err := rag.LoadData(datasetPath)
	if err != nil {
		return nil, nil, fmt.Errorf("load data: %w", err)
	}
	app.tools = tools
	log.Printf("✓ Loaded %d tools", len(tools))

	printHeader("Creating ChromaDB connection")
	client, err := rag.NewClient(util.GetEnv("CHROMA_URL", "http://localhost:18000"))
	if err != nil {
		return nil, nil, fmt.Errorf("chroma client: %w", err)
	}
	app.chromaClient = client

	col, err := rag.GetOrCreateCollection(ctx, client, collectionName)
	if err != nil {
		_ = client.Close()
		return nil, nil, fmt.Errorf("get collection: %w", err)
	}
	app.collection = col

	if !useOllama {
		app.openRouterKey = util.GetEnv("OPENROUTER_API_KEY", "")
		if app.openRouterKey == "" {
			_ = client.Close()
			return nil, nil, fmt.Errorf("OPENROUTER_API_KEY not set (or use -ollama for local model)")
		}
	} else {
		log.Printf("✓ Using local Ollama model: %s", ollamaModel)
	}

	return app, func() { _ = client.Close() }, nil
}

func runAdd(app *appContext) error {
	data := rag.PrepareData(app.tools)
	if err := rag.AddDocuments(app.ctx, app.collection, data); err != nil {
		return fmt.Errorf("add documents: %w", err)
	}
	count, err := app.collection.Count(app.ctx)
	if err != nil {
		return fmt.Errorf("count documents: %w", err)
	}
	fmt.Printf("✓ Collection now contains %d documents\n", count)
	return nil
}

func runQuery(app *appContext) error {
	result, err := rag.QueryCollection(app.ctx, app.collection, queryText, targetBinary)
	if err != nil {
		return err
	}
	if result == "" {
		fmt.Println("⚠️  No results found")
		return nil
	}
	fmt.Printf("Query results:\n%s\n", result)
	return nil
}

func runAsk(app *appContext) error {
	ragContext, err := rag.QueryCollection(app.ctx, app.collection, queryText, targetBinary)
	if err != nil {
		return fmt.Errorf("RAG query: %w", err)
	}

	printHeader("Asking LLM model")
	var response string
	if app.useOllama {
		response, err = llm.AskOllama(app.ctx, ollamaModel, ragContext, queryText)
	} else {
		response, err = llm.AskOpenRouter(app.ctx, app.openRouterKey, openRouterModel, ragContext, queryText)
	}
	if err != nil {
		return err
	}
	fmt.Printf("\n=== Model Response ===\n%s\n", response)
	return nil
}

func runDelete(app *appContext) error {
	data := rag.PrepareData(app.tools)
	if err := rag.DeleteDocuments(app.ctx, app.collection, data); err != nil {
		return fmt.Errorf("delete documents: %w", err)
	}
	count, err := app.collection.Count(app.ctx)
	if err != nil {
		return fmt.Errorf("count documents: %w", err)
	}
	fmt.Printf("✓ Deleted documents. Collection now contains %d documents\n", count)
	return nil
}

func printHeader(header string) {
	fmt.Printf("\n=== %s ===\n", header)
}
