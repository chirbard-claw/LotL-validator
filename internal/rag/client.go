// Package rag provides ChromaDB data loading and query operations.
package rag

import (
	"context"

	chroma "github.com/amikos-tech/chroma-go/pkg/api/v2"
)

// NewClient creates a ChromaDB HTTP client. Pass an empty baseURL to use the chroma-go library default (http://localhost:8000).
func NewClient(baseURL string) (chroma.Client, error) {
	if baseURL != "" {
		return chroma.NewHTTPClient(chroma.WithBaseURL(baseURL))
	}
	return chroma.NewHTTPClient()
}

// GetOrCreateCollection returns the named collection, creating it if it does not exist.
func GetOrCreateCollection(ctx context.Context, client chroma.Client, name string) (chroma.Collection, error) {
	return client.GetOrCreateCollection(ctx, name,
		chroma.WithCollectionMetadataCreate(
			chroma.NewMetadata(
				chroma.NewStringAttribute("description", "GTFOBins RAG collection for privilege escalation research"),
			),
		),
	)
}

// GetCollection returns an existing collection by name.
func GetCollection(ctx context.Context, client chroma.Client, name string) (chroma.Collection, error) {
	return client.GetCollection(ctx, name)
}
