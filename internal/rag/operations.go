// Package rag provides ChromaDB data loading and query operations.
package rag

import (
	"context"
	"fmt"
	"log"
	"strings"

	chroma "github.com/amikos-tech/chroma-go/pkg/api/v2"
)

// AddDocuments inserts documents into the ChromaDB collection.
func AddDocuments(ctx context.Context, col chroma.Collection, data ChromaData) error {
	return col.Add(ctx,
		chroma.WithIDs(data.ID...),
		chroma.WithTexts(data.Document...),
		chroma.WithMetadatas(data.Metadata...))
}

// DeleteDocuments removes documents from the ChromaDB collection by ID.
func DeleteDocuments(ctx context.Context, col chroma.Collection, data ChromaData) error {
	return col.Delete(ctx, chroma.WithIDs(data.ID...))
}

// QueryCollection runs one or more semantic queries and returns the merged document text.
func QueryCollection(ctx context.Context, col chroma.Collection, queries ...string) (string, error) {
	var merged strings.Builder
	for _, q := range queries {
		qr, err := col.Query(ctx, chroma.WithQueryTexts(q), chroma.WithNResults(6))
		if err != nil {
			return "", fmt.Errorf("query %q: %w", q, err)
		}
		groups := qr.GetDocumentsGroups()
		if len(groups) == 0 || len(groups[0]) == 0 {
			continue
		}
		for _, group := range groups {
			for _, doc := range group {
				merged.WriteString(doc.ContentString())
				merged.WriteString("\n")
			}
		}
	}
	return merged.String(), nil
}

// KeywordResult holds RAG results for a single search keyword.
type KeywordResult struct {
	Query     string
	Documents []string
}

// QueryKeywords queries ChromaDB for each keyword and returns structured results.
func QueryKeywords(ctx context.Context, col chroma.Collection, keywords []string) ([]KeywordResult, error) {
	var results []KeywordResult
	for _, kw := range keywords {
		qr, err := col.Query(ctx, chroma.WithQueryTexts(kw), chroma.WithNResults(6))
		if err != nil {
			log.Printf("⚠️  RAG query failed for %q: %v", kw, err)
			continue
		}
		groups := qr.GetDocumentsGroups()
		if len(groups) == 0 || len(groups[0]) == 0 {
			continue
		}
		r := KeywordResult{Query: kw}
		for _, doc := range groups[0] {
			r.Documents = append(r.Documents, doc.ContentString())
		}
		results = append(results, r)
	}
	return results, nil
}

// CombineKeywordResults merges all keyword RAG results into a single context string.
func CombineKeywordResults(results []KeywordResult) string {
	var sb strings.Builder
	sb.WriteString("GTFOBins Reference Data:\n\n")
	for _, r := range results {
		fmt.Fprintf(&sb, "## Query: %s\n", r.Query)
		for i, doc := range r.Documents {
			fmt.Fprintf(&sb, "[%d] %s\n\n", i+1, doc)
		}
	}
	return sb.String()
}
