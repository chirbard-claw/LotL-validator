// Package rag provides ChromaDB data loading and query operations.
package rag

import (
	"encoding/json"
	"os"

	chroma "github.com/amikos-tech/chroma-go/pkg/api/v2"
)

// Tool represents a single GTFOBins entry from the JSON dataset.
type Tool struct {
	ID               string `json:"id"`
	Binary           string `json:"binary"`
	FunctionCategory string `json:"function_category"`
	Code             string `json:"code"`
	TextForEmbedding string `json:"text_for_embedding"`
}

// ChromaData holds the parallel slices required by the ChromaDB Add/Delete API.
type ChromaData struct {
	ID       []chroma.DocumentID
	Document []string
	Metadata []chroma.DocumentMetadata
}

// LoadData reads and decodes the GTFOBins JSON dataset from path.
func LoadData(path string) ([]Tool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	var tools []Tool
	err = json.NewDecoder(f).Decode(&tools)
	return tools, err
}

// PrepareData converts Tool slice into the format expected by ChromaDB.
func PrepareData(tools []Tool) ChromaData {
	var data ChromaData
	for _, item := range tools {
		meta := chroma.NewDocumentMetadata(
			chroma.NewStringAttribute("binary", item.Binary),
			chroma.NewStringAttribute("function_category", item.FunctionCategory),
			chroma.NewStringAttribute("code", item.Code),
		)
		data.ID = append(data.ID, chroma.DocumentID(item.ID))
		data.Document = append(data.Document, item.TextForEmbedding)
		data.Metadata = append(data.Metadata, meta)
	}
	return data
}
