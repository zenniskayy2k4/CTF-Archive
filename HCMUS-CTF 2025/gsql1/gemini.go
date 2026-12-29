package main

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/google/generative-ai-go/genai"
	"google.golang.org/api/option"
)

func QueryGemini(userQuery string) (string, error) {
	ctx := context.Background()
	// Read Gemini API key from environment variable
	geminiAPIKey := os.Getenv("GEMINI_API_KEY")
	if geminiAPIKey == "" {
		return "", fmt.Errorf("GEMINI_API_KEY environment variable not set")
	}

	// Create a new Gemini client
	client, err := genai.NewClient(ctx, option.WithAPIKey(geminiAPIKey))
	if err != nil {
		return "", err
	}
	defer client.Close()

	// For this example, we'll use the gemini-pro model
	model := client.GenerativeModel("gemini-2.0-flash-lite")

	// Construct the prompt for Gemini
	prompt := "You are a strict SQL query generator.\n" +
		"Only output a single-line raw SQL SELECT query using only the users table and its columns: id and name.\n" +
		"Do not generate any INSERT, UPDATE, DELETE, DROP, ALTER, or any non-SELECT operations.\n" +
		"Do not include any semicolons, comments, or additional statements.\n" +
		"Do not include markdown or any formatting (e.g., no ```sql).\n" +
		"Sanitize the input to prevent any kind of command injection.\n" +
		"Always output a safe, valid SQL query that only reads from users.\n\n" +
		"Input: " + userQuery

	// Generate content
	resp, err := model.GenerateContent(ctx, genai.Text(prompt))
	if err != nil {
		return "", err
	}

	// Extract the generated SQL query from the response
	if len(resp.Candidates) > 0 && len(resp.Candidates[0].Content.Parts) > 0 {
		sqlQuery := fmt.Sprintf("%v", resp.Candidates[0].Content.Parts[0])
		return strings.TrimSpace(sqlQuery), nil
	}

	return "", fmt.Errorf("no SQL query generated")
}
