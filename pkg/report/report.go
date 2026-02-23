package report

import (
	"encoding/json"
	"fmt"
	"os"
	"sentinel/pkg/scan" // Import the scan package to access ScanResult
)

// Generate creates a JSON report from scan results
func Generate(results []scan.ScanResult, filename string) error {
	file, err := os.Create(filename)
	if err != nil {
		return fmt.Errorf("failed to create report file: %v", err)
	}
	defer file.Close()

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(results); err != nil {
		return fmt.Errorf("failed to encode results to JSON: %v", err)
	}

	return nil
}
