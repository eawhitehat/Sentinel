package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"sentinel/pkg/recon"
	"sentinel/pkg/scan"
	"sentinel/pkg/report"
)

func main() {
	target := flag.String("target", "", "Target domain (e.g., example.com)")
	output := flag.String("output", "report.json", "Output file for the report")
	concurrency := flag.Int("concurrency", 10, "Number of concurrent workers")
	fullScan := flag.Bool("full", false, "Enable full scan (Crawling + Vuln checks)")

	flag.Parse()

	if *target == "" {
		fmt.Println("Usage: sentinel -target <domain> [options]")
		flag.PrintDefaults()
		os.Exit(1)
	}

	fmt.Printf("[+] Starting Sentinel scan against %s\n", *target)

	// 1. Reconnaissance
	fmt.Println("[*] Phase 1: Reconnaissance (Subdomain Enumeration)")
	subdomains, err := recon.EnumerateSubdomains(*target)
	if err != nil {
		log.Fatalf("[-] Recon failed: %v", err)
	}
	fmt.Printf("[+] Found %d subdomains\n", len(subdomains))
	for _, sub := range subdomains {
		fmt.Printf("    - %s\n", sub)
	}

	// Add target itself to scan list if not present
	foundTarget := false
	for _, sub := range subdomains {
		if sub == *target {
			foundTarget = true
			break
		}
	}
	if !foundTarget {
		subdomains = append(subdomains, *target)
	}

	// 2. Scanning
	fmt.Println("[*] Phase 2: Vulnerability Scanning")
	vulns := scan.RunScan(subdomains, *concurrency, *fullScan)
	fmt.Printf("[+] Scan complete. Found %d potential issues.\n", len(vulns))

	// 3. Reporting
	fmt.Println("[*] Phase 3: Generating Report")
	if err := report.Generate(vulns, *output); err != nil {
		log.Printf("[-] Failed to generate report: %v", err)
	} else {
		fmt.Printf("[+] Report saved to %s\n", *output)
	}
}
