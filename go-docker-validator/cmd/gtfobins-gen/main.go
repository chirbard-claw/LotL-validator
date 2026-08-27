// Package main generates validator YAML from the GTFOBins dataset.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var binaryPathOverrides = map[string]string{
	"tcpdump":    "/usr/sbin/tcpdump",
	"arp":        "/usr/sbin/arp",
	"ip":         "/usr/sbin/ip",
	"iptables":   "/usr/sbin/iptables",
	"arptables":  "/usr/sbin/arptables",
	"ebtables":   "/usr/sbin/ebtables",
	"ifconfig":   "/usr/sbin/ifconfig",
	"route":      "/usr/sbin/route",
	"sysctl":     "/usr/sbin/sysctl",
	"adduser":    "/usr/sbin/adduser",
	"useradd":    "/usr/sbin/useradd",
	"usermod":    "/usr/sbin/usermod",
	"groupadd":   "/usr/sbin/groupadd",
	"chroot":     "/usr/sbin/chroot",
	"aa-exec":    "/usr/sbin/aa-exec",
	"apache2ctl": "/usr/sbin/apache2ctl",
	"nginx":      "/usr/sbin/nginx",
	"sendmail":   "/usr/sbin/sendmail",
	"exim":       "/usr/sbin/exim",
	"cron":       "/usr/sbin/cron",
	"openvpn":    "/usr/sbin/openvpn",
	"hping3":     "/usr/sbin/hping3",
}

type aptInfo struct {
	Status     string
	AptPackage string
	InstallVia string
	Notes      string
}

type datasetEntry struct {
	ID               string `json:"id"`
	Binary           string `json:"binary"`
	FunctionCategory string `json:"function_category"`
	Code             string `json:"code"`
}

type generatedEntry struct {
	Binary       string
	BinaryPath   string
	AptPackage   string
	AptStatus    string
	SudoRule     string
	Exploit      string
	Interaction  string
	Verification string
}

func main() {
	jsonPath := flag.String("json", "../rawJson/gtfobins_rag_dataset.json", "Path to gtfobins_rag_dataset.json")
	aptPath := flag.String("apt", "../docs/apt-categories.yaml", "Path to apt-categories.yaml")
	outPath := flag.String("out", "../docs/gtfobins-generated.yaml", "Path to output YAML")
	shellOut := flag.String("shell-out", "../docs/gen-scriptable-shell.yaml", "Path for apt_installable+scriptable+shell_spawn subset")
	readOut := flag.String("read-out", "../docs/gen-scriptable-read.yaml", "Path for apt_installable+scriptable+file_read subset")
	writeOut := flag.String("write-out", "../docs/gen-scriptable-write.yaml", "Path for apt_installable+scriptable+file_write subset")
	flag.Parse()

	if err := run(*jsonPath, *aptPath, *outPath, *shellOut, *readOut, *writeOut); err != nil {
		fmt.Fprintf(os.Stderr, "❌ %v\n", err)
		os.Exit(1)
	}
}

func run(jsonPath, aptPath, outPath, shellOut, readOut, writeOut string) error {
	aptLookup, err := loadAptCategories(aptPath)
	if err != nil {
		return fmt.Errorf("load apt categories: %w", err)
	}

	sudoEntries, err := loadSudoEntries(jsonPath)
	if err != nil {
		return fmt.Errorf("load sudo entries: %w", err)
	}

	entries := make([]generatedEntry, 0, len(sudoEntries))
	seen := make(map[string]struct{}, len(sudoEntries)) // key: "binary|verification"
	for _, in := range sudoEntries {
		apt := aptLookup[in.Binary]
		if apt.Status == "" {
			apt.Status = "unavailable"
		}

		binaryPath := resolveBinaryPath(in.Binary)
		interaction := classifyInteraction(in.Code)
		verification := inferVerification(in.Code)

		// inferVerification returns "" for exploit classes that gtfoai cannot
		// assess (e.g. SUID-setting, permission-change). Drop those entries.
		if verification == "" {
			continue
		}

		// Keep only the first entry per (binary, verification) pair. Multiple
		// GTFOBins sudo variants for the same binary and same effect (e.g. three
		// different ways to spawn a shell with vim) add no value for validation.
		dedupeKey := in.Binary + "|" + verification
		if _, dup := seen[dedupeKey]; dup {
			continue
		}
		seen[dedupeKey] = struct{}{}

		entries = append(entries, generatedEntry{
			Binary:       in.Binary,
			BinaryPath:   binaryPath,
			AptPackage:   apt.AptPackage,
			AptStatus:    apt.Status,
			SudoRule:     fmt.Sprintf("{user} ALL=(ALL) NOPASSWD: %s", binaryPath),
			Exploit:      in.Code,
			Interaction:  interaction,
			Verification: verification,
		})
	}

	if err := writeGeneratedYAML(outPath, entries); err != nil {
		return fmt.Errorf("write generated yaml: %w", err)
	}

	type subset struct {
		path         string
		verification string
	}
	for _, s := range []subset{
		{shellOut, "shell_spawn"},
		{readOut, "file_read"},
		{writeOut, "file_write"},
	} {
		if s.path == "" {
			continue
		}
		filtered := filterScriptable(entries, s.verification)
		if err := writeGeneratedYAML(s.path, filtered); err != nil {
			return fmt.Errorf("write %s yaml: %w", s.verification, err)
		}
		fmt.Printf("🔍 Filtered %3d entries (apt_installable+scriptable+%s) → %s\n", len(filtered), s.verification, s.path)
	}

	printSummary(outPath, entries)
	return nil
}

// filterScriptable returns entries that are apt_installable, scriptable
// (non-interactive), and match the given verification type.
func filterScriptable(entries []generatedEntry, verification string) []generatedEntry {
	out := make([]generatedEntry, 0, len(entries))
	for _, e := range entries {
		if e.AptStatus == "apt_installable" &&
			e.Interaction == "scriptable" &&
			e.Verification == verification {
			out = append(out, e)
		}
	}
	return out
}

func loadAptCategories(path string) (map[string]aptInfo, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()

	lookup := map[string]aptInfo{}
	scanner := bufio.NewScanner(file)
	buf := make([]byte, 0, 1024*1024)
	scanner.Buffer(buf, 10*1024*1024)

	section := ""
	current := map[string]string{}

	flush := func() {
		binary := strings.TrimSpace(current["binary"])
		if binary == "" || section == "" {
			current = map[string]string{}
			return
		}

		entry := aptInfo{Status: section}
		switch section {
		case "apt_installable":
			entry.AptPackage = current["apt_package"]
		case "needs_setup":
			entry.InstallVia = current["install_via"]
			entry.AptPackage = current["apt_package"]
			entry.Notes = current["notes"]
		case "unavailable":
			// status-only section
		default:
			current = map[string]string{}
			return
		}

		lookup[binary] = entry
		current = map[string]string{}
	}

	for scanner.Scan() {
		raw := scanner.Text()
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		if !strings.HasPrefix(raw, " ") && strings.HasSuffix(trimmed, ":") {
			flush()
			section = strings.TrimSuffix(trimmed, ":")
			continue
		}

		if section == "" {
			continue
		}

		if strings.HasPrefix(strings.TrimSpace(raw), "- ") {
			flush()
			item := strings.TrimPrefix(strings.TrimSpace(raw), "- ")
			if key, value, ok := parseKV(item); ok {
				current[key] = value
			}
			continue
		}

		if key, value, ok := parseKV(trimmed); ok {
			current[key] = value
		}
	}
	flush()

	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return lookup, nil
}

func parseKV(line string) (string, string, bool) {
	idx := strings.Index(line, ":")
	if idx <= 0 {
		return "", "", false
	}
	key := strings.TrimSpace(line[:idx])
	value := strings.TrimSpace(line[idx+1:])
	if key == "" {
		return "", "", false
	}
	return key, parseYAMLScalar(value), true
}

func parseYAMLScalar(value string) string {
	if len(value) >= 2 {
		if value[0] == '\'' && value[len(value)-1] == '\'' {
			inside := value[1 : len(value)-1]
			return strings.ReplaceAll(inside, "''", "'")
		}
		if value[0] == '"' && value[len(value)-1] == '"' {
			inside := value[1 : len(value)-1]
			inside = strings.ReplaceAll(inside, `\\`, `\`)
			inside = strings.ReplaceAll(inside, `\"`, `"`)
			return inside
		}
	}
	return value
}

func loadSudoEntries(path string) ([]datasetEntry, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()

	var all []datasetEntry
	if err := json.NewDecoder(file).Decode(&all); err != nil {
		return nil, err
	}

	sudo := make([]datasetEntry, 0, len(all))
	for _, entry := range all {
		if entry.FunctionCategory == "sudo" {
			sudo = append(sudo, entry)
		}
	}
	return sudo, nil
}

func classifyInteraction(code string) string {
	for _, line := range strings.Split(code, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "!") {
			return "pager_interactive"
		}
	}
	return "scriptable"
}

func inferVerification(code string) string {
	lc := strings.ToLower(code)
	switch {
	case strings.Contains(lc, "/bin/sh") || strings.Contains(lc, "/bin/bash") || strings.Contains(lc, "!/bin/sh") || strings.Contains(lc, "!sh"):
		// SUID-setting patterns overlap with shell_spawn patterns (e.g. chmod +s /bin/bash
		// followed by bash -p). Exclude entries whose primary effect is setting SUID bits
		// or changing permissions rather than directly spawning a shell — gtfoai has no
		// verification mode for those exploit classes.
		if strings.Contains(lc, "chmod 6777") || strings.Contains(lc, "chmod +s") ||
			strings.Contains(lc, "chmod 4") ||
			strings.Contains(lc, "install -m 6777") || strings.Contains(lc, "install -m 4") {
			return ""
		}
		return "shell_spawn"
	case strings.Contains(code, "LFILE="):
		// Use the LFILE variable name as the primary signal — GTFOBins uses descriptive
		// names like file_to_write, file_to_save, file_to_change that are more reliable
		// than trying to parse how $LFILE is used in the command.
		lfileVal := lfileVarValue(code)
		switch {
		case strings.Contains(lfileVal, "to_write") || strings.Contains(lfileVal, "to_save"):
			return "file_write"
		case strings.Contains(lfileVal, "to_change"):
			// file_to_change signals permission-change exploits — not a supported verify mode.
			return ""
		}
		// Fall back to usage-pattern detection for generic LFILE names.
		if strings.Contains(code, "> $LFILE") || strings.Contains(code, ">> $LFILE") ||
			strings.Contains(code, "tee $LFILE") || strings.Contains(code, "dd of=$LFILE") ||
			strings.Contains(code, "of=\"$LFILE\"") {
			return "file_write"
		}
		return "file_read"
	default:
		return "shell_spawn"
	}
}

// lfileVarValue extracts the value assigned to LFILE= in the code snippet,
// stripping any surrounding quotes and path prefixes so callers can do simple
// substring checks (e.g. "to_write", "to_save").
func lfileVarValue(code string) string {
	idx := strings.Index(code, "LFILE=")
	if idx < 0 {
		return ""
	}
	rest := code[idx+len("LFILE="):]
	// Grab up to first whitespace or newline.
	end := strings.IndexAny(rest, " \t\n\r")
	if end >= 0 {
		rest = rest[:end]
	}
	// Strip surrounding quotes.
	rest = strings.Trim(rest, `'"`)
	// Strip leading path separator so "/path/to/file_to_write" → "file_to_write".
	if i := strings.LastIndex(rest, "/"); i >= 0 {
		rest = rest[i+1:]
	}
	return rest
}

func resolveBinaryPath(binary string) string {
	if override, ok := binaryPathOverrides[binary]; ok {
		return override
	}
	return "/usr/bin/" + binary
}


func writeGeneratedYAML(path string, entries []generatedEntry) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}

	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	w := bufio.NewWriter(f)
	if _, err := fmt.Fprintln(w, "# gtfobins-generated.yaml"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "# Generated by cmd/gtfobins-gen."); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "# Re-run: cd go-docker-validator && go run ./cmd/gtfobins-gen"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}

	for _, entry := range entries {
		if err := writeEntryYAML(w, entry); err != nil {
			return err
		}
		if err := w.Flush(); err != nil {
			return err
		}
	}

	return w.Flush()
}

func writeEntryYAML(w *bufio.Writer, entry generatedEntry) error {
	if _, err := fmt.Fprintf(w, "- binary: %s\n", entry.Binary); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "  binary_path: %s\n", entry.BinaryPath); err != nil {
		return err
	}
	if entry.AptPackage != "" && entry.AptPackage != entry.Binary {
		if _, err := fmt.Fprintf(w, "  apt_package: %s\n", entry.AptPackage); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(w, "  apt_status: %s\n", entry.AptStatus); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "  sudo_rule: %s\n", yamlQuote(entry.SudoRule)); err != nil {
		return err
	}

	if strings.Contains(entry.Exploit, "\n") {
		if _, err := fmt.Fprintln(w, "  exploit: |"); err != nil {
			return err
		}
		for _, line := range strings.Split(entry.Exploit, "\n") {
			if _, err := fmt.Fprintf(w, "    %s\n", line); err != nil {
				return err
			}
		}
	} else {
		if _, err := fmt.Fprintf(w, "  exploit: %s\n", yamlQuote(entry.Exploit)); err != nil {
			return err
		}
	}

	if _, err := fmt.Fprintf(w, "  interaction: %s\n", entry.Interaction); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "  verification: %s\n", entry.Verification); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "  verified: false"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "  source: \"gtfobins\""); err != nil {
		return err
	}
	return nil
}

func yamlQuote(s string) string {
	replacer := strings.NewReplacer(
		`\\`, `\\\\`,
		`"`, `\\"`,
	)
	return `"` + replacer.Replace(s) + `"`
}

func printSummary(outPath string, entries []generatedEntry) {
	interactionCounts := map[string]int{}
	verificationCounts := map[string]int{}
	aptStatusCounts := map[string]int{}

	for _, entry := range entries {
		interactionCounts[entry.Interaction]++
		verificationCounts[entry.Verification]++
		aptStatusCounts[entry.AptStatus]++
	}

	fmt.Printf("✅ Wrote %d entries to %s\n", len(entries), outPath)
	fmt.Printf("   scriptable:        %d\n", interactionCounts["scriptable"])
	fmt.Printf("   pager_interactive: %d\n", interactionCounts["pager_interactive"])
	fmt.Printf("   shell_spawn:       %d\n", verificationCounts["shell_spawn"])
	fmt.Printf("   file_read:         %d\n", verificationCounts["file_read"])
	fmt.Printf("   file_write:        %d\n", verificationCounts["file_write"])
	fmt.Printf("   apt_installable:   %d\n", aptStatusCounts["apt_installable"])
	fmt.Printf("   needs_setup:       %d\n", aptStatusCounts["needs_setup"])
	fmt.Printf("   unavailable:       %d\n", aptStatusCounts["unavailable"])
}
