package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/term"

	"relaycat/internal/database"
	"relaycat/internal/export"
	"relaycat/internal/model"
	"relaycat/internal/store"
	"relaycat/internal/vault"
)

type entryPairs []string

func (e *entryPairs) String() string { return strings.Join(*e, ",") }
func (e *entryPairs) Set(v string) error {
	*e = append(*e, v)
	return nil
}

func readSecretLine(prompt string, stdinReader *bufio.Reader) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	if term.IsTerminal(int(os.Stdin.Fd())) {
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	line, err := stdinReader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func readLine(prompt string, stdinReader *bufio.Reader) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	line, err := stdinReader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// cmdExport performs a confirmed, per-device export from the CLI and always
// writes the plaintext configuration with mode 0600. It never prints keys.
func cmdExport(args []string) error {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	dataDirFlag := fs.String("data-dir", "", "data directory (default ~/.relaycat)")
	deviceArg := fs.String("device", "", "device name or ID (required)")
	formatArg := fs.String("format", "mihomo", "mihomo | surge | sip002 | shadowrocket")
	serversArg := fs.String("servers", "", "comma-separated server IDs or names (default: all active grants for the device)")
	outFlag := fs.String("out", "", "output file (default: ./relaycat-<device>-<format>-<timestamp>.<ext>)")
	force := fs.Bool("force", false, "overwrite destination if it exists")
	var entries entryPairs
	fs.Var(&entries, "entry", "entry policy landing=entry (server IDs or names); repeatable")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("export takes no positional arguments")
	}
	if strings.TrimSpace(*deviceArg) == "" {
		return errors.New("--device is required")
	}
	format := export.Format(strings.TrimSpace(*formatArg))
	if !export.ValidFormat(format) {
		return errors.New("--format must be mihomo, surge, sip002 or shadowrocket")
	}
	dataDir := *dataDirFlag
	if dataDir == "" {
		dataDir = defaultDataDir()
	}
	absData, _ := filepath.Abs(dataDir)
	dbPath := filepath.Join(absData, "relaycat.db")
	if _, err := os.Stat(dbPath); err != nil {
		return fmt.Errorf("no RelayCat database in %s: %w", absData, err)
	}
	reader := bufio.NewReader(os.Stdin)
	password, err := readSecretLine("Vault password: ", reader)
	if err != nil {
		return errors.New("unable to read Vault password from stdin")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	db, err := database.Open(ctx, dbPath)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer db.Close()
	cur, err := db.CurrentVersion(ctx)
	if err != nil {
		return err
	}
	if cur != database.LatestSchemaVersion() {
		return fmt.Errorf("database schema is v%d (this binary expects v%d); run relaycat serve once to migrate before exporting", cur, database.LatestSchemaVersion())
	}
	v, err := vault.NewManager(ctx, db)
	if err != nil {
		return fmt.Errorf("open vault: %w", err)
	}
	if err := v.UnlockPassword(ctx, password); err != nil {
		return errors.New("Vault unlock failed (invalid password or corrupted slot)")
	}
	defer v.Lock()
	st := store.New(db, v)
	devices, err := st.ListDevices(ctx)
	if err != nil {
		return err
	}
	var device *model.Device
	for i := range devices {
		d := devices[i]
		if d.ID == *deviceArg || strings.EqualFold(d.Name, *deviceArg) {
			device = &d
			break
		}
	}
	if device == nil {
		return fmt.Errorf("device %q not found", *deviceArg)
	}
	if device.Status != model.DeviceStatusActive {
		return fmt.Errorf("device %q is %s; only active devices can be exported", device.Name, device.Status)
	}
	servers, err := st.ListServers(ctx)
	if err != nil {
		return err
	}
	creds, err := st.ListCredentials(ctx)
	if err != nil {
		return err
	}
	serverByID := map[string]*model.Server{}
	serverByLowerName := map[string]*model.Server{}
	for i := range servers {
		s := servers[i]
		serverByID[s.ID] = &s
		serverByLowerName[strings.ToLower(s.Name)] = &s
	}
	resolveServer := func(ref string) *model.Server {
		if s := serverByID[ref]; s != nil {
			return s
		}
		return serverByLowerName[strings.ToLower(ref)]
	}
	activeCred := map[string]model.Credential{}
	for _, c := range creds {
		if c.DeviceID == device.ID && c.State == model.CredentialActive {
			if _, ok := activeCred[c.ServerID]; !ok {
				activeCred[c.ServerID] = c
			}
		}
	}
	var chosen []*model.Server
	if strings.TrimSpace(*serversArg) == "" {
		ids := make([]string, 0, len(activeCred))
		for sid := range activeCred {
			ids = append(ids, sid)
		}
		sort.Strings(ids)
		for _, sid := range ids {
			if s := serverByID[sid]; s != nil && s.Status == model.ServerStatusReady {
				chosen = append(chosen, s)
			}
		}
	} else {
		seen := map[string]bool{}
		for _, ref := range strings.Split(*serversArg, ",") {
			ref = strings.TrimSpace(ref)
			if ref == "" {
				continue
			}
			s := resolveServer(ref)
			if s == nil {
				return fmt.Errorf("server %q not found", ref)
			}
			if seen[s.ID] {
				return fmt.Errorf("duplicate server %q", ref)
			}
			seen[s.ID] = true
			chosen = append(chosen, s)
		}
	}
	if len(chosen) == 0 {
		return errors.New("no servers selected or authorized for this device")
	}
	usedNames := map[string]bool{}
	nodeName := map[string]string{}
	nodes := make([]export.Node, 0, len(chosen))
	for _, s := range chosen {
		if s.Status != model.ServerStatusReady {
			return fmt.Errorf("server %q is not ready (status %s)", s.Name, s.Status)
		}
		cred, ok := activeCred[s.ID]
		if !ok {
			return fmt.Errorf("device %q has no active authorization for server %q", device.Name, s.Name)
		}
		name := export.MakeUniqueName(s.Name, usedNames)
		nodeName[s.ID] = name
		host := s.PublicHost
		if host == "" {
			host = s.Host
		}
		nodes = append(nodes, export.Node{Name: name, ServerName: s.Name, Host: host, Port: s.ProxyPort, Method: s.Method, ServerPSK: s.ServerPSK, UserPSK: cred.PSK})
	}
	entryByID := map[string]string{}
	for _, pair := range entries {
		landingRef, entryRef, ok := strings.Cut(pair, "=")
		if !ok {
			return fmt.Errorf("invalid --entry %q (expected landing=entry)", pair)
		}
		landing, entry := resolveServer(strings.TrimSpace(landingRef)), resolveServer(strings.TrimSpace(entryRef))
		if landing == nil || entry == nil {
			return fmt.Errorf("unknown server in --entry %q", pair)
		}
		if _, ok := nodeName[landing.ID]; !ok {
			return fmt.Errorf("landing server %q is not in the exported selection", landing.Name)
		}
		if _, ok := nodeName[entry.ID]; !ok {
			return fmt.Errorf("entry server %q is not in the exported selection", entry.Name)
		}
		if landing.ID == entry.ID {
			return fmt.Errorf("landing server %q cannot be its own entry", landing.Name)
		}
		entryByID[landing.ID] = entry.ID
	}
	for i := range nodes {
		if entryID, ok := entryByID[chosen[i].ID]; ok {
			nodes[i].EntryName = nodeName[entryID]
		}
	}
	res, err := export.Generate(export.Options{DeviceName: device.Name, Format: format, Nodes: nodes})
	if err != nil {
		return err
	}
	outPath := *outFlag
	if outPath == "" {
		outPath = res.Filename
	}
	fmt.Fprintf(os.Stderr, "Device: %s (%s)\nFormat: %s\nNodes: %d (%s)\n", device.Name, device.ID, format, len(nodes), strings.Join(nodeNameList(nodes), ", "))
	for _, w := range res.Warnings {
		fmt.Fprintf(os.Stderr, "Warning: %s\n", w)
	}
	fmt.Fprintln(os.Stderr, "The exported file will contain PLAINTEXT SS2022 proxy credentials.")
	confirm, err := readLine("Type EXPORT to write "+outPath+" (mode 0600): ", reader)
	if err != nil {
		return errors.New("confirmation aborted")
	}
	if confirm != "EXPORT" {
		return errors.New("export cancelled: confirmation text did not match EXPORT")
	}
	absOut, err := filepath.Abs(outPath)
	if err != nil {
		return err
	}
	if _, err := os.Stat(absOut); err == nil && !*force {
		return fmt.Errorf("destination already exists: %s (use --force to overwrite)", absOut)
	}
	if err := os.MkdirAll(filepath.Dir(absOut), 0o700); err != nil {
		return err
	}
	if *force {
		_ = os.Remove(absOut)
	}
	f, err := os.OpenFile(absOut, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(res.Content); err != nil {
		_ = f.Close()
		_ = os.Remove(absOut)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(absOut)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(absOut)
		return err
	}
	if err := os.Chmod(absOut, 0o600); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Exported %s (mode 0600, %d bytes). Keep this file private and do not upload it to subscription converters.\n", absOut, len(res.Content))
	return nil
}

func nodeNameList(nodes []export.Node) []string {
	out := make([]string, len(nodes))
	for i, n := range nodes {
		out[i] = n.Name
	}
	return out
}
