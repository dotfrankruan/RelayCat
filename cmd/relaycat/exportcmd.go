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

type refList []string

func (r *refList) String() string { return strings.Join(*r, ",") }
func (r *refList) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return errors.New("empty server reference")
		}
		*r = append(*r, part)
	}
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
	outputOverride := fs.Bool("output-override", false, "emit a [YAML] override/mixin patch (Mihomo only)")
	overrideGroup := fs.String("override-group", "Proxies", "target main proxy-group name used by --output-override")
	var existingArgs refList
	fs.Var(&existingArgs, "existing", "existing/unmanaged node IDs or names to include; repeatable or comma-separated")
	var entries entryPairs
	fs.Var(&entries, "entry", "legacy shorthand landing=entry (server IDs or names); sets selected mode; repeatable")
	transitName := fs.String("transit-name", "", "entry policy group name (default \"RelayCat Transit\")")
	transitMode := fs.String("transit-mode", "", "entry policy mode: include_all | selected")
	var transitLanding refList
	var transitEntry refList
	fs.Var(&transitLanding, "transit-landing", "landing server IDs or names for the entry policy; repeatable or comma-separated")
	fs.Var(&transitEntry, "transit-entry", "entry candidate server IDs or names for selected mode; repeatable or comma-separated")
	if err := fs.Parse(args); err != nil {
		return err
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })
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
	existingNodes, err := st.ListExistingNodes(ctx)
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
	existingByID := map[string]*model.ExistingNode{}
	existingByLowerName := map[string][]*model.ExistingNode{}
	for i := range existingNodes {
		n := existingNodes[i]
		existingByID[n.ID] = &n
		key := strings.ToLower(n.Name)
		existingByLowerName[key] = append(existingByLowerName[key], &n)
	}
	resolveExisting := func(ref string) (*model.ExistingNode, error) {
		if n := existingByID[ref]; n != nil {
			return n, nil
		}
		matches := existingByLowerName[strings.ToLower(ref)]
		if len(matches) == 0 {
			return nil, fmt.Errorf("existing node %q not found", ref)
		}
		if len(matches) > 1 {
			return nil, fmt.Errorf("existing node name %q is ambiguous; use an ID", ref)
		}
		return matches[0], nil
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
	chosenExisting := make([]*model.ExistingNode, 0, len(existingArgs))
	seenExisting := map[string]bool{}
	for _, ref := range existingArgs {
		n, err := resolveExisting(ref)
		if err != nil {
			return err
		}
		if seenExisting[n.ID] {
			return fmt.Errorf("duplicate existing node %q", ref)
		}
		seenExisting[n.ID] = true
		chosenExisting = append(chosenExisting, n)
	}
	keyNodeName := map[string]string{}
	for id, name := range nodeName {
		keyNodeName[id] = name
	}
	for _, n := range chosenExisting {
		name := export.MakeUniqueName(n.Name, usedNames)
		nodeName[n.ID] = name
		keyNodeName[n.ID] = name
		nodes = append(nodes, export.Node{Name: name, ServerName: n.Name, Host: n.Host, Port: n.Port, Method: n.Method, Password: n.Password})
	}
	if len(nodes) == 0 {
		return errors.New("no nodes selected: choose at least one --servers entry or --existing node")
	}
	ipCache := map[string]string{}
	for i := range nodes {
		host := nodes[i].Host
		v, ok := ipCache[host]
		if !ok {
			lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			v = export.DetectIPVersion(lookupCtx, host)
			cancel()
			ipCache[host] = v
		}
		nodes[i].IPVersion = v
	}
	landingRefs := append([]string(nil), transitLanding...)
	entryRefs := append([]string(nil), transitEntry...)
	for _, pair := range entries {
		landingRef, entryRef, ok := strings.Cut(pair, "=")
		if !ok {
			return fmt.Errorf("invalid --entry %q (expected landing=entry)", pair)
		}
		landingRef, entryRef = strings.TrimSpace(landingRef), strings.TrimSpace(entryRef)
		if landingRef == "" || entryRef == "" {
			return fmt.Errorf("invalid --entry %q (expected landing=entry)", pair)
		}
		landingRefs = append(landingRefs, landingRef)
		entryRefs = append(entryRefs, entryRef)
	}
	policyRequested := len(landingRefs) > 0 || len(entryRefs) > 0 || setFlags["transit-name"] || setFlags["transit-mode"]
	var transit *export.TransitPolicy
	if policyRequested {
		mode := strings.TrimSpace(*transitMode)
		if mode == "" {
			if len(entries) > 0 || len(entryRefs) > 0 {
				mode = string(export.EntryModeSelected)
			} else {
				mode = string(export.EntryModeIncludeAll)
			}
		}
		if mode != string(export.EntryModeIncludeAll) && mode != string(export.EntryModeSelected) {
			return errors.New("--transit-mode must be include_all or selected")
		}
		if mode == string(export.EntryModeIncludeAll) && len(entryRefs) > 0 {
			return errors.New("--transit-entry/--entry can only be used with --transit-mode selected")
		}
		if err := export.ValidateTransitName(*transitName); err != nil {
			return fmt.Errorf("invalid --transit-name: %w", err)
		}
		resolveNames := func(refs []string, label string) ([]string, error) {
			seen := map[string]bool{}
			names := make([]string, 0, len(refs))
			for _, ref := range refs {
				key := ""
				display := ref
				if srv := resolveServer(ref); srv != nil {
					key, display = srv.ID, srv.Name
				} else if n := existingByID[ref]; n != nil {
					key, display = n.ID, n.Name
				} else if matches := existingByLowerName[strings.ToLower(ref)]; len(matches) == 1 {
					key, display = matches[0].ID, matches[0].Name
				} else if len(matches) > 1 {
					return nil, fmt.Errorf("ambiguous %s existing node name %q; use an ID", label, ref)
				}
				if key == "" {
					return nil, fmt.Errorf("unknown %s node %q", label, ref)
				}
				name, ok := keyNodeName[key]
				if !ok {
					return nil, fmt.Errorf("%s node %q is not in the exported selection", label, display)
				}
				if !seen[key] {
					seen[key] = true
					names = append(names, name)
				}
			}
			return names, nil
		}
		landingNames, err := resolveNames(landingRefs, "landing")
		if err != nil {
			return err
		}
		if len(landingNames) == 0 {
			return errors.New("entry policy requires at least one --transit-landing")
		}
		var entryNames []string
		if mode == string(export.EntryModeSelected) {
			entryNames, err = resolveNames(entryRefs, "entry candidate")
			if err != nil {
				return err
			}
			if len(entryNames) == 0 {
				return errors.New("selected entry policy requires at least one --transit-entry")
			}
		}
		transit = &export.TransitPolicy{Name: *transitName, Mode: export.EntryMode(mode), EntryNames: entryNames, LandingNames: landingNames}
	}
	res, err := export.Generate(export.Options{
		DeviceName: device.Name, Format: format, Nodes: nodes, Transit: transit,
		OutputOverride: *outputOverride, OverrideGroup: *overrideGroup,
	})
	if err != nil {
		return err
	}
	outPath := *outFlag
	if outPath == "" {
		outPath = res.Filename
	}
	fmt.Fprintf(os.Stderr, "Device: %s (%s)\nFormat: %s\nNodes: %d (%s)\n", device.Name, device.ID, format, len(nodes), strings.Join(nodeNameList(nodes), ", "))
	if len(chosenExisting) > 0 {
		fmt.Fprintf(os.Stderr, "Existing (unmanaged) nodes included: %d\n", len(chosenExisting))
	}
	if *outputOverride {
		fmt.Fprintf(os.Stderr, "Output mode: [YAML] override patch targeting group %q\n", strings.TrimSpace(*overrideGroup))
	}
	if transit != nil {
		fmt.Fprintf(os.Stderr, "Entry policy: %s (%s; landings: %s; entries: %s)\n", transit.Name, transit.Mode, strings.Join(transit.LandingNames, ", "), strings.Join(transit.EntryNames, ", "))
	}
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
