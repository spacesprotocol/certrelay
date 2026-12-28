package fabric

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"

	libveritas "github.com/spacesprotocol/libveritas-go"
)

type EpochHint struct {
	Root   string `json:"root"`
	Height uint32 `json:"height"`
}

type Query struct {
	Space    string     `json:"space"`
	Handles  []string   `json:"handles"`
	EpochHint *EpochHint `json:"epoch_hint,omitempty"`
}

type QueryRequest struct {
	Queries []Query `json:"queries"`
}

type PeerInfo struct {
	SourceIP     string `json:"source_ip"`
	URL          string `json:"url"`
	Capabilities int    `json:"capabilities"`
}

type FabricError struct {
	Code    string
	Message string
	Status  int
}

func (e *FabricError) Error() string {
	if e.Status > 0 {
		return fmt.Sprintf("%s (%d): %s", e.Code, e.Status, e.Message)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// ScanParams holds parsed parameters from a veritas://scan?... URI.
type ScanParams struct {
	ID string // hex-encoded trust ID
}

// ParseScanURI parses a veritas://scan?id=... URI.
func ParseScanURI(uri string) (ScanParams, error) {
	uri = strings.TrimSpace(uri)
	const prefix = "veritas://scan?"
	if !strings.HasPrefix(uri, prefix) {
		return ScanParams{}, &FabricError{Code: "decode", Message: "expected veritas://scan?... URI"}
	}
	query := uri[len(prefix):]
	var id string
	for _, pair := range strings.Split(query, "&") {
		parts := strings.SplitN(pair, "=", 2)
		if len(parts) == 2 && parts[0] == "id" {
			id = parts[1]
		}
	}
	if id == "" {
		return ScanParams{}, &FabricError{Code: "decode", Message: "missing id parameter"}
	}
	return ScanParams{ID: id}, nil
}

// VerificationBadge represents the trust state for a resolved handle.
type VerificationBadge string

const (
	BadgeOrange     VerificationBadge = "orange"
	BadgeUnverified VerificationBadge = "unverified"
	BadgeNone       VerificationBadge = "none"
)

type trustKind int

const (
	trustKindObserved    trustKind = iota
	trustKindTrusted
	trustKindSemiTrusted
)

// ReverseRecord represents an entry in a reverse lookup response.
type ReverseRecord struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}


type anchorPool struct {
	trusted     string // raw entries JSON
	semiTrusted string // raw entries JSON
	observed    string // raw entries JSON
}

func (p *anchorPool) merged() (string, error) {
	allEntries := make([]json.RawMessage, 0)
	for _, src := range []string{p.trusted, p.semiTrusted, p.observed} {
		if src == "" {
			continue
		}
		var entries []json.RawMessage
		if err := json.Unmarshal([]byte(src), &entries); err != nil {
			continue
		}
		allEntries = append(allEntries, entries...)
	}

	type entryWithHeight struct {
		raw    json.RawMessage
		height uint64
	}
	parsed := make([]entryWithHeight, 0, len(allEntries))
	seen := make(map[uint64]struct{}, len(allEntries))
	for _, e := range allEntries {
		var meta struct {
			Block struct {
				Height uint64 `json:"height"`
			} `json:"block"`
		}
		if err := json.Unmarshal(e, &meta); err != nil {
			continue
		}
		if _, ok := seen[meta.Block.Height]; ok {
			continue
		}
		seen[meta.Block.Height] = struct{}{}
		parsed = append(parsed, entryWithHeight{raw: e, height: meta.Block.Height})
	}
	sort.Slice(parsed, func(i, j int) bool {
		return parsed[i].height > parsed[j].height
	})
	out := make([]json.RawMessage, len(parsed))
	for i, e := range parsed {
		out[i] = e.raw
	}
	data, err := json.Marshal(out)
	return string(data), err
}

type Fabric struct {
	client       *http.Client
	pool         RelayPool
	veritas      *libveritas.Veritas
	anchors      anchorPool
	zoneCache    map[string]libveritas.Zone
	seeds        []string
	trusted      *libveritas.TrustSet
	semiTrusted  *libveritas.TrustSet
	observed     *libveritas.TrustSet
	preferLatest bool
	devMode      bool
	mu           sync.Mutex
}

func New() *Fabric {
	seeds := DefaultSeeds
	return &Fabric{
		client:       &http.Client{},
		seeds:        seeds,
		zoneCache:    make(map[string]libveritas.Zone),
		preferLatest: true,
	}
}

func (f *Fabric) SetDevMode(v bool)     { f.devMode = v }
func (f *Fabric) SetPreferLatest(v bool) { f.preferLatest = v }
func (f *Fabric) SetSeeds(seeds []string)  { f.seeds = seeds }

func (f *Fabric) Relays() []string { return f.pool.URLs() }

// Veritas returns the internal Veritas instance for offline verification.
// Returns nil if Bootstrap has not been called yet.
func (f *Fabric) Veritas() *libveritas.Veritas {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.veritas
}

// Trust pins a specific trust ID (hex-encoded 32-byte hash).
// Bootstraps peers if needed, then fetches the anchor set for this ID.
func (f *Fabric) Trust(trustID string) error {
	if f.pool.IsEmpty() {
		if err := f.bootstrapPeers(); err != nil {
			return err
		}
	}
	return f.updateAnchors(trustID, trustKindTrusted)
}

// TrustFromQr parses a veritas://scan?id=... QR payload and pins as trusted.
func (f *Fabric) TrustFromQr(payload string) error {
	params, err := ParseScanURI(payload)
	if err != nil {
		return err
	}
	return f.Trust(params.ID)
}

// SemiTrustFromQr parses a veritas://scan?id=... QR payload and pins as semi-trusted.
func (f *Fabric) SemiTrustFromQr(payload string) error {
	params, err := ParseScanURI(payload)
	if err != nil {
		return err
	}
	return f.SemiTrust(params.ID)
}

// Trusted returns the hex-encoded trusted trust ID, or empty string if none.
func (f *Fabric) Trusted() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.trusted == nil {
		return ""
	}
	return hex.EncodeToString(f.trusted.Id)
}

// Observed returns the hex-encoded observed trust ID, or empty string if none.
func (f *Fabric) Observed() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.observed == nil {
		return ""
	}
	return hex.EncodeToString(f.observed.Id)
}

// SemiTrust sets a semi-trusted anchor from an external source (e.g. public explorer).
func (f *Fabric) SemiTrust(trustID string) error {
	if f.pool.IsEmpty() {
		if err := f.bootstrapPeers(); err != nil {
			return err
		}
	}
	return f.updateAnchors(trustID, trustKindSemiTrusted)
}

// SemiTrusted returns the hex-encoded semi-trusted trust ID, or empty string if none.
func (f *Fabric) SemiTrusted() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.semiTrusted == nil {
		return ""
	}
	return hex.EncodeToString(f.semiTrusted.Id)
}

// ClearTrusted clears the pinned trusted state.
func (f *Fabric) ClearTrusted() {
	f.mu.Lock()
	f.trusted = nil
	f.mu.Unlock()
}

// Badge returns the verification badge for a Zone.
func (f *Fabric) Badge(zone libveritas.Zone) VerificationBadge {
	return f.BadgeFor(zone.Sovereignty, zone.AnchorHash)
}

// BadgeFor returns the verification badge given sovereignty and an anchor hash.
func (f *Fabric) BadgeFor(sovereignty string, anchorHash []byte) VerificationBadge {
	f.mu.Lock()
	hasAny := f.trusted != nil || f.observed != nil || f.semiTrusted != nil
	f.mu.Unlock()
	if !hasAny {
		return BadgeUnverified
	}

	isTrusted := f.isRootTrusted(anchorHash)
	isObserved := isTrusted || f.isRootObserved(anchorHash)
	isSemiTrusted := isTrusted || f.isRootSemiTrusted(anchorHash)

	if isTrusted && sovereignty == "sovereign" {
		return BadgeOrange
	}
	if isObserved && !isTrusted && !isSemiTrusted {
		return BadgeUnverified
	}
	return BadgeNone
}

func (f *Fabric) isRootTrusted(anchorHash []byte) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.trusted == nil {
		return false
	}
	return containsRoot(f.trusted.Roots, anchorHash)
}

func (f *Fabric) isRootObserved(anchorHash []byte) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.observed == nil {
		return false
	}
	return containsRoot(f.observed.Roots, anchorHash)
}

func (f *Fabric) isRootSemiTrusted(anchorHash []byte) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.semiTrusted == nil {
		return false
	}
	return containsRoot(f.semiTrusted.Roots, anchorHash)
}

func containsRoot(roots [][]byte, target []byte) bool {
	for _, r := range roots {
		if bytes.Equal(r, target) {
			return true
		}
	}
	return false
}

// Bootstrap discovers peers and fetches anchors.
func (f *Fabric) Bootstrap() error {
	if f.pool.IsEmpty() {
		if err := f.bootstrapPeers(); err != nil {
			return err
		}
	}
	if f.veritas == nil || f.veritas.NewestAnchor() == 0 {
		return f.updateAnchors("", trustKindObserved)
	}
	return nil
}

func (f *Fabric) bootstrapPeers() error {
	urls := make(map[string]bool)
	for _, seed := range f.seeds {
		urls[seed] = true
		if peers, err := fetchPeers(f.client, seed); err == nil {
			for _, p := range peers {
				urls[p.URL] = true
			}
		}
	}
	if len(urls) == 0 {
		return &FabricError{Code: "no_peers", Message: "no peers available"}
	}
	list := make([]string, 0, len(urls))
	for u := range urls {
		list = append(list, u)
	}
	f.pool.Refresh(list)
	return nil
}

func (f *Fabric) updateAnchors(trustID string, kind trustKind) error {
	var hash string
	var peers []string

	if kind == trustKindTrusted || kind == trustKindSemiTrusted {
		hash = trustID
		peers = f.pool.ShuffledURLs(4)
	} else {
		h, p, err := f.fetchLatestTrustID()
		if err != nil {
			return err
		}
		hash = h
		peers = p
	}

	anchors, entriesJSON, err := f.fetchAnchors(hash, peers)
	if err != nil {
		return err
	}

	ts := anchors.ComputeTrustSet()
	if hex.EncodeToString(ts.Id) != hash {
		return &FabricError{Code: "decode", Message: "anchor root mismatch"}
	}

	f.mu.Lock()
	// Store raw entries JSON into the appropriate pool slot
	switch kind {
	case trustKindTrusted:
		f.anchors.trusted = entriesJSON
		f.trusted = &ts
	case trustKindSemiTrusted:
		f.anchors.semiTrusted = entriesJSON
		f.semiTrusted = &ts
	default:
		f.anchors.observed = entriesJSON
		f.observed = &ts
	}

	// Rebuild veritas from merged anchor entries
	mergedJSON, mergeErr := f.anchors.merged()
	f.mu.Unlock()

	if mergeErr != nil {
		return fmt.Errorf("merging anchors: %w", mergeErr)
	}

	mergedAnchors, mergeErr := libveritas.AnchorsFromJson(mergedJSON)
	if mergeErr != nil {
		return fmt.Errorf("parsing merged anchors: %w", mergeErr)
	}

	v, err := libveritas.NewVeritas(mergedAnchors)
	if err != nil {
		return fmt.Errorf("creating veritas: %w", err)
	}

	f.mu.Lock()
	f.veritas = v
	f.mu.Unlock()
	return nil
}

// ResolveOptions configures a single resolve call.
type ResolveOptions struct {
	// NoCache bypasses the client's in-memory zone cache and instructs any
	// intermediary HTTP caches (proxies/CDNs) not to serve a possibly-stale
	// copy. Use it to read your own writes immediately after publishing.
	// When false (the default) behavior is unchanged.
	NoCache bool
}

// Resolve a single handle. Returns nil if not found. Supports dotted names like "hello.alice@bitcoin".
func (f *Fabric) Resolve(handle string) (*libveritas.Zone, error) {
	return f.ResolveWithOptions(handle, ResolveOptions{})
}

// ResolveWithOptions is like Resolve but accepts per-call options.
func (f *Fabric) ResolveWithOptions(handle string, opts ResolveOptions) (*libveritas.Zone, error) {
	zones, err := f.ResolveAllWithOptions([]string{handle}, opts)
	if err != nil {
		return nil, err
	}
	for _, z := range zones {
		if z.Keyname == handle {
			return &z, nil
		}
	}
	return nil, nil
}

// ResolveById resolves a numeric ID to a handle by querying relays
// for the reverse mapping, then verifying via forward resolution.
// Returns nil if not found.
func (f *Fabric) ResolveById(numId string) (*libveritas.Zone, error) {
	if err := f.Bootstrap(); err != nil {
		return nil, err
	}
	urls := f.pool.ShuffledURLs(4)
	var lastErr error = &FabricError{Code: "no_peers", Message: "reverse resolution failed"}

	for _, u := range urls {
		resp, err := f.client.Get(u + "/reverse?ids=" + numId)
		if err != nil {
			f.pool.MarkFailed(u)
			lastErr = &FabricError{Code: "http", Message: err.Error()}
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode >= 300 {
			f.pool.MarkFailed(u)
			continue
		}

		var records []ReverseRecord
		if err := json.Unmarshal(body, &records); err != nil {
			continue
		}

		var name string
		for _, r := range records {
			if r.ID == numId {
				name = r.Name
				break
			}
		}
		if name == "" {
			continue
		}

		zone, err := f.Resolve(name)
		if err != nil {
			lastErr = err
			continue
		}
		if zone == nil {
			continue
		}

		if zone.NumId == nil || *zone.NumId != numId {
			lastErr = &FabricError{Code: "verify", Message: fmt.Sprintf("reverse mismatch: expected %s", numId)}
			continue
		}

		return zone, nil
	}
	return nil, lastErr
}

// SearchAddr searches for handles by address record, verifies via forward resolution.
func (f *Fabric) SearchAddr(name, addr string) ([]libveritas.Zone, error) {
	if err := f.Bootstrap(); err != nil {
		return nil, err
	}
	urls := f.pool.ShuffledURLs(4)
	var lastErr error = &FabricError{Code: "no_peers", Message: "address search failed"}

	for _, u := range urls {
		resp, err := f.client.Get(fmt.Sprintf("%s/addrs?name=%s&addr=%s", u, name, addr))
		if err != nil {
			f.pool.MarkFailed(u)
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode >= 300 {
			continue
		}

		var result struct {
			Address string `json:"address"`
			Handles []struct {
				Handle string `json:"handle"`
				Rev    string `json:"rev"`
			} `json:"handles"`
		}
		if err := json.Unmarshal(body, &result); err != nil {
			continue
		}
		if len(result.Handles) == 0 {
			continue
		}

		revNames := make([]string, len(result.Handles))
		for i, h := range result.Handles {
			revNames[i] = h.Rev
		}

		zones, err := f.ResolveAll(revNames)
		if err != nil {
			lastErr = err
			continue
		}

		// Filter to zones that actually contain the matching addr record
		var matching []libveritas.Zone
		for _, z := range zones {
			if len(z.Records) > 0 {
				rs := libveritas.NewRecordSet(z.Records)
				records, err := rs.Unpack()
				if err != nil {
					continue
				}
				for _, r := range records {
					if a, ok := r.(libveritas.ParsedRecordAddr); ok {
						if a.Key == name && len(a.Value) > 0 && a.Value[0] == addr {
							matching = append(matching, z)
							break
						}
					}
				}
			}
		}
		if len(matching) == 0 {
			continue
		}
		return matching, nil
	}
	return nil, lastErr
}

// ResolveAll resolves multiple handles including dotted names.
func (f *Fabric) ResolveAll(handles []string) ([]libveritas.Zone, error) {
	return f.ResolveAllWithOptions(handles, ResolveOptions{})
}

// ResolveAllWithOptions is like ResolveAll but accepts per-call options.
func (f *Fabric) ResolveAllWithOptions(handles []string, opts ResolveOptions) ([]libveritas.Zone, error) {
	lookup, err := libveritas.NewLookup(handles)
	if err != nil {
		return nil, fmt.Errorf("creating lookup: %w", err)
	}
	defer lookup.Destroy()

	var allZones []libveritas.Zone
	var prevBatch []string
	batch := lookup.Start()
	for len(batch) > 0 {
		if slicesEqual(batch, prevBatch) {
			break
		}
		verified, err := f.resolveFlat(batch, true, opts)
		if err != nil {
			return nil, err
		}
		zones := verified.Zones()
		prevBatch = batch
		var next []string
		next, err = lookup.Advance(zones)
		if err != nil {
			return nil, fmt.Errorf("lookup advance: %w", err)
		}
		allZones = append(allZones, zones...)
		batch = next
	}

	expanded, err := lookup.ExpandZones(allZones)
	if err != nil {
		return nil, fmt.Errorf("expand zones: %w", err)
	}

	return expanded, nil
}

// Export resolves a handle and returns the raw certificate chain bytes.
func (f *Fabric) Export(handle string) ([]byte, error) {
	lookup, err := libveritas.NewLookup([]string{handle})
	if err != nil {
		return nil, err
	}
	defer lookup.Destroy()

	var allCertBytes [][]byte
	var prevBatch []string
	batch := lookup.Start()
	for len(batch) > 0 {
		if slicesEqual(batch, prevBatch) {
			break
		}
		verified, err := f.resolveFlat(batch, false, ResolveOptions{})
		if err != nil {
			return nil, err
		}
		allCertBytes = append(allCertBytes, verified.Certificates()...)
		zones := verified.Zones()
		prevBatch = batch
		next, err := lookup.Advance(zones)
		if err != nil {
			return nil, err
		}
		batch = next
	}

	return libveritas.CreateCertificateChain(handle, allCertBytes)
}

// ResolvedWithCerts is a resolved handle plus its exportable cert chain and
// parent-space context.
type ResolvedWithCerts struct {
	// Zone is the resolved leaf zone.
	Zone libveritas.Zone
	// Parents are the parent-space zones ordered [parent, grandparent, ...,
	// top-level space]. Each carries its own commitment/sovereignty.
	Parents []libveritas.Zone
	// Certs is the full certificate chain in .spacecert format.
	Certs []byte
}

// ResolveWithCerts resolves a handle and exports its certificate chain in one
// pass, also surfacing each parent space's zone (commitment/finality) for
// provenance. Returns nil if the handle doesn't resolve.
func (f *Fabric) ResolveWithCerts(handle string) (*ResolvedWithCerts, error) {
	return f.ResolveWithCertsOptions(handle, ResolveOptions{})
}

// ResolveWithCertsOptions is like ResolveWithCerts but accepts per-call options.
func (f *Fabric) ResolveWithCertsOptions(handle string, opts ResolveOptions) (*ResolvedWithCerts, error) {
	lookup, err := libveritas.NewLookup([]string{handle})
	if err != nil {
		return nil, err
	}
	defer lookup.Destroy()

	var allZones []libveritas.Zone
	var allCertBytes [][]byte
	var prevBatch []string
	batch := lookup.Start()
	for len(batch) > 0 {
		if slicesEqual(batch, prevBatch) {
			break
		}
		// hints=false so the exported certs carry their receipts.
		verified, err := f.resolveFlat(batch, false, opts)
		if err != nil {
			return nil, err
		}
		allCertBytes = append(allCertBytes, verified.Certificates()...)
		zones := verified.Zones()
		prevBatch = batch
		next, err := lookup.Advance(zones)
		if err != nil {
			return nil, err
		}
		allZones = append(allZones, zones...)
		batch = next
	}

	expanded, err := lookup.ExpandZones(allZones)
	if err != nil {
		return nil, err
	}

	var leaf *libveritas.Zone
	for i := range expanded {
		if expanded[i].Keyname == handle {
			leaf = &expanded[i]
			break
		}
	}
	if leaf == nil {
		return nil, nil
	}

	// Parent spaces (canonical starts with @ or #) other than the leaf,
	// iterated root->leaf in reverse for parent-first ordering.
	var parents []libveritas.Zone
	for i := len(expanded) - 1; i >= 0; i-- {
		c := expanded[i].Canonical
		if (strings.HasPrefix(c, "@") || strings.HasPrefix(c, "#")) && c != leaf.Canonical {
			parents = append(parents, expanded[i])
		}
	}

	certs, err := libveritas.CreateCertificateChain(handle, allCertBytes)
	if err != nil {
		return nil, err
	}

	return &ResolvedWithCerts{Zone: *leaf, Parents: parents, Certs: certs}, nil
}

// Sign builds and signs a message. Returns message bytes.
// cert: .spacecert bytes from Export()
// records: unsigned RecordSet bytes
// secretKey: 32-byte BIP-340 secret key for signing
// rev: enable reverse record resolution
func (f *Fabric) Sign(cert []byte, records []byte, secretKey []byte, primary bool) ([]byte, error) {
	if err := f.Bootstrap(); err != nil {
		return nil, err
	}

	builder := libveritas.NewMessageBuilder()
	if err := builder.AddKeyname(cert, records); err != nil {
		return nil, fmt.Errorf("adding handle to builder: %w", err)
	}
	proofReqJSON, err := builder.ChainProofRequest()
	if err != nil {
		return nil, fmt.Errorf("chain proof request: %w", err)
	}
	proofBytes, err := f.Prove([]byte(proofReqJSON))
	if err != nil {
		return nil, err
	}
	result, err := builder.Build(proofBytes)
	if err != nil {
		return nil, fmt.Errorf("building message: %w", err)
	}

	for _, u := range result.Unsigned {
		if primary {
			u.SetFlags(u.Flags() | 0x01)
		}
		sig, err := SignSchnorr(u.SigningId(), secretKey)
		if err != nil {
			return nil, fmt.Errorf("signing entry for %s: %w", u.Canonical(), err)
		}
		signed := u.PackSig(sig)
		if err := result.Message.SetRecords(u.Canonical(), signed); err != nil {
			return nil, fmt.Errorf("setting records for %s: %w", u.Canonical(), err)
		}
	}

	return result.Message.ToBytes(), nil
}

// Publish builds, signs, and broadcasts a message.
func (f *Fabric) Publish(cert []byte, records []byte, secretKey []byte, primary bool) error {
	msg, err := f.Sign(cert, records, secretKey, primary)
	if err != nil {
		return err
	}
	return f.Broadcast(msg)
}

func (f *Fabric) resolveFlat(handles []string, hints bool, opts ResolveOptions) (*libveritas.VerifiedMessage, error) {
	bySpace := make(map[string][]string)
	for _, h := range handles {
		space, label := parseHandle(h)
		bySpace[space] = append(bySpace[space], label)
	}

	var queries []Query
	for space, labels := range bySpace {
		q := Query{Space: space, Handles: labels}
		// Seed an epoch hint from the zone cache unless the caller asked to
		// bypass it (noCache reads must not be biased toward stale state).
		if hints && !opts.NoCache {
			f.mu.Lock()
			if cached, ok := f.zoneCache[space]; ok {
				if hint := epochHintFromZone(cached); hint != nil {
					q.EpochHint = hint
				}
			}
			f.mu.Unlock()
		}
		queries = append(queries, q)
	}

	return f.query(QueryRequest{Queries: queries}, opts)
}

func (f *Fabric) query(request QueryRequest, opts ResolveOptions) (*libveritas.VerifiedMessage, error) {
	if err := f.Bootstrap(); err != nil {
		return nil, err
	}

	ctx := libveritas.NewQueryContext()
	// Seed the verification context from the zone cache unless bypassing it.
	if !opts.NoCache {
		f.mu.Lock()
		for _, q := range request.Queries {
			if cached, ok := f.zoneCache[q.Space]; ok {
				if b, err := libveritas.ZoneToBytes(cached); err == nil {
					ctx.AddZone(b)
				}
			}
		}
		f.mu.Unlock()
	}

	var relays []string
	if f.preferLatest {
		relays = f.pickRelays(request, 4, opts)
	} else {
		relays = f.pool.ShuffledURLs(4)
	}

	verified, err := f.sendQuery(ctx, request, relays, opts)
	if err != nil {
		return nil, err
	}

	// Don't write fresh responses into the zone cache under noCache.
	if !opts.NoCache {
		zones := verified.Zones()
		f.mu.Lock()
		for _, z := range zones {
			if strings.HasPrefix(z.Keyname, "@") || strings.HasPrefix(z.Keyname, "#") {
				f.zoneCache[z.Keyname] = z
			}
		}
		f.mu.Unlock()
	}

	return verified, nil
}

func (f *Fabric) sendQuery(ctx *libveritas.QueryContext, request QueryRequest, relays []string, opts ResolveOptions) (*libveritas.VerifiedMessage, error) {
	var qParts []string
	var hintParts []string
	for _, q := range request.Queries {
		ctx.AddRequest(q.Space)
		qParts = append(qParts, q.Space)
		for _, h := range q.Handles {
			if h != "" {
				ctx.AddRequest(h + q.Space)
				qParts = append(qParts, h+q.Space)
			}
		}
		if q.EpochHint != nil {
			hintParts = append(hintParts, fmt.Sprintf("%s:%s:%d", q.Space, q.EpochHint.Root, q.EpochHint.Height))
		}
	}

	var lastErr error = &FabricError{Code: "no_peers", Message: "no peers available"}

	for _, u := range relays {
		queryURL, _ := url.Parse(u + "/query")
		params := url.Values{}
		params.Set("q", strings.Join(qParts, ","))
		if len(hintParts) > 0 {
			params.Set("hints", strings.Join(hintParts, ","))
		}
		queryURL.RawQuery = params.Encode()

		resp, err := httpGet(f.client, queryURL.String(), opts.NoCache)
		if err != nil {
			f.pool.MarkFailed(u)
			lastErr = &FabricError{Code: "http", Message: err.Error()}
			continue
		}
		respBytes, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode >= 300 {
			f.pool.MarkFailed(u)
			lastErr = &FabricError{Code: "relay", Status: resp.StatusCode, Message: string(respBytes)}
			continue
		}

		msg, err := libveritas.NewMessage(respBytes)
		if err != nil {
			f.pool.MarkFailed(u)
			lastErr = &FabricError{Code: "decode", Message: fmt.Sprintf("%s/query: %s", u, err)}
			continue
		}

		f.mu.Lock()
		v := f.veritas
		f.mu.Unlock()
		if v == nil {
			return nil, &FabricError{Code: "no_peers", Message: "no veritas instance"}
		}

		var options uint32
		if f.devMode {
			options = libveritas.VerifyDevMode()
		}
		verified, err := v.VerifyWithOptions(ctx, msg, options)
		if err != nil {
			f.pool.MarkFailed(u)
			lastErr = &FabricError{Code: "verify", Message: err.Error()}
			continue
		}

		f.pool.MarkAlive(u)
		return verified, nil
	}

	return nil, lastErr
}

func (f *Fabric) pickRelays(request QueryRequest, count int, opts ResolveOptions) []string {
	hintsQuery := hintsQueryString(request)
	shuffled := f.pool.ShuffledURLs(0)

	type ranked struct {
		url   string
		hints HintsResponse
	}
	var results []ranked

	for i := 0; i < len(shuffled); i += count {
		if len(results) >= count {
			break
		}
		end := i + count
		if end > len(shuffled) {
			end = len(shuffled)
		}
		batch := shuffled[i:end]

		type result struct {
			url   string
			hints *HintsResponse
		}
		ch := make(chan result, len(batch))
		for _, u := range batch {
			go func(u string) {
				h, err := fetchHints(f.client, u, hintsQuery, opts.NoCache)
				if err != nil {
					ch <- result{url: u}
					return
				}
				ch <- result{url: u, hints: h}
			}(u)
		}
		for range batch {
			r := <-ch
			if r.hints != nil {
				results = append(results, ranked{url: r.url, hints: *r.hints})
			} else {
				f.pool.MarkFailed(r.url)
			}
		}
	}

	sort.Slice(results, func(i, j int) bool {
		return CompareHints(results[i].hints, results[j].hints) > 0
	})

	urls := make([]string, len(results))
	for i, r := range results {
		urls[i] = r.url
	}
	return urls
}

// Peers returns the peer list from a random relay.
func (f *Fabric) Peers() ([]PeerInfo, error) {
	urls := f.pool.ShuffledURLs(1)
	if len(urls) == 0 {
		return nil, &FabricError{Code: "no_peers", Message: "no peers available"}
	}
	return fetchPeers(f.client, urls[0])
}

// RefreshPeers re-fetches peers from all known relays.
func (f *Fabric) RefreshPeers() error {
	current := f.pool.URLs()
	var newURLs []string
	for _, u := range current {
		if peers, err := fetchPeers(f.client, u); err == nil {
			for _, p := range peers {
				newURLs = append(newURLs, p.URL)
			}
		}
	}
	f.pool.Refresh(newURLs)
	if f.pool.IsEmpty() {
		return &FabricError{Code: "no_peers", Message: "no peers available"}
	}
	return nil
}

// -- Prove & Broadcast --

// Prove requests a chain proof from a relay.
func (f *Fabric) Prove(request []byte) ([]byte, error) {
	if err := f.Bootstrap(); err != nil {
		return nil, err
	}
	urls := f.pool.ShuffledURLs(4)
	var lastErr error = &FabricError{Code: "no_peers", Message: "no peers available"}

	for _, u := range urls {
		resp, err := postJSON(f.client, u+"/chain-proof", request)
		if err != nil {
			f.pool.MarkFailed(u)
			lastErr = err
			continue
		}
		f.pool.MarkAlive(u)
		return resp, nil
	}
	return nil, lastErr
}

// Broadcast sends a message to up to 4 random relays for gossip propagation.
// Returns nil if at least one relay accepted.
func (f *Fabric) Broadcast(msgBytes []byte) error {
	if err := f.Bootstrap(); err != nil {
		return err
	}
	urls := f.pool.ShuffledURLs(4)
	if len(urls) == 0 {
		return &FabricError{Code: "no_peers", Message: "no peers available"}
	}

	anyOk := false
	var lastErr error
	for _, u := range urls {
		_, err := postBinary(f.client, u+"/message", msgBytes)
		if err != nil {
			lastErr = err
			continue
		}
		anyOk = true
	}
	if anyOk {
		return nil
	}
	return lastErr
}

// -- Internal fetch helpers --

func (f *Fabric) fetchLatestTrustID() (string, []string, error) {
	type vote struct {
		height int
		peers  []string
	}
	votes := make(map[string]*vote)

	for _, seed := range f.seeds {
		req, err := http.NewRequest("HEAD", seed+"/anchors", nil)
		if err != nil {
			continue
		}
		resp, err := f.client.Do(req)
		if err != nil {
			continue
		}
		resp.Body.Close()

		root := resp.Header.Get("X-Anchor-Root")
		height := 0
		fmt.Sscanf(resp.Header.Get("X-Anchor-Height"), "%d", &height)

		if root != "" {
			key := fmt.Sprintf("%s:%d", root, height)
			if v, ok := votes[key]; ok {
				v.peers = append(v.peers, seed)
			} else {
				votes[key] = &vote{height: height, peers: []string{seed}}
			}
		}
	}

	var bestKey string
	bestScore := -1
	for key, v := range votes {
		score := len(v.peers)*1_000_000 + v.height
		if score > bestScore {
			bestScore = score
			bestKey = key
		}
	}

	if bestKey == "" {
		return "", nil, &FabricError{Code: "no_peers", Message: "no peers available"}
	}

	parts := strings.SplitN(bestKey, ":", 2)
	return parts[0], votes[bestKey].peers, nil
}

func (f *Fabric) fetchAnchors(hash string, peers []string) (*libveritas.Anchors, string, error) {
	var lastErr error = &FabricError{Code: "no_peers", Message: "no peers available"}

	for _, u := range peers {
		resp, err := f.client.Get(u + "/anchors?root=" + hash)
		if err != nil {
			lastErr = &FabricError{Code: "http", Message: err.Error()}
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		if resp.StatusCode >= 300 {
			lastErr = &FabricError{Code: "relay", Status: resp.StatusCode, Message: string(body)}
			continue
		}

		var raw map[string]json.RawMessage
		if err := json.Unmarshal(body, &raw); err != nil {
			lastErr = &FabricError{Code: "decode", Message: "invalid anchor response"}
			continue
		}
		entriesJSON, ok := raw["entries"]
		if !ok {
			lastErr = &FabricError{Code: "decode", Message: "missing entries in anchor response"}
			continue
		}

		anchors, err := libveritas.AnchorsFromJson(string(entriesJSON))
		if err != nil {
			lastErr = &FabricError{Code: "decode", Message: fmt.Sprintf("parsing anchors: %s", err)}
			continue
		}

		return anchors, string(entriesJSON), nil
	}

	return nil, "", lastErr
}

func fetchPeers(client *http.Client, relayURL string) ([]PeerInfo, error) {
	resp, err := client.Get(relayURL + "/peers")
	if err != nil {
		return nil, &FabricError{Code: "http", Message: err.Error()}
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return nil, &FabricError{Code: "relay", Status: resp.StatusCode, Message: string(body)}
	}
	var peers []PeerInfo
	if err := json.NewDecoder(resp.Body).Decode(&peers); err != nil {
		return nil, &FabricError{Code: "decode", Message: err.Error()}
	}
	return peers, nil
}

func fetchHints(client *http.Client, relayURL, query string, noCache bool) (*HintsResponse, error) {
	u, _ := url.Parse(relayURL + "/hints")
	u.RawQuery = url.Values{"q": {query}}.Encode()
	resp, err := httpGet(client, u.String(), noCache)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("hints: status %d", resp.StatusCode)
	}
	var hints HintsResponse
	if err := json.NewDecoder(resp.Body).Decode(&hints); err != nil {
		return nil, err
	}
	return &hints, nil
}

// httpGet performs a GET request, adding no-cache request headers when noCache
// is set so intermediary proxies/CDNs don't serve a cached (max-age) copy.
func httpGet(client *http.Client, rawURL string, noCache bool) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	if noCache {
		req.Header.Set("Cache-Control", "no-cache")
		req.Header.Set("Pragma", "no-cache")
	}
	return client.Do(req)
}

func postJSON(client *http.Client, url string, body []byte) ([]byte, error) {
	resp, err := client.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, &FabricError{Code: "http", Message: err.Error()}
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return nil, &FabricError{Code: "relay", Status: resp.StatusCode, Message: string(data)}
	}
	return data, nil
}

func postBinary(client *http.Client, url string, body []byte) ([]byte, error) {
	resp, err := client.Post(url, "application/octet-stream", bytes.NewReader(body))
	if err != nil {
		return nil, &FabricError{Code: "http", Message: err.Error()}
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return nil, &FabricError{Code: "relay", Status: resp.StatusCode, Message: string(data)}
	}
	return data, nil
}

// -- Utilities --

func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func parseHandle(handle string) (space, label string) {
	sep := strings.IndexAny(handle, "@#")
	if sep < 0 {
		return handle, ""
	}
	if sep == 0 {
		return handle, ""
	}
	return handle[sep:], handle[:sep]
}

func hintsQueryString(request QueryRequest) string {
	parts := make(map[string]bool)
	for _, q := range request.Queries {
		parts[q.Space] = true
		for _, h := range q.Handles {
			parts[h+q.Space] = true
		}
	}
	list := make([]string, 0, len(parts))
	for p := range parts {
		list = append(list, p)
	}
	return strings.Join(list, ",")
}

func epochHintFromZone(z libveritas.Zone) *EpochHint {
	c, ok := z.Commitment.(libveritas.CommitmentStateExists)
	if !ok {
		return nil
	}
	return &EpochHint{
		Root:   hex.EncodeToString(c.StateRoot),
		Height: c.BlockHeight,
	}
}
