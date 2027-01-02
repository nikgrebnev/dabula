package controlplane

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

const (
	maxBinaryVersionBytes  = 128
	maxRollbackReasonBytes = 1024
)

// NodeStatusReport holds live telemetry reported by a mesh node via sync endpoints.
type NodeStatusReport struct {
	NodeID               string    `json:"node_id"`
	Rev                  uint64    `json:"rev"`
	BinaryVersion        string    `json:"binary_version,omitempty"`
	BinaryUpdateStatus   string    `json:"binary_update_status,omitempty"`
	BinaryRollbackReason string    `json:"binary_rollback_reason,omitempty"`
	PolicyRev            uint64    `json:"policy_rev,omitempty"`
	VPNEnabled           *bool     `json:"vpn_enabled,omitempty"`
	ActiveExit           string    `json:"active_exit,omitempty"`
	DefaultAction        string    `json:"default_action,omitempty"`
	Killswitch           *bool     `json:"killswitch,omitempty"`
	CertNotAfter         time.Time `json:"cert_not_after,omitzero"`
	LastSeen             time.Time `json:"last_seen"`
	LastAckAt            time.Time `json:"last_ack_at,omitzero"`
	RollbackReason       string    `json:"rollback_reason,omitempty"`
	ForceRotate          bool      `json:"force_rotate"`
}

// IsOnline reports whether the node was seen within the online freshness window.
func (r NodeStatusReport) IsOnline(now time.Time) bool {
	if r.LastSeen.IsZero() {
		return false
	}
	return now.Sub(r.LastSeen) < fleetOnlineWindow
}

type fleetEntry struct {
	report                      NodeStatusReport
	forceRotateBaseline         time.Time
	forceRotateBaselineObserved bool
}

// FleetNodeStatus merges declarative Topology node metadata with live NodeStatusReport telemetry.
type FleetNodeStatus struct {
	NodeID               string    `json:"node_id"`
	Name                 string    `json:"name"`
	VPNIP                string    `json:"vpn_ip"`
	Role                 string    `json:"role,omitempty"`
	DC                   string    `json:"dc,omitempty"`
	Active               bool      `json:"active"`
	Offline              bool      `json:"offline"`
	Revoked              bool      `json:"revoked"`
	Online               bool      `json:"online"`
	Rev                  uint64    `json:"rev"`
	TargetRev            uint64    `json:"target_rev"`
	BinaryVersion        string    `json:"binary_version,omitempty"`
	BinaryUpdateStatus   string    `json:"binary_update_status,omitempty"`
	BinaryRollbackReason string    `json:"binary_rollback_reason,omitempty"`
	PolicyRev            uint64    `json:"policy_rev,omitempty"`
	VPNEnabled           *bool     `json:"vpn_enabled,omitempty"`
	ActiveExit           string    `json:"active_exit,omitempty"`
	DefaultAction        string    `json:"default_action,omitempty"`
	Killswitch           *bool     `json:"killswitch,omitempty"`
	CertNotAfter         time.Time `json:"cert_not_after,omitzero"`
	LastSeen             time.Time `json:"last_seen,omitzero"`
	LastAckAt            time.Time `json:"last_ack_at,omitzero"`
	RollbackReason       string    `json:"rollback_reason,omitempty"`
	ForceRotate          bool      `json:"force_rotate"`
}

type topologySubmitRequest struct {
	RawYAML     string    `json:"raw_yaml,omitempty"`
	Topology    *Topology `json:"topology,omitempty"`
	ExpectedRev *uint64   `json:"expected_rev,omitempty"`
}

// SyncAckRequest is sent by mesh nodes after applying (or rolling back) a SignedConfigBundle.
type SyncAckRequest struct {
	NodeID               string    `json:"node_id"`
	Rev                  uint64    `json:"rev"`
	BinaryVersion        string    `json:"binary_version,omitempty"`
	BinaryUpdateStatus   string    `json:"binary_update_status,omitempty"`
	BinaryRollbackReason string    `json:"binary_rollback_reason,omitempty"`
	PolicyRev            uint64    `json:"policy_rev,omitempty"`
	VPNEnabled           *bool     `json:"vpn_enabled,omitempty"`
	ActiveExit           string    `json:"active_exit,omitempty"`
	DefaultAction        string    `json:"default_action,omitempty"`
	Killswitch           *bool     `json:"killswitch,omitempty"`
	CertNotAfter         time.Time `json:"cert_not_after,omitzero"`
	RollbackReason       string    `json:"rollback_reason,omitempty"`
}

func (s *Server) handleGetTopology(w http.ResponseWriter, r *http.Request) {
	topo, rawBytes, err := s.store.LoadWithRaw()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if s.isMirror() {
				writeJSONError(w, http.StatusServiceUnavailable, "mirror bootstrapping: waiting for initial snapshot")
				return
			}
			writeJSONError(w, http.StatusNotFound, "topology not initialized")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("load topology: %v", err))
		return
	}

	var pubKeyEnc string
	if len(s.pubKey) > 0 {
		pubKeyEnc = EncodePublicKey(s.pubKey)
	} else if s.replica != nil {
		if keys := s.replica.effectiveTrustedKeys(topo); len(keys) > 0 {
			pubKeyEnc = EncodePublicKey(keys[0])
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"rev":        topo.Rev,
		"topology":   topo,
		"raw_yaml":   string(rawBytes),
		"public_key": pubKeyEnc,
	})
}

func (s *Server) handleValidateTopology(w http.ResponseWriter, r *http.Request) {
	var req topologySubmitRequest
	if status, err := decodeJSONBounded(w, r, maxTopologyBodyBytes, &req); err != nil {
		writeJSONError(w, status, err.Error())
		return
	}

	candidate, err := parseSubmittedTopology(&req)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"valid":          false,
			"errors":         []string{err.Error()},
			"affected_nodes": []string{},
		})
		return
	}

	if err := candidate.Validate(); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"valid":          false,
			"errors":         []string{err.Error()},
			"affected_nodes": []string{},
		})
		return
	}

	var currentTopo *Topology
	if loaded, err := s.store.Load(); err == nil {
		currentTopo = loaded
	} else if !errors.Is(err, os.ErrNotExist) {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("load current topology: %v", err))
		return
	}

	diffCand := *candidate
	diffCand.Rev = previewNextRev(currentTopo, 0)

	co := s.compileOpts
	co.SigningKey = nil
	co.Validator = s.validator

	diff, err := DiffTopologies(currentTopo, &diffCand, co)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"valid":          false,
			"errors":         []string{err.Error()},
			"affected_nodes": []string{},
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"valid":          true,
		"errors":         []string{},
		"diff":           diff,
		"affected_nodes": diff.AffectedNodes,
		"topology":       candidate,
	})
}

func (s *Server) handlePutTopology(w http.ResponseWriter, r *http.Request) {
	if s.isMirror() {
		writeJSONError(w, http.StatusConflict, "control plane is in mirror mode; write to primary")
		return
	}
	var req topologySubmitRequest
	if status, err := decodeJSONBounded(w, r, maxTopologyBodyBytes, &req); err != nil {
		writeJSONError(w, status, err.Error())
		return
	}

	candidate, err := parseSubmittedTopology(&req)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	s.topoMu.Lock()
	defer s.topoMu.Unlock()

	var currentTopo *Topology
	var currentRev uint64
	if loaded, err := s.store.Load(); err == nil {
		currentTopo = loaded
		currentRev = loaded.Rev
	} else if !errors.Is(err, os.ErrNotExist) {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("load current topology: %v", err))
		return
	}

	if req.ExpectedRev != nil && *req.ExpectedRev != currentRev {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":       fmt.Sprintf("revision conflict: expected rev %d, current is %d", *req.ExpectedRev, currentRev),
			"current_rev": currentRev,
		})
		return
	}

	// Never let client-supplied rev jump or overflow the monotonic revision counter.
	candidate.Rev = 0

	if err := candidate.Validate(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":  err.Error(),
			"errors": []string{err.Error()},
		})
		return
	}

	diffCand := *candidate
	diffCand.Rev = previewNextRev(currentTopo, 0)

	co := s.compileOpts
	co.SigningKey = nil
	co.Validator = s.validator

	diff, err := DiffTopologies(currentTopo, &diffCand, co)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":  err.Error(),
			"errors": []string{err.Error()},
		})
		return
	}

	savedRev, err := s.store.SaveIfRev(candidate, req.ExpectedRev)
	if err != nil {
		if errors.Is(err, ErrRevConflict) {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":       err.Error(),
				"current_rev": savedRev,
			})
			return
		}
		if errors.Is(err, ErrValidation) {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error":  err.Error(),
				"errors": []string{err.Error()},
			})
			return
		}
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("save topology: %v", err))
		return
	}
	diff.ToRev = savedRev
	s.pruneFleet(candidate)
	s.afterPrimaryTopologyWrite(savedRev)

	writeJSON(w, http.StatusOK, map[string]any{
		"rev":            savedRev,
		"diff":           diff,
		"affected_nodes": diff.AffectedNodes,
	})
}

func (s *Server) handleListHistory(w http.ResponseWriter, r *http.Request) {
	revs, err := s.store.ListRevisions()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("list revisions: %v", err))
		return
	}
	if revs == nil {
		revs = []RevisionInfo{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"revisions": revs,
	})
}

func (s *Server) handleGetHistoryRevision(w http.ResponseWriter, r *http.Request) {
	rev, err := parseUintPathParam(r.PathValue("rev"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid revision number")
		return
	}

	topo, err := s.store.LoadRevision(rev)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSONError(w, http.StatusNotFound, fmt.Sprintf("revision %d not found", rev))
			return
		}
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("load revision %d: %v", rev, err))
		return
	}

	var rawYAML string
	if revs, err := s.store.ListRevisions(); err == nil {
		for _, info := range revs {
			if info.Rev == rev {
				if b, readErr := os.ReadFile(info.Path); readErr == nil {
					rawYAML = string(b)
				}
				break
			}
		}
	}
	if rawYAML == "" {
		if b, mErr := yaml.Marshal(topo); mErr == nil {
			rawYAML = string(b)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"rev":      rev,
		"raw_yaml": rawYAML,
		"topology": topo,
	})
}

func (s *Server) handleRollback(w http.ResponseWriter, r *http.Request) {
	if s.isMirror() {
		writeJSONError(w, http.StatusConflict, "control plane is in mirror mode; write to primary")
		return
	}
	targetRev, err := parseUintPathParam(r.PathValue("rev"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid revision number")
		return
	}

	s.topoMu.Lock()
	defer s.topoMu.Unlock()

	var currentTopo *Topology
	if loaded, err := s.store.Load(); err == nil {
		currentTopo = loaded
	} else if !errors.Is(err, os.ErrNotExist) {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("load current topology: %v", err))
		return
	}

	target, err := s.store.LoadRevision(targetRev)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSONError(w, http.StatusNotFound, fmt.Sprintf("revision %d not found", targetRev))
			return
		}
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("load revision %d: %v", targetRev, err))
		return
	}
	if err := target.Validate(); err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("rollback target rev %d invalid: %v", targetRev, err))
		return
	}

	valOpts := s.compileOpts
	valOpts.SigningKey = nil
	valOpts.Validator = s.validator
	if _, err := CompileAll(target, valOpts); err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("rollback target rev %d failed validation: %v", targetRev, err))
		return
	}

	rolled, err := s.store.Rollback(targetRev)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSONError(w, http.StatusNotFound, fmt.Sprintf("revision %d not found", targetRev))
			return
		}
		if errors.Is(err, ErrValidation) {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("rollback to rev %d: %v", targetRev, err))
			return
		}
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("rollback to rev %d: %v", targetRev, err))
		return
	}

	co := s.compileOpts
	co.SigningKey = nil
	co.Validator = nil
	diff, err := DiffTopologies(currentTopo, rolled, co)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("compute rollback diff: %v", err))
		return
	}
	s.pruneFleet(rolled)
	s.afterPrimaryTopologyWrite(rolled.Rev)

	writeJSON(w, http.StatusOK, map[string]any{
		"rev":            rolled.Rev,
		"rolled_back_to": targetRev,
		"diff":           diff,
		"affected_nodes": diff.AffectedNodes,
	})
}

func (s *Server) handleCompileNode(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.PathValue("id"))
	if nodeID == "" {
		writeJSONError(w, http.StatusBadRequest, "node id is required")
		return
	}

	topo, err := s.store.Load()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if s.isMirror() {
				writeJSONError(w, http.StatusServiceUnavailable, "mirror bootstrapping: waiting for initial snapshot")
				return
			}
			writeJSONError(w, http.StatusNotFound, "topology not initialized")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("load topology: %v", err))
		return
	}

	node, ok := topo.NodeByID(nodeID)
	if !ok {
		writeJSONError(w, http.StatusNotFound, fmt.Sprintf("node %q not found", nodeID))
		return
	}

	co := s.compileOpts
	if node.IsActive() && len(s.signingKey) > 0 {
		co.SigningKey = s.signingKey
	} else {
		co.SigningKey = nil
	}
	if co.IssuedAt.IsZero() {
		co.IssuedAt = s.now().UTC()
	}

	compiled, err := CompileNode(topo, nodeID, co)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("compile node %q: %v", nodeID, err))
		return
	}
	bundle := compiled.Bundle
	if node.IsActive() && s.isMirror() && s.replica != nil {
		if cached, ok := s.replica.cachedBundle(nodeID, topo.Rev); ok {
			bundle = cached
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"node_id": compiled.NodeID,
		"rev":     compiled.Rev,
		"yaml":    compiled.NebulaYAML,
		"bundle":  bundle,
		"meta":    compiled.Meta,
	})
}

func (s *Server) handleGetFleet(w http.ResponseWriter, r *http.Request) {
	topo, err := s.store.Load()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSON(w, http.StatusOK, map[string]any{
				"rev":   uint64(0),
				"nodes": []FleetNodeStatus{},
			})
			return
		}
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("load topology: %v", err))
		return
	}

	now := s.now().UTC()
	s.fleetMu.RLock()
	reports := make(map[string]NodeStatusReport, len(s.fleet))
	for id, entry := range s.fleet {
		reports[id] = entry.report
	}
	s.fleetMu.RUnlock()

	nodes := make([]FleetNodeStatus, 0, len(topo.Nodes))
	for i := range topo.Nodes {
		n := &topo.Nodes[i]
		role := n.Role
		if role == "" {
			for _, profName := range n.ProfileNames() {
				if prof, ok := topo.Profiles[profName]; ok && prof.Role != "" {
					role = prof.Role
				}
			}
		}
		dc := n.DC
		if dc == "" {
			for _, profName := range n.ProfileNames() {
				if prof, ok := topo.Profiles[profName]; ok && prof.DC != "" {
					dc = prof.DC
				}
			}
		}

		item := FleetNodeStatus{
			NodeID:    n.ID,
			Name:      n.Name,
			VPNIP:     n.VPNIP,
			Role:      role,
			DC:        dc,
			Active:    n.IsActive(),
			Offline:   n.Offline,
			Revoked:   n.Revoked,
			TargetRev: topo.Rev,
		}
		if rep, ok := reports[n.ID]; ok {
			item.Online = rep.IsOnline(now)
			item.Rev = rep.Rev
			item.BinaryVersion = rep.BinaryVersion
			item.BinaryUpdateStatus = rep.BinaryUpdateStatus
			item.BinaryRollbackReason = rep.BinaryRollbackReason
			item.PolicyRev = rep.PolicyRev
			item.VPNEnabled = cloneBoolPtr(rep.VPNEnabled)
			item.ActiveExit = rep.ActiveExit
			item.DefaultAction = rep.DefaultAction
			item.Killswitch = cloneBoolPtr(rep.Killswitch)
			item.CertNotAfter = rep.CertNotAfter
			item.LastSeen = rep.LastSeen
			item.LastAckAt = rep.LastAckAt
			item.RollbackReason = rep.RollbackReason
			item.ForceRotate = rep.ForceRotate
		}
		nodes = append(nodes, item)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"rev":   topo.Rev,
		"nodes": nodes,
	})
}

func (s *Server) handleForceRotate(w http.ResponseWriter, r *http.Request) {
	if s.isMirror() {
		writeJSONError(w, http.StatusConflict, "control plane is in mirror mode; write to primary")
		return
	}
	nodeID := strings.TrimSpace(r.PathValue("id"))
	if nodeID == "" {
		writeJSONError(w, http.StatusBadRequest, "node id is required")
		return
	}

	topo, err := s.store.Load()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSONError(w, http.StatusNotFound, "topology not initialized")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("load topology: %v", err))
		return
	}
	if _, ok := topo.NodeByID(nodeID); !ok {
		writeJSONError(w, http.StatusNotFound, fmt.Sprintf("node %q not found", nodeID))
		return
	}

	s.fleetMu.Lock()
	entry, ok := s.fleet[nodeID]
	if !ok {
		entry = &fleetEntry{
			report: NodeStatusReport{NodeID: nodeID},
		}
		s.fleet[nodeID] = entry
	}
	entry.report.ForceRotate = true
	entry.forceRotateBaseline = entry.report.CertNotAfter
	entry.forceRotateBaselineObserved = !entry.report.CertNotAfter.IsZero()
	s.fleetMu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"node_id":      nodeID,
		"force_rotate": true,
	})
}

func (s *Server) handleSyncBundle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
	if nodeID == "" {
		writeJSONError(w, http.StatusBadRequest, "node_id query parameter is required")
		return
	}

	var currentRev uint64
	rawRev := strings.TrimSpace(r.URL.Query().Get("current_rev"))
	hasCurrentRev := rawRev != ""
	if hasCurrentRev {
		v, err := strconv.ParseUint(rawRev, 10, 64)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid current_rev")
			return
		}
		currentRev = v
	}

	topo, err := s.store.Load()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if s.isMirror() {
				writeJSONError(w, http.StatusServiceUnavailable, "mirror bootstrapping: waiting for initial snapshot")
				return
			}
			writeJSONError(w, http.StatusNotFound, "topology not initialized")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("load topology: %v", err))
		return
	}

	node, ok := topo.NodeByID(nodeID)
	if !ok {
		writeJSONError(w, http.StatusNotFound, fmt.Sprintf("unknown node %q", nodeID))
		return
	}
	if !node.IsActive() {
		writeJSONError(w, http.StatusForbidden, fmt.Sprintf("node %q is offline or revoked", nodeID))
		return
	}
	if err := verifyMeshPeerIP(r, node); err != nil {
		writeJSONError(w, http.StatusForbidden, err.Error())
		return
	}

	now := s.now().UTC()
	s.fleetMu.Lock()
	entry, ok := s.fleet[nodeID]
	if !ok {
		entry = &fleetEntry{report: NodeStatusReport{NodeID: nodeID}}
		s.fleet[nodeID] = entry
	}
	entry.report.LastSeen = now
	s.fleetMu.Unlock()

	if hasCurrentRev && topo.Rev > 0 && currentRev >= topo.Rev {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNotModified)
		return
	}

	if s.isMirror() {
		if s.replica == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "mirror snapshot unavailable")
			return
		}
		bundle, ok := s.replica.cachedBundle(nodeID, topo.Rev)
		if !ok {
			writeJSONError(w, http.StatusServiceUnavailable, "mirror bundle not yet synced")
			return
		}
		writeJSON(w, http.StatusOK, bundle)
		return
	}

	co := s.compileOpts
	co.SigningKey = s.signingKey
	if co.IssuedAt.IsZero() {
		co.IssuedAt = now
	}

	compiled, err := CompileNode(topo, nodeID, co)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("compile bundle for %q: %v", nodeID, err))
		return
	}

	writeJSON(w, http.StatusOK, compiled.Bundle)
}

func (s *Server) handleSyncAck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		gotTok := r.Header.Get(adminTokenHeader)
		if !originMatchesHost(origin, r.Host) || subtle.ConstantTimeCompare([]byte(gotTok), []byte(s.adminToken)) != 1 {
			writeJSONError(w, http.StatusForbidden, "forbidden: browser cross-origin sync ack rejected")
			return
		}
	}

	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeJSONError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}

	var req SyncAckRequest
	if status, err := decodeJSONBounded(w, r, maxSmallBodyBytes, &req); err != nil {
		writeJSONError(w, status, err.Error())
		return
	}
	req.NodeID = strings.TrimSpace(req.NodeID)
	if req.NodeID == "" {
		writeJSONError(w, http.StatusBadRequest, "node_id is required")
		return
	}
	req.BinaryVersion = truncateUTF8(strings.TrimSpace(req.BinaryVersion), maxBinaryVersionBytes)
	req.BinaryUpdateStatus = truncateUTF8(strings.TrimSpace(req.BinaryUpdateStatus), maxBinaryVersionBytes)
	req.BinaryRollbackReason = truncateUTF8(strings.TrimSpace(req.BinaryRollbackReason), maxRollbackReasonBytes)
	req.ActiveExit = truncateUTF8(strings.TrimSpace(req.ActiveExit), maxBinaryVersionBytes)
	req.DefaultAction = truncateUTF8(strings.TrimSpace(req.DefaultAction), maxBinaryVersionBytes)
	req.RollbackReason = truncateUTF8(strings.TrimSpace(req.RollbackReason), maxRollbackReasonBytes)

	topo, err := s.store.Load()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if s.isMirror() {
				writeJSONError(w, http.StatusServiceUnavailable, "mirror bootstrapping: waiting for initial snapshot")
				return
			}
			writeJSONError(w, http.StatusNotFound, "topology not initialized")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("load topology: %v", err))
		return
	}

	node, ok := topo.NodeByID(req.NodeID)
	if !ok {
		writeJSONError(w, http.StatusNotFound, fmt.Sprintf("unknown node %q", req.NodeID))
		return
	}
	if !node.IsActive() {
		writeJSONError(w, http.StatusForbidden, fmt.Sprintf("node %q is offline or revoked", req.NodeID))
		return
	}
	if err := verifyMeshPeerIP(r, node); err != nil {
		writeJSONError(w, http.StatusForbidden, err.Error())
		return
	}

	now := s.now().UTC()
	s.fleetMu.Lock()
	entry, ok := s.fleet[req.NodeID]
	if !ok {
		entry = &fleetEntry{report: NodeStatusReport{NodeID: req.NodeID}}
		s.fleet[req.NodeID] = entry
	}
	entry.report.Rev = req.Rev
	if req.BinaryVersion != "" {
		entry.report.BinaryVersion = req.BinaryVersion
	}
	entry.report.BinaryUpdateStatus = req.BinaryUpdateStatus
	entry.report.BinaryRollbackReason = req.BinaryRollbackReason
	if req.PolicyRev > 0 {
		entry.report.PolicyRev = req.PolicyRev
	}
	if req.VPNEnabled != nil {
		entry.report.VPNEnabled = cloneBoolPtr(req.VPNEnabled)
	}
	entry.report.ActiveExit = req.ActiveExit
	entry.report.DefaultAction = req.DefaultAction
	if req.Killswitch != nil {
		entry.report.Killswitch = cloneBoolPtr(req.Killswitch)
	}
	if !req.CertNotAfter.IsZero() {
		entry.report.CertNotAfter = req.CertNotAfter.UTC()
	}
	entry.report.RollbackReason = req.RollbackReason
	entry.report.LastSeen = now
	entry.report.LastAckAt = now

	if entry.report.ForceRotate && !req.CertNotAfter.IsZero() {
		if !entry.forceRotateBaselineObserved {
			entry.forceRotateBaseline = req.CertNotAfter.UTC()
			entry.forceRotateBaselineObserved = true
		} else if req.CertNotAfter.After(entry.forceRotateBaseline) {
			entry.report.ForceRotate = false
			entry.forceRotateBaseline = time.Time{}
			entry.forceRotateBaselineObserved = false
		}
	}
	forceRotate := entry.report.ForceRotate
	reportCopy := cloneNodeStatusReport(entry.report)
	s.fleetMu.Unlock()

	if s.replica != nil {
		s.replica.ForwardFleetReport(reportCopy)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"current_rev":  topo.Rev,
		"force_rotate": forceRotate,
	})
}

func (s *Server) handleGetRouteSetsStatus(w http.ResponseWriter, r *http.Request) {
	if s.routeSetMirror == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "route set mirror unavailable")
		return
	}
	writeJSON(w, http.StatusOK, s.routeSetMirror.Status())
}

func (s *Server) handleRefreshRouteSets(w http.ResponseWriter, r *http.Request) {
	if s.isMirror() {
		writeJSONError(w, http.StatusConflict, "control plane is in mirror mode; write to primary")
		return
	}
	if s.routeSetMirror == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "route set mirror unavailable")
		return
	}
	err := s.routeSetMirror.RefreshOnce(r.Context())
	status := s.routeSetMirror.Status()
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"ok":     false,
			"error":  sanitizeURLError(err).Error(),
			"status": status,
		})
		return
	}
	if s.replica != nil {
		_ = s.replica.rebuildPrimarySnapshot(nil, nil)
		s.replica.NotifyPeers(0)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"status": status,
	})
}

func (s *Server) handleSyncRouteSetManifest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if _, _, ok := s.authenticateMeshSyncNode(w, r); !ok {
		return
	}
	if s.routeSetMirror == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "route set mirror unavailable")
		return
	}

	manifestBytes, etag, ok := s.routeSetMirror.ManifestBytes()
	if !ok {
		w.Header().Set("Retry-After", "2")
		writeJSONError(w, http.StatusServiceUnavailable, "route set manifest not yet ready")
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("ETag", etag)
	if ifNoneMatchMatches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(manifestBytes)
	}
}

func (s *Server) handleSyncRouteSetFile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if hasPercentEncodedPath(r) {
		writeJSONError(w, http.StatusBadRequest, "invalid route set asset path")
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/api/cp/sync/route-sets/files/")
	if !IsValidRouteSetAssetName(name) {
		writeJSONError(w, http.StatusBadRequest, "invalid route set asset name")
		return
	}
	if _, _, ok := s.authenticateMeshSyncNode(w, r); !ok {
		return
	}
	if s.routeSetMirror == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "route set mirror unavailable")
		return
	}

	rc, size, etag, ok := s.routeSetMirror.OpenAssetGz(name)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "route set asset not found")
		return
	}
	defer rc.Close()

	notModified := ifNoneMatchMatches(r.Header.Get("If-None-Match"), etag)
	if r.Method == http.MethodGet && !notModified && s.routeSetSem != nil {
		select {
		case s.routeSetSem <- struct{}{}:
			defer func() { <-s.routeSetSem }()
		default:
			w.Header().Set("Retry-After", "5")
			writeJSONError(w, http.StatusServiceUnavailable, "too many concurrent route set downloads")
			return
		}
	}

	w.Header().Del("Content-Encoding")
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("ETag", etag)
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	if notModified {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}

	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(5 * time.Minute))
	w.WriteHeader(http.StatusOK)

	buf := make([]byte, 64*1024)
	for {
		if r.Context().Err() != nil {
			return
		}
		n, readErr := rc.Read(buf)
		if n > 0 {
			if _, writeErr := w.Write(buf[:n]); writeErr != nil {
				return
			}
		}
		if readErr != nil {
			return
		}
	}
}

func (s *Server) authenticateMeshSyncNode(w http.ResponseWriter, r *http.Request) (*Topology, *NodeSpec, bool) {
	nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
	if nodeID == "" {
		writeJSONError(w, http.StatusBadRequest, "node_id query parameter is required")
		return nil, nil, false
	}

	topo, err := s.store.Load()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if s.isMirror() {
				writeJSONError(w, http.StatusServiceUnavailable, "mirror bootstrapping: waiting for initial snapshot")
				return nil, nil, false
			}
			writeJSONError(w, http.StatusNotFound, "topology not initialized")
			return nil, nil, false
		}
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("load topology: %v", err))
		return nil, nil, false
	}

	node, ok := topo.NodeByID(nodeID)
	if !ok {
		writeJSONError(w, http.StatusNotFound, fmt.Sprintf("unknown node %q", nodeID))
		return nil, nil, false
	}
	if !node.IsActive() {
		writeJSONError(w, http.StatusForbidden, fmt.Sprintf("node %q is offline or revoked", nodeID))
		return nil, nil, false
	}
	if err := verifyMeshPeerIP(r, node); err != nil {
		writeJSONError(w, http.StatusForbidden, err.Error())
		return nil, nil, false
	}

	now := s.now().UTC()
	s.fleetMu.Lock()
	entry, exists := s.fleet[nodeID]
	if !exists {
		entry = &fleetEntry{report: NodeStatusReport{NodeID: nodeID}}
		s.fleet[nodeID] = entry
	}
	entry.report.LastSeen = now
	s.fleetMu.Unlock()

	return topo, node, true
}

func hasPercentEncodedPath(r *http.Request) bool {
	if strings.Contains(r.URL.RawPath, "%") {
		return true
	}
	if r.RequestURI != "" {
		uriPath := r.RequestURI
		if qIdx := strings.IndexByte(uriPath, '?'); qIdx >= 0 {
			uriPath = uriPath[:qIdx]
		}
		if strings.Contains(uriPath, "%") {
			return true
		}
	}
	return false
}

func ifNoneMatchMatches(headerVal, etag string) bool {
	if etag == "" || strings.TrimSpace(headerVal) == "" {
		return false
	}
	for _, part := range strings.Split(headerVal, ",") {
		cand := strings.TrimSpace(part)
		if cand == "*" {
			return true
		}
		cand = strings.TrimPrefix(cand, "W/")
		if cand == etag {
			return true
		}
	}
	return false
}

func (s *Server) handleSyncRenewKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.renewalSvc == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "certificate renewal unavailable")
		return
	}
	dhPub, sig, err := s.renewalSvc.SignedDHPublicKey(s.signingKey)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "certificate renewal key unavailable")
		return
	}
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"dh_public_key": base64.StdEncoding.EncodeToString(dhPub),
		"signature":     base64.StdEncoding.EncodeToString(sig),
	})
}

func (s *Server) handleSyncRenew(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		gotTok := r.Header.Get(adminTokenHeader)
		if !originMatchesHost(origin, r.Host) || subtle.ConstantTimeCompare([]byte(gotTok), []byte(s.adminToken)) != 1 {
			writeJSONError(w, http.StatusForbidden, "forbidden: browser cross-origin renew rejected")
			return
		}
	}

	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeJSONError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}

	if s.cfg.RenewalHandler != nil {
		s.cfg.RenewalHandler.ServeHTTP(w, r)
		return
	}

	if s.renewalSvc == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "certificate renewal unavailable")
		return
	}

	var req RenewRequest
	if status, err := decodeJSONBounded(w, r, maxSmallBodyBytes, &req); err != nil {
		writeJSONError(w, status, "invalid renewal request")
		return
	}
	req.NodeID = strings.TrimSpace(req.NodeID)
	if req.NodeID == "" {
		writeJSONError(w, http.StatusBadRequest, "invalid renewal request")
		return
	}

	topo, err := s.store.Load()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSONError(w, http.StatusNotFound, "node not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "certificate renewal failed")
		return
	}

	node, ok := topo.NodeByID(req.NodeID)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "node not found")
		return
	}
	if !node.IsActive() {
		writeJSONError(w, http.StatusForbidden, "node revoked or offline")
		return
	}
	if err := verifyMeshPeerIP(r, node); err != nil {
		writeJSONError(w, http.StatusForbidden, "forbidden: peer IP does not match node VPN IP")
		return
	}

	resp, status, err := s.renewalSvc.RenewWithTopology(r.Context(), topo, node, req)
	if err != nil {
		code, msg := sanitizeRenewalHTTPError(status, err)
		writeJSONError(w, code, msg)
		return
	}

	now := s.now().UTC()
	s.fleetMu.Lock()
	entry, ok := s.fleet[node.ID]
	if !ok {
		entry = &fleetEntry{report: NodeStatusReport{NodeID: node.ID}}
		s.fleet[node.ID] = entry
	}
	entry.report.LastSeen = now
	s.fleetMu.Unlock()

	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) pruneFleet(topo *Topology) {
	if topo == nil {
		return
	}
	keep := make(map[string]struct{}, len(topo.Nodes))
	for i := range topo.Nodes {
		keep[topo.Nodes[i].ID] = struct{}{}
	}
	s.fleetMu.Lock()
	for id := range s.fleet {
		if _, ok := keep[id]; !ok {
			delete(s.fleet, id)
		}
	}
	s.fleetMu.Unlock()
}

func verifyMeshPeerIP(r *http.Request, node *NodeSpec) error {
	addr, ok := extractRemoteIP(r.RemoteAddr)
	if !ok {
		return errors.New("forbidden: unparseable peer address")
	}
	if addr.IsLoopback() {
		if r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("X-Real-IP") != "" || r.Header.Get("Forwarded") != "" {
			return errors.New("forbidden: reverse-proxy headers rejected on mesh sync contour")
		}
		return nil
	}
	nodeIP, err := netip.ParseAddr(strings.TrimSpace(node.VPNIP))
	if err != nil || addr.Unmap() != nodeIP.Unmap() {
		return fmt.Errorf("forbidden: peer IP %s does not match node %q VPN IP", addr.String(), node.ID)
	}
	return nil
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	for maxBytes > 0 && !utf8.RuneStart(s[maxBytes]) {
		maxBytes--
	}
	return s[:maxBytes]
}

func parseSubmittedTopology(req *topologySubmitRequest) (*Topology, error) {
	if req == nil {
		return nil, errors.New("request is empty")
	}
	if strings.TrimSpace(req.RawYAML) != "" {
		return ParseTopology([]byte(req.RawYAML))
	}
	if req.Topology != nil {
		return req.Topology, nil
	}
	return nil, errors.New("either raw_yaml or topology is required")
}

func previewNextRev(currentTopo *Topology, candidateRev uint64) uint64 {
	var oldRev uint64
	if currentTopo != nil {
		oldRev = currentTopo.Rev
	}
	if candidateRev > oldRev {
		return candidateRev
	}
	return oldRev + 1
}

func parseUintPathParam(raw string) (uint64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("empty parameter")
	}
	return strconv.ParseUint(s, 10, 64)
}

func decodeJSONBounded(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) (int, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return http.StatusRequestEntityTooLarge, fmt.Errorf("request body exceeds %d bytes", maxBytes)
		}
		if errors.Is(err, io.EOF) {
			return http.StatusBadRequest, errors.New("request body is empty")
		}
		return http.StatusBadRequest, fmt.Errorf("invalid JSON body: %v", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return http.StatusBadRequest, errors.New("unexpected trailing data after JSON body")
	}
	return http.StatusOK, nil
}

func cloneNodeStatusReport(r NodeStatusReport) NodeStatusReport {
	cp := r
	cp.VPNEnabled = cloneBoolPtr(r.VPNEnabled)
	cp.Killswitch = cloneBoolPtr(r.Killswitch)
	return cp
}

func (s *Server) afterPrimaryTopologyWrite(rev uint64) {
	if s.routeSetMirror != nil {
		s.routeSetMirror.NotifyTopologyChanged()
	}
	if s.replica != nil && !s.isMirror() {
		_ = s.replica.rebuildPrimarySnapshot(nil, nil)
		s.replica.NotifyPeers(rev)
	}
}

func (s *Server) handlePutNodeRuntime(w http.ResponseWriter, r *http.Request) {
	if s.isMirror() {
		writeJSONError(w, http.StatusConflict, "control plane is in mirror mode; write to primary")
		return
	}
	nodeID := strings.TrimSpace(r.PathValue("id"))
	if nodeID == "" {
		writeJSONError(w, http.StatusBadRequest, "node id is required")
		return
	}

	var rp RuntimePolicy
	if status, err := decodeJSONBounded(w, r, maxSmallBodyBytes, &rp); err != nil {
		writeJSONError(w, status, err.Error())
		return
	}

	s.topoMu.Lock()
	defer s.topoMu.Unlock()

	topo, err := s.store.Load()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSONError(w, http.StatusNotFound, "topology not initialized")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("load topology: %v", err))
		return
	}

	nodeIdx := -1
	for i := range topo.Nodes {
		if topo.Nodes[i].ID == nodeID {
			nodeIdx = i
			break
		}
	}
	if nodeIdx < 0 {
		writeJSONError(w, http.StatusNotFound, fmt.Sprintf("node %q not found", nodeID))
		return
	}

	expectedRev := topo.Rev
	var existingPolicyRev uint64
	if topo.Nodes[nodeIdx].RuntimePolicy != nil {
		existingPolicyRev = topo.Nodes[nodeIdx].RuntimePolicy.PolicyRev
	}
	if rp.PolicyRev == 0 || rp.PolicyRev <= existingPolicyRev {
		base := existingPolicyRev
		if topo.Rev > base {
			base = topo.Rev
		}
		rp.PolicyRev = base + 1
	}

	topo.Nodes[nodeIdx].RuntimePolicy = &rp
	topo.Rev = 0

	savedRev, err := s.store.SaveIfRev(topo, &expectedRev)
	if err != nil {
		if errors.Is(err, ErrRevConflict) {
			writeJSONError(w, http.StatusConflict, err.Error())
			return
		}
		if errors.Is(err, ErrValidation) {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("save node runtime policy: %v", err))
		return
	}

	s.afterPrimaryTopologyWrite(savedRev)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"node_id":        nodeID,
		"rev":            savedRev,
		"policy_rev":     rp.PolicyRev,
		"runtime_policy": rp,
	})
}

func (s *Server) handlePutProfileRuntime(w http.ResponseWriter, r *http.Request) {
	if s.isMirror() {
		writeJSONError(w, http.StatusConflict, "control plane is in mirror mode; write to primary")
		return
	}
	profName := strings.TrimSpace(r.PathValue("name"))
	if profName == "" {
		writeJSONError(w, http.StatusBadRequest, "profile name is required")
		return
	}

	var rp RuntimePolicy
	if status, err := decodeJSONBounded(w, r, maxSmallBodyBytes, &rp); err != nil {
		writeJSONError(w, status, err.Error())
		return
	}

	s.topoMu.Lock()
	defer s.topoMu.Unlock()

	topo, err := s.store.Load()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSONError(w, http.StatusNotFound, "topology not initialized")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("load topology: %v", err))
		return
	}

	prof, ok := topo.Profiles[profName]
	if !ok {
		writeJSONError(w, http.StatusNotFound, fmt.Sprintf("profile %q not found", profName))
		return
	}

	expectedRev := topo.Rev
	var existingPolicyRev uint64
	if prof.RuntimePolicy != nil {
		existingPolicyRev = prof.RuntimePolicy.PolicyRev
	}
	if rp.PolicyRev == 0 || rp.PolicyRev <= existingPolicyRev {
		base := existingPolicyRev
		if topo.Rev > base {
			base = topo.Rev
		}
		rp.PolicyRev = base + 1
	}

	prof.RuntimePolicy = &rp
	topo.Profiles[profName] = prof
	topo.Rev = 0

	savedRev, err := s.store.SaveIfRev(topo, &expectedRev)
	if err != nil {
		if errors.Is(err, ErrRevConflict) {
			writeJSONError(w, http.StatusConflict, err.Error())
			return
		}
		if errors.Is(err, ErrValidation) {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("save profile runtime policy: %v", err))
		return
	}

	s.afterPrimaryTopologyWrite(savedRev)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"profile":        profName,
		"rev":            savedRev,
		"policy_rev":     rp.PolicyRev,
		"runtime_policy": rp,
	})
}

func (s *Server) handleSyncBin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if hasPercentEncodedPath(r) {
		writeJSONError(w, http.StatusBadRequest, "invalid binary path")
		return
	}
	if _, _, ok := s.authenticateMeshSyncNode(w, r); !ok {
		return
	}
	if s.binaryMirror == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "binary mirror unavailable")
		return
	}
	rel := strings.TrimPrefix(r.URL.Path, "/api/cp/sync/bin/")
	s.binaryMirror.ServeRelativePath(w, r, rel)
}

func (s *Server) handleGetReleases(w http.ResponseWriter, r *http.Request) {
	if s.binaryMirror == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "binary mirror unavailable")
		return
	}
	st := s.binaryMirror.Status()
	var topoReleases map[string]BinaryReleaseSpec
	if topo, err := s.store.Load(); err == nil && len(topo.Network.BinaryReleases) > 0 {
		topoReleases = topo.Network.BinaryReleases
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":             st.Version,
		"releases_dir":        st.ReleasesDir,
		"upstream_configured": st.UpstreamConfigured,
		"sha256sums":          st.SHA256SUMS,
		"targets":             st.Targets,
		"topology_releases":   topoReleases,
	})
}

type releaseSyncRequest struct {
	Version string   `json:"version,omitempty"`
	Targets []string `json:"targets,omitempty"`
}

func (s *Server) handleSyncReleases(w http.ResponseWriter, r *http.Request) {
	if s.isMirror() {
		writeJSONError(w, http.StatusConflict, "control plane is in mirror mode; write to primary")
		return
	}
	if s.binaryMirror == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "binary mirror unavailable")
		return
	}

	var req releaseSyncRequest
	if r.Body != nil {
		if status, err := decodeJSONBounded(w, r, maxSmallBodyBytes, &req); err != nil {
			if err.Error() != "request body is empty" {
				writeJSONError(w, status, err.Error())
				return
			}
		}
	}

	st, err := s.binaryMirror.SyncRelease(r.Context(), req.Version, req.Targets)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, sanitizeURLError(err).Error())
		return
	}
	if s.replica != nil {
		_ = s.replica.rebuildPrimarySnapshot(nil, nil)
		s.replica.NotifyPeers(0)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                  true,
		"version":             st.Version,
		"releases_dir":        st.ReleasesDir,
		"upstream_configured": st.UpstreamConfigured,
		"sha256sums":          st.SHA256SUMS,
		"targets":             st.Targets,
	})
}

func (s *Server) handleReplicaSnapshot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.authenticateReplicaPeer(w, r) {
		return
	}
	if s.isMirror() {
		writeJSONError(w, http.StatusConflict, "control plane is in mirror mode; pull from primary")
		return
	}
	if s.replica == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "replica manager unavailable")
		return
	}

	snap, err := s.replica.currentPrimarySnapshot()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSONError(w, http.StatusNotFound, "topology not initialized")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("build replica snapshot: %v", err))
		return
	}

	var hasSinceRev bool
	var sinceRev uint64
	if raw := strings.TrimSpace(r.URL.Query().Get("since_rev")); raw != "" {
		v, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid since_rev")
			return
		}
		sinceRev = v
		hasSinceRev = true
	}

	var snapManifestRev uint64
	if snap.RouteSetManifest != nil {
		var p RouteSetManifestPayload
		if json.Unmarshal(snap.RouteSetManifest.Payload, &p) == nil {
			snapManifestRev = p.ManifestRev
		}
	}
	snapBinSHA := sha256HexString(snap.BinarySHA256SUMS)

	if hasSinceRev && snap.Rev > 0 && snap.Rev <= sinceRev {
		manifestUpdated := false
		if rawM := strings.TrimSpace(r.URL.Query().Get("since_manifest_rev")); rawM != "" {
			if sinceM, err := strconv.ParseUint(rawM, 10, 64); err == nil && snapManifestRev > sinceM {
				manifestUpdated = true
			}
		}
		binUpdated := false
		if rawB := strings.TrimSpace(r.URL.Query().Get("since_bin_sha")); r.URL.Query().Has("since_bin_sha") && snapBinSHA != "" && rawB != snapBinSHA {
			binUpdated = true
		}
		if !manifestUpdated && !binUpdated {
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}

	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleReplicaNotify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.authenticateReplicaPeer(w, r) {
		return
	}
	if s.replica != nil && s.isMirror() {
		s.replica.TriggerSync()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleReplicaFleet(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.authenticateReplicaPeer(w, r) {
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeJSONError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}

	var report NodeStatusReport
	if status, err := decodeJSONBounded(w, r, maxSmallBodyBytes, &report); err != nil {
		writeJSONError(w, status, err.Error())
		return
	}
	report.NodeID = strings.TrimSpace(report.NodeID)
	if report.NodeID == "" {
		writeJSONError(w, http.StatusBadRequest, "node_id is required")
		return
	}
	report.BinaryVersion = truncateUTF8(strings.TrimSpace(report.BinaryVersion), maxBinaryVersionBytes)
	report.BinaryUpdateStatus = truncateUTF8(strings.TrimSpace(report.BinaryUpdateStatus), maxBinaryVersionBytes)
	report.BinaryRollbackReason = truncateUTF8(strings.TrimSpace(report.BinaryRollbackReason), maxRollbackReasonBytes)
	report.ActiveExit = truncateUTF8(strings.TrimSpace(report.ActiveExit), maxBinaryVersionBytes)
	report.DefaultAction = truncateUTF8(strings.TrimSpace(report.DefaultAction), maxBinaryVersionBytes)
	report.RollbackReason = truncateUTF8(strings.TrimSpace(report.RollbackReason), maxRollbackReasonBytes)
	if report.LastSeen.IsZero() {
		report.LastSeen = s.now().UTC()
	}

	s.fleetMu.Lock()
	entry, ok := s.fleet[report.NodeID]
	if !ok {
		entry = &fleetEntry{report: cloneNodeStatusReport(report)}
		s.fleet[report.NodeID] = entry
	} else if !report.LastSeen.Before(entry.report.LastSeen) {
		prevForceRotate := entry.report.ForceRotate
		prevBaseline := entry.forceRotateBaseline
		prevObserved := entry.forceRotateBaselineObserved
		entry.report = cloneNodeStatusReport(report)
		if prevForceRotate && !entry.report.ForceRotate {
			entry.report.ForceRotate = true
		}
		entry.forceRotateBaseline = prevBaseline
		entry.forceRotateBaselineObserved = prevObserved
	}
	s.fleetMu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleReplicaRouteSetFile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if hasPercentEncodedPath(r) {
		writeJSONError(w, http.StatusBadRequest, "invalid route set asset path")
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/api/cp/replica/route-sets/files/")
	if !IsValidRouteSetAssetName(name) {
		writeJSONError(w, http.StatusBadRequest, "invalid route set asset name")
		return
	}
	if !s.authenticateReplicaPeer(w, r) {
		return
	}
	if s.routeSetMirror == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "route set mirror unavailable")
		return
	}
	rc, size, etag, ok := s.routeSetMirror.OpenAssetGz(name)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "route set asset not found")
		return
	}
	defer rc.Close()

	w.Header().Del("Content-Encoding")
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("ETag", etag)
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, rc)
}

func (s *Server) handleReplicaBin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if hasPercentEncodedPath(r) {
		writeJSONError(w, http.StatusBadRequest, "invalid binary path")
		return
	}
	if !s.authenticateReplicaPeer(w, r) {
		return
	}
	if s.binaryMirror == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "binary mirror unavailable")
		return
	}
	rel := strings.TrimPrefix(r.URL.Path, "/api/cp/replica/bin/")
	s.binaryMirror.ServeRelativePath(w, r, rel)
}
