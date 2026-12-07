// Copyright 2026 The tcp-pep-go Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package web

import (
	"bytes"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
)

// ExportStaticSite renders a standalone offline HTML snapshot of the PEP dashboard
// along with its embedded CSS assets into outDir (suitable for CI reports or offline audits).
func ExportStaticSite(outDir string, snap DashboardSnapshot) error {
	tmpl, err := template.New("root").Funcs(templateFuncMap()).ParseFS(
		embeddedFS,
		"templates/dashboard.html",
		"templates/partials/*.html",
	)
	if err != nil {
		return fmt.Errorf("parse templates for SSG: %w", err)
	}

	cssDir := filepath.Join(outDir, "static", "css")
	if err := os.MkdirAll(cssDir, 0o750); err != nil {
		return fmt.Errorf("create SSG static dir: %w", err)
	}

	cssBytes, err := embeddedFS.ReadFile("static/css/dashboard.css")
	if err != nil {
		return fmt.Errorf("read embedded dashboard.css: %w", err)
	}
	if err := os.WriteFile(filepath.Join(cssDir, "dashboard.css"), cssBytes, 0o600); err != nil {
		return fmt.Errorf("write dashboard.css: %w", err)
	}

	page := DashboardPageData{
		Title:       "TCP-PEP-GO Monitor Snapshot",
		Snapshot:    snap,
		Overview:    buildOverviewViewModel(snap),
		Peers:       PeersViewModel{Snapshot: snap},
		Sessions:    SessionsViewModel{TotalCount: len(snap.Sessions), MatchedCount: len(snap.Sessions), Sessions: snap.Sessions, CollectedAt: snap.CollectedAt.Format("15:04:05")},
		HF:          HFViewModel{Enabled: snap.HF != nil, HF: snap.HF, CanControl: false},
		AuthEnabled: false,
		CanControl:  false,
		StaticMode:  true,
		BasePath:    ".",
	}

	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, "dashboard.html", page); err != nil {
		return fmt.Errorf("render static dashboard.html: %w", err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "index.html"), buf.Bytes(), 0o600); err != nil {
		return fmt.Errorf("write index.html: %w", err)
	}
	return nil
}
