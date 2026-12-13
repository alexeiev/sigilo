package gateway

import (
	"bytes"
	"fmt"
	"io/fs"
	"net/http"
	"strings"
	"time"
)

func (h *Handler) serveCLIInstaller(w http.ResponseWriter, r *http.Request) {
	if h.proxy == nil {
		http.NotFound(w, r)
		return
	}
	script, scriptErr := fs.ReadFile(h.files, "downloads/install-cli.sh")
	signer, signerErr := fs.ReadFile(h.files, "downloads/sigiloctl-allowed-signers")
	if scriptErr != nil || signerErr != nil {
		http.NotFound(w, r)
		return
	}

	// Use the configured HTTPS origin even if the request arrived through an alias.
	var body bytes.Buffer
	fmt.Fprintf(&body, "#!/usr/bin/env bash\nreadonly origin=%s\nreadonly signer=%s\n",
		shellLiteral(h.proxy.publicOrigin), shellLiteral(string(bytes.TrimSpace(signer))))
	body.Write(script)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	http.ServeContent(w, r, "install-sigiloctl.sh", time.Time{}, bytes.NewReader(body.Bytes()))
}

func shellLiteral(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}
