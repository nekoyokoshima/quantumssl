package cli

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Review H1 (D-093): the CLI passes its own revocation client explicitly; certs has no default.
func TestRevocationConfig(t *testing.T) {
	t.Parallel()
	a := &App{}
	assert.Nil(t, a.revocation(false))
	rc := a.revocation(true)
	require.NotNil(t, rc)
	require.NotNil(t, rc.Client)
	assert.Equal(t, 0, rc.PerCertificate, "certs applies the A5 defaults")
	via := make([]*http.Request, cliMaxRedirects)
	require.NoError(t, rc.Client.CheckRedirect(nil, via), "three redirects are followed")
	require.Error(t, rc.Client.CheckRedirect(nil, append(via, nil)), "a fourth is refused")

	injected := &http.Client{}
	a.RevocationClient = injected
	assert.Same(t, injected, a.revocation(true).Client)
}

// Review 2 (D-094): the CLI client never connects to link-local addresses.
func TestRefuseLinkLocal(t *testing.T) {
	t.Parallel()
	for addr, ok := range map[string]bool{
		"169.254.169.254:80": false, "169.254.0.1:443": false, "[fe80::1]:80": false,
		"[::ffff:169.254.169.254]:80": false, "[fe80::1%en0]:80": false,
		"8.8.8.8:80": true, "[2606:4700:4700::1111]:443": true, "10.0.0.1:80": true,
		"not-an-address": false,
	} {
		err := refuseLinkLocal("tcp", addr, nil)
		assert.Equal(t, ok, err == nil, "%s: %v", addr, err)
	}
	tr, isTr := (&App{}).revocation(true).Client.Transport.(*http.Transport)
	require.True(t, isTr)
	require.NotNil(t, tr.DialContext)
	_, err := tr.DialContext(context.Background(), "tcp", "169.254.169.254:80")
	require.ErrorContains(t, err, "link-local", "the hook runs on a real dial, before connecting")
}
