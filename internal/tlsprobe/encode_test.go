package tlsprobe

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/require"
)

// A stored probe decodes to exactly the original Result, unexported state included (G16).
func TestEncodeProbe_RoundTrip(t *testing.T) {
	t.Parallel()
	for _, sv := range []*simServer{modernServer(t)} {
		res, _, err := simScan(t, sv, nil)
		require.NoError(t, err)
		require.NotEmpty(t, res.Chains)
		require.True(t, res.browserTried)
		b, err := EncodeProbe(res)
		require.NoError(t, err)
		got, err := DecodeProbe(b)
		require.NoError(t, err)
		if diff := cmp.Diff(res, got, cmp.AllowUnexported(Result{})); diff != "" {
			t.Fatalf("decoded probe differs (-want +got):\n%s", diff)
		}
	}
}

func TestDecodeProbe_Errors(t *testing.T) {
	t.Parallel()
	for _, in := range []string{
		`not json`, `{"v":2,"result":{}}`, `{"v":1}`, `{"v":1,"result":{"chains":[{"kind":"any"}]}}`,
	} {
		_, err := DecodeProbe([]byte(in))
		require.Error(t, err, in)
	}
}
