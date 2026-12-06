package algo_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
)

func TestKeyString(t *testing.T) {
	t.Parallel()
	cases := map[string]algo.Key{
		"ML-DSA-87":   {Family: algo.FamilyMLDSA, Param: "ML-DSA-87"},
		"RSA 3072":    {Family: algo.FamilyRSA, Bits: 3072},
		"DSA 2048":    {Family: algo.FamilyDSA, Bits: 2048},
		"ECDSA P-384": {Family: algo.FamilyECDSA, Curve: "P-384"},
		"Ed25519":     {Family: algo.FamilyEd25519},
		"unknown":     {},
	}
	for want, k := range cases {
		assert.Equal(t, want, k.String())
	}
}

func TestKeyExchangeString(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "MLKEM1024", algo.KeyExchange{Kind: algo.KexGroup, Group: "MLKEM1024"}.String())
	assert.Equal(t, "DHE 2048", algo.KeyExchange{Kind: algo.KexDHE, Bits: 2048}.String())
	assert.Equal(t, "ANONYMOUS", algo.KeyExchange{Kind: algo.KexAnonymous}.String())
}
