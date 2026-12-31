// Copyright 2025-2026 CyberSecurity NonProfit (CSNP)
// SPDX-License-Identifier: Apache-2.0
// Modified by M2PQC on 2026-12-31: regression coverage for Unicode case-fold byte offsets.

package analyzer

import (
	"strings"
	"testing"
)

func TestUnicodeCaseFoldOffsetsDoNotPanic(t *testing.T) {
	// Lowercasing U+023A LATIN CAPITAL LETTER A WITH STROKE changes its UTF-8
	// width from two bytes to three. Offsets from the lowered string therefore
	// cannot be used to slice the original string.
	prefix := strings.Repeat("Ⱥ", 20)
	if !IsURLOrPath(prefix+" RSA.pem", "RSA") {
		t.Fatal("expected the RSA.pem path to be detected")
	}
	_ = IsVariableOrFunctionName(prefix+" RSAKey", "RSA")
}
