package cli

import (
	"strings"
	"testing"
)

func TestDemoBannerNamesTheDemoCloud(t *testing.T) {
	if b := demoBanner(true); !strings.Contains(b, "Azure") || strings.Contains(b, "AWS") {
		t.Errorf("Azure demo banner: %q", b)
	}
	if b := demoBanner(false); !strings.Contains(b, "no AWS calls") {
		t.Errorf("AWS demo banner: %q", b)
	}
}
