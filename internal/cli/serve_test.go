package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/magnuscloud/pathsight/internal/auth"
	"github.com/magnuscloud/pathsight/internal/demo"
	"github.com/magnuscloud/pathsight/internal/model"
	"github.com/magnuscloud/pathsight/internal/snapshot"
)

func TestDemoBannerNamesTheDemoCloud(t *testing.T) {
	if b := demoBanner(true, false); !strings.Contains(b, "Azure") || strings.Contains(b, "AWS") {
		t.Errorf("Azure demo banner: %q", b)
	}
	if b := demoBanner(false, false); !strings.Contains(b, "no AWS calls") {
		t.Errorf("AWS demo banner: %q", b)
	}
	if b := demoBanner(false, true); !strings.Contains(b, "AWS and Azure") {
		t.Errorf("combined demo banner: %q", b)
	}
}

func TestLatestJoinsNewestAWSAndAzureScans(t *testing.T) {
	st := snapshot.Store{Dir: t.TempDir()}
	src := source{paths: auth.Paths{Home: t.TempDir()}, store: st}
	aws := demo.Estate()
	if _, err := st.Save(aws); err != nil {
		t.Fatal(err)
	}
	e, id, err := src.Estate("")
	if err != nil || e.Provider != model.ProviderAWS || strings.Contains(id, "+") {
		t.Fatalf("AWS only: %v %s %v", e.Provider, id, err)
	}
	az := demo.AzureEstate()
	az.ScannedAt = aws.ScannedAt.Add(time.Hour)
	if _, err := st.Save(az); err != nil {
		t.Fatal(err)
	}
	e, id, err = src.Estate("")
	if err != nil || e.Provider != model.ProviderMulti || !strings.Contains(id, "+") {
		t.Fatalf("both: %v %s %v", e.Provider, id, err)
	}
	again, _, err := src.Estate(id)
	if err != nil || len(again.VPCs) != len(e.VPCs) {
		t.Fatalf("by id %s: %v", id, err)
	}
	list, _ := st.List()
	if len(list) != 2 || list[0].Provider != model.ProviderAzure {
		t.Errorf("list: %+v", list)
	}
}

func TestDemoHasAnEarlierScan(t *testing.T) {
	src := source{paths: auth.Paths{Home: t.TempDir()}, demo: demo.Combined()}
	src.earlier = demo.Earlier(src.demo)
	list, err := src.Scans()
	if err != nil || len(list) != 2 || list[1].ID != demo.EarlierID || !list[1].ScannedAt.Before(list[0].ScannedAt) {
		t.Fatalf("scans: %+v %v", list, err)
	}
	e, id, err := src.Estate(demo.EarlierID)
	if err != nil || id != demo.EarlierID || !e.ScannedAt.Equal(src.earlier.ScannedAt) {
		t.Fatalf("earlier: %s %v", id, err)
	}
	if _, id, _ := src.Estate(""); id != "demo" {
		t.Errorf("default scan %s", id)
	}
}
