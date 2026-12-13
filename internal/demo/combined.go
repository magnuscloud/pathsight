package demo

import (
	"strings"

	"github.com/magnuscloud/pathsight/internal/model"
)

// AzureRanges are the Azure demo's VNet ranges as on-prem advertises them to
// AWS over Direct Connect in the combined demo.
const AzureRanges = "10.200.0.0/14"

// AWSRanges are the AWS demo's VPC ranges as HQ routes them; in the combined
// demo the Azure VPN to HQ lists them on its local network gateway.
const AWSRanges = "10.20.0.0/14"

// Combined returns the AWS demo and the Azure demo as one estate, the way
// PathSight combines the latest AWS scan and the latest Azure scan. Both
// clouds reach the same on-prem HQ and data centre, and on-prem routes
// between them: AWS learns the Azure ranges over Direct Connect, and the
// Azure VPN to HQ carries the AWS ranges. So AWS ↔ Azure paths cross
// on-prem, and the flaws of both demos show up on the way (the Azure
// firewall bypass on the way back in, the AWS overlap with HQ).
func Combined() *model.Estate {
	aws := estate(func(e *model.Estate) {
		for i := range e.TGWRouteTables {
			if e.TGWRouteTables[i].ID == rtInspect {
				e.TGWRouteTables[i].Routes = append(e.TGWRouteTables[i].Routes, model.Route{Destination: AzureRanges, TargetKind: "attachment",
					TargetID: attDXGW, AttachmentType: model.AttDXGW, State: "active", Origin: "propagated"})
			}
		}
	})
	az := azureEstate(func(e *model.Estate) {
		for i := range e.CGWs {
			if strings.HasSuffix(e.CGWs[i].ID, "/lng-hq") {
				e.CGWs[i].CIDRs = append(e.CGWs[i].CIDRs, AWSRanges)
			}
		}
	})
	c := model.Combine(aws, az)
	c.Name, c.Client = "Contoso and Fabrikam (AWS and Azure demo)", "multi-cloud-demo"
	return c
}
