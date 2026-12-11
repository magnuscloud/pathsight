package collect

import (
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"github.com/magnuscloud/pathsight/internal/auth"
	"github.com/magnuscloud/pathsight/internal/model"
)

// scope is one account in one region: where a collector reads and what it
// writes. Collectors never return early with partial data silently: a failed
// call is recorded with skip, so a missing permission shows up as "skipped".
type scope struct {
	account string
	region  string
	est     *model.Estate
}

func newScope(account, region string) *scope {
	return &scope{account: account, region: region, est: model.NewEstate("")}
}

func (s *scope) ref(id, name string) model.Ref {
	return model.Ref{Provider: model.ProviderAWS, Account: s.account, Region: s.region, ID: id, Name: name}
}

// skip records a call that could not be read.
func (s *scope) skip(service, call string, err error) {
	code := auth.ErrCode(err)
	denied := code == "AccessDenied" || code == "AccessDeniedException" || code == "UnauthorizedOperation" ||
		code == "UnauthorizedException" || code == "AuthFailure" || strings.Contains(code, "Unauthorized")
	s.est.Skipped = append(s.est.Skipped, model.Skip{
		Account: s.account, Region: s.region, Service: service, Call: call,
		Error: auth.ErrText(err), Denied: denied,
	})
}

func tagValue(tags []ec2types.Tag, key string) string {
	for _, t := range tags {
		if aws.ToString(t.Key) == key {
			return aws.ToString(t.Value)
		}
	}
	return ""
}

func name(tags []ec2types.Tag) string { return tagValue(tags, "Name") }

func modelTags(tags []ec2types.Tag) []model.Tag {
	var out []model.Tag
	for _, t := range tags {
		if aws.ToString(t.Key) == "Name" {
			continue
		}
		out = append(out, model.Tag{Key: aws.ToString(t.Key), Value: aws.ToString(t.Value)})
	}
	return out
}
