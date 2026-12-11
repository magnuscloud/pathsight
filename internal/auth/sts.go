package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
)

// Pasted STS credentials are the second way to sign in: the user pastes the
// temporary keys their AWS access portal (or `aws sts ...`) shows, PathSight
// checks them with sts:GetCallerIdentity and keeps them in its own
// credentials file (~/.pathsight/aws/credentials, readable only by the user,
// never in the repo). The account then works like an SSO account: it is
// scanned by discovery and gets kubeconfig contexts, through a profile that
// reads those keys.

// STSRole is the role name PathSight records for accounts signed in with pasted
// credentials; it makes their profile pathsight-<account>-sts.
const STSRole = "sts"

// STSCredentials are pasted temporary (or long-term) AWS keys.
type STSCredentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	Region          string
	Expires         time.Time // zero when the paste did not say
}

// Temporary reports whether these are session credentials.
func (c STSCredentials) Temporary() bool { return c.SessionToken != "" }

// Provider serves the keys to AWS clients.
func (c STSCredentials) Provider() aws.CredentialsProvider {
	return aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		if !c.Expires.IsZero() && time.Now().After(c.Expires) {
			return aws.Credentials{}, ErrSTSExpired
		}
		return aws.Credentials{AccessKeyID: c.AccessKeyID, SecretAccessKey: c.SecretAccessKey, SessionToken: c.SessionToken,
			Source: "PathSightPastedSTS", CanExpire: !c.Expires.IsZero(), Expires: c.Expires}, nil
	})
}

// ErrSTSExpired means pasted credentials have run out.
var ErrSTSExpired = errors.New("the pasted AWS credentials have expired: paste fresh ones in Connect AWS (or run `pathsight sts`)")

var (
	stsLineRE = regexp.MustCompile(`(?i)^\s*(?:\$env:|export\s+|set\s+)?"?(aws_access_key_id|aws_secret_access_key|aws_session_token|aws_security_token|aws_region|aws_default_region|region|aws_credential_expiration|expiration)"?\s*[=:]\s*["']?([^"'\s;,]+)["']?`)
	keyIDRE   = regexp.MustCompile(`^(AKIA|ASIA)[A-Z0-9]{12,124}$`)
)

// ParseSTS reads credentials in any of the shapes people copy: PowerShell
// ($Env:AWS_ACCESS_KEY_ID="..."), bash (export AWS_...=...), Windows cmd
// (set AWS_...=...), a credentials-file section (aws_access_key_id = ...),
// or the JSON from `aws sts get-session-token` / `assume-role` /
// `aws configure export-credentials`.
func ParseSTS(text string) (STSCredentials, error) {
	var c STSCredentials
	text = strings.TrimSpace(text)
	if strings.HasPrefix(text, "{") {
		var j struct {
			Credentials *struct {
				AccessKeyID, SecretAccessKey, SessionToken, Expiration string
			} `json:"Credentials"`
			AccessKeyID     string `json:"AccessKeyId"`
			SecretAccessKey string `json:"SecretAccessKey"`
			SessionToken    string `json:"SessionToken"`
			Expiration      string `json:"Expiration"`
		}
		if err := json.Unmarshal([]byte(text), &j); err != nil {
			return c, fmt.Errorf("that looks like JSON but could not be read: %w", err)
		}
		if j.Credentials != nil {
			j.AccessKeyID, j.SecretAccessKey, j.SessionToken, j.Expiration = j.Credentials.AccessKeyID, j.Credentials.SecretAccessKey, j.Credentials.SessionToken, j.Credentials.Expiration
		}
		c = STSCredentials{AccessKeyID: j.AccessKeyID, SecretAccessKey: j.SecretAccessKey, SessionToken: j.SessionToken, Expires: parseTime(j.Expiration)}
	} else {
		for _, line := range strings.Split(text, "\n") {
			m := stsLineRE.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			set := func(dst *string) {
				if *dst == "" { // the first value wins (first profile in a credentials file)
					*dst = m[2]
				}
			}
			switch strings.ToLower(m[1]) {
			case "aws_access_key_id":
				set(&c.AccessKeyID)
			case "aws_secret_access_key":
				set(&c.SecretAccessKey)
			case "aws_session_token", "aws_security_token":
				set(&c.SessionToken)
			case "aws_region", "aws_default_region", "region":
				set(&c.Region)
			case "aws_credential_expiration", "expiration":
				if c.Expires.IsZero() {
					c.Expires = parseTime(m[2])
				}
			}
		}
	}
	switch {
	case c.AccessKeyID == "" && c.SecretAccessKey == "":
		return c, errors.New("no AWS keys found: paste the AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and AWS_SESSION_TOKEN lines")
	case c.AccessKeyID == "":
		return c, errors.New("AWS_ACCESS_KEY_ID is missing")
	case c.SecretAccessKey == "":
		return c, errors.New("AWS_SECRET_ACCESS_KEY is missing")
	case !keyIDRE.MatchString(c.AccessKeyID):
		return c, errors.New("AWS_ACCESS_KEY_ID does not look like an AWS access key (AKIA… or ASIA…)")
	case strings.HasPrefix(c.AccessKeyID, "ASIA") && c.SessionToken == "":
		return c, errors.New("these are temporary keys (ASIA…) but AWS_SESSION_TOKEN is missing")
	}
	if c.Region != "" && !regionRE.MatchString(c.Region) {
		c.Region = ""
	}
	return c, nil
}

func parseTime(s string) time.Time {
	for _, f := range []string{time.RFC3339, "2006-01-02T15:04:05Z0700", "2006-01-02 15:04:05-07:00"} {
		if t, err := time.Parse(f, strings.TrimSpace(s)); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// Identity is who a set of credentials signs in as.
