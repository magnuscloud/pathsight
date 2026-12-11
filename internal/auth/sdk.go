package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/sso"
	"github.com/aws/aws-sdk-go-v2/service/ssooidc"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
)

// OIDCAPI signs in to IAM Identity Center with the device authorization flow.
type OIDCAPI interface {
	RegisterClient(context.Context, *ssooidc.RegisterClientInput, ...func(*ssooidc.Options)) (*ssooidc.RegisterClientOutput, error)
	StartDeviceAuthorization(context.Context, *ssooidc.StartDeviceAuthorizationInput, ...func(*ssooidc.Options)) (*ssooidc.StartDeviceAuthorizationOutput, error)
	CreateToken(context.Context, *ssooidc.CreateTokenInput, ...func(*ssooidc.Options)) (*ssooidc.CreateTokenOutput, error)
}

// SSOAPI lists accounts and roles and gets short-lived role credentials.
type SSOAPI interface {
	ListAccounts(context.Context, *sso.ListAccountsInput, ...func(*sso.Options)) (*sso.ListAccountsOutput, error)
	ListAccountRoles(context.Context, *sso.ListAccountRolesInput, ...func(*sso.Options)) (*sso.ListAccountRolesOutput, error)
	GetRoleCredentials(context.Context, *sso.GetRoleCredentialsInput, ...func(*sso.Options)) (*sso.GetRoleCredentialsOutput, error)
}

// STSAPI says who a set of credentials belongs to.
type STSAPI interface {
	GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error)
}

// Factory makes the sign-in clients. SDK is the real one; tests fake it.
type Factory interface {
	OIDC(region string) OIDCAPI
	SSO(region string) SSOAPI
	STS(cfg aws.Config) STSAPI
}

// SDK is the Factory backed by the AWS SDK for Go v2.
//
// Configs are built by hand rather than with config.LoadDefaultConfig, so the
// user's ~/.aws files, AWS_PROFILE and keys in the environment are never
// picked up. HTTPS_PROXY is still honoured.
type SDK struct{}

// BaseConfig is an anonymous config for a region.
func BaseConfig(region string) aws.Config {
	return aws.Config{
		Region:      region,
		HTTPClient:  awshttp.NewBuildableClient(),
		Credentials: aws.AnonymousCredentials{},
	}
}

func (SDK) OIDC(region string) OIDCAPI { return ssooidc.NewFromConfig(BaseConfig(region)) }
func (SDK) SSO(region string) SSOAPI   { return sso.NewFromConfig(BaseConfig(region)) }
func (SDK) STS(cfg aws.Config) STSAPI  { return sts.NewFromConfig(cfg) }

// RoleCredentials gets credentials for one account and role from the SSO
// portal with the cached access token. They live in memory only.
type RoleCredentials struct {
	SSO       SSOAPI
	Token     func(context.Context) (string, error)
	AccountID string
	Role      string
}

// Retrieve implements aws.CredentialsProvider.
func (r RoleCredentials) Retrieve(ctx context.Context) (aws.Credentials, error) {
	tok, err := r.Token(ctx)
	if err != nil {
		return aws.Credentials{}, err
	}
	out, err := r.SSO.GetRoleCredentials(ctx, &sso.GetRoleCredentialsInput{
		AccessToken: aws.String(tok), AccountId: aws.String(r.AccountID), RoleName: aws.String(r.Role),
	})
	if err != nil {
		if errCode(err) == "UnauthorizedException" {
			return aws.Credentials{}, ErrSessionExpired
		}
		return aws.Credentials{}, fmt.Errorf("role %s in %s: %w", r.Role, r.AccountID, err)
	}
	c := out.RoleCredentials
	if c == nil {
		return aws.Credentials{}, errors.New("SSO returned no role credentials")
	}
	return aws.Credentials{
		AccessKeyID:     aws.ToString(c.AccessKeyId),
		SecretAccessKey: aws.ToString(c.SecretAccessKey),
		SessionToken:    aws.ToString(c.SessionToken),
		Source:          "PathSightSSO",
		CanExpire:       true,
		Expires:         time.UnixMilli(c.Expiration),
	}, nil
}

// AccountConfig is an aws.Config that signs with the given credentials.
func AccountConfig(region string, creds aws.CredentialsProvider) aws.Config {
	cfg := BaseConfig(region)
	cfg.Credentials = aws.NewCredentialsCache(creds)
	return cfg
}

// ErrText turns an AWS error into one short line.
func ErrText(err error) string { return errText(err) }

func errText(err error) string {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		msg := ae.ErrorMessage()
		if msg == "" {
			return ae.ErrorCode()
		}
		return ae.ErrorCode() + ": " + msg
	}
	return err.Error()
}

// ErrCode is the AWS error code, or "".
func ErrCode(err error) string { return errCode(err) }

func errCode(err error) string {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		return ae.ErrorCode()
	}
	return ""
}
