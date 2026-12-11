package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// Identity is who a set of credentials signs in as.
type Identity struct {
	Account string `json:"account"`
	Arn     string `json:"arn"`
	UserID  string `json:"userId"`
}

// VerifySTS checks pasted credentials with sts:GetCallerIdentity.
func VerifySTS(ctx context.Context, api Factory, c STSCredentials) (Identity, error) {
	region := c.Region
	if region == "" {
		region = "us-east-1"
	}
	out, err := api.STS(AccountConfig(region, c.Provider())).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if errors.Is(err, ErrSTSExpired) {
		return Identity{}, err
	}
	if err != nil {
		switch errCode(err) {
		case "ExpiredToken", "ExpiredTokenException":
			return Identity{}, ErrSTSExpired
		case "InvalidClientTokenId", "SignatureDoesNotMatch", "UnrecognizedClientException":
			return Identity{}, fmt.Errorf("AWS did not accept these credentials (%s): copy them again, all three lines", errText(err))
		}
		return Identity{}, fmt.Errorf("checking the credentials: %s", errText(err))
	}
	return Identity{Account: aws.ToString(out.Account), Arn: aws.ToString(out.Arn), UserID: aws.ToString(out.UserId)}, nil
}

// STSAccount is the account entry for pasted credentials.
func STSAccount(id Identity, name string, c STSCredentials) Account {
	name = strings.TrimSpace(name)
	if name == "" {
		name = id.Account
	}
	a := Account{ID: id.Account, Name: name, Roles: []string{STSRole}, Role: STSRole, Auth: AuthSTS, Identity: id.Arn}
	if !c.Expires.IsZero() {
		t := c.Expires
		a.Expires = &t
	}
	return a
}

type storedSTS struct {
	AccessKeyID     string    `json:"accessKeyId"`
	SecretAccessKey string    `json:"secretAccessKey"`
	SessionToken    string    `json:"sessionToken,omitempty"`
	Region          string    `json:"region,omitempty"`
	Expires         time.Time `json:"expires,omitempty"`
}

func readCreds(p Paths) (map[string]storedSTS, error) {
	b, err := os.ReadFile(p.Credentials)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]storedSTS{}, nil
	}
	if err != nil {
		return nil, err
	}
	m := map[string]storedSTS{}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("reading %s: %w", p.Credentials, err)
	}
	return m, nil
}

func writeCreds(p Paths, m map[string]storedSTS) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(p.Credentials, append(b, '\n'))
}

// SaveSTS stores pasted credentials for an account (file mode 0600).
func SaveSTS(p Paths, accountID string, c STSCredentials) error {
	m, err := readCreds(p)
	if err != nil {
		return err
	}
	m[accountID] = storedSTS(c)
	return writeCreds(p, m)
}

// LoadSTS reads the stored credentials for an account.
func LoadSTS(p Paths, accountID string) (STSCredentials, error) {
	m, err := readCreds(p)
	if err != nil {
		return STSCredentials{}, err
	}
	s, ok := m[accountID]
	if !ok {
		return STSCredentials{}, ErrNotSignedIn
	}
	return STSCredentials(s), nil
}

// RemoveSTS forgets the credentials for an account.
func RemoveSTS(p Paths, accountID string) error {
	m, err := readCreds(p)
	if err != nil {
		return err
	}
	delete(m, accountID)
	return writeCreds(p, m)
}

// Provider returns the credentials PathSight uses for an account: the SSO
// role for SSO accounts, the stored keys for pasted-key accounts.
func (a *Auth) Provider(p Paths, c SSOConfig, acct Account) aws.CredentialsProvider {
	if !acct.UsesSSO() {
		return aws.CredentialsProviderFunc(func(ctx context.Context) (aws.Credentials, error) {
			creds, err := LoadSTS(p, acct.ID)
			if err != nil {
				return aws.Credentials{}, err
			}
			return creds.Provider().Retrieve(ctx)
		})
	}
	return RoleCredentials{SSO: a.API.SSO(c.Region), Token: a.TokenFunc(c), AccountID: acct.ID, Role: acct.Role}
}
