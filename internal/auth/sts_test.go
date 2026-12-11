package auth

import "testing"

func TestParseSTSShapes(t *testing.T) {
	cases := map[string]string{
		"bash":       "export AWS_ACCESS_KEY_ID=ASIAABCDEFGHIJKLMNOP\nexport AWS_SECRET_ACCESS_KEY=abc/def\nexport AWS_SESSION_TOKEN=tok\n",
		"powershell": "$Env:AWS_ACCESS_KEY_ID=\"ASIAABCDEFGHIJKLMNOP\"\n$Env:AWS_SECRET_ACCESS_KEY=\"abc/def\"\n$Env:AWS_SESSION_TOKEN=\"tok\"\n",
		"json":       `{"Credentials":{"AccessKeyId":"ASIAABCDEFGHIJKLMNOP","SecretAccessKey":"abc/def","SessionToken":"tok"}}`,
	}
	for name, text := range cases {
		c, err := ParseSTS(text)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if c.AccessKeyID != "ASIAABCDEFGHIJKLMNOP" || c.SecretAccessKey != "abc/def" || c.SessionToken != "tok" || !c.Temporary() {
			t.Errorf("%s: got %+v", name, c)
		}
	}
	if _, err := ParseSTS("hello"); err == nil {
		t.Error("garbage must not parse")
	}
}

func TestSaveLoadRemoveSTS(t *testing.T) {
	p := PathsIn(t.TempDir())
	if err := SaveSTS(p, "123456789012", STSCredentials{AccessKeyID: "ASIAX", SecretAccessKey: "s", SessionToken: "t"}); err != nil {
		t.Fatal(err)
	}
	c, err := LoadSTS(p, "123456789012")
	if err != nil || c.AccessKeyID != "ASIAX" {
		t.Fatalf("%v %+v", err, c)
	}
	if err := RemoveSTS(p, "123456789012"); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSTS(p, "123456789012"); err == nil {
		t.Error("removed credentials must be gone")
	}
}
