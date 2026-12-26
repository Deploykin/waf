package filter

import (
	"strings"
	"testing"
)

func TestSecretsAreKnownByName(t *testing.T) {
	for _, name := range []string{"password", "form.password", "user[password_confirmation]", "user%5Bpassword%5D", "_token", "X-CSRF-TOKEN", "Authorization", "Proxy-Authorization", "Php-Auth-Pw", "X-Api-Key", "apiKey", "card_number", "cvv", "otp", "code", "sms_code", "client_secret", "PHPSESSID_session", "Пароль", "components.0.updates.password"} {
		if !isSecret(name) {
			t.Errorf("%s was not taken for a secret", name)
		}
	}
	for _, name := range []string{"", "id", "author", "q", "email", "User-Agent", "Referer", "components.0.updates.a.1.s", "promo_code_id", "Accept-Encoding"} {
		if isSecret(name) {
			t.Errorf("%s was taken for a secret", name)
		}
	}
}

func TestSecretsAreHidden(t *testing.T) {
	const s = "hunter2"
	for _, text := range []string{
		"/login?a=1&password=" + s + "&b=2",
		"/go?to=/login?token=" + s,
		"/go?to=%2Flogin%3Ftoken%3D" + s + "%26a%3D1",
		"/go?to=%252Flogin%253Ftoken%253D" + s,
		"/go?to=%2Flogin%3Ftoken%3D" + s + "%2",
		"/go?data=%7B%22password%22%3A%22" + s + "%22%7D",
		"login=a&user%5Bpassword%5D=" + s,
		"login=a&password=" + s,
		`{"a":1,"password":"` + s + `","b":2}`,
		`{"a":1, "password" : "x\"` + s + `", "b":2}`,
		`{"password":"x\\\"` + s + `"}`,
		`{"pin":` + "4242" + `,"token":["` + s + `",{"a":"` + s + `"}],"b":2}`,
		`{"password":"` + s,
		`{"password":["a","` + s,
		`{"components":[{"snapshot":"{\"data\":{\"password\":\"` + s + `\",\"a\":1}}","updates":{"form.password":"` + s + `"}}]}`,
		`{"components":[{"snapshot":"{\"data\":{\"password\":\"` + s,
		`{"a":"{\"b\":\"{\\\"password\\\":\\\"` + s + `\\\"}\"}"}`,
		`{"query":"mutation{login(user:\"a\",password:\"` + s + `\"){id}}"}`,
		`<user><password>` + s + `</password></user>`,
		`<user><password type="a">` + s,
		`<user password="` + s + `" id="1"/>`,
		`password = '` + s + `'`,
		`password: "a"b ` + s + `"`,
	} {
		clean := mask(text)
		if strings.Contains(clean, s) || strings.Contains(clean, "4242") {
			t.Errorf("%s\n became %s", text, clean)
		}
		if !strings.Contains(clean, hidden) {
			t.Errorf("%s\n lost the sign of a hidden value: %s", text, clean)
		}
	}
}

func TestCardsAreKnownByTheNumber(t *testing.T) {
	for _, text := range []string{
		"number=4111111111111111&a=1", "/pay?n=4111+1111+1111+1111", "/pay?n=4111%201111%201111%201111", `{"number":"2200 0000 0000 0004"}`,
		`{"number":4111111111111111}`, "note: 4111-1111-1111-1111.", "amex 378282246310005",
	} {
		if clean := mask(text); !strings.Contains(clean, hidden) || strings.Contains(clean, "1111") || strings.Contains(clean, "2200") || strings.Contains(clean, "3782") {
			t.Errorf("%s became %s", text, clean)
		}
	}
	for _, text := range []string{"order=4111111111111112", "/x?t=1798323294295&u=1798323294295123", "+7 900 000-00-00", "id=01a2b467-2f0b-7d43-bd90-acc003ce7057"} {
		if clean := mask(text); clean != text {
			t.Errorf("%s became %s", text, clean)
		}
	}
}

func TestTheRestStays(t *testing.T) {
	for _, text := range []string{
		"", "/item?id=1+UNION+SELECT+1,2,3--", "/x?a=%3Cscript%3Ealert(1)%3C/script%3E",
		`{"components":[{"updates":{"a":[["x"],{"s":"clctn","class":"X"}]},"snapshot":"{\"data\":{\"a\":\"b\"}}"}]}`,
		`<a href="/x?b=1">text</a>`, "Mozilla/5.0 (X11; Linux x86_64)", `"""\\\"`, "https://shop.ru/a?b=c%20d",
	} {
		if clean := mask(text); clean != text {
			t.Errorf("%s\n became %s", text, clean)
		}
	}
	if clean := mask(`{"a":1,"password":"x","b":2}`); clean != `{"a":1,"password":"•••","b":2}` {
		t.Errorf("the neighbours of a secret changed: %s", clean)
	}
	if clean := mask(`{"s":"{\"password\":\"x\",\"b\":2}"}`); clean != `{"s":"{\"password\":\"•••\",\"b\":2}"}` {
		t.Errorf("the neighbours of a deep secret changed: %s", clean)
	}
}

func FuzzMask(f *testing.F) {
	f.Add(`{"password":"x\\\"y"}`)
	f.Add(`a=b&password=`)
	f.Fuzz(func(t *testing.T, text string) { mask(text) })
}

func BenchmarkMask(b *testing.B) {
	text := strings.Repeat(`{\"a\":\"b c d\",\"title\":\"x=1&y=2\"},`, 1700)
	b.SetBytes(int64(len(text)))
	for b.Loop() {
		mask(text)
	}
}
