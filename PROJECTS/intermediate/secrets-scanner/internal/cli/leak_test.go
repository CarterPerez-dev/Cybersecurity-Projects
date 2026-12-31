/*
©AngelaMos | 2026
leak_test.go

End-to-end tests that no report shows anything of a password

Every password has a ! or a qz in it, and nothing else that portia prints does.
distinctPassword and distinctLetters give each file its own, because mask.go
hides a secret wherever it stands, also if only another file gave it away.

Tests:
  Of two passwords on a line a report shows neither, also if the scan missed one
  A password is found and hidden whatever stands above it or next to it
  A report shows the ends of a key, but only stars for a password
  Nothing of the lines around a finding is shown

Connects to:
  cli_test.go - has writeTree() and portia(), which runs the command
*/

package cli

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var onlyInPasswords = []string{"!", "qz"}

func distinctPassword(number int) string {
	const (
		upper = "ABCDEFGHIJKLMNOPRSTU"
		lower = "abcdefghijlmnoprstuv"
		digit = "0123456"
	)
	return "Wq!7Zk!" +
		upper[number%len(upper):][:1] +
		lower[number/len(upper)%len(lower):][:1] +
		digit[number/len(upper)/len(lower)%len(digit):][:1]
}

func distinctLetters(number int) string {
	const letters = "ABCDEFGHJKLMNPRSTUVX"
	var text strings.Builder
	for range 3 {
		text.WriteByte(letters[number%len(letters)])
		number /= len(letters)
	}
	return text.String()
}

func assertNoReportShowsAPassword(
	t *testing.T, files map[string]string, fewest, most int,
) {
	t.Helper()
	dir := writeTree(t, files)
	for _, format := range []string{"terminal", "json", "sarif"} {
		t.Run(format, func(t *testing.T) {
			t.Parallel()
			got := portia(t, dir, "scan", "--format", format, ".")
			assert.Equal(t, 0, got.code, got.stderr)
			for _, output := range []string{got.stdout, got.stderr} {
				for line := range strings.Lines(output) {
					for _, piece := range onlyInPasswords {
						assert.NotContains(t, line, piece)
					}
				}
			}
			if format == "json" {
				var report struct {
					Summary struct {
						Findings int `json:"total_findings"`
					}
				}
				require.NoError(t, json.Unmarshal([]byte(got.stdout), &report))
				assert.GreaterOrEqual(t, report.Summary.Findings, fewest)
				assert.LessOrEqual(t, report.Summary.Findings, most)
			}
		})
	}
}

func TestNoReportShowsAPasswordNextToAFinding(t *testing.T) {
	t.Parallel()

	lines := []string{
		`echo -e "ONE\nTWO\nTWO" | passwd`,
		`printf 'ONE\nTWO\nTWO\n' | passwd deploy`,
		`echo "ONE" | sudo -S sh -c 'echo "TWO" | passwd --stdin bob'`,
		"# user and password:\n'qa-user01', 'ONE', 'TWO',",
		"# Set it:\n\"mysqladmin\", \"-u\", \"root\", \"password\", \"ONE\",",
		"The user and password are `qa-user01` / `ONE`, not `TWO`.",
		"Log in with the user and password `qa-user01` / `ONE`.",
		"<dt>User / Password</dt>\n<dd>qa-user01 / ONE</dd>",
		`realm.setUserPassword("qa-user01", "ONE");`,
		`rabbitmqctl change_password "qa-user01" "ONE"`,
		`curl -x http://proxy:3128 -U app:ONE -u bob:TWO https://acme.io`,
		`mysqladmin -u root -pONE password TWO`,
		`mysql -uroot -pONE -e "CREATE USER 'b'@'%' IDENTIFIED BY 'TWO';"`,
		`redis-cli -a ONE CONFIG SET requirepass TWO`,
		`smbclient //files/x -U bob%ONE --password TWO`,
		`keytool -storepass ONE -keypass TWO`,
		`ldappasswd -D cn=admin -w ONE -s TWO uid=bob`,
		`DB_PASSWORD=ONE REDIS_PASSWORD=TWO ./run.sh`,
		`password: ONE # was TWO`,
		`password = "ONE"  # TODO: change, was "TWO"`,
		`user, password = "ONE", "TWO"`,
		`{"old_password":"ONE","new_password":"TWO"}`,
		`{user: bob, password: ONE}, {user: eve, password: TWO}`,
		`<password>ONE</password><password>TWO</password>`,
		`<td>Password</td><td>ONE</td><td>Password</td><td>TWO</td>`,
		`| Password | ONE | TWO |`,
		`the password is "ONE" and the passphrase is "TWO"`,
		`f("password", "ONE", "db_password", "TWO")`,
		`page.fill("#password", "ONE"); page.fill("#password2", "TWO")`,
		`Server=a;Password=ONE;Server=b;Password=TWO;`,
		`https://bob:ONE@a.acme.io,https://eve:TWO@b.acme.io`,
		`https://acme.io/pw?old_password=ONE&new_password=TWO`,
		`sed -i 's/password=ONE/password=TWO/' .env`,
		`ALTER USER bob IDENTIFIED BY 'ONE' REPLACE 'TWO';`,
		`username/password: bob/ONE or eve/TWO`,
		`DB_PASSWORD=ONE'TWO`, `tool --password 'ONE'"'"'TWO' --user bob`,
		`tool --pw ONE --api-key AKIAQWERTYUIOPASDFGH --pin TWO`,
		`login("ONE", "AKIAQWERTYUIOPASDFGH", "TWO")`,
		`(("bob", "ONE"), "0a721bdc92f27d7fb23b87a445ec562f", "TWO"),`,
		`API_TOKEN="bob@acme.io:ONE"`,
	}
	kinds := []string{
		"Wq!7DIFFERENTZk!", "qzhorseDIFFERENTqz", "qz horse DIFFERENT qz",
		"qz7Kx9DIFFERENTqz}", "qz7(Kx9DIFFERENTqz", "qz7Kx9'DIFFERENTqz",
	}
	password := func(kind string, number int) string {
		return strings.Replace(kind, "DIFFERENT", distinctLetters(number), 1)
	}

	files := make(map[string]string)
	for _, line := range lines {
		for _, one := range kinds {
			for _, two := range kinds {
				number := len(files)
				files[fmt.Sprintf("%04d.txt", number)] = strings.NewReplacer(
					"ONE", password(one, 2*number),
					"TWO", password(two, 2*number+1),
				).Replace(line) + "\n"
			}
		}
	}
	assertNoReportShowsAPassword(t, files, len(files)/2, 2*len(files))
}

func TestNoReportShowsAPasswordWhateverStandsAboveIt(t *testing.T) {
	t.Parallel()

	above := []string{
		"# Database password:", "    // Admin password:", "/* password:",
		"password:", "PASSWORD=", "const password =", "password = (",
		"# JWT secret:", "client_secret:", "token:", "  .env: |",
		"password: |", "client_secret: >-", "- --password", `"--password",`,
		"- name: DB_PASSWORD", `  "adminPassword": {`, "<name>password</name>",
		"<th>Password</th>", "The password is:", `tool --password \`,
		`curl https://acme.io \`, `sed -i "s/a/b/" \`,
	}
	keys := []string{
		"db_password", "DB_PASSWORD", "adminPassword", "mysql_password",
		"smtpPassword", "keystorePassword", "ansible_password",
		"client_secret",
	}
	forms := []string{
		`    "KEY": "VALUE",`, `    'KEY' => 'VALUE',`, "KEY=VALUE",
		"  KEY: VALUE", `KEY = "VALUE";`, "<KEY>VALUE</KEY>",
	}
	const tooSimple = `    "KEY": "ro!ot",`

	files := make(map[string]string)
	for _, line := range above {
		for _, key := range keys {
			for _, form := range forms {
				name := fmt.Sprintf("%04d.txt", len(files))
				files[name] = line + "\n" + strings.NewReplacer(
					"KEY", key, "VALUE", distinctPassword(len(files)),
				).Replace(form) + "\n"
			}
		}
	}
	findings := len(files)
	for _, line := range above {
		for _, key := range keys {
			name := fmt.Sprintf("%04d.txt", len(files))
			files[name] = line + "\n" +
				strings.Replace(tooSimple, "KEY", key, 1) + "\n"
		}
	}
	assertNoReportShowsAPassword(t, files, findings, findings)
}

func TestNoReportShowsTheEndOfAPasswordWithMoreInFrontOfIt(t *testing.T) {
	t.Parallel()

	files := make(map[string]string)
	for _, form := range []string{
		"USER_PASS=administrator:VALUE", `userpwd: "administrator:VALUE"`,
		"CURLOPT_USERPWD => 'administrator:VALUE',",
		`openssl enc -aes-256-cbc -pass "pass:VALUE" -in a -out b`,
		`apksigner sign --ks a.jks --ks-pass "pass:VALUE" a.apk`,
		`.password("{noop}VALUE")`, "password = 'Basic VALUE'",
		"password=plain:VALUE", "export PASSWORD=VALUE;./run.sh",
		"password: VALUE.", `password: '"VALUE"'`,
	} {
		name := fmt.Sprintf("%02d.txt", len(files))
		files[name] = strings.Replace(
			form, "VALUE", distinctPassword(len(files)), 1,
		) + "\n"
	}
	assertNoReportShowsAPassword(t, files, len(files), len(files))
}

func TestAReportShowsTheEndsOfAKeyButNotOfAPassword(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		".env": "KEY=AKIAQWERTYUIOPASDFGH\nDB_PASSWORD=Winter-2024-Rain-24!\n",
	})
	const key, password = "AKIA************DFGH", "********************"
	for format, shown := range map[string][]string{
		"terminal": {"KEY=" + key + "\n", "DB_PASSWORD=" + password + "\n"},
		"json":     {`"secret": "` + key + `"`, `"secret": "` + password + `"`},
	} {
		got := portia(t, dir, "scan", "--format", format, ".")
		for _, text := range shown {
			assert.Contains(t, got.stdout, text)
		}
	}
}

func TestAReportShowsNothingOfTheLinesAroundAFinding(t *testing.T) {
	t.Parallel()

	files := make(map[string]string)
	for _, form := range []string{
		"# Winter! was the old one, now the password:\n\"VALUE\"",
		"curl https://bob:ro!ot@acme.io/api \\\n  -u bob:VALUE",
		"{\"old\": \"ro!ot\", \"name\": \"DB_PASSWORD\",\n  \"value\": \"VALUE\"",
		"<setting old=\"ro!ot\" name=\"Password\">\n  <value>VALUE</value>",
		"- name: DB_PASSWORD\n  value: VALUE\n- password: ro!ot",
		"password: ro!ot\nadmin_password: VALUE\nother_password: ro!ot",
	} {
		name := fmt.Sprintf("%02d.txt", len(files))
		files[name] = strings.Replace(
			form, "VALUE", distinctPassword(len(files)), 1,
		) + "\n"
	}
	assertNoReportShowsAPassword(t, files, len(files), len(files))
}
