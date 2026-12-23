/*
©AngelaMos | 2026
assignment_test.go

Tests for the patterns of rules/assignment.go as the detector applies them

Each line has VALUE in the place of the password. A finding that is not exactly
the password is a failure too. It has another hash, so a breach lookup would
call a known password clean.

Tests:
  A password is found in connection strings, query strings, XML, SQL, shell
    commands, Docker files, YAML, JSON, Markdown, and code
  So is one that a command takes without a name for it, in an option that is
    among the 20 arguments behind the command. A separator only ends the command
    outside of quotes. Where only a password can stand, it can be any text in
    quotes
  A password in a URL stands before the host, so the query and the fragment are
    not a part of it. It can have a question mark or a hash sign in it itself,
    but what follows a port is a query or a list, also if a variable stands in
    the place of the port. The tag of a pinned image is no password
  A connection string or a query string needs no digit in the password
  Every password in a list of parameters is found, not only the first one
  A value that is itself a list of parameters is reported as a whole
  A password at the end of a line may have brackets, commas, and semicolons in
    it
  Unquoted code is not a password: calls, types, and names in lists. Neither is
    the code between two strings of a query or command that is put together
  Short names such as DB_PASS and numbered ones such as password2 count as well,
    and a passphrase may be several words. A sentence after "pass" is no
    password, and neither is the address behind proxy_pass or a prompt
  Variables, commands, and template expressions are not passwords
  Neither are the other options of a command that takes a password, the options of
    the next command, what is only called a bundle, and a description such as
    api_token in a command or a URL
  Labels of a form are not passwords, also if XML writes them with an entity or
    if their language has no blanks between words. A letter that is written as an
    escape is a letter, although it has digits in it
  The name of a secret at AWS and the public key token of a .NET assembly are
    not secrets
*/

package engine

import (
	"fmt"
	"html"
	"math/rand/v2"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/portia/internal/rules"
	"github.com/CarterPerez-dev/portia/pkg/types"
)

const (
	passwordRule   = "generic-password"
	randomPassword = "xK9mP2vL5nQ8jR3t"
	humanPassword  = "Winter2024!"
)

func secretsByRule(text string) map[string][]string {
	secrets := make(map[string][]string)
	for _, f := range builtinDetector().Detect(types.Chunk{
		Content: text, FilePath: "app.txt", LineStart: 1,
	}) {
		secrets[f.RuleID] = append(secrets[f.RuleID], f.Secret)
	}
	return secrets
}

func secretsOf(ruleID, line string) []string {
	return secretsByRule(line)[ruleID]
}

func TestPasswordsAreFoundHoweverTheyAreWritten(t *testing.T) {
	t.Parallel()

	for format, lines := range map[string][]string{
		"connection string": {
			`Server=db;User Id=sa;Password=VALUE;Encrypt=True`,
			`Server=db;User Id=sa;Password=VALUE;Trusted Connection=False`,
			`Server=db;User Id=sa;Password=VALUE;`,
			`Server=db;Uid=sa;Pwd=VALUE`,
			`Password=VALUE;Server=db;User Id=sa`,
			`APP_DB=Password=VALUE;Server=db`,
			`"Password=VALUE;Encrypt=True;User=sa;Server=db"`,
			`"Password=VALUE;Persist Security Info=True;User ID=sa"`,
			`environment=DB_PASSWORD=VALUE,DB_HOST=db`,
			`"Redis": "cache:6379,password=VALUE,ssl=True,abortConnect=False"`,
			`"A": "Host=db;Username=app;Password=VALUE;Database=app",`,
			`conn = "Server=db;User Id=sa;Password=VALUE;";`,
			"dsn := `server=db;user id=sa;password=VALUE`,",
			`url = "jdbc:sqlserver://db;user=sa;password=VALUE;encrypt=true"`,
			`<add name="A" connectionString="Server=db;Password=VALUE;App=x"/>`,
			`<add connectionString="Server=db;Password=&quot;VALUE&quot;;"/>`,
			`<connectionString>Server=db;Pwd=VALUE</connectionString>`,
			`psycopg2.connect("host=db user=app password=VALUE dbname=app")`,
			`&quot;Server=db;User Id=sa;Password=VALUE&quot;`,
			`&lt;c&gt;Server=db;User Id=sa;Password=VALUE&lt;/c&gt;`,
			"Set `Server=db;User Id=sa;Password=VALUE` first.",
			`The database is up (Server=db;User Id=sa;Password=VALUE)`,
		},
		"query string": {
			`url=jdbc:mysql://db/app?user=root&password=VALUE&useSSL=false`,
			`<url>jdbc:mysql://db?a=b&amp;password=VALUE&amp;ssl=false</url>`,
			`curl -d "user=bob&password=VALUE&lang=en" https://acme.io/login`,
			`[log in](https://acme.io/login?user=bob&password=VALUE)`,
			`https://acme.io/#/login?user=bob&password=VALUE&lang=en`,
			`https://acme.io/callback#password=VALUE&state=x1`,
			`https://acme.io/login?user=bob&password=VALUE#top`,
			`[log in](https://acme.io/login?password=VALUE#form)`,
			`<a href="https://acme.io/?a=b&amp;password=VALUE#top">log in</a>`,
		},
		"XML": {
			`<password>VALUE</password>`,
			`<server><id>nexus</id><password>VALUE</password></server>`,
			`<ns2:Password Type="PasswordText">VALUE</ns2:Password>`,
			`<password><![CDATA[VALUE]]></password>`,
			`<entry key="password">VALUE</entry>`,
			`<property name="hibernate.connection.password">VALUE</property>`,
			`<property name="password" value="VALUE"/>`,
			`<property value="VALUE" name="db.password"/>`,
			`<input value='VALUE' type='hidden' name='password'>`,
			`<add key="Password" value="VALUE" />`,
			`<input type="password" name="pw" value="VALUE"/>`,
			`<setting name="Password"><value>VALUE</value></setting>`,
			`<AdministratorPassword><Value>VALUE</Value></AdministratorPassword>`,
			`<key>password</key><string>VALUE</string>`,
			`<param-name>password</param-name><param-value>VALUE</param-value>`,
			`<a b="&lt;password&gt;VALUE&lt;/password&gt;"/>`,
			`<div data-app="{&quot;password&quot;:&quot;VALUE&quot;}"></div>`,
		},
		"SQL": {
			`SET PASSWORD FOR 'app'@'%' = 'VALUE';`,
			`CREATE LOGIN [app] WITH PASSWORD=N'VALUE', DEFAULT_DATABASE=[db]`,
			`CREATE USER app WITH PASSWORD 'VALUE';`,
			`ALTER USER postgres WITH ENCRYPTED PASSWORD 'VALUE';`,
			`DECLARE @password NVARCHAR(50) = N'VALUE';`,
			`v_password VARCHAR2(30) := 'VALUE';`,
			"UPDATE `users` SET `password`='VALUE' WHERE id=1;",
			`UPDATE [Users] SET [Password] = 'VALUE' WHERE Id = 1`,
			`SET PASSWORD FOR 'bob'@'localhost' = PASSWORD('VALUE');`,
			`UPDATE wp_users SET user_pass = MD5('VALUE') WHERE ID = 1;`,
			`UPDATE users SET password = crypt('VALUE', gen_salt('bf'));`,
		},
		"shell": {
			`export DB_PASSWORD=VALUE; ./run.sh`,
			`DB_PASSWORD=VALUE;`,
			`tool --password VALUE --user bob`,
			`tool --db-password "VALUE" --user bob`,
			`DB_PASSWORD="${DB_PASSWORD:-VALUE}"`,
			`: ${DB_PASSWORD:=VALUE}`,
			`if [ "$PASSWORD" = "VALUE" ]; then`,
			`machine acme.io login bob password VALUE`,
			`New-LocalUser -Name bob -Password 'VALUE'`,
			`Connect-VIServer -Server vc -User bob -Password VALUE`,
			`keytool -list -keystore app.jks -storepass VALUE`,
			`jarsigner -keystore app.jks -storepass "VALUE" app.jar bob`,
			`gpg --batch --passphrase "VALUE" -c backup.tar`,
			`tool --db-pass 'VALUE' --user bob`,
			`openssl enc -aes-256-cbc -pass pass:VALUE -in backup.tar`,
			`  -pass=pass:VALUE`, `- --ks-pass=pass:VALUE`,
			`helm install db acme/db --set "auth.password=VALUE,auth.user=bob"`,
			`helm install db acme/db --set auth.password=VALUE,auth.user=bob`,
			`aws deploy --parameters ParameterKey=DBPassword,ParameterValue=VALUE`,
			`DB_PASSWORD ?= VALUE`, `DB_PASSWORD ?= "VALUE"`,
			`setx DB_PASSWORD VALUE`, `setenv DB_PASSWORD VALUE`,
			`set -gx DB_PASSWORD VALUE`, `config set --secret dbPassword VALUE`,
			`redis-cli config set requirepass VALUE`,
			`set DB_PASSWORD=VALUE&&node app.js`,
			`"start": "set DB_PASSWORD=VALUE&&node app.js",`,
			`tool --password VALUE; echo done`, `$(tool --password VALUE)`,
			`echo DB_PASSWORD=VALUE>> .env`, `(echo password: VALUE)> a.yml`,
			`@echo set DB_PASSWORD=VALUE>env.bat`,
			`tool --password VALUE>dump.sql`, `tool --password=VALUE> dump.sql`,
			`tool --password=VALUE<dump.sql`, `tool --password=VALUE|grep x`,
			`tool --password=VALUE; echo done`, `$(tool --password=VALUE)`,
			`aws ssm put-parameter --name /db/password --value VALUE --overwrite`,
			`aws ssm put-parameter --name "/db/password" --type SecureString ` +
				`--value "VALUE"`,
			`az keyvault secret set --vault-name v --name DbPassword --value VALUE`,
			`aws secretsmanager create-secret --name db-password ` +
				`--secret-string 'VALUE'`,
			`aws ssm put-parameter --name /db/password --type "SecureString" ` +
				`--overwrite --description 'for the app' --value 'VALUE'`,
			`az keyvault secret set --name db-password --vault-name prod ` +
				`--value VALUE`,
			`az keyvault secret set --name db-password` +
				strings.Repeat(` --tag x=1`, 20) + ` --value VALUE`,
			`gh secret set DB_PASSWORD --body "VALUE"`,
			`SSHPASS='VALUE' sshpass -e ssh bob@acme.io`,
			`Set-Variable -Name password -Value "VALUE"`,
			`Set-ItemProperty $path "DefaultPassword" -Type String -Value 'VALUE'`,
			`reg add HKLM\Winlogon /v DefaultPassword /t REG_SZ /d VALUE /f`,
			`git config --global user.password VALUE`,
			`npm config set //registry.npmjs.org/:_password VALUE`,
			`echo 'mysql mysql/root_password password VALUE' | sudo debconf`,
			`debconf <<< "mysql mysql/root_password_again password VALUE"`,
			`app app/mysql/app-pass password VALUE`,
			`d-i passwd/root-password password VALUE`,
		},
		"server": {
			`SetEnv DB_PASSWORD VALUE`,
			`    fastcgi_param  DB_PASSWORD  VALUE;`,
			`env[DB_PASSWORD] = VALUE`, `php_value[db.password] = "VALUE"`,
			`requirepass "VALUE"`,
		},
		"Docker": {
			`ENV MYSQL_ROOT_PASSWORD VALUE`,
			`      - "POSTGRES_PASSWORD=VALUE"`,
			`      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-VALUE}`,
			`    command: ["app", "--password", "VALUE"]`,
			`    command: ["keytool", "-list", "-storepass", "VALUE"]`,
			`    command: redis-server --requirepass VALUE`,
			`    command: [redis-server, --requirepass, VALUE]`,
			`    args: [--password, VALUE, --user, bob]`,
			`      POSTGRES_PASSWORD: &pw VALUE`,
			`      POSTGRES_PASSWORD: &pw "VALUE" # for both`,
			`    environment: {POSTGRES_PASSWORD: &pw VALUE}`,
		},
		"YAML and settings": {
			`{user: bob, password: VALUE}`,
			`{password: VALUE, user: bob}`,
			`- {name: DB_PASSWORD, value: "VALUE"}`,
			`- {name: DB_PASSWORD, value: VALUE}`,
			`spring.datasource.password=${DB_PASSWORD:VALUE}`,
			`password = VALUE ; rotate me`,
			`password = VALUE;`,
			`password VALUE;`,
			`password: {{ .Values.db.password | default "VALUE" }}`,
			`password: {{ default "VALUE" .Values.db.password | quote }}`,
			`password: {{ "VALUE" | b64enc | quote }}`,
			`password: "{{ db_password | default('VALUE') }}"`,
			`password: "{{ 'VALUE' | password_hash('sha512') }}"`,
		},
		"JSON": {
			`{"name": "DB_PASSWORD", "value": "VALUE"}`,
			`{"value": "VALUE", "secure": true, "name": "DB_PASSWORD"}`,
			`[{"ParameterKey": "DBPassword", "ParameterValue": "VALUE"}]`,
			`{"adminPassword": {"value": "VALUE"}}`,
			`"body": "{\"user\":\"bob\",\"password\":\"VALUE\"}"`,
			`    "password = \"VALUE\"\n",`,
			`    "password=VALUE\n",`,
			`7,"{""user"":""bob"",""password"":""VALUE""}"`,
			`{"name": "DB_PASSWORD", "slot": false, "value": "VALUE"}`,
			`"password": {"type": "string", "default": "VALUE"}`,
		},
		"Markdown": {
			"- Password: `VALUE`",
			`**Password:** VALUE`, `**Password: VALUE**`,
			`- Password: **VALUE**`, `**Password**: *VALUE*.`,
			`**User: bob / Password: VALUE** (demo)`,
			`**DB_PASSWORD=VALUE**`, `User/password: bob/VALUE`,
			`**Username/Password:** bob / VALUE`,
			`Password: VALUE<br>`,
			"Set `password: VALUE` first.",
			"The default password is `VALUE`.", `The password is: "VALUE"`,
			"Log in as `admin` with the password `VALUE`.",
			`Log in as "admin" with the password "VALUE".`,
			`| Password | VALUE |`, `|password|VALUE|`, `| Password: | VALUE |`,
			"| `DB_PASSWORD` | `VALUE` | for the database |",
			`| **Root password** | VALUE |`,
		},
		"HTML": {
			`<b>Password:</b> VALUE`, `<b>Password</b>: VALUE<br>`,
			`<li><strong>Password:</strong> <code>VALUE</code></li>`,
			`<p class="x">Password: <span class="mono">VALUE</span></p>`,
			`<tr><td>Password</td><td>VALUE</td></tr>`,
			`<tr><td><b>Password</b></td><td class="x"><i>VALUE</i></td></tr>`,
			`<tr><th>Password:</th><td class="x"><code>VALUE</code></td></tr>`,
			`<dt>Password</dt><dd>VALUE</dd>`,
			`<strong>Password:</strong>&nbsp;VALUE`,
			"  <th>Password</th>\n  <td>VALUE</td>",
			"<dt>Password</dt>\n<dd><code>VALUE</code></dd>",
			"<td>Password</td>\n<td>VALUE</td>",
		},
		"code": {
			`define('DB_PASSWORD', 'VALUE');`,
			`props.setProperty("db.password", "VALUE");`,
			`password = os.environ.get("DB_PASSWORD", "VALUE")`,
			`parser.add_argument("--password", default="VALUE")`,
			`parser.add_argument('--password', type=str, default='VALUE')`,
			`variable "db_password" { default = "VALUE" }`,
			`const password = process.env.DB_PASSWORD || 'VALUE';`,
			`var pw = Environment.GetVariable("DB_PASSWORD") ?? "VALUE";`,
			`password = os.getenv("DB_PASSWORD") or "VALUE"`,
			`dataSource.setPassword("VALUE");`,
			`storePassword "VALUE"`,
			`#define DB_PASSWORD "VALUE"`,
			`if password == "VALUE":`,
			`if (password.equals("VALUE")) {`,
			`if (strcmp(password, "VALUE") == 0) {`,
			`strcpy((char *)config.sta.password, "VALUE");`,
			`password = b"VALUE"`, `const char *password = u8"VALUE";`,
			`string password = @"VALUE";`,
			`let password = String::from("VALUE");`,
			`password: SecretStr = SecretStr("VALUE")`,
			`password: str = Field(default="VALUE")`,
			`public string Password { get; set; } = "VALUE";`,
			`password <- "VALUE"`,
			"const password = `VALUE`;",
			`config[:password] = 'VALUE'`, `config[CONF_PASSWORD] = "VALUE"`,
			`return {CONF_USER: "bob", [CONF_PASSWORD]: "VALUE"}`,
			`$cfg{password} = "VALUE";`, `$ENV{DB_PASSWORD} || 'VALUE'`,
			`$password = getenv('DB_PASSWORD') ?: 'VALUE';`,
			`Map.of("username", "bob", "password", "VALUE")`,
			`Map.of("url", "jdbc:h2:mem", "user", x.name(), "password", "VALUE")`,
			`new KeyValuePair<string, string>("password", "VALUE")`,
			`new() { { "username", "bob" }, { "password", "VALUE" } };`,
			`    "password", "VALUE",`, `    "db.password", "VALUE");`,
			`mapOf("username" to "bob", "password" to "VALUE")`,
			`Map("username" -> "bob", "password" -> "VALUE")`,
			`factory.setKeyStorePassword("VALUE");`,
			`'password' => Hash::make('VALUE'),`,
			`password: await bcrypt.hash('VALUE', 10),`,
			`password=generate_password_hash("VALUE")`,
			`password_hash = hash_password("VALUE")`,
			`password_hash = make_password("VALUE")`,
			`User(name="bob", password_hash=generate_password_hash("VALUE"))`,
			`passwordHash: await bcrypt.hash('VALUE', 10),`,
			`$password_hash = password_hash("VALUE", PASSWORD_DEFAULT);`,
			`password_digest: BCrypt::Password.create("VALUE"),`,
			`password := []byte("VALUE")`, `Password: []byte("VALUE"),`,
			`MasterUserPassword: aws.String("VALUE"),`,
			`Password: gitlab.Ptr("VALUE"),`, `Password: ptr.To("VALUE"),`,
			`password: Some("VALUE".to_string()),`,
			`password: Some(String::from("VALUE")),`,
			`password: Secret::new("VALUE".to_string()),`,
			`masterUserPassword: SecretValue.unsafePlainText('VALUE'),`,
			`password: SecretStr = Field(default=SecretStr("VALUE"))`,
			`password = urllib.parse.quote_plus("VALUE")`,
			`password = hashlib.sha256(b"VALUE").hexdigest()`,
			`password := url.QueryEscape("VALUE")`,
			`password = URLEncoder.encode("VALUE", StandardCharsets.UTF_8);`,
			`$password = rawurlencode('VALUE');`,
			`$password = base64_encode('VALUE');`,
			`password = base64.b64decode("VALUE")`,
			`Password: base64.StdEncoding.EncodeToString([]byte("VALUE")),`,
			`password: btoa('VALUE'),`, `const password = atob("VALUE");`,
			`password = str("VALUE")`,
			`password = Convert.ToBase64String(Encoding.UTF8.GetBytes("VALUE"));`,
			`.password(passwordEncoder().encode("VALUE"))`,
			`user.setPassword(new BCryptPasswordEncoder().encode("VALUE"));`,
			`password: BCrypt::Password.create("VALUE"),`,
			`password = Digest::SHA256.hexdigest("VALUE")`,
			`String password = new String("VALUE");`,
			`std::string password = std::string("VALUE");`,
			`password = bytes("VALUE", "utf-8")`,
			`password = sensitive("VALUE")`,
			`password: pulumi.secret("VALUE"),`,
			`password: Optional.of("VALUE"),`,
			`$password = md5('VALUE');`, `wchar_t password[] = L"VALUE";`,
			`password ||= "VALUE"`, `password ??= "VALUE";`,
			`password: <%= ENV.fetch("DB_PASSWORD") { "VALUE" } %>`,
			`env::var("DB_PASSWORD").unwrap_or_else(|_| "VALUE".to_string())`,
			`Optional.of(getenv("DB_PASSWORD")).orElse("VALUE")`,
			`password: { type: String, default: 'VALUE' },`,
			`await page.fill('#password', 'VALUE');`,
			`await page.fill('input[name="password"]', 'VALUE');`,
			`cy.get('[name=password]').type('VALUE')`,
			`await page.getByLabel('Password').fill('VALUE');`,
			`driver.findElement(By.id("password")).sendKeys("VALUE");`,
			`curl_setopt($ch, CURLOPT_PASSWORD, "VALUE");`,
			`props.put(SslConfigs.SSL_KEYSTORE_PASSWORD_CONFIG, "VALUE");`,
			`editor.putString(KEY_PASSWORD, "VALUE");`,
			`@click.option("--password", "-p", default="VALUE")`,
			`flags.StringVarP(&password, "password", "p", "VALUE", "to log in")`,
			`buildConfigField "String", "DB_PASSWORD", "\"VALUE\""`,
			`buildConfigField("String", "DB_PASSWORD", "\"VALUE\"")`,
		},
	} {
		t.Run(format, func(t *testing.T) {
			t.Parallel()
			assertFinds(t, passwordRule, randomPassword, lines)
			assertFinds(t, passwordRule, humanPassword, lines)
		})
	}
}

func TestNoVariableInTheBracketsOfAFunctionHasADigitAndASymbol(t *testing.T) {
	t.Parallel()

	for _, password := range []string{
		humanPassword, "P@ssw0rd-Bob", "1qaz!xsw2WSX", "Winter#2024x",
		"!Falcon-River7", "winter#2024x", "Winter@2024", "P@ssw0rd.x1",
	} {
		assertFinds(t, passwordRule, password, []string{
			`password = obfuscate("VALUE")`,
			`"password": this.vault.seal(this.utf8('VALUE')),`,
			`config['password'] = await wrap(u"VALUE")`,
			`store.setPassword(key.wrap("VALUE"));`,
			`props.put("password", cipher.wrap("VALUE"));`,
			`password = ("VALUE")`,
		})
	}
	for _, line := range []string{
		`password = getenv("DB_PASSWORD1")`, `password = $("#password1").val()`,
		`password = page.locator("#new-password-1").inputValue()`,
		`password = document.querySelector("input#exampleInputPassword1").value`,
		`password1 = page.locator("input#id_password1")`,
		`password = getpass("root@192.168.1.10")`,
		`password = getpass("root@10.0.0.17:22")`,
		`token = client.login("deploy@web01.acme.io")`,
		`token = create_access_token("user1@example.com")`,
		`password = fmt.Sprintf("Pwd!%d-%s-x", number, name)`,
		`password = Regex("^[a-z0-9!]{8,}$").find(text1)`,
		`password = load("secrets/password1!.txt")`,
		`password_hash = "$2b$12$KIXQm1o0C3xW2T1Yk1bYQe"`,
		`password_hash = hash('sha256', $password1);`,
		`const token = new URLSearchParams("code=1&state=2x").get("code");`,
	} {
		assert.Empty(t, detect(line), line)
	}
}

var linesAbove = []string{
	"# Database password:", "password:", "PASSWORD=", "const password =",
	"password = (", "# JWT secret:", "access_token:", "  .env: |",
	"password: |", "client_secret: >-", "- --password", `"--password",`,
	"- name: DB_PASSWORD", `  "adminPassword": {`, "<name>password</name>",
	"<th>Password</th>", `tool --password \`, `curl https://acme.io \`,
	`sed -i "s/a/b/" \`, `  --name db-password \`,
}

func assertFinds(t *testing.T, ruleID, value string, lines []string) {
	t.Helper()
	for i, line := range lines {
		text := strings.Replace(line, "VALUE", value, 1)
		secrets := secretsByRule(text)
		assert.Equal(t, []string{value}, secrets[ruleID], text)

		above := linesAbove[(i+len(value))%len(linesAbove)] + "\n"
		assert.Equal(t, secrets, secretsByRule(above+text),
			"the line above changes what is found in %q", above+text)
	}
}

func TestPasswordsInCommandsNeedNoName(t *testing.T) {
	t.Parallel()

	lines := []string{
		`CREATE USER bob IDENTIFIED BY 'VALUE';`,
		`CREATE USER 'b' IDENTIFIED WITH mysql_native_password BY 'VALUE';`,
		`CREATE USER bob IDENTIFIED BY VALUE;`,
		`GRANT ALL ON app.* TO 'bob'@'%' IDENTIFIED BY 'VALUE';`,
		`curl -u bob:VALUE https://acme.io`,
		`curl -sf --user "bob:VALUE" https://acme.io`,
		`curl -sku bob:VALUE https://acme.io`,
		`curl -XPOST -su "bob:VALUE" https://acme.io`,
		`curl -ubob:VALUE -T app.tar https://acme.io`,
		`curl --ntlm -u 'CORP\bob:VALUE' https://acme.io`,
		`curl -u :VALUE https://acme.io`,
		`curl.exe --proxy-user bob:VALUE -x proxy:3128 https://acme.io`,
		`curl -H "Accept: a/b; q=1" -u bob:VALUE https://acme.io`,
		`curl --header='X: a | b' -d 'a & b' -u "bob:VALUE" https://acme.io`,
		`"curl -H \"Accept: a/b; q=1\" -u bob:VALUE https://acme.io"`,
		`curl -u bob:"VALUE" https://acme.io`,
		`curl -u 'bob':'VALUE' https://acme.io`,
		`curl https://acme.io -u bob:VALUE|jq .`,
		`subprocess.run(["curl", "-s", "-u", "bob:VALUE", url])`,
		`mysql -h db -u root -pVALUE app`,
		`mysql -e 'SELECT 1; SELECT 2' -u root -pVALUE app`,
		`mysqldump -uroot -p'VALUE' app > app.sql`,
		`test: ["CMD", "mysqladmin", "ping", "-u", "root", "-pVALUE"]`,
		`sshpass -p 'VALUE' ssh bob@acme.io`,
		`command: ["sshpass", "-p", "VALUE", "ssh", "bob@acme.io"]`,
		`"deploy": "sshpass -p \"VALUE\" ssh bob@acme.io",`,
		`docker login -u bob -p VALUE registry.acme.io`,
		`mongosh --port 27017 -u root -p VALUE --eval "db.stats()"`,
		`test: /opt/bin/sqlcmd -S localhost -U sa -P "VALUE" -Q "SELECT 1"`,
		`redis-cli -h redis -p 6379 -a VALUE ping`,
		`test: ["CMD", "redis-cli", "-a", "VALUE", "ping"]`,
		`ldapsearch -x -a always -D "cn=admin,dc=acme" -w VALUE`,
		`TOKEN=$(curl -s https://acme.io/token -u bob:VALUE)`,
		`mysql -uroot -pVALUE; echo done`,
		`echo "bob:VALUE" | sudo chpasswd`,
		`echo -e "bob:VALUE" | chpasswd`,
		`printf 'bob:VALUE\n' | /usr/sbin/chpasswd`,
		`chpasswd <<< "bob:VALUE"`,
		`echo 'VALUE' | passwd --stdin root`,
		`echo VALUE | sudo passwd --stdin bob`,
		`printf 'VALUE\n' | /usr/bin/passwd --stdin bob`,
		`echo -e "Autumn2023!x\nSpring2025!y\nVALUE" | passwd`,
		`$pw = ConvertTo-SecureString "VALUE" -AsPlainText -Force`,
		`ConvertTo-SecureString -AsPlainText 'VALUE' -Force`,
		`ConvertTo-SecureString -AsPlainText -Force -String "VALUE"`,
		`ConvertTo-SecureString("VALUE") -AsPlainText -Force`,
		`ConvertTo-SecureString VALUE -AsPlainText -Force`,
		`$pw = "VALUE" | ConvertTo-SecureString -AsPlainText -Force`,
		`BUNDLE_GEMS__ACME__IO: "deploy:VALUE"`,
	}
	assertFinds(t, "command-password", randomPassword, lines)
	assertFinds(t, "command-password", humanPassword, lines)

	const phrase = "correct horse battery"
	assertFinds(t, "command-password", phrase, []string{
		`ConvertTo-SecureString "VALUE" -AsPlainText -Force`,
		`ConvertTo-SecureString -String 'VALUE' -AsPlainText -Force`,
		`CREATE USER IF NOT EXISTS 'bob'@'%' IDENTIFIED BY 'VALUE';`,
		`ALTER USER bob IDENTIFIED WITH mysql_native_password BY "VALUE";`,
		`GRANT ALL PRIVILEGES ON *.* TO 'bob'@'%' IDENTIFIED BY 'VALUE';`,
		`curl -u "bob:VALUE" https://acme.io`,
		`mysql -uroot -p'VALUE' app`,
		`sshpass -p "VALUE" ssh bob@acme.io`,
		`docker login -u bob -p 'VALUE' registry.acme.io`,
		`echo "bob:VALUE" | chpasswd`,
		`printf 'bob:VALUE\n' | chpasswd`,
	})
	assertFinds(t, passwordRule, phrase, []string{
		`CREATE USER bob WITH PASSWORD 'VALUE';`,
		`CREATE ROLE bob WITH LOGIN ENCRYPTED PASSWORD 'VALUE' CREATEDB;`,
		`psql -c "ALTER USER postgres PASSWORD 'VALUE'"`,
		`SET PASSWORD FOR 'bob'@'%' = 'VALUE';`,
	})

	assert.Equal(t, []string{humanPassword}, secretsOf("command-password",
		`printf 'Autumn2023!x\nWinter2024!\nWinter2024!\n' | passwd bob`))
	assert.Equal(t, []string{randomPassword, humanPassword},
		secretsOf("command-password", "curl -u bob:"+randomPassword+
			" https://acme.io && curl -u bob:"+humanPassword+" https://b.io"))
	assert.Equal(t, []string{"abcd@12345", "qwert@12345"},
		secretsOf("command-password", "Set-ADAccountPassword -OldPassword "+
			`(ConvertTo-SecureString -AsPlainText "abcd@12345" -Force) `+
			"-NewPassword "+
			`(ConvertTo-SecureString -AsPlainText "qwert@12345" -Force)`))
}

func TestNobodyKnowsWhichOfTwoTextsInARowIsThePassword(t *testing.T) {
	t.Parallel()

	for _, line := range []string{
		"Log in with the user and password `qa-user01` / `Winter2024!`.",
		"The user and password `qa-user01`, `Winter2024!` are for tests.",
		"The user and password `qa-user01` and `Winter2024!` are for tests.",
		"Default username/password `qa-user01` `Winter2024!`",
		"Default login/password `qa-user01`:`Winter2024!`",
		"The default username/password is `qa-user01`/`Winter2024!`.",
		`The default username/password is: "qa-user01" / "Winter2024!".`,
		`Use the user and password "qa-user01" / "Winter2024!".`,
		`"help": "The user and password \"qa-user01\" / \"Winter2024!\"."`,
		`rabbitmqctl change_password "qa-user01" "Winter2024!"`,
		`rabbitmqctl change_password 'qa-user01' 'Winter2024!'`,
		`realm.setUserPassword("bob.smith@acme.io", "Winter2024!");`,
		`directory.resetPassword( "qa-user01" , "Winter2024!" );`,
		`store.set_password('qa-user01', 'Winter2024!')`,
		`keyring.set_password("qa-user01", "bob", "Winter2024!")`,
		`signInWithEmailAndPassword("qa1@acme.io", "Winter2024!");`,
		`ftp.setUserPass("qa-user01", "Winter2024!");`,
		`client.setSecret("acme-db-2024", "Winter2024!");`,
		`user.setPassword("Winter2024" + "-Rain!");`,
		`<tr><th>Login / Password</th><td>qa-user01 / Winter2024!</td></tr>`,
		`<b>User / Password:</b> qa-user01 / Winter2024!`,
		"<dt>User / Password</dt>\n<dd>qa-user01 / Winter2024!</dd>",
		"<td>User and password</td>\n<td>qa-user01</td><td>Winter2024!</td>",
		"// user and password:\n'qa-user01', 'Winter2024!',",
		"# Login and password:\n\"qa-user01\" \"Winter2024!\"",
		"# user, password:\n`qa-user01`, `Winter2024!`",
		"\"user\";\"password\":\n\"qa-user01\";\"Winter2024!\"",
		"USER_PASSWORD = (\n\"qa-user01\", \"Winter2024!\")",
	} {
		assert.Empty(t, detect(line), line)
	}

	assertFinds(t, passwordRule, humanPassword, []string{
		"Log in as `admin` with the password `VALUE` on `test.acme.io`.",
		"The password `VALUE` is for `bob`.", "with password `VALUE`, not `x1`",
		"The password `VALUE` or `s3cret` works.",
		`Log in as "admin" with the password "VALUE" on "test.acme.io".`,
		`echo 'the password "VALUE"'`, `say("the password 'VALUE' ", 1)`,
		`"help": "Log in with the password \"VALUE\"",`,
		"help = `Log in with the password \"VALUE\"`;",
		`tool --password "VALUE" "a.sql"`, `New-User -Password 'VALUE' 'bob'`,
		`user.setPassword("VALUE", 10);`, `f(password("VALUE"), "bob")`,
		"name: DB_PASSWORD\n\"value\": \"VALUE\"",
		`<tr><td>Password</td><td>VALUE (for tests)</td></tr>`,
		`<b>Password:</b> VALUE (for tests)`,
	})
	assertFinds(t, passwordRule, `Winter''2024!`, []string{
		"ALTER USER bob PASSWORD 'VALUE';", `user.setPassword('VALUE');`,
	})
	assertFinds(t, passwordRule, `Winter""2024!`, []string{
		`:setvar Password "VALUE"`,
	})
}

func TestTheFirstOfThreeArgumentsNamesThePassword(t *testing.T) {
	t.Parallel()

	for _, line := range []string{
		`keyring.set_password("my-app-2024", user, password)`,
		`keyring.set_password('service1', '', 'Winter2024!')`,
		`keyring.set_password( "server01" , None , os.environ["PW"])`,
		`keyring.set_password("my-app-2024", getpass.getuser(), password)`,
		`keyring.set_password("my-app-2024", accounts[0], password)`,
		`await keytar.setPassword("com.acme.app1", "", token);`,
		`client.setSecret("acme-db-2024", process.env.VALUE, { tags });`,
	} {
		assert.Empty(t, detect(line), line)
	}
	assertFinds(t, passwordRule, humanPassword, []string{
		`setPassword("VALUE")`, `setPassword("VALUE", salt)`,
		`setPassword("VALUE", salt, )`, `setPassword("VALUE", hash(a, b))`,
		`connectWithPassword("VALUE", host, port)`,
		`user.setPassword("VALUE", function (err, user) {`,
		`f(setPassword("VALUE"), a, b)`,
	})
}

func TestTheTagOfAFieldIsNoPassword(t *testing.T) {
	t.Parallel()

	for _, line := range []string{
		"UserPassword *Auth_UserPassword `protobuf:\"bytes,2,opt,proto3\"`",
		"Password HashedPassword `gorm:\"size:255\"`",
		"\tPassword Password `validate:\"min=8,max=72\"`",
	} {
		assert.Empty(t, detect(line), line)
	}
	assertFinds(t, passwordRule, `Winter"2024:x"`, []string{
		"Log in as `admin` with the password `VALUE`.",
	})
	assertFinds(t, passwordRule, `admin:"Winter2024!"`, []string{
		`password = 'VALUE'`, `DB_PASSWORD='VALUE'`,
	})
}

func TestAReplacementIsReadLikeTheLineItWrites(t *testing.T) {
	t.Parallel()

	assertFinds(t, passwordRule, humanPassword, []string{
		`sed -i 's/^DB_PASSWORD=.*/DB_PASSWORD=VALUE/' .env`,
		`sed -i "s/^password: .*$/password: VALUE/g" config.yml`,
		`sed -i 's/password = changeme/password = VALUE/' my.cnf`,
		`sed -i "s|^DB_PASSWORD=.*|DB_PASSWORD=VALUE|" .env`,
		`sed -i "s#^DB_PASSWORD=.*#DB_PASSWORD=VALUE#g" .env`,
		`sed -i 's@^DB_PASSWORD=.*@DB_PASSWORD=VALUE@' .env`,
		`sed -i 's~^DB_PASSWORD=.*~DB_PASSWORD=VALUE~' .env`,
		`sed -i 's%^DB_PASSWORD=.*%DB_PASSWORD=VALUE%' .env`,
		`sed -i 's,^DB_PASSWORD=.*,DB_PASSWORD=VALUE,' .env`,
		`sed -i s/^DB_PASSWORD=.*/DB_PASSWORD=VALUE/ .env`,
		`sed -i 's/^HOST=.*/HOST=db/;s/^PASSWORD=.*/PASSWORD=VALUE/' .env`,
		`sed -i '5s/.*/DB_PASSWORD=VALUE/' .env`,
		`sed -i '/^DB_PASSWORD/s/.*/DB_PASSWORD=VALUE/' .env`,
		`sed -i 's/^\(DB_PASSWORD=\).*/\1VALUE/' .env`,
		`sed -i -E 's/^(password\s*=\s*).*/\1VALUE/' my.cnf`,
		`sed -i 's/# requirepass foobared/requirepass VALUE/' redis.conf`,
		`sed -i 's/^requirepass .*/requirepass VALUE/' redis.conf`,
		`sed -i 's/<password>.*<\/password>/<password>VALUE<\/password>/' a`,
		`sed -i "/^DB_PASSWORD=/c\DB_PASSWORD=VALUE" .env`,
		`perl -i -pe 's/(password=).*/$1VALUE/' my.cnf`,
		`RUN perl -pi -e "s|password=.*|password=VALUE|" /etc/my.cnf`,
		`"setup": "sed -i 's/^DB_PASSWORD=.*/DB_PASSWORD=VALUE/' .env",`,
		"RUN sed -i \\\n    -e 's/^DB_HOST=.*/DB_HOST=db/' \\\n" +
			"    -e 's/^DB_PASSWORD=.*/DB_PASSWORD=VALUE/' /app/.env",
		"sed -i '\n  s/^DB_PASSWORD=.*/DB_PASSWORD=VALUE/\n' .env",
		`sed -i 's:^DB_PASSWORD=.*:DB_PASSWORD=VALUE:' .env`,
		`sed -i "s+^DB_PASSWORD=.*+DB_PASSWORD=VALUE+g" .env`,
		`sed -i 's,^DB_PASSWORD=.*,DB_PASSWORD=VALUE,g' .env`,
		`sed -i '/^DB_PASSWORD=/s/=.*/=VALUE/' .env`,
		`sed -i "/^db_password:/s|: .*|: 'VALUE'|" a.yml`,
		`sed -i 's/{{DB_PASSWORD}}/VALUE/' .env`,
		`sed "s|@@password@@|VALUE|g" app.tmpl`,
		`sed 's/\${DB_PASSWORD}/VALUE/' app.tmpl`,
	})
	assertFinds(t, passwordRule, randomPassword, []string{
		`sed -i 's!^DB_PASSWORD=.*!DB_PASSWORD=VALUE!g' .env`,
		`perl -pi -e 's!password=.*!password=VALUE!' my.cnf`,
	})
	assertFinds(t, passwordRule, "aB3(kL;9,x", []string{
		`sed -i 's/^DB_PASSWORD=.*/DB_PASSWORD=VALUE/' .env`,
	})
	assert.Equal(t, []string{"Autumn2023!", humanPassword},
		secretsOf(passwordRule,
			`sed -i 's/password=Autumn2023!/password=Winter2024!/' my.cnf`))

	const key = "wJalrXUtnFEMI7K7MDENG0bPxRfiCYzKq3Tn8Wd5"
	assertFinds(t, "aws-secret-access-key", key, []string{
		`sed -i 's/^AWS_SECRET_ACCESS_KEY=.*/AWS_SECRET_ACCESS_KEY=VALUE/' .env`,
	})
	assertFinds(t, "high-entropy-string", key, []string{
		`sed -i 's/^APP_SALT=.*/APP_SALT=VALUE/' .env`,
	})

	for _, line := range []string{
		`sed -i "s/DB_PASSWORD=.*/DB_PASSWORD=$MYSQL57_PASSWORD/" .env`,
		`sed -i "s/DB_PASSWORD=.*/DB_PASSWORD=${DB_PASSWORD_1}/" .env`,
		`sed -i 's/DB_PASSWORD=.*/DB_PASSWORD='"$DB_PASSWORD_1"'/' .env`,
		`sed -E 's/(password=)[^&]*/\1*******1/' access.log`,
		`sed 's/password=[0-9a-f]\{32\}/password=********/' access.log`,
		`sed -i 's#(IRC_PWD = ).+#\1\"$IRC_PWD_1\"#' master.cfg`,
		`sed 's/#PermitRootLogin prohibit-password/PermitRootLogin no/' a1`,
		`sed -i 's/get_password/get_password_v2/g;s/api_key/apiKeyV2/g' a.py`,
		`sed -i "/^DB_PASSWORD=/s/=.*/=$DB_PASSWORD_1/" .env`,
		`sed "s/{{DB_PASSWORD}}/$DB_PASSWORD_1/" app.tmpl`,
		`sed "s|__PASSWORD__|${DB_PASSWORD_1}|" app.tmpl`,
	} {
		assert.Empty(t, detect(line), line)
	}
}

func TestAnOptionBelongsToACommandWithin20Arguments(t *testing.T) {
	t.Parallel()

	for arguments, want := range map[int][]string{
		20: {randomPassword}, 21: nil,
	} {
		for _, command := range []string{
			"curl%s -u bob:VALUE", "mysql%s -pVALUE", "docker login%s -p VALUE",
		} {
			line := fmt.Sprintf(command, strings.Repeat(" -v", arguments))
			line = strings.Replace(line, "VALUE", randomPassword, 1)
			assert.Equal(t, want, secretsOf("command-password", line), line)
		}
	}
}

func TestAPasswordInAURLStandsBeforeTheHost(t *testing.T) {
	t.Parallel()

	assertFinds(t, "url-password", randomPassword, []string{
		`nats://app:VALUE@mq.acme.io?subject=@ops`,
		`url = https://bob:VALUE@git.acme.io#bob@acme.io`,
	})
	for _, password := range []string{
		"Zk3v#Q9xLm2Rt", "Zk3v?Q9xLm2Rt", "9k3v#Q9xLm2Rt", "#k3vQ9xLm2Rt",
	} {
		assertFinds(t, "url-password", password, []string{
			`url = https://bob:VALUE@git.acme.io/app.git`,
			`postgresql+psycopg2://app:VALUE@db/app`,
		})
	}
	for _, line := range []string{
		`open http://localhost:3000?redirect=bob.smith1980@acme.io`,
		`ws://localhost:8080#room=a1b2c3d4@acme`,
		`uses: docker://node:22.11.0-bookworm-slim@sha256:0a1b2c3d4e5f6071`,
	} {
		assert.Empty(t, secretsOf("url-password", line), line)
	}
}

func TestPasswordsInAURLAreFoundHoweverItIsWritten(t *testing.T) {
	t.Parallel()

	lines := []string{
		`create_engine("oracle+cx_oracle://app:VALUE@db:1521/?service_name=x")`,
		`create_engine("postgresql+psycopg_async://app:VALUE@db/app")`,
		`postgresql+pg8000://app:VALUE@/app?unix_sock=/cloudsql/a:b:c`,
		`url = "mongodb://bob:VALUE@" + process.env.MONGO_HOST + ":27017/a";`,
		`url = 'https://bob:VALUE@' + host`,
		"url = `https://bob:VALUE@` + host",
		"url = `amqp://bob:VALUE@${host}/`",
		`url = f"https://bob:VALUE@{host}/"`,
		`url = "amqp://a:VALUE@#{host}/"`,
		`let url = "https://bob:VALUE@\(host)/"`,
		`sql.Open("mysql", "root:VALUE@/app?parseTime=true")`,
		`sql.Open("mysql", "root:VALUE@(db:3306)/app")`,
		`sql.Open("mysql", "root:VALUE@tcp/app")`,
		`sql.Open("mysql", "root:VALUE@unix(/run/mysqld.sock)/app")`,
		`DB_DSN=root:VALUE@/app`,
		`dsn: root:VALUE@(db)/app`,
		`url = "jdbc:oracle:thin:app/VALUE@db:1521:xe"`,
		`spring.datasource.url=jdbc:oracle:thin:app/VALUE@//db:1521/shop`,
	}
	assertFinds(t, "url-password", humanPassword, lines)
	assertFinds(t, "url-password", "s3cret(word)x9", lines)

	for _, line := range []string{
		`import { login } from "@/lib/auth:a1b2c3d4"`,
		`volumes: ["cache:/data", "db_data1:/var/lib/x@/y"]`,
		`see docs/api:v2.1.0-rc3@/index`,
		`postgresql://postgres:[YOUR-PASSWORD]@db.abcd1234.supabase.co/postgres`,
		`"https://user:password@" + host`, `"https://%s:%s@" + host`,
		`"https://$gh_user:$gh_token_1@" . $host`,
		`jdbc:oracle:thin:@//db1.acme.io:1521/shop_v2x`,
		`jdbc:oracle:thin:${db_user}/${db_pass_1}@db:1521:xe`,
	} {
		assert.Empty(t, detect(line), line)
	}
}

func TestAPortIsNotThePasswordOfAURL(t *testing.T) {
	t.Parallel()

	const password = "Str0ng@Passw0rd"
	for _, line := range []string{
		`"jdbc:sqlserver://localhost:1433;databaseName=a;user=sa;password=VALUE"`,
		`jdbc:sqlserver://db:1433;user=sa@db;password=VALUE;encrypt=true`,
		`jdbc:sqlserver://$DB_HOST:$DB_PORT;user=sa;password=VALUE`,
		`jdbc:sqlserver://%s:%d;user=sa;password=VALUE`,
		`jdbc:sqlserver://db:port;user=sa;password=VALUE`,
		`jdbc:hive2://db:10000;AuthMech=3;UID=bob;PWD=VALUE`,
		`jdbc:h2:tcp://db:9092;USER=sa;PASSWORD=VALUE`,
		`jdbc:postgresql://db:5432/app?user=bob&password=VALUE`,
		`jdbc:mysql://$DB_HOST:$DB_PORT?user=bob&password=VALUE`,
	} {
		text := strings.Replace(line, "VALUE", password, 1)
		assert.Equal(t,
			map[string]string{passwordRule: password}, detect(text), text)
	}

	for _, line := range []string{
		`jdbc:sqlserver://db:1433;user=sa@db;password=${DB_PASSWORD}`,
		`jdbc:sqlserver://$DB_HOST:$DB_PORT;user=sa@db;password=$DB_PASSWORD`,
		`jdbc:postgresql://db:5432/app?user=bob@db&password={your_password}`,
		`jdbc:mysql://db:3306/app?user=bob@db&password=${DB_PASSWORD}`,
		`--set-env-vars=APP_URL=http://localhost:3000,ADMIN_EMAIL=bob@acme.io`,
		`https://portal.acme.io:8443,john.smith1980@acme.io,active`,
		`http://localhost:8080|john.smith1980@acme.io`,
		`http://localhost:8025&from=john.smith1980@acme.io`,
	} {
		assert.Empty(t, detect(line), line)
	}
}

func TestPasswordsInAListNeedNoDigit(t *testing.T) {
	t.Parallel()

	assertFinds(t, passwordRule, "correcthorsebattery", []string{
		`Server=db;User Id=sa;Password=VALUE;Encrypt=True`,
		`conn = "Server=db;User Id=sa;Password=VALUE"`,
		`Server=db;User Id=sa;Password=VALUE`,
		`Server=db;User Id=sa;Password=VALUE,`,
		`url=jdbc:mysql://db/app?user=root&password=VALUE&useSSL=false`,
		`<url>jdbc:mysql://db/app?user=root&amp;password=VALUE</url>`,
		`<jdbc url="jdbc:mysql://db/app?user=root&amp;password=VALUE"/>`,
	})
}

func TestEveryPasswordOfAListIsFound(t *testing.T) {
	t.Parallel()

	for _, line := range []string{
		`curl -d "old_password=xK9mP2vL5nQ8&password=Zk3vQ9xLm2Rt&x=1" acme.io`,
		`curl -d "old_password=xK9mP2vL5nQ8&password=Zk3vQ9xLm2Rt" acme.io`,
		`Password=xK9mP2vL5nQ8;New Password=Zk3vQ9xLm2Rt;Server=db`,
		`{"old_password":"xK9mP2vL5nQ8","password":"Zk3vQ9xLm2Rt"}`,
		`{old_password: xK9mP2vL5nQ8, password: Zk3vQ9xLm2Rt}`,
		`<password>xK9mP2vL5nQ8</password><password>Zk3vQ9xLm2Rt</password>`,
		`Map.of("password", "xK9mP2vL5nQ8", "new_password", "Zk3vQ9xLm2Rt")`,
		`f("user", "bob", "password", "xK9mP2vL5nQ8", "pwd", "Zk3vQ9xLm2Rt")`,
		`f({password: "xK9mP2vL5nQ8"}, "a"); g("password", "Zk3vQ9xLm2Rt")`,
	} {
		assert.Equal(t, []string{"xK9mP2vL5nQ8", "Zk3vQ9xLm2Rt"},
			secretsOf(passwordRule, line), line)
	}
}

func TestAListInAValueIsReportedAsAWhole(t *testing.T) {
	t.Parallel()

	const signed = "sp=r&st=2025-03-10T06:58:25Z&sig=OYbYoPKW7vVGjFMBuFg%3D"
	assert.Equal(t, []string{signed},
		secretsOf("generic-token", "AZURE_SAS_TOKEN="+signed))
	assert.Equal(t, []string{"root123&useSSL=false"}, secretsOf(passwordRule,
		"url=jdbc:mysql://db/app?user=root&password=root123&useSSL=false"))
	assert.Equal(t, []string{"Winter2024!&password_again=Winter2024!"},
		secretsOf(passwordRule,
			"password=Winter2024!&password_again=Winter2024!"))
}

func TestAHashSignOnlyEndsAPasswordInAWebAddress(t *testing.T) {
	t.Parallel()

	assertFinds(t, passwordRule, "Winter2024#Rain", []string{
		`url=jdbc:mysql://db/app?user=root&password=VALUE`,
		`curl -d "user=bob&password=VALUE" https://acme.io/login`,
	})
	assertFinds(t, passwordRule, "Fog#Winter2024", []string{
		`https://acme.io/login?user=bob&password=VALUE`,
	})
}

func TestOnlyAColonAndABlankAreInFrontOfAnAnchor(t *testing.T) {
	t.Parallel()

	assertFinds(t, passwordRule, "Winter2024Rain", []string{
		`password: &main VALUE`, `password: &main "VALUE"`,
		`"password": &main "VALUE",`,
	})
	for _, line := range []string{
		`DB_PASSWORD=&Winter2024Rain REDIS_PORT=6379 ./run.sh`,
		`web1 ansible_password=&Winter2024Rain ansible_port=2222`,
	} {
		assert.Empty(t, detect(line), line)
	}
}

func TestTheNextParameterIsNoPassword(t *testing.T) {
	t.Parallel()

	for _, password := range []string{"", "root", "secret"} {
		for _, line := range []string{
			`<url>jdbc:mysql://db/a?user=x&amp;password=VALUE&amp;ssl=false</url>`,
			`<a href="/login?user=x&amp;password=VALUE&amp;lang=en">log in</a>`,
			`url=jdbc:mysql://db/a?user=x&password=VALUE&useSSL=false`,
			`Server=db;Password=VALUE;Application Name=shop`,
		} {
			text := strings.Replace(line, "VALUE", password, 1)
			assert.Empty(t, detect(text), text)
		}
	}
}

func randomPasswords(symbols string) []string {
	const samples, length = 300, 15
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	rng := rand.New(rand.NewPCG(1, 2))
	pick := func(from string) byte { return from[rng.IntN(len(from))] }

	passwords := make([]string, samples)
	for i := range passwords {
		password := []byte{pick(letters)}
		for len(password) < length {
			password = append(password, pick(letters+"0123456789"+symbols))
		}
		password[1+rng.IntN(length-1)] = '7'
		passwords[i] = string(password)
	}
	return passwords
}

func TestPasswordsAtTheEndOfALineMayHaveAnySymbol(t *testing.T) {
	t.Parallel()

	end := regexp.MustCompile(`&&|</|[&;]\w+=`)
	for _, password := range randomPasswords("!@#$%^&*()-_=+[]{}|;:,.<>/?") {
		password += "x"
		if IsCode(password) || end.MatchString(password) {
			continue
		}

		for _, format := range []string{
			`DB_PASSWORD=VALUE`, `export DB_PASSWORD=VALUE`,
			`password: VALUE`, `  - DB_PASSWORD=VALUE`,
			`spring.datasource.password = VALUE`, `password: VALUE # new`,
			`Environment=DB_PASSWORD=VALUE`, `      - "DB_PASSWORD=VALUE"`,
		} {
			line := strings.Replace(format, "VALUE", password, 1)
			require.Equal(t,
				[]string{password}, secretsOf(passwordRule, line), line)
		}
	}
}

func TestPasswordsInAConnectionStringMayHaveAnySymbol(t *testing.T) {
	t.Parallel()

	end := regexp.MustCompile(
		"<[/b<&`]|&(?:[#&<`aglq]|$)|,.*=|`(?:[,.+)\\]}&<>]|$)",
	)
	passwords := []string{
		"Welcome2024<Rain", "Welcome2024>Rain", "Welcome2024&Rain",
		"Welcome2024&&Rain", "Welcome2024`Rain", "Welcome2024[Rain",
		"Welcome2024}Rain", "Welcome2024=Rain", "Correct(Horse",
	}
	for _, password := range randomPasswords("!@#$%^&*()-_=+[]{}|:,.<>/?~`") {
		if !IsCode(password) && !end.MatchString(password) {
			passwords = append(passwords, password)
		}
	}

	for _, password := range passwords {
		for _, line := range []string{
			`Server=db;User Id=sa;Password=` + password + `;Encrypt=True`,
			`"Main": "Server=db;User Id=sa;Password=` + password + `"`,
		} {
			require.Equal(t,
				[]string{password}, secretsOf(passwordRule, line), line)
		}

		escaped := html.EscapeString(password)
		for _, line := range []string{
			`<add connectionString="Server=db;Pwd=` + escaped + `;App=x"/>`,
			`<add connectionString="Server=db;Pwd=` + escaped + `"/>`,
			`<value>Server=db;Pwd=` + escaped + `</value>`,
		} {
			require.Equal(t,
				[]string{escaped}, secretsOf(passwordRule, line), line)
		}
	}
}

func TestASingleBracketIsPartOfAPassword(t *testing.T) {
	t.Parallel()

	for _, password := range []string{
		"Winter(2024Rain", "Winter]2024Rain", "Winter2024!)", "s3cret2x9w}",
		"Welcome2024)", "Welcome2024(", "kX9!mP2v(", "kX9!mP2v[",
		"v3Vth1Ls6}",
	} {
		assertFinds(t, passwordRule, password, []string{
			`DB_PASSWORD=VALUE`, `password: VALUE`, `password: VALUE # new`,
			`password: &pw VALUE`, "- name: DB_PASSWORD\n  value: VALUE",
			"DBPassword:\n  Default: VALUE # new",
			`{"Db": "Server=db;User Id=sa;Password=VALUE;Encrypt=True"}`,
			`{"Db": "Server=db;User Id=sa;Password=VALUE"}`,
			`Db=Server=db;User Id=sa;Password=VALUE`,
		})
	}
	assertFinds(t, passwordRule, "Winter24)", []string{
		`{"Db": "Server=db;User Id=sa;Password=VALUE;Encrypt=True"}`,
	})
	assertFinds(t, passwordRule, humanPassword, []string{
		`The database (Server=db;User Id=sa;Password=VALUE) is up.`,
		`[Server=db;User Id=sa;Password=VALUE]`,
	})
}

func TestSeparatorsOnlyEndAPasswordInACommand(t *testing.T) {
	t.Parallel()

	for _, password := range []string{"Welcome2024&&Rain", "Welcome2024|Rain"} {
		assertFinds(t, passwordRule, password, []string{
			`DB_PASSWORD=VALUE`, `password: VALUE`, `password: VALUE # new`,
			`      - "DB_PASSWORD=VALUE"`, `      - --password=VALUE`,
			`dsn = "host=db user=app password=VALUE dbname=app"`,
			`machine acme.io login bob password VALUE`,
		})
	}
	assertFinds(t, passwordRule, "Welcome2024|Rain", []string{
		`ENV DB_PASSWORD VALUE`,
	})
	assert.Empty(t, detect(`ENV DB_PASSWORD Welcome2024>Rain`))
	assertFinds(t, passwordRule, "Welcome[2024&&Rain", []string{
		`DB_PASSWORD=VALUE`, `password: VALUE # new`,
	})
	assertFinds(t, passwordRule, "Welcome2024", []string{
		`export DB_PASSWORD=VALUE&&make`,
		`set DB_PASSWORD=VALUE&&run.bat`,
		`  set DB_PASSWORD=VALUE&&node app.js`,
		`  set DB_PASSWORD=VALUE&&a.bat`,
		`export DB_PASSWORD=VALUE && make`,
		`tool --password VALUE&&echo done`,
	})
	assertFinds(t, "command-password", "Welcome2024", []string{
		`mysql -uroot -pVALUE&&echo done`,
	})
}

func TestUnquotedCodeIsNotAPassword(t *testing.T) {
	t.Parallel()

	for _, line := range []string{
		`password = get_password(user1)`,
		`password = args[1]`,
		`password=md5(password1)`,
		`password: Map<String,User1>`,
		`password: z.string().min(8)`,
		`password = self.password_1)`,
		`password=hashed_password_1)`,
		`password = generate_password_v2(`,
		"- name: password\n  value: hashed_password_1)",
		`a();this.password=newPassword1}`,
		`e.CancellationToken=e.CancellationTokenSource=e.Emitter=e.Event2=1`,
		`setup(a();this.password=newPassword1)`,
		`password = r"^[A-Z][0-9]{8}"`,
		`password = f"{user1}-{host}"`,

		`password = hashedPassword2;`,
		`password: hashedPassword2,`,
		`connect(host=host1, password=hashed_password_1)`,
		`{user: user1, password: hashedPassword2}`,
		`const { password: oldPassword1, password2 } = req.body;`,

		`a();this.password=form.getFieldValue("password");`,
		`a();const topicToken=pluginsMap.get("pipelineOperator").topicToken;`,
		`a();const arrowToken=this.tokenMap.findMatching(node,"=>");`,
		`a();this._nextToken=-1,this._nextNode=-1,this.source("start",x);`,
		`a();e.password=t,e.username=n;`,
		`a();e.password=t1&&t1.password;b=c;`,
		`a();e.password=t.password||n.password;`,
		`<button (click)="open();hidePassword=!hidePassword">`,
		"re = `Id=([a-z0-9]+);Secret=([a-zA-Z0-9+\\/=]+)`",
		`"uid=#{datastore['DBUID']};pwd=#{datastore['DBPASSWORD']}"`,
		`"Server=db;Password=${secrets.get('db')};Encrypt=True"`,
		`"Server=db;Password=[parameters('sqlPassword')];Encrypt=True"`,
	} {
		assert.Empty(t, detect(line), line)
	}
}

func TestCodeBetweenTwoStringsIsNotAPassword(t *testing.T) {
	t.Parallel()

	for _, line := range []string{
		`q = "SELECT 1 FROM users WHERE password='" + user.password1 + "'";`,
		`$q = "UPDATE users SET password='" . md5($_POST['password']) . "'";`,
		`$q = "UPDATE users SET password='".password_hash($pw, 1)."'";`,
		`$q = "UPDATE users SET password='{$user->password}'";`,
		`$q = "UPDATE users SET password='$_POST[password]'";`,
		`db.run("CREATE USER " + name + " IDENTIFIED BY '" + password + "'");`,
		`db.run("ALTER USER postgres WITH PASSWORD '" + newPassword + "'");`,
		`EXECUTE IMMEDIATE 'ALTER USER a IDENTIFIED BY "' || l_password || '"';`,
		`cmd = "mysql -u root -p'" + password + "' app"`,
		`cmd = 'curl -u "bob:' + password + '" https://acme.io'`,
		`cmd = "sshpass -p """ & strPassword & """ ssh bob@acme.io"`,
		`cmd = "tool --password '" + password + "' --user bob"`,
		`ps = 'ConvertTo-SecureString "' + password + '" -AsPlainText -Force'`,
		`conn = "Driver={SQL Server};UID=bob;PWD={" + password + "}"`,
		`return "User{password='" + password + '\'' + '}';`,
		`url = "/login?password=" + encodeURIComponent(password1) + "&lang=en"`,
		`url="/login?password="+encodeURIComponent(password1)+"&lang=en"`,
		`$url = "/login?password=" . urlencode($password1) . "&lang=en";`,
		`throw new Error('Unexpected token: ' + symbol + ' in ' + line1);`,

		`url="/login?user="+user1+"&password="+form.password1+"&lang=en"`,
		`url="/login?password="+e.password1,window.open(url,"_blank")`,
		`u+="&password="+encodeURIComponent(e.password),go(u,"x"),t=1`,
		`send("user="+u+"&password="+document.getElementById("pw1").value)`,
		`f("id=").concat(o.join("+"),"&token=").concat(form.value1,"&new=")`,
		`e.src+="#?secret="+token1,e.setAttribute("data-secret",token1)`,
		`echo "Password: ".$row['password1']."<br>";`,
		`$url = "?password=".$_POST['password1']."&lang=en";`,
		`password = ask("Password: ") { |q| q.echo = "*" }`,
		`password = click.prompt("Password: ", hide_input=True, type="x")`,
		`<?php _e( 'Password:' ); ?></b> <?php echo esc( $row['pw1'] ); ?>`,
		`const token = "<?php echo $_SESSION["csrf_token_1"]; ?>";`,
		`const password = "<?= $row["password_1"] ?>";`,
		`curl -d 'user=bob&password='"$PASSWORD_1"'' https://acme.io`,
	} {
		assert.Empty(t, detect(line), line)
	}
}

func TestTheHandlerOfARouteIsNoPassword(t *testing.T) {
	t.Parallel()

	for _, line := range []string{
		`Route::post('change-password', 'ChangePasswordController@store');`,
		`Route::post('password', 'Auth\ResetPasswordController@reset');`,
		`$router->post('refresh-token', 'AuthController@refreshToken');`,
		`'password' => 'App\\Http\\Controllers\\UserController@password',`,
		`Validator::extend('old_password', 'PasswordValidator@validateOld');`,
		`Event::listen('user.password', 'App\Listeners\Audit@onPassword');`,
		`get 'forgot_password' => 'passwords#new'`,
		`put '/change_password' => 'users#change_password'`,
	} {
		assert.Empty(t, detect(line), line)
	}
	assertFinds(t, passwordRule, "Winter@Rain2024", []string{
		`login('password', 'VALUE');`, `'password' => 'VALUE',`,
	})
	assertFinds(t, passwordRule, "monkey#business", []string{
		`'password' => 'VALUE',`,
	})
	assertFinds(t, passwordRule, "MyHandler@Rain7", []string{
		`'password' => 'VALUE',`, `DB_PASSWORD=VALUE`,
	})
}

func TestAPasswordMayHaveTheNameOfOneInIt(t *testing.T) {
	t.Parallel()

	for _, password := range []string{"MyPassword:Rain7", "pass:word2024"} {
		assertFinds(t, passwordRule, password, []string{
			`DB_PASSWORD=VALUE`, `export DB_PASSWORD=VALUE`,
			`Environment=DB_PASSWORD=VALUE`, `password: VALUE`,
			`password = "VALUE"`, "  .env: |\n    DB_PASSWORD=VALUE",
		})
	}
	for _, password := range []string{
		"deploy-token:Winter2024!", "apikey:Winter2024!", "secret:Winter2024!",
		"password:2024", "db.secret=2024x",
	} {
		assertFinds(t, passwordRule, password, []string{
			`password = "VALUE"`, `password: 'VALUE'`, `"password": "VALUE",`,
			`DB_PASSWORD="VALUE"`, `tool --password "VALUE"`,
			"password = `VALUE`",
		})
	}
	assertFinds(t, passwordRule, "top-secret:horse", []string{
		`password = "VALUE"`, `tool --password "VALUE"`,
	})
	assertFinds(t, passwordRule, "s3cretw0rd", []string{
		`sed -i "/^DB_PASSWORD=/c\\DB_PASSWORD=VALUE" .env`,
	})
}

func TestTheNameOfASecretInAnotherValueIsNone(t *testing.T) {
	t.Parallel()

	for _, line := range []string{
		`const SUBJECT_TOKEN = 'urn:openai:params:oauth:token-type:x509';`,
		"const SUBJECT_TOKEN = `urn:openai:params:oauth:token-type:x509`;",
		`AccessToken = "urn:ietf:params:oauth:token-type:access_token",`,
		`API_KEY="apikey:$API_KEY"`,
		`sendemail.smtppass:'password to use for AUTH:password:->string'`,
	} {
		assert.Empty(t, detect(line), line)
	}
}

func TestShortAndNumberedNamesCount(t *testing.T) {
	t.Parallel()

	assertFinds(t, passwordRule, humanPassword, []string{
		`DB_PASS=VALUE`, `db_pass: VALUE`, `"pass": "VALUE"`,
		`auth: { user: 'bob', pass: 'VALUE' }`, `$dbpass = 'VALUE';`,
		`adminpass=VALUE`, `requirepass VALUE`,
		`smtpPass: "VALUE",`, `<Pass>VALUE</Pass>`, `KEY_PASSPHRASE=VALUE`,
		`password2 = "VALUE"`, `DB_PASSWORD_2=VALUE`, `DB_PASSWORD_PROD=VALUE`,
		`DB_PASSWORD_RO=VALUE`, `PASSWORD_ADMIN=VALUE`, `db_pass_local: VALUE`,
		`db.password.prod=VALUE`, `dbPasswordRoot: "VALUE"`,
		`#define DB_PASS "VALUE"`, `# define WIFI_PASS "VALUE"`,
		`char pass[] = "VALUE";`, `char wifi_pass[32] = "VALUE";`,
	})

	const phrase = "correct horse battery staple"
	assertFinds(t, passwordRule, phrase, []string{
		`passphrase = "VALUE"`, `KEY_PASSPHRASE="VALUE"`,
		`gpg --batch --passphrase "VALUE" -c backup.tar`,
		`DB_PASS="VALUE"`, `$db_pass = 'VALUE';`, `smtpPass: "VALUE",`,
		`keytool -list -keystore app.jks -storepass "VALUE"`,
		`char password[64] = "VALUE";`,
	})

	for _, place := range []string{
		"prod", "production", "staging", "stage", "dev", "development", "test",
		"qa", "uat", "live", "local", "old", "new", "admin", "root", "user",
		"app", "db", "main", "primary", "replica", "ro", "rw", "readonly",
	} {
		assertFinds(t, passwordRule, humanPassword, []string{
			`passwd_` + place + ` = "VALUE"`, `db.password.` + place + `=VALUE`,
		})
	}

	for _, line := range []string{
		`messages: { pass: "ARIA attribute is allowed" }`,
		`pass "all 12 tests"`,
		"To decode it, pass `asn1Spec=x` or pass `dtype=\"int64[ns]\"`.",
		"The secret `my-app-secret-1` and the token `csrf_token_2` exist.",
		`pass "docs/$file"`,
		`pass "t1-basic-ok"`,
		`test_pass "t1-basic-ok"`,
		`PASS="\033[0;32mPASS\033[0m"`, `PASS='\e[32m[PASS]\e[0m'`,
		`#define TEST_PASS "\x1b[32mPASS\x1b[0m"`,
		`{ pass: '\u001b[32mok\u001b[0m', fail: '\u001b[31mfail\u001b[0m' }`,
		`promptPassphrase = "Wrong passphrase, try again: "`,
		`PROMPT_MASTER_PASSWORD: Final[str] = "Master password: "`,
		`ffmpeg -i a.mp4 -pass 2 -passlogfile ffmpeg2pass-0.log b.mp4`,
		`x11vnc -storepasswd 1234 ~/.vnc/passwd`,
		`rsync -a two-pass encode1-out2/ host3:`,
		`bypass = "rule-1234-abcd"`,
		`compass: "N23E45W12"`,
		`    proxy_pass http://127.0.0.1:8080;`,
		`proxy_pass: http://127.0.0.1:8080`,
		`"proxy_pass": "http://app1:8080/api/"`,
		`grpc_pass = grpc://10.0.0.1:50051`,
		`fastcgi_pass: unix:/run/php/php8.2-fpm.sock`,
		`fastcgi_pass: 127.0.0.1:9000`,
	} {
		assert.Empty(t, detect(line), line)
	}
}

func TestTemplatesAreNotPasswords(t *testing.T) {
	t.Parallel()

	for _, value := range []string{
		"$DB_PASSWORD_1", "$db_password_1", "$postgres_pass", "$env:DB_PW_1",
		"$(cat /run/secrets/db1)", "`cat /run/secrets/db1`", "$user1:$pwd1",
		"%DB_PASSWORD_1%", "%NuGetPassword1%", "@DB_PASSWORD_1@",
		"#{DB_PASSWORD_1}", "#{DB_PASSWORD_1}#", "%(db_password_1)s",
		"((db_password_1))", "[DB_PASSWORD_1]", "(your_password_1)",
		"@new_password_1",
		"&lt;your_password_1&gt;", "&lt;password&gt;",
		"@Microsoft.KeyVault(SecretUri=https://acme.vault.azure.net/db1)",
		"@Microsoft.AppConfiguration(Endpoint=https://acme.azconfig.io)",
	} {
		for _, line := range []string{
			`PGPASSWORD="VALUE" psql`, `"password": "VALUE"`,
			`tool --password "VALUE"`, `<add key="Password" value="VALUE"/>`,
			`"Server=db;User Id=sa;Password=VALUE;Encrypt=True"`,
			`<c>Server=db;User Id=sa;Password=VALUE</c>`,
		} {
			text := strings.Replace(line, "VALUE", value, 1)
			assert.Empty(t, secretsOf(passwordRule, text), text)
		}
	}
	for _, line := range []string{
		`print(f"password={password!r}")`,
		`print(f"password={password}; user={user1}")`,
		`PASSWORD="$(aws secretsmanager get-secret-value --secret-id "$ID")"`,
		"PASSWORD=\"`aws ssm get-parameter --name \"$NAME\"`\"",
		`mysql -uroot -p"$(aws ssm get-parameter --name "$NAME")" app`,
		`return $this->withToken(base64_encode("$username:$password"));`,
	} {
		assert.Empty(t, detect(line), line)
	}

	for _, password := range []string{
		"$ecretP4ssw0rd", "%Winter2024", "@Winter2024",
	} {
		assert.Equal(t, []string{password},
			secretsOf(passwordRule, `password = "`+password+`"`))
	}
}

func TestOtherOptionsOfACommandAreNotPasswords(t *testing.T) {
	t.Parallel()

	for _, line := range []string{
		`mysql -u root -p app_v2_db1x`,
		`mysql -h db -P 33060 -u user1x2y3z`,
		`curl -u "$USER1:$PASS_1" https://acme.io`,
		`curl --user-agent "Mozilla/5.0 (X11; rv:128.0)" https://acme.io`,
		`docker login -u bob -p "$REGISTRY_PASSWORD_1"`,
		`docker login -u bob --password-stdin registry1.acme.io`,
		`docker run -p 48080:8080 -v /var/log1:/x2y3 login`,
		`docker run --name mysql -p127.0.0.1:48291:3306 mysql:8`,
		`docker run --name mongosh -p 48291:27017 mongo:7`,
		`redis-cli -h redis1x2y3.acme.io -p 16379 -a "$REDIS_PASSWORD_1"`,
		`docker login acme.io && docker run -p 48291:3306 mysql:8`,
		`docker login acme.io; docker compose -p shop1x2y up`,
		`echo "$USER1:$PASS_1" | chpasswd`,
		`curl -XPUT "http://db1:9200/app_v2" -d @app1.json`,
		`curl -s https://acme.io/get1 | sudo -u app:group1x2 bash`,
		`Get-Content "$PSScriptRoot\pw1.txt" | ConvertTo-SecureString`,
		`Read-Host "Password_1" -AsSecureString | ConvertFrom-SecureString`,
		`ConvertTo-SecureString "$clearText" -AsPlainText -Force`,
		`the user record is identified by "bidding_strategy"`,
		`run("docker", "login", "-u", reg.User(), "-p", reg.Password(), "x.io")`,
		`exec("mysql", "-p", databasePassword, "customers_eu")`,
		`exec("curl", "-u", user1, "https://acme.io/v1/report2x")`,
		`rake users:reset password form1x2y3 mail`,
		`echo "a1b2c3d4e5" | passwdqc-check`,
		`tool --password --region=eu-west-1 --db app`,
		`tool --password --sha256sum-v2`,
		`The options are --password, --from-host1-name, and --db.`,
	} {
		assert.Empty(t, detect(line), line)
	}
	assertFinds(t, passwordRule, "--xK9mP2vL5nQ8jR3t", []string{
		`tool --password=VALUE`, `tool --password "VALUE"`,
	})
}

func TestADescriptionInACommandOrURLIsNoPassword(t *testing.T) {
	t.Parallel()

	for _, value := range []string{
		"api_token", "ACCESS_TOKEN", "personal-access-token",
		"YOUR_ACCESS_KEY", "new_password", "client secret here",
		"PlainTextPassword", "myAccessToken",
	} {
		for _, line := range []string{
			`curl -u "bob:VALUE" https://acme.io`,
			`docker login -u bob -p "VALUE" registry.acme.io`,
			`git clone https://bob:VALUE@git.acme.io/app.git`,
			`ConvertTo-SecureString "VALUE" -AsPlainText -Force`,
		} {
			text := strings.Replace(line, "VALUE", value, 1)
			assert.Empty(t, detect(text), text)
		}
	}
	for _, password := range []string{
		"mysecretpassword", "monkeybusiness", "Tiger_Falcon_River",
		"api_token_7Yb8", "Secret_2024",
	} {
		assertFinds(t, "command-password", password, []string{
			`curl -u "bob:VALUE" https://acme.io`,
			`sshpass -p 'VALUE' ssh bob@acme.io`,
		})
		assertFinds(t, "url-password", password, []string{
			`git clone https://bob:VALUE@git.acme.io/app.git`,
		})
	}
}

func TestASettingOfABundleIsNoPassword(t *testing.T) {
	t.Parallel()

	for _, line := range []string{
		`BUNDLE_URL=https://releases.acme.io/a1b2c3d4/app.tar.gz`,
		`BUNDLE_IMAGE=operator-bundle:v4.18.0-202501221234`,
		`bundle_digest: sha256:0a1b2c3d4e5f60718293a4b5c6d7e8f9`,
		`bundle_created: 10:20:35.123456`,
		`BUNDLE_MIRROR__ALL: "https://mirror1.acme.io/a1b2c3/"`,
		`"bundle_id": "urn:uuid:58f202ac-22cf-11d1-b12d-002035b29092"`,
	} {
		assert.Empty(t, secretsOf("command-password", line), line)
	}
}

func TestLabelsAreNotPasswords(t *testing.T) {
	t.Parallel()

	for _, line := range []string{
		`"password": "密码(8-16位)",`,
		`"pass": "ページには少なくとも1つの見出しがあります",`,
		`"password": "รหัสผ่าน(8ตัวขึ้นไป)"`,
		`<string name="password">비밀번호*</string>`,
		`<string name="password">Passwort&#8230;</string>`,
		`<string name="password">Contrase&ntilde;a</string>`,
		`<string name="password">Contraseña*</string>`,
		`<string name="hint_password">8 or more letters</string>`,
		`<data name="Password"><value>Kennwort:</value></data>`,
		`<password>${env.NEXUS_PASSWORD_1}</password>`,
		`<password>{{ nexus_password_1 }}</password>`,
		`<span class="token number">0x7f3a9b2c1d4e</span>`,
		`<label for="password">Contraseña*</label>`,
		`login.password=Contrase\u00f1a:`,
		`login.password = \u30d1\u30b9\u30ef\u30fc\u30c9`,
	} {
		assert.Empty(t, detect(line), line)
	}
}

func TestAnEscapedLetterIsALetter(t *testing.T) {
	t.Parallel()

	for _, word := range []string{"StraßenbahnDepot", `Stra\u00dfenbahnDepot`} {
		assertFinds(t, passwordRule, word, []string{
			`password = "VALUE"`, `password: 'VALUE'`,
			`tool --password "VALUE"`, `CREATE USER bob PASSWORD 'VALUE'`,
			`Server=db;Password=VALUE;Encrypt=True`,
		})
		for _, line := range []string{
			`{"password": "VALUE"}`, `f("password", "VALUE")`,
			`password=VALUE`, `login.password = VALUE`,
			`login.password=VALUE Hansestadt`,
		} {
			text := strings.Replace(line, "VALUE", word, 1)
			assert.Empty(t, detect(text), text)
		}
	}
	for _, password := range []string{
		`Rain\u0026Snow\u0026Sunny`, `Rain\u003cSnow\u002bSunny`,
		`Rain\u00a7Snow\u00a7Sunny`, `Rain\u20acSnow\u00a3Sunny`,
	} {
		assertFinds(t, passwordRule, password, []string{
			`{"password": "VALUE"}`, `f("password", "VALUE")`,
			`password=VALUE`,
		})
	}
}

func TestPublicNamesAreNotSecrets(t *testing.T) {
	t.Parallel()

	for _, line := range []string{
		`"Resource": "arn:aws:secretsmanager:eu-west-1:12:secret:db/x-a1b2c3"`,
		`secret = "arn:aws:secretsmanager:eu-west-1:12:secret:Creds-a1b2c3"`,
		`<reader>System.Forms, PublicKeyToken=b77a5c561934e089</reader>`,
		`"mscorlib, Culture=neutral, PublicKeyToken=b77a5c561934e089"`,
		`PublicKeyToken=b77a5c561934e089`, `  PublicKeyToken = "b77a5c561934e089"`,
		`[[System.Int32, mscorlib, PublicKeyToken=b77a5c561934e089]]`,
	} {
		found := detect(line)
		delete(found, rules.EntropyRule.ID)
		assert.Empty(t, found, line)
	}
}

func TestAListOfTextsHasNoPassword(t *testing.T) {
	t.Parallel()

	for _, line := range []string{
		`{"password", "sha512_password", "(maxCost=6)", 10},`,
		`{"api-key", "api-key-prod=4p1-k3y-pr0d", true},`,
		`    "password", "sha512_password", "trust",`,
		`| Append a number | password | password123 |`,
	} {
		assert.Empty(t, detect(line), line)
	}
}

func TestTheNameOfAHashFunctionIsNoPassword(t *testing.T) {
	t.Parallel()

	for _, line := range []string{
		`$password = hash('ripemd160', $_POST['password']);`,
		`$secret = hash_hmac('sha3-512', $data, $key);`,
		`password: createHash('sha3-256').update(input).digest('hex'),`,
		`password = crypto.createHash("ripemd160").update(input)`,
		`if (strpbrk($password, '!@#$%^&*()') === false) {`,
		`The token is base64url encoded, the secret is "required".`,
	} {
		assert.Empty(t, detect(line), line)
	}
}

func TestALinkInMarkdownIsNoPassword(t *testing.T) {
	t.Parallel()

	for _, line := range []string{
		`[password]: guides/2fa-codes.md`,
		`[access token]: guides/auth0-flow.md`,
		`[token]: #oauth2-tokens-v2x`,
	} {
		assert.Empty(t, detect(line), line)
	}
}

func TestFormsApplyToEveryGenericRule(t *testing.T) {
	t.Parallel()

	for ruleID, name := range map[string]string{
		"generic-secret":  "client_secret",
		"generic-api-key": "api_key",
		"generic-token":   "access_token",
	} {
		assertFinds(t, ruleID, randomPassword, []string{
			`Endpoint=x;` + name + `=VALUE;Id=1`,
			`<` + name + `>VALUE</` + name + `>`,
			`<add key="` + name + `" value="VALUE"/>`,
			`tool --` + name + ` VALUE`,
			`{\"` + name + `\": \"VALUE\"}`,
			`env("` + name + `", "VALUE")`,
		})
	}
}
