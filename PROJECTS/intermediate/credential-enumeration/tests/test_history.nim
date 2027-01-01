# ©AngelaMos | 2026
# test_history.nim
#
# Secrets and credential-bearing commands in shell history
#
# Every line is planted in a real history file and scanned. LEAKED stands
# for a value that must be noticed and must never be printed in full.
# Covers assignments, credential flags of common clients, commands
# wrapped in sudo, docker, ssh or a quoted script, values that only refer
# to a secret or to a key file, searches for a variable name, ordinary
# commands that have to stay quiet, the history formats of zsh, fish and
# Python, and the line and finding limits.
#
# Connects to:
#   homes.nim              - newHome, plant, scan, findings, highest
#   collectors/history.nim - through runCollectors
#   output/json.nim        - reportToJson, to search the whole report

{.used.}

import std/[json, options, sequtils, strutils, unittest]
import types
import output/json as report_json
import homes

const
  Secret = "Zq7xW9kL2mTr"
  Shown = Secret[0 ..< 4]
  Hidden = Secret[4 .. ^1]
  Redacted = Shown & "*".repeat(Hidden.len)

  Assignments = {
    "export API_KEY=LEAKED": "API_KEY",
    "GITHUB_TOKEN=LEAKED gh pr list": "GITHUB_TOKEN",
    "AWS_SECRET_ACCESS_KEY=LEAKED aws s3 ls": "AWS_SECRET_ACCESS_KEY",
    "DB_PASSWORD=LEAKED ./migrate.sh": "DB_PASSWORD",
    "PGPASSWORD=LEAKED psql -h db": "PGPASSWORD",
    "MYSQL_PWD=LEAKED mysql -h db": "MYSQL_PWD",
    "SMTP_PASS=LEAKED ./notify": "SMTP_PASS",
    "SSHPASS=LEAKED sshpass -e ssh host": "SSHPASS",
    "REDISCLI_AUTH=LEAKED redis-cli ping": "REDISCLI_AUTH",
    "PASSPHRASE=LEAKED duplicity /srv file:///backup": "PASSPHRASE",
    "export deploy_access_key=LEAKED": "deploy_access_key",
    "export REGION=eu stripe_key=LEAKED": "stripe_key",
    "export \"stripe_key=LEAKED\"": "stripe_key",
    "password=LEAKED": "password",
    "cd app && export API_TOKEN='LEAKED' && ./run": "API_TOKEN",
    "export REGION=eu APP_SECRET=\"LEAKED\"": "APP_SECRET",
    "export API_KEY=$'LEAKED'": "API_KEY",
    "docker run -e API_KEY=LEAKED app": "API_KEY",
    "helm install app --set auth.password=LEAKED": "password",
    "psql \"host=db password=LEAKED dbname=app\"": "password",
    "psql password=LEAKED host=db.example.com": "password",
    "curl \"https://api.example.com/v1?api_key=LEAKED&page=2\"": "api_key",
    "curl -d \"user=bob&password=LEAKED\" https://example.com/login": "password",
    "curl -d \"password=\"LEAKED https://example.com/login": "password",
    "sshpass -e ssh u@h 'export API_KEY=LEAKED'": "API_KEY",
    "ssh u@h \"API_KEY='LEAKED' ./run\"": "API_KEY",
    "ssh u@h \"API_KEY=\\\"LEAKED\\\" ./run\"": "API_KEY",
    "ssh u@h \"docker exec app sh -c 'API_KEY=\\\"LEAKED\\\" ./run'\"": "API_KEY",
    "docker run -e\"API_KEY=LEAKED\" app": "API_KEY",
    "API_KEY=LEAKED $EDITOR notes.txt": "API_KEY",
    "TOKEN=\"$(curl -d \"password=LEAKED\" https://a)\"": "password",
    "echo \"DB_PASSWORD='LEAKED'\" >> .env": "DB_PASSWORD",
    "echo DB_PASSWORD=\\\"LEAKED\\\" >> .env": "DB_PASSWORD",
    "echo 'db_password = \"LEAKED\"' >> terraform.tfvars": "db_password",
    "jq '.password = \"LEAKED\"' app.json": "password",
  }

  Commands = {
    "curl -u admin:LEAKED https://example.com": "curl with -u",
    "curl -uadmin:LEAKED https://example.com": "curl with -u",
    "curl -sSu admin:LEAKED https://example.com": "curl with -u",
    "curl -u \"$USER:LEAKED\" https://example.com": "curl with -u",
    "curl --user admin:LEAKED https://example.com": "curl with --user",
    "curl --user=admin:LEAKED https://example.com": "curl with --user",
    "curl https://api.stripe.com/v1/charges -u LEAKED:": "curl with -u",
    "curl -u \"LEAKED:\" -d amount=2000 https://api.stripe.com": "curl with -u",
    "\\curl -u admin:LEAKED https://example.com": "curl with -u",
    "curl --oauth2-bearer LEAKED https://a": "curl with --oauth2-bearer",
    "curl -sH 'Authorization: Bearer LEAKED' https://a": "curl with authorization",
    "curl -H \"authorization: LEAKED\" https://a": "curl with authorization",
    "curl -H Authorization:\\ Bearer\\ LEAKED https://a": "curl with authorization",
    "wget --password=LEAKED https://example.com": "wget with --password",
    "wget --http-password LEAKED https://a": "wget with --http-password",
    "wget --header=\"Authorization: Basic LEAKED\" https://a": "wget with authorization",
    "wget2 --user bob --password LEAKED https://a": "wget2 with --password",
    "grpcurl -H 'Authorization: Bearer LEAKED' a:443 list": "authorization header",
    "http https://example.com Authorization:'Bearer LEAKED'": "authorization header",
    "mysql -u root -pLEAKED production_db": "mysql with -p",
    "mysqldump --password=LEAKED app > app.sql": "mysqldump with --password",
    "mysql_upgrade -uroot -pLEAKED": "mysql_upgrade with -p",
    "mariadb-upgrade -uroot -pLEAKED": "mariadb-upgrade with -p",
    "docker exec -it mysql mysqldump -pLEAKED app": "mysqldump with -p",
    "mysqlsh --user root -pLEAKED --host db": "mysqlsh with -p",
    "mysql -u root -p -e \"CREATE USER app IDENTIFIED BY 'LEAKED'\"":
      "mysql with identified by",
    "psql -c \"ALTER USER app PASSWORD 'LEAKED'\"": "psql with password",
    "sshpass -p 'LEAKED' ssh deploy@example.com": "sshpass with -p",
    "sshpass -pLEAKED ssh deploy@example.com": "sshpass with -p",
    "redis-cli -h cache -a LEAKED ping": "redis-cli with -a",
    "git clone https://bob:LEAKED@git.example.com/app": "URL with embedded password",
    "export DATABASE_URL=postgresql://admin:LEAKED@prod.db:5432/app":
      "URL with embedded password",
  }

  WrappedCommands = [
    "sudo mysql -pLEAKED", "sudo -u www mysql -pLEAKED",
    "cd /srv && mysql -uroot -pLEAKED", "TZ=UTC nohup mysqldump -pLEAKED app &",
    "docker exec db mysql -pLEAKED", "docker exec -it -u root db mysql -uroot -pLEAKED",
    "docker compose exec db mysql -pLEAKED",
    "kubectl exec db-0 -n prod -- mysql -pLEAKED", "ssh -p 2222 host mysql -pLEAKED",
    "ssh host 'cd /srv && mysql -pLEAKED'", "bash -c \"sshpass -p LEAKED ssh host\"",
    "ssh host \"docker exec db sh -c 'mysql -pLEAKED'\"",
    "nice -n 10 ionice -c3 mysqldump -pLEAKED app > app.sql",
    "setsid stdbuf -oL mysql -pLEAKED", "strace -f mysql -pLEAKED",
    "proxychains curl -u admin:LEAKED https://a",
    "torsocks curl -u admin:LEAKED https://a", "runuser -u bob -- mysql -pLEAKED",
    "chroot /mnt mysql -pLEAKED", "flock /tmp/lock mysqldump -pLEAKED app",
    "parallel mysql -pLEAKED -e {} ::: a b", "eval mysql -pLEAKED",
    "alias db='mysql -uroot -pLEAKED'", "DUMP=\"mysqldump -uroot -pLEAKED app\"",
    "ssh host 'TZ=UTC mysqldump -pLEAKED app'",
    "if a; then b; elif curl -u admin:LEAKED https://a; then c; fi",
    "for h in a b; do curl -u admin:LEAKED https://$h; done",
    "TOKEN=\"$(curl -H \"Authorization: Bearer LEAKED\" https://a)\"",
    "TOKEN=`curl -u admin:LEAKED https://a`", "mysql -h $(cat host) -pLEAKED",
    "mysql -h `cat host` -pLEAKED", "/usr/bin/mysql -pLEAKED",
    "ssh -oStrictHostKeyChecking=no host mysql -pLEAKED",
    "ssh -i ~/.ssh/id_web -vp 2222 host mysql -pLEAKED",
    "docker exec -itu root mysql mysql -pLEAKED", "docker exec mysql mysql -pLEAKED",
    "docker exec -it mysql mysql -pLEAKED",
    "docker run -it --rm mysql mysql -hdb -uroot -pLEAKED",
    "docker run --memory 1g app mysql -hdb -uroot -pLEAKED",
    "kubectl exec -it mysql-0 -c mysql -- mysql -pLEAKED",
    "k exec -it mysql-0 -- mysql -pLEAKED", "dc exec db mysql -pLEAKED",
    "lxc exec c1 -- mysql -uroot -pLEAKED", "exec mysql -pLEAKED",
    "if true; then exec mysql -pLEAKED; fi",
    "find . -name '*.sql' -exec mysql -uroot -pLEAKED app \\;",
    "screen -dmS dump mysqldump -pLEAKED app", "screen -dmS dump mysql -pLEAKED app",
    "tmux new -d -s dump mysql -pLEAKED app", "tmux new-session -d mysql -pLEAKED app",
    "nerdctl run --rm app mysql -hdb -pLEAKED",
    "echo \"0 1 * * * mysqldump -pLEAKED db\" | crontab -",
    "echo \"*/5 1-3 * * 1,5 mysql -pLEAKED db\" | crontab -",
    "echo \"0 3 * * sun mysql -pLEAKED db\" | crontab -",
    "echo \"0 3 * * * root mysql -pLEAKED db\" | sudo tee /etc/cron.d/clean",
    "echo \"@daily mysql -pLEAKED db\" | crontab -", "oc rsh db-0 mysql -pLEAKED",
    "rsync --rsh='sshpass -p LEAKED ssh -l test' host.example.com:path .",
    "git -c core.sshCommand=\"sshpass -p LEAKED ssh\" clone git@h:x",
    "git -c \"core.sshCommand=sshpass -p LEAKED ssh\" clone git@h:x",
    "gcloud compute ssh vm --command=\"mysql -uroot -pLEAKED\"",
    "gcloud compute ssh vm \"--command=mysql -uroot -pLEAKED\"",
    "unknown-wrapper --flag sshpass -p LEAKED ssh host",
  ]

  References = [
    "export GITHUB_TOKEN=$(gh auth token)", "export API_KEY=\"$OTHER_KEY\"",
    "export API_KEY=${OTHER}", "TOKEN=`cat ~/.token` ./deploy",
    "export SSH_AUTH_KEY=${HOME}/.keys/id", "export AWS_SECRET_ACCESS_KEY=",
    "export API_KEY=\"\"", "API_KEY= ./run", "export CERT_KEY=\"$(cat <<EOF",
    "[ \"$API_KEY\" = \"abc\" ]", "curl -u \"$USER:$PASS\" https://example.com",
    "curl -u admin https://example.com",
    "curl -H \"Authorization: Bearer $TOKEN\" https://example.com",
    "curl -H \"Authorization: Bearer $(gcloud auth print-access-token)\" https://a",
    "grpcurl -H \"Authorization: Bearer $TOKEN\" a:443 list",
    "mysql -p\"$DB_PASS\" app", "sshpass -p \"$PASS\" ssh host",
    "sshpass -f ~/.pass ssh host", "git clone https://bob:$TOKEN@git.example.com/app",
    "psql -c \"ALTER USER app PASSWORD '$NEW'\"",
    "curl -u \"$STRIPE_KEY:\" https://api.stripe.com/v1/charges",
    "curl -u : --negotiate https://example.com",
    "export AUTH_TOKEN=\"Bearer $(gcloud auth print-access-token)\"",
    "export AUTH_TOKEN=\"Authorization: Bearer $TOKEN\"",
    "docker run -e \"AUTH_TOKEN=Bearer $TOKEN\" app",
    "docker exec app sh -c \"TOKEN=\\\"$TOKEN\\\" ./run\"",
    "ssh host \"API_KEY='$API_KEY' ./deploy\"",
    "ssh host 'API_KEY=\"$API_KEY\" ./deploy'",
    "bash -c \"DB_PASSWORD=\\\"\\$(cat /run/secrets/db)\\\" ./migrate\"",
    "TOKEN=\"$(curl -d \"user=bob&password=\" https://a)\"",
    "echo \"export API_KEY=\\\"\\\"\" >> ~/.bashrc", "echo API_KEY=\\\"\\\" >> .env",
    "echo \"DB_PASSWORD=$PASS\" >> .env", "export API_KEY=<your-key>",
    "export API_KEY=\"...\"",
  ]

  KeyFilePaths = [
    "export SSH_AUTH_KEY=~/.keys/id",
    "export GOOGLE_APPLICATION_CREDENTIALS=/home/bob/keys/sa.json",
    "SSH_KEY=\"/run/secrets/deploy\" ./deploy.sh", "SSH_KEY=/id_deploy ./deploy.sh",
    "SSH_KEY=./id_deploy ./deploy.sh", "SSH_KEY=../keys/id ./deploy.sh",
  ]

  NameSearches = [
    "env | grep \"TOKEN=\"", "printenv | grep 'API_KEY='", "grep \"PASSWORD=\" .env",
    "grep -rn \"API_KEY=\" src/", "git log -S\"API_KEY=\" --oneline",
    "git grep 'password=' -- '*.py'", "grep PASSWORD= \"my file.env\"",
    "echo \"PASSWORD=\" >> .env.example", "echo 'export API_KEY=' >> ~/.bashrc",
    "curl -d \"user=bob&password=\" https://example.com/login",
    "awk -F\"PASSWORD=\" '{print $2}' .env", "read -s -p \"Password=\" pw",
    "export HINT=\"API_KEY=\"", "printf \"TOKEN=\" && cat token",
    "KEY=\"$(grep -E \"^LICENSE_KEY=\" \"$ENV_FILE\" | cut -d= -f2-)\"",
    "grep '^API_KEY=$' .env", "grep PASSWORD=.* .env", "grep -E \"TOKEN=.+\" .env",
    "grep -oP \"API_KEY=\\K.*\" .env", "grep -oP 'API_KEY=\\S+' .env",
    "grep \"API_KEY=[A-Za-z0-9]\" .env", "sed -n 's/^TOKEN=\\(.*\\)/\\1/p' .env",
    "sed -i \"s/^TOKEN=.*/TOKEN=$TOKEN/\" .env",
    "printf \"API_KEY=%s\\n\" \"$KEY\" >> .env", "jq 'select(.token==\"abc\")' a.json",
    "python3 -c 'print(\"token=\", token)'",
    "mysql -e \"select 1 from a join b on a.token = b.token\"",
    "grep -ri \"authorization: bearer\" logs/",
  ]

  SingleQuoted = [
    "export DB_PASSWORD='$LEAKED'", "sshpass -p '$LEAKED' ssh host",
    "mysql -p'$LEAKED'", "curl -u 'admin:$LEAKED' https://example.com",
  ]

  Ordinary = [
    "export PATH=/usr/bin", "PWD=/tmp ls", "OLDPWD=/srv ls", "ls -la /tmp",
    "git push origin main", "sort --key=2 file", "ssh user@host", "man curl",
    "SSH_ASKPASS=/usr/bin/ksshaskpass ssh host", "REQUIRE_PASSWORD=true ./serve",
    "export USE_API_TOKEN=\"0\"", "kubectl get pods -l key=value",
    "kubectl label po web partition_key=7",
    "ffprobe -show_entries format=duration -of default=nk=1:nokey=1 in.mp4",
    "mencoder in.avi -lavcopts vcodec=mpeg4:vpass=1 -o out.avi",
    "curl https://example.com", "curl -o out https://example.com:443/a",
    "curl -XPUT https://example.com:8080/a", "curl -fsSL https://a | sudo -u www bash",
    "docker run -u 1000 alpine", "git clone https://github.com/a/b@v1",
    "pip install mysql-python", "systemctl status mysql --no-pager",
    "mysql -u root db --protocol=tcp", "mysql -u root -p db", "mysql -h db -P3306 -p",
    "docker run -d --name mysql -p 3306:3306 mysql:8",
    "docker run -d --name mysql -p3306:3306 mysql:8",
    "docker run -v mysql-data:/var/lib/mysql -p3306:3306 mysql:8",
    "docker run --link mysql -p3306:3306 app", "docker run --net mysql -p3306:3306 app",
    "docker run -e DB_HOST=mysql -p8080:80 app", "alias db='mysql -uroot -p'",
    "docker run -d mysql -p3306:3306", "docker run --unknown mysql -p3306:3306 app",
    "docker run --memory 1g --volumes-from mysql -p3306:3306 app",
    "docker run --memory 1g --env-file mysql -p8080:80 app",
    "podman run --memory 1g --pod mysql -p3306:3306 app",
    "docker run --restart always mysql -p3306:3306",
    "docker run -d --name db -v data:/var/lib/mysql mysql -p3306:3306",
    "docker run -d --rm -v db:/data --ipc mysql -p3306:3306 app",
    "docker run --name curl -u 1000:1000 alpine", "ssh mysql -p2222",
    "ssh -v mysql -p2222", "ssh -p2222 mysql", "ssh -i ~/.ssh/id_web mysql -p2222",
    "ssh -NL 3306:localhost:3306 mysql -p2222",
    "kubectl exec -it db-0 -c mysql -- ls -pla", "sudo mkdir mysql -pv",
    "nmap mysql -p3306", "nice -n 10 nmap mysql -p3306", "timeout 10 nmap mysql -p3306",
    "tar czf backup.tgz /var/lib/mysql -pv", "sudo find / -name mysql -print",
    "psql -c \"select passwords from t\"", "apt install sshpass",
    "sudo apt install sshpass",
  ]

proc reveal(line: string): string =
  line.replace("LEAKED", Secret)

proc scanLines(lines: string, path = ".bash_history"): Report =
  let home = newHome()
  home.plant(path, lines)
  home.scan(@[catHistory])

proc previews(report: Report): seq[string] =
  for finding in report.findings:
    if finding.credential.isSome:
      result.add(finding.credential.get.preview)

suite "secrets assigned in shell history":
  test "exported, inline and nested assignments are HIGH and redacted":
    for (line, name) in Assignments:
      let report = scanLines(line.reveal & "\n")
      checkpoint line & "\n" & report.findings.describe
      check report.findings.highest == "high"
      check report.findings.mapIt(it.description) ==
        @["Secret in shell history (line ~1)"]
      check report.previews == @[name & "=" & Redacted]
      check Hidden notin $reportToJson(report)

  test "a value the shell fills in later is not a secret":
    for line in References:
      let report = scanLines(line & "\n")
      checkpoint line & "\n" & report.findings.describe
      check report.findings.len == 0

  test "a dollar sign in single quotes belongs to the secret":
    for line in SingleQuoted:
      let report = scanLines(line.reveal & "\n")
      checkpoint line
      check report.findings.len == 1

  test "the path of a key file is not a secret, base64 with a slash in front is":
    for line in KeyFilePaths:
      let report = scanLines(line & "\n")
      checkpoint line & "\n" & report.findings.describe
      check report.findings.len == 0
    let report = scanLines("export AWS_SECRET_ACCESS_KEY=/LEAKED\n".reveal)
    check report.previews == @["AWS_SECRET_ACCESS_KEY=/Zq7*********"]

  test "a secret behind the name of its scheme is still one":
    for line in [
      "export AUTH_TOKEN=\"Bearer LEAKED\"",
      "docker run -e \"AUTH_TOKEN=Bearer LEAKED\" app",
    ]:
      let report = scanLines(line.reveal & "\n")
      checkpoint line & "\n" & report.findings.describe
      check report.findings.highest == "high"
      check Shown notin $reportToJson(report)

  test "searching for a name or printing it is not a leak":
    for line in NameSearches:
      let report = scanLines(line & "\n")
      checkpoint line & "\n" & report.findings.describe
      check report.findings.len == 0

  test "a quote left open at the end of the line is a pasted secret":
    for quote in ["\"", "'"]:
      let report = scanLines("export DEPLOY_KEY=" & quote & "\n")
      check report.findings.len == 1
      check report.findings.highest == "high"

  test "nothing else on the line is shown":
    let report =
      scanLines("sshpass -p 'Aa1Bb2Cc3' ssh u@h 'export API_KEY=LEAKED'\n".reveal)
    check report.previews == @["API_KEY=" & Redacted]
    check "Aa1B" notin $reportToJson(report)

  test "a secret that contains an assignment is shown under its own name":
    let report = scanLines("export APP_SECRET=\"ab cd;KEY=Aa1Bb2Cc3\"\n")
    check report.previews == @["APP_SECRET=ab c" & "*".repeat(15)]

suite "credentials on command lines":
  test "each client's credential flags are named and nothing is quoted":
    for (line, reason) in Commands:
      let report = scanLines("ls\n" & line.reveal & "\n")
      checkpoint line & "\n" & report.findings.describe
      check report.findings.highest == "medium"
      check report.findings.mapIt(it.description) ==
        @["Sensitive command in history (line ~2): " & reason]
      check Shown notin $reportToJson(report)

  test "the client is found behind wrappers and inside quoted scripts":
    for line in WrappedCommands:
      let report = scanLines(line.reveal & "\n")
      checkpoint line & "\n" & report.findings.describe
      check report.findings.len == 1
      check Shown notin $reportToJson(report)

  test "ordinary commands stay quiet":
    for line in Ordinary:
      let report = scanLines(line & "\n")
      checkpoint line & "\n" & report.findings.describe
      check report.findings.len == 0

  test "a credential in a history that others can read is graded like any other":
    for (mode, severity) in {0o644: "critical", 0o640: "high", 0o600: "medium"}:
      let home = newHome()
      home.plant(".bash_history", "sshpass -p LEAKED ssh host\n", mode)
      check home.scan(@[catHistory]).findings.highest == severity

suite "history file formats":
  test "zsh entries carry a timestamp":
    let report =
      scanLines(": 1797979599:0;TOKEN=LEAKED ./deploy\n".reveal, ".zsh_history")
    check report.previews == @["TOKEN=" & Redacted]

  test "zsh escapes some bytes of non-ASCII text":
    let report = scanLines(
      ": 1797983777:0;export API_KEY=\xD0\x83\xBF\xD0\xB0\xD1\x80\xD0\xBE\xD0\xBB-abc\n",
      ".zsh_history",
    )
    check report.previews == @["API_KEY=\u041F\u0430\u0440\u043E*****"]

  test "fish entries are YAML and variables are set without an equals sign":
    const path = ".local/share/fish/fish_history"
    for command in ["export API_KEY=LEAKED", "set -gx API_KEY LEAKED"]:
      let report =
        scanLines("- cmd: " & command.reveal & "\n  when: 1797979599\n", path)
      checkpoint command
      check report.findings.highest == "high"
      check report.previews == @["API_KEY=" & Redacted]
    for command in [
      "set -e API_KEY", "set -gx TOKEN (gh auth token)", "set -gx TOKEN $OLD",
      "set -gx REQUIRE_PASSWORD true", "set -gx SSH_KEY ~/.ssh/id_deploy",
      "set -gx AUTH_TOKEN \"Bearer $OLD\"",
    ]:
      checkpoint command
      check scanLines("- cmd: " & command & "\n  when: 1\n", path).findings.len == 0

  test "fish entries are decoded before the client is looked up":
    const path = ".local/share/fish/fish_history"
    for command in ["mysql -pLEAKED app", "cd /srv\\nmysql -pLEAKED app"]:
      let report = scanLines("- cmd: " & command & "\n  when: 1\n", path)
      checkpoint command
      check report.findings.mapIt(it.description) ==
        @["Sensitive command in history (line ~1): mysql with -p"]
    let report = scanLines("- cmd: export API_KEY='a\\\\bcdefg'\n", path)
    check report.previews == @["API_KEY=a\\bc****"]

  test "only the name of a fish variable is shown, not the text in front of it":
    let report = scanLines(
      "- cmd: set 'LEAKED: TOKEN' abcdefgh\n".reveal, ".local/share/fish/fish_history"
    )
    check report.previews == @["TOKEN=abcd****"]

  test "Python assigns with blanks and only quoted text is a literal":
    for line in [
      "password = \"LEAKED\"", "os.environ[\"API_KEY\"] = 'LEAKED'",
      "os.environ['API_KEY']='LEAKED'", "client = Client(api_key=\"LEAKED\")",
      "client = Client(user=\"bob\",password=\"LEAKED\")", "password = '$LEAKED'",
      "password = \"$LEAKED\"",
    ]:
      checkpoint line
      check scanLines(line.reveal & "\n", ".python_history").findings.highest == "high"
    for line in [
      "password = getpass()", "token=os.environ[\"TOKEN\"]", "token == \"abc\"",
      "sorted(rows, key=len)", "print(\"password=\", pw)",
      "password = input('password=')", "print('it\\'s password=', \"x\")",
      "key_path = token = \"/run/secrets/token\"",
    ]:
      checkpoint line
      check scanLines(line & "\n", ".python_history").findings.len == 0

suite "history limits":
  test "the newest lines are scanned and numbered as in the file":
    let report = scanLines(
      "export OLD_KEY=oldoldold\n" & "ls\n".repeat(50_000) & "export NEW_KEY=newnewnew\n"
    )
    check report.previews == @["NEW_KEY=newn*****"]
    check report.findings.allIt("(line ~50002)" in it.description)

  test "findings beyond the limit are counted":
    let commands = scanLines("sshpass -p LEAKED ssh a\n".repeat(25))
    check commands.findings.len == 11
    check commands.findings.anyIt(
      it.description == "25 total sensitive commands found (showing first 10)"
    )
    let secrets = scanLines("export API_KEY=LEAKED\n".repeat(25))
    check secrets.findings.len == 21
    check secrets.findings.anyIt(
      it.description == "25 total secret patterns found (showing first 20)"
    )
