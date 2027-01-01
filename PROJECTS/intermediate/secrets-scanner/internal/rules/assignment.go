/*
©AngelaMos | 2026
assignment.go

Patterns for secrets that only the text around them gives away

A password can be any text, so the way it is written has to say that it is one.
assignedText and assignedWord list these ways. The names go in as a pattern, and
each form has a capture group of its own for the value.

assignedText takes any text in quotes behind a name, at least minLength
characters of it:
  password = "any text"      also with a type, as in password: str = "..."
  --password "any text"      behind an option
  CREATE USER bob PASSWORD 'any text'
                             and SET PASSWORD FOR bob = 'any text', in SQL

assignedWord takes one word, if it cannot be anything else than a value:
  "password": "s3cret!"      in quotes with a digit or symbol, because
                             translation files map "password" to the word for it
                             in another language. Some of those have no blanks
                             between words, so letters of them end the word as
                             well. ==, ||, and ?? count like the colon, and the
                             quotes can be escaped, as in JSON inside of JSON
  setPassword("s3cret!")     as an argument, also behind the name, as in
                             env("PASSWORD", "s3cret!")
  #define DB_PASS "s3cret!"  in C, because without the #define a short name in
                             front of a text is a word in a sentence
  password = s3cret          without quotes with a digit, because in source code
                             this is usually the name of a variable
  password = aB3(kL;9        the same up to the end of the line with any symbol,
                             unless the detector takes it for code
  {password: aB3kL9}         before a comma, a bracket, or the semicolon of a
                             statement only what no variable is called, because
                             that is where code has them
  Server=db;Password=secret; between two parameters of a connection string or a
                             URL anything
  <password>s3cret</password>
                             and value="s3cret" behind the name, as in XML
  --password s3cret          also with a single dash, in quotes, and behind the
                             pass: of openssl. ENV PASSWORD s3cret and the lines
                             of a .netrc are read like an option
  ${PASSWORD:-s3cret}        the default of a variable

passwordCommands lists what takes a password without a name for it, such as
IDENTIFIED BY in SQL and the option -u of curl. An option belongs to a command
if it is among the 20 arguments behind it, and no ;, &, or | in between ends the
command. In quotes they do not, as in curl -H "Accept: a/b; q=1" -u bob:s3cret.
Any text in quotes counts where only a password can stand, which is behind such
an option or ConvertTo-SecureString, and in a statement such as CREATE USER.
Without the statement, "identified by 'user_id'" can be English.

A value in quotes ends at the next quote of the same kind that is not escaped.
Two of them in a row are an escaped one, as in 'it''s', which is how YAML, SQL,
and PowerShell write it. Without quotes, a quote right before a letter or digit
is part of the value. If any quote ended it, "s3cret-of-Bob's" would lose its
last letter.

What a pattern captures has to be the password and nothing else, because a
breach lookup hashes it. So an unquoted value takes the shortest text that
something can follow which cannot be a part of it. The parameters of a query
string count as such, but not if the value starts them itself. A signed Azure
URL is a list of parameters as a whole.

Go has no lookahead. A match can end inside of the next parameter, and the
detector goes on behind the secret and not behind the match to find that one.

The type in a declaration has to be one for strings. With any word in its place,
the attribute in <token type="..."/> would be a declaration too.

Connects to:
  rules/builtin.go - builds the patterns of the generic rules and of keys such
    as TWILIO_AUTH_TOKEN
  engine/detector.go - goes by the names of the groups to tell a value from code
    and from a word of another language
*/

package rules

import (
	"regexp"
	"strconv"
	"strings"
)

const (
	Text     = "text"
	Setting  = "setting"
	Argument = "argument"
	Pair     = "pair"
)

const (
	stringType = `(?:\s*:(?:\s*&'\w+)?[\w\s&.|<>\[\]]*(?:str|string|final|u8)\b` +
		`[\w\s|<>\[\]?!]*|\s+(?:as\s+)?(?:string|n?(?:var)?char2?\(\w+\))|` +
		`\[\w*\]|\s*\{\s*get;[\w\s;]*\})?`

	assign   = `['"]?\]?` + stringType + `[\s:=>]+['"]?`
	endOfKey = `(?:[^a-zA-Z0-9+/=_\-]|$)`
)

const (
	nameSuffix = `(?:_?\d+|[_.\-]?(?:prod|production|staging|stage|dev|` +
		`development|test|qa|uat|live|local|old|new|admin|root|user|app|` +
		`db|main|primary|replica|ro|rw|readonly))?`

	quoteMark    = "(?:\\\\?['\"`]|&quot;)"
	endOfName    = `(?:["']?\])?` + quoteMark
	inputElement = `[#\w.\-]*(?:\[[\w\-]+=["']?[\w.\-]*)?`
	option       = `(?:--|\s-)[\w\-]*`
	setter       = `(?:(?:set)?env|setx?|config|(?:fastcgi|scgi|uwsgi)_param)` +
		`(?:\s+-[\w\-]+)*\s+[\w.\-/:]*`

	anchor     = `\s*:\s+&\w[\w\-]*\s+`
	assignSign = `(?:\s*\**(?::=|=>|(?:\?\??|\|\|)?=|:)\**\s*|` + anchor + `)`
	pairSign   = quoteMark + `\s*(?:->|to)\s*`
	orElseSign = `(?:\)?\s*(?:[=!]==?|\|\||\?[?:])|\)\s*(?:or\b|\{)|` +
		`\)+\.(?:unwrap_or(?:_else)?|(?:get)?orElse)\((?:\|\w*\|)?|` +
		`\)+\.(?:fill|type|val|send_?keys)\(|` +
		`\.equals\(|\s*\|\s*default[\s(:]+)\s*`
	attributes = `(?:["']?[\w.:\-]+["']?\s*[=:]\s*` +
		`(?:"[^"<>]*"|'[^'<>]*'|[\w.]+),?\s*)*`
	valueLabel = `(?:\s*[:=]?\s*\{|[,:]|\s)\s*` + attributes +
		`\\?['"]?(?:(?:default|parameter)?value|default)\\?['"]?\s*[:=]\s*`

	hashFunctions = `[\w.]*(?:password_?hash|hash_?password|\.hash(?:sync|pw)?)|` +
		`hash::make|make_password|b?crypt|` +
		`[\w.:]*(?:hexdigest|password\.create)|(?:hashlib\.)?(?:md5|sha\d+)`
	conversions = `(?:["']?\{\{-?\s*(?:default\s+)?)?` +
		`(?:(?:(?:new|await)\s+)?(?:\[\]byte|String::from|` +
		`(?:aws|github|pointer|proto|pulumi)\.String|(?:std::)?String|str|` +
		`(?:\w+\.)?(?:String|To)?Ptr|ptr\.To|bytes|sensitive|Some|Field|` +
		`Optional\.of|(?:pulumi\.)?Secret(?:Str|String)?(?:::(?:new|from))?|` +
		`(?:cdk\.)?SecretValue\.(?:unsafe)?PlainText|Buffer\.from|` +
		`[\w.]*(?:(?:url|64)[_.]?(?:en|de)code|coder(?:\(\))?\.encode|` +
		`(?:en|de)code(?:ToString|String)|ToBase64String|GetBytes|escape|` +
		`quote(?:_plus)?)|encodeURIComponent|atob|btoa|` + hashFunctions +
		`)\((?:default\s*=\s*)?)*`
	stringPrefix = `(?:u8|[bu@]|(?-i:N))?`
	inArgument   = "[^\\s'\"`\\\\(){}\\[\\]<>/%=]*"
	argumentWord = `(?P<` + Argument + `>` + inArgument + `(?:[0-9]` +
		inArgument + `[!#$^&*]|` +
		"(?:[!&*]|[^\\s'\"`\\\\(){}\\[\\]<>/%=@#$^][@#$^])" + inArgument +
		`[0-9])` + inArgument + `)`
	inAnyFunction = `(?:(?:new|await)\s+)*[\w.:()\[\]]*\(\s*` + stringPrefix +
		"['\"`]" + argumentWord + "['\"`]"
	mark         = `[0-9!@#$%^&*]`
	noWord       = `\s\p{Han}\p{Hiragana}\p{Katakana}\p{Hangul}\p{Thai}`
	inDouble     = `(?:[^\\"` + noWord + `]|\\\S|"")*`
	inSingle     = `(?:[^\\'` + noWord + `]|\\\S|'')*`
	wordInDouble = `"(` + inDouble + mark + inDouble + `\\?)"`
	wordInQuotes = `(?:` + wordInDouble + `|` +
		`'(` + inSingle + mark + inSingle + `\\?)')`
	quotedWord = stringPrefix + wordInQuotes + `(?:\W|$)`
	wideString = `(?-i:L)` + wordInDouble

	inEscaped   = `(?:[^\s\\"]|\\[^\s"])*`
	inBackticks = "(?:[^\\s`$]|\\$[^\\s`{])*"
	inEntities  = `(?:[^\s&]|&(?:amp|lt|gt);)*?`
	nestedWord  = `(?:\\"(` + inEscaped + mark + inEscaped + `)\\"|` +
		"`(" + inBackticks + "(?:[0-9!@#%^&*]|\\$[^\\s`{])" + inBackticks +
		")`|&(?:quot|apos);(" + inEntities + `[0-9!@#$%^*]` + inEntities +
		`)&(?:quot|apos);)`
	csvWord = `""\s*:\s*""([^\s"]*` + mark + `[^\s"]*)""`

	quotedText = "(?:\\\\?\"[^\"]*\"|'[^']*'|`[^`]*`)"
	twoTexts   = `(?P<` + Pair + `>` + quotedText + `)(?::|[\s/,+]+` +
		`(?:and\s+)?)` + quoteMark + "[^\\s\"'`,;.)\\]}>]"
	twoWords       = `(?P<` + Pair + `>[^\s<]+)\s+/\s`
	threeArguments = `\(\s*(?P<` + Pair + `>` + quotedText + `)\s*,\s*` +
		`(?:""|''|[\w.$]+(?:\([^()]*\)|\[[^\[\]]*\])?)\s*,\s*[^\s)]`
)

const (
	bareFirst = "[^\\s'\"`(){}\\[\\]<>,;$&|*=:]"
	bareRest  = "(?:[^\\s'\"`(){}\\[\\]<>,;]|&[#\\w]+;)*?"
	bareWord  = `((?:[0-9]|` + bareFirst + bareRest + `[0-9])` + bareRest +
		`(?:['"]\w\S*?)?)`
	endOfBareWord = `(?:\s|$|` + endOfString + `|;?` + endOfElement +
		`|&&(?:\s|$)|;\s*(?:[\w.\- ]+=|['"])|&quot;)`
	endOfVariable = `(?:` + endOfBareWord + "|&&|[;)](?:[\\s;)'\"`]|$))"
	endOfOption   = `(?:` + endOfVariable + `|[|<>])`
	endOfCommand  = `(?:` + endOfBareWord + `|&&|[;)|<>])`
	endOfBold     = `\*+(?:\W|$)`
	endOfString   = "(?:\\\\[nrt])*\\\\?['\"`](?:\\W|$)"
	endOfElement  = `(?:<|&lt;)(?:\\?/|br)`

	randomWord = `((?:` + bareFirst + bareRest + `)?(?:[0-9]` + bareRest +
		`(?:(?-i:[a-z])` + bareRest + `[0-9]|[!@#%^~])|` +
		`[!@#%^~]` + bareRest + `[0-9])` + bareRest + `)`
	endInCode = "[;,)}\\]](?:\\s|$|['\"`;,)}\\]]|[\\w.\\-]+\\s*[:=])"

	anyFirst = "[^\\s'\"`(){}\\[\\]<>,;$&|*=:\\\\]"
	anyRest  = "(?:[^\\s'\"`&<]|&\\S|<[^\\s/]|['\"`]\\w)*?"
	anyWord  = `(?:[0-9]|` + anyFirst + anyRest + `[&<]?[0-9])(?:` +
		anyRest + "[&<]?[^\\s'\"`;,<\\\\])??"
	endOfLine = `(?:<br ?/?>)?(?:\s*$|\s+[#;])`

	parameter = "([^\\s;'\"`<>(){}\\[\\]&=]{8,}?={0,2})"
	nextQuery = `&(?:amp;)?[\w.\-]+=`

	entity    = `&(?:lt|gt|apos|#[3-9]\d|#\d{3,}|#x[2-9a-f][0-9a-f]+);`
	noEntity  = "&(?:[^\\s;'\"`<&#aglq]|[aglq][^\\s;'\"`<&mptu])"
	inSetting = `|` + entity + `|` + noEntity +
		"|<[^\\s;'\"`<&/b]|`[^\\s;,.+)\\]}&<]"
	setting = "[^\\s;'\"`<>(){}\\[\\]&=\\\\]" +
		"(?:[^\\s;'\"`<&,]" + inSetting + ")*?" +
		"(?:(?:,|&amp;)(?:[^\\s;'\"`<&=]|&amp;" + inSetting + ")*?)?"
	nameOfSetting = `;\s*(?:[\w.\-]+\s)*[\w.\-]*`
	nextSetting   = `;\s*(?:app|charset|connect|data|encrypt|host|initial|` +
		`integrated|max|min|persist|pooling|port|provider|server|ssl|` +
		`timeout|trust|uid|user)[\w ]*=`
	bracedSetting = `(\{(?:[^{}]|\}\})+\})`
	lastInLine    = "[^\\s;'\"`<&,\\\\]"
	endOfSetting  = `(?:;|` + endOfElement + `|&quot;|(?:\\[nrt])*\\?` +
		"(?:\"|'(?:\\W|$)|`(?:[\\s;,.+)\\]}]|$)))"

	inElement   = `(?:[^<>&` + noWord + `]|&[#\w]+;)*?`
	elementText = `(?:<(?:[\w\-]+-)?(?:value|string)>)?(?:<!\[CDATA\[)?(` +
		inElement + `[0-9!@#$%^]` + inElement +
		`)(?:\]\]>)?\s*(?:<|&lt;)\\?/`

	anyTag      = `</?\w[^<>]*>\s*`
	behindLabel = `(?:\s*</\w+>\s*:|:\s*` + anyTag + `)\s*(?:` + anyTag +
		`|&nbsp;)*`
	inNextCell = `\s*(?:</\w+>\s*)+<(?:td|dd)[^<>]*>\s*(?:` + anyTag + `)*`
)

const (
	argument = `\s+(?:[^\s;&|](?:\S*[^\s;])?|` +
		`[^\s;&|'"]*(?:"[^"]*"|'[^']*'))`
	arguments = `["',]*(?:` + argument + `){0,20}?\s+`
	inArray   = `["'],?\s*`

	otherOptions = `(?:\s+(?:--?|/)[a-mo-z][a-z\-]*(?:[\s=]+` +
		`(?:"[^"]*"|'[^']*'|[^\s"'\-/;&|][^\s;&|]*))?)*?`
	valueOption = `\s+(?:--?(?:value|secret-string|body)|/d)[\s=]+`
	shortOption = `(?:["']-?\w["']\s*,\s*)?(?:default\s*=\s*)?`

	inCall     = `[\w>]\((?:(?:"[^"]*"|'[^']*'|\([^()]*\)|[^()'"={};:])*?,)??\s*`
	behindPair = `^` + quoteMark + `\s*,\s*`

	sqlAccount = `\b(?:(?:create|alter)\s+(?:user|role)|grant)` +
		`(?:\s+\S+){1,9}?\s+`
	identifiedBy = `identified\s+(?:with\s+\S+\s+)?by\s+`
	secureString = `convertto-securestring`
)

func assigned(name, value string) *regexp.Regexp {
	return regexp.MustCompile(
		`(?i)` + name + assign + `(` + value + `)` + endOfKey,
	)
}

func assignedSecret(names string, minLength int) string {
	return assignedPair(names) + `|` + assignedText(names, minLength) + `|` +
		assignedWord(names)
}

func assignedPair(names string) string {
	return `(?i:(?:(?:set|with)\w*)?(?:` + names + `)` +
		`(?:\s+(?:is:?\s+)?|\(\s*)` + twoTexts + `|` +
		`set\w*(?:` + names + `)` + threeArguments + `)`
}

func assignedText(names string, minLength int) string {
	name := `(?:` + names + `)`
	text := textInQuotes(``, atLeast(minLength))

	return `(?i:` + name + `(?:(?:` +
		stringType + `(?:` + assignSign + `|\s*<-\s*)` + conversions +
		stringPrefix + `|\s+for\s+\S+\s*=\s*)` + text +
		`|` + quoteMark + `?\s+` + quotedWord + `)|` +
		`(?:` + option + `|` + sqlAccount + `)` + name + `\s+` + text + `)`
}

func assignedWord(names string) string {
	name := `(?:` + names + `)` + nameSuffix
	inQuotes := conversions + `(?:` + quotedWord + `|` + stringPrefix +
		nestedWord + `)`
	unquoted := bareWord + endOfBareWord + `|` + randomWord + endInCode

	behindName := []string{
		`:[\-=]?` + bareWord + `\}`,
		`=` + bareWord + `;(?:\s|$)`,
		`["']?:?\s+(?:\w*value|default):\s+(?P<value>` + anyWord + `)` +
			endOfLine,
		`\s*\**[:=]\**\s*\*+` + bareWord + endOfBold,
		`[\w\-]*\s+password\s+` + bareWord + endOfVariable,
		`(?:(?:` + quoteMark + `[\]}]?|\[\w*\])?(?:` + assignSign + `|` +
			valueLabel + `)|[\]}]\s*=>?\s*)(?:` + inQuotes + `|` + wideString +
			`|` + inAnyFunction + `|` + unquoted + `)`,
		`(?:(?:` + endOfName + `[\]}]?|\[\w*\]|[\]}])?` + orElseSign +
			`|[\]}]\s*:=?\s*)` + inQuotes,
		pairSign + quotedWord,
		csvWord,
		`(?:\s+` + attributes + `)?\s*(?:>|&gt;)\s*` + elementText,
		`</(?:[\w\-]+-)?(?:name|key)>\s*` + elementText,
		`(?:` + behindLabel + `|` + inNextCell + `)(?:` + twoWords + `|` +
			bareWord + endOfBareWord + `)`,
		`["']?` + otherOptions + valueOption + `(?:` + quotedWord + `|` +
			bareWord + endOfOption + `)`,
		`\s+is:?\s+(?:` + quotedWord + `|` + nestedWord + `)`,
	}
	atStart := []string{
		`[\w.\-]+=[\w.\-]*` + name + `=` + bareWord + `,[\w.\-]+=`,
		`(?:(?:export|set|env|arg|-)\s+)?[\w.\-=]*?` + name +
			`(?:\s*(?:\??=|:)\s*|` + anchor + `)(?:` + bareWord + `;[\w.\- ]+=|` +
			`(?P<line>` + anyWord + `)` + endOfLine + `)`,
		"\\|[\\w.\\-*` ]*" + name + "[*`:]*\\s*\\|\\s*[*`]*" + bareWord +
			"[*`]*\\s*\\|",
		name + `\s+` + randomWord + `;?\s*$`,
		`buildconfigfield[\s(]*["']string["']\s*,\s*["'][\w.\-]*` + name +
			`["']\s*,\s*["']\\?["']([^\s"'\\]*` + mark + `[^\s"'\\]*)\\?["']["']`,
	}
	atWord := []string{
		`echo\s+(?:(?:export|set)\s+)?[\w.\-]*` + name + `\s*[=:]\s*` +
			bareWord + `\)?>`,
		`(?:name|key)=["'][\w.:\-]*` + name + `["']\s*` + attributes +
			`>\s*` + elementText,
		`value["']?\s*[=:]\s*` + wordInQuotes + `,?\s*` + attributes +
			`["']?(?:name|key|id)["']?\s*[=:]\s*["'][\w.:\-/]*` + name + `["']`,
		`str(?:n?(?:case)?cmp|[ln]?cpy)\(\s*(?:\([^()]*\)\s*)?[\w.$\->]*` +
			name + `\s*,\s*` + quotedWord,
		setter + name + `\s+(?:` + quotedWord + `|` + bareWord +
			endOfVariable + `)`,
		`login\s+\S+\s+` + name + `\s+` + bareWord + endOfBareWord,
		"https?://[^\\s'\"`#]*[?&](?:amp;)?[\\w.\\-]*" + name +
			"=([^\\s'\"`<>&#]{8,})#",
	}
	forms := []string{
		`(?:^\s*|\b)(?:export|set)\s+[\w.\-]*` + name + `=` + bareWord + `&&`,
		`\*\*[\w.\-/:, ]*` + name + `\s*[:=]\s*` + bareWord + endOfBold,
		`(?:^|[\s*])(?:user(?:name)?|login|mail)\s*/\s*` + name + assignSign +
			`[^\s/]+\s*/\s*` + bareWord + endOfBareWord,
		`^\s*(?:` + strings.Join(atStart, `|`) + `)`,
		`\b(?:` + strings.Join(atWord, `|`) + `)`,
		name + `(?:` + strings.Join(behindName, `|`) + `)`,
		`#\s*define\s+\w*` + name + `\s+` + quotedWord,
		`(?:^\s*|\{\s*)` + quoteMark + `[\w.\-]*` + name + quoteMark +
			`\s*,\s*` + stringPrefix + wordInQuotes + `\s*(?:\}|[,)]*;?\s*$)`,
		`(?:(?:(?:` + inCall + `|` + behindPair + `)` + quoteMark +
			inputElement + `|` + quoteMark + `--?[\w\-]*)` +
			name + endOfName + `\s*,\s*` + shortOption + `|` +
			`(?:\b|set\w*|with\w*)` + name + `\(\s*)(?:` + conversions +
			quotedWord + `|` + inAnyFunction + `)`,
		`[(,]\s*[\w.:]*(?-i:[A-Z]_?)` + name + `(?:_config)?\s*,\s*` + quotedWord,
		"(?:[?&#'\"`]|&amp;)[\\w.\\-=]*" + name + `=(?:` + parameter + nextQuery +
			`|` + bareWord + `(?:,[\w.\-]+=|` + nextSetting + `)` +
			`|(?P<string>` + anyWord + `)` + endOfString + `)`,
		`[(\[{][\w.\- ]+=[^()\[\]{}'"]*` + nameOfSetting + name + `=(` +
			setting + `)[)\]}]`,
		nameOfSetting + name + `=(?:` +
			`(?P<` + Setting + `>` + setting + `<?)` + endOfSetting + `|` +
			`(?P<last>` + setting + lastInLine + `),?$|` +
			bracedSetting + `(?:` + endOfSetting + `|$))`,
		option + name + `(?:(?:\s+|=)(?:` + quotedWord + `|(?:pass:)?` +
			bareWord + endOfOption + `)|,\s*` + bareWord + `\s*[,\]])`,
	}
	return `(?i:` + strings.Join(forms, `|`) + `)`
}

func passwordForms(names string) string {
	forms := []string{
		`(?:` + names + `)\s+` + nestedWord,
		`(?:` + names + `)_?(?:hash|digest)["']?` + assignSign +
			`(?:await\s+)?(?:` + hashFunctions + `)\(\s*` + quotedWord,
		`^\s*requirepass\s+` + quotedWord,
		`\bsshpass=(?:` + quotedWord + `|` + bareWord + endOfBareWord + `)`,
		`^\s*(?:-\s+)?--?[\w\-]*pass=pass:(` + anyWord + `)` + endOfLine,
	}
	return `(?i:` + strings.Join(forms, `|`) + `)`
}

func passwordCommands(minLength int) string {
	length := atLeast(minLength)
	text := textInQuotes(``, length)
	word := shellWord(``, length)
	login := `(?:` + shellWord(`[^\s:'"]*:`, length) +
		`|["']?[^\s:'"]*["']?:` + text + `)`
	mysql := `(?-i:\b(?:mysql|mariadb)[\w.\-]*` + arguments

	forms := []string{
		sqlAccount + identifiedBy + text,
		identifiedBy + quotedWord,
		`\buser\s+\S+\s+` + identifiedBy + bareWord + `(?:;|\s|$)`,
		secureString + `(?:\s+-(?:string|asplaintext|force))*[\s(]+(?:` +
			text + `|` + bareWord + `(?:[\s)]|$))`,
		`(?:^|[=({;])\s*` + wordInQuotes + `\s*\|\s*` + secureString,
		`\b(?:echo|printf)(?:\s+-\w+)*\s+(?:` +
			`["'][^\s:'"]*:([^\\'"]` + length + `)\\n["']|` + login +
			`)\s*\|\s*(?:sudo\s+)?(?:[\w/]+/)?chpasswd`,
		`\b(?:echo|printf)(?:\s+-\w+)*\s+["']?(?:[^'"|]*\\n)?([^\\'"\s|]` + length +
			`)(?:\\n)?["']?\s*\|\s*(?:sudo\s+)?(?:[\w/]+/)?passwd\b`,
		`\bchpasswd\s*<<<\s*` + login,
		`\bbundle_\w+__\w+\s*[:=]\s*` + login,
		`\bcurl(?:\.exe)?` + arguments +
			`(?:["'](?:-[a-z]*u|--(?:proxy-)?user)` + inArray +
			`|-[a-z]*u\s*|--(?:proxy-)?user[\s=]+)` + login,
		mysql + `-p)` + word,
		mysql + `["']-p)` + bareWord + endOfString,
		`\b(?:sshpass|login|mongosh|sqlcmd)` + arguments +
			`(?:["']-p` + inArray + `|-p[\s=]*)` + word,
		`\b(?:redis-cli|ldap[a-z]+)` + arguments +
			`(?:["']-[aw]` + inArray + `|-[aw][\s=]+)` + word,
	}
	return `(?i:` + strings.Join(forms, `|`) + `)`
}

func shellWord(before, length string) string {
	return `(?:` + textInQuotes(before, length) + `|` +
		`\\["']` + before + bareWord + endOfString + `|` +
		before + bareWord + endOfCommand + `)`
}

func textInQuotes(before, length string) string {
	before += `(?P<` + Text + `>`
	return `(?:"` + before + `(?:[^\\"]|\\.|"")` + length + `\\?)"|'` +
		before + `(?:[^\\']|\\.|'')` + length + `\\?)')`
}

func atLeast(length int) string {
	return `{` + strconv.Itoa(length) + `,}`
}
