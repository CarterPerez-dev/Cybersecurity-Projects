/*
©AngelaMos | 2026
headline_test.go

Tests for which headlines match, each pair with the reason in its name

A pair that is grouped wrongly belongs in one of the two tables first. Once the
test fails, change the word lists or the rule, and then run stories_test.go to
see whether a real story got lost.

Tests:
  Pairs that tell one story, and pairs that do not
  A roundup or a headline about several vendors ties no stories together
  A story stays together however many outlets report it
  Only the first 100 words of a title are compared

Connects to:
  headline.go, vocabulary.go - the code under test
  cluster_test.go - has compute and findCluster
*/

package cluster

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func fromDifferentOutlets(titles ...string) []Item {
	items := make([]Item, len(titles))
	for i, title := range titles {
		items[i] = Item{ID: int64(i), SourceID: int64(i), Title: title}
	}
	return items
}

func toldTogether(t *testing.T, titles ...string) bool {
	t.Helper()
	clusters := compute(t, fromDifferentOutlets(titles...), titleThreshold, bigWindow)
	return len(findCluster(clusters, 0).Members) == len(titles)
}

func TestHeadlinesOfOneStoryAreRecognized(t *testing.T) {
	for _, tc := range []struct{ name, a, b string }{
		{
			"different words around the same name",
			"Voya Financial Discloses Data Breach Impacting Thousands",
			"Financial services giant Voya discloses data breach affecting advisors",
		},
		{
			"one name and one more word",
			"Hackers Exploit Coinbase Deposit Processing Bug to Steal Corporate Funds",
			"Coinbase confirms Christmas Day exploit after $80 million in crypto withdrawals",
		},
		{
			"a word after the name in one of them and before it in the other",
			"Voya Breach Exposes Records of Thousands",
			"Hackers breach Voya, steal details of advisors",
		},
		{
			"two names and nothing else",
			"New Quokka attacks turn Hooli routers into proxies",
			"QUOKKA 2.0 Hijacks Exposed Hooli Servers",
		},
		{
			"two names side by side in a list",
			"Hooli, Initech Announce Merger",
			"Regulator stops Hooli, Initech",
		},
		{
			"other endings",
			"Zyxel Resets Password of Every Admin",
			"Admins locked out as Zyxel is resetting passwords",
		},
		{
			"other words for a flaw",
			"Critical Vulnerability Exposes n8n Instances to Takeover Attacks",
			"Max severity Ni8mare flaw lets hackers hijack n8n servers",
		},
		{
			"a second name in one of them",
			"Fortinet warns of critical FortiCloud SSO login auth bypass flaws",
			"Fortinet Patches Critical Authentication Bypass Vulnerabilities",
		},
		{
			"a second name of several words",
			"Salesloft breach exposes customer data",
			"Louis Vuitton customer data stolen in Salesloft breach",
		},
		{
			"a name with an ampersand",
			"AT&T Says Data Breach Impacts Nearly All Wireless Customers",
			"Massive AT&T data breach exposes call logs of 109 million customers",
		},
		{
			"single letters around an ampersand",
			"M&S Halts Online Orders After Cyberattack",
			"Retailer M&S confirms cyberattack as customers face delays",
		},
		{
			"a single letter and a hyphen",
			"T-Mobile Hacked by Salt Typhoon",
			"T-Mobile confirms it was breached in recent wave of telecom hacks",
		},
		{
			"a possessive",
			"Yoshimitsu's customer database leaks",
			"Customer Data of Yoshimitsu Found Online",
		},
		{
			"a possessive of a short name",
			"F5 says hackers stole undisclosed BIG-IP flaws, source code",
			"Hackers Had F5's Source Code for a Year",
		},
		{
			"a name that says a word twice",
			"Quokka & Quokka Data Breach Exposes Patient Records",
			"Zyxel Parent Quokka & Quokka Confirms Patient Data Breach",
		},
		{
			"a famous name and several more words",
			"Anthropic Says Open-Source Maintainers Patched 21,337 Flaws Found by Its AI Scanner",
			"Open Source Projects Fix 21,000 Issues Reported by Anthropic’s AI Scanner",
		},
		{
			"a famous name and the word after it",
			"Cisco Patches Zero-Day Flaw in Email Gateways",
			"Cisco patches zero-day flaw after weeks of attacks",
		},
		{
			"a famous name, and one of them adds two names side by side",
			"Microsoft Ships Urgent Patch for Exploited Windows CLFS Zero-Day",
			"Microsoft patches zero-day in log driver exploited by ransomware gangs",
		},
		{
			"a country and its people",
			"Chinese hackers exploiting VMware zero-day since October 2024",
			"Urgent: China-Linked Hackers Exploit New VMware Zero-Day Since October 2024",
		},
		{
			"a country with and without periods",
			"Apple Drops iCloud's Advanced Data Protection in the U.K. Amid Encryption Backdoor Demands",
			"Apple Pulls Advanced Data Protection for New UK Users Amid Backdoor Demand",
		},
		{
			"two countries and several more words",
			"Chinese hackers breach US critical infrastructure in stealthy attacks",
			"China's Stealthy Hackers Infiltrate U.S. and Guam Critical Infrastructure Undetected",
		},
		{
			"two countries, and one headline names the attacker as well",
			"Chinese hackers breach US critical infrastructure in stealthy attacks",
			"Microsoft: China's Volt Typhoon Breached US Critical Infrastructure in Stealthy Attacks",
		},
		{
			"two countries, one of them with two words",
			"Iranian hackers hit energy sector of Saudi Arabia with wiper malware",
			"Saudi Arabia Energy Sector Hit by Iran-Linked Wiper Malware",
		},
		{
			"an agency and a name",
			"SEC Drops SolarWinds Case After Years of High-Stakes Cybersecurity Scrutiny",
			"SEC drops SolarWinds lawsuit that painted a target on CISOs everywhere",
		},
		{
			"several products of one vendor",
			"Apple Patches Zero-Day Exploited in Targeted Attacks",
			"Apple Patches CVE-2025-43300 Zero-Day in iOS, iPadOS, and macOS Exploited in Targeted Attacks",
		},
		{
			"one of several products of a vendor",
			"Apple Resolves iOS Zero-Day Linked to Highly Targeted Attack",
			"Apple Patches CVE-2025-43300 Zero-Day in iOS, iPadOS, and macOS Exploited in Targeted Attacks",
		},
		{
			"a famous vendor and one of its less famous products in a list",
			"Cisco warns of ISE and CCP flaws with public exploit code",
			"Cisco Patches Critical ISE Vulnerability With Public PoC",
		},
		{
			"a famous name next to two lists",
			"Amazon Uncovers Attacks Exploited Cisco ISE and Citrix NetScaler as Zero-Day Flaws",
			"Amazon Detects Exploitation of Cisco, Citrix Zero-Days by Advanced Hackers",
		},
		{
			"a country next to a list of countries",
			"US, UK, and Australia Sanction Russian Bulletproof Hosting Provider",
			"US sanctions Russian bulletproof hosting provider used by ransomware gangs",
		},
		{
			"a list after a colon that has a name before it",
			"F5 says hackers stole undisclosed BIG-IP flaws, source code",
			"F5 Hack: Attack Linked to China, BIG-IP Flaws Patched, Governments Issue Alerts",
		},
		{
			"a list after a colon that has a famous name before it",
			"Microsoft patches email server flaw after exploit is published",
			"Microsoft Email Flaw: Exploit Published, Patch Released, Agencies Warned",
		},
		{
			"a list before a colon",
			"Names, Addresses, Passport Numbers: Voya Breach Exposes Thousands",
			"Voya Financial Discloses Data Breach Impacting Thousands",
		},
		{
			"a country and a few more everyday words",
			"Dutch hospital breach exposes patient records",
			"Dutch Hospital Breach Exposes 3 Million Patient Records Online",
		},
		{
			"everyday words, word for word",
			"Bank breach exposes customer records",
			"Bank Breach Exposes Customer Records",
		},
		{
			"everyday words and a few more",
			"Bank breach exposes customer records",
			"Bank Breach Exposes 5 Million Customer Records Online",
		},
		{
			"famous names, word for word",
			"Microsoft Fixes Windows Zero-Day Exploited in Ransomware Attacks",
			"Microsoft fixes Windows zero-day exploited in ransomware attacks",
		},
		{
			"words that say nothing, word for word",
			"What Now?",
			"What now?",
		},
	} {
		if !toldTogether(t, tc.a, tc.b) || !toldTogether(t, tc.b, tc.a) {
			t.Errorf("%s: %q and %q are apart", tc.name, tc.a, tc.b)
		}
	}
}

func TestHeadlinesOfDifferentStoriesStayApart(t *testing.T) {
	for _, tc := range []struct{ name, a, b string }{
		{
			"one shared name and nothing else",
			"WhatsApp and Zyxel publish yearly reports",
			"Zyxel appoints chief executive",
		},
		{
			"an everyday word that belongs to the name",
			"Critical Red Hat OpenShift AI Flaw Exposes Hybrid Cloud Infrastructure to Full Takeover",
			"Red Hat confirms security incident after hackers claim GitHub breach",
		},
		{
			"one shared name with a hyphen",
			"Shai-Hulud Returns, This Time Targeting AI Agents",
			"What Developers Learned From Shai-Hulud",
		},
		{
			"a place",
			"Los Angeles Schools Close After Ransomware Attack",
			"Hackers Leak Files of Los Angeles Police",
		},
		{
			"a product of two words",
			"Visual Studio Extension Marketplace Flooded With Fake Themes",
			"Microsoft Ends Support for Visual Studio 2019",
		},
		{
			"a technology",
			"Hotel Wi-Fi Networks Used to Spy on Diplomats",
			"New Wi-Fi 8 Standard Promises Stronger Encryption",
		},
		{
			"one shared name of two words",
			"Scattered Spider Hackers Target Airlines",
			"Teen Linked to Scattered Spider Arrested in London",
		},
		{
			"words that any headline may say",
			"Zyxel Warns of New Attacks by Hackers",
			"Hackers Attack Zyxel Founder at Conference",
		},
		{
			"a name that one of them only mentions",
			"Zyxel Patches Critical Flaw in Routers",
			"Quokka Gang Breaks Into Hooli Through Critical Zyxel Flaw",
		},
		{
			"a gang with two victims",
			"Interlock ransomware adopts FileFix method to deliver malware",
			"Kettering Health confirms Interlock ransomware behind cyberattack",
		},
		{
			"a famous vendor with two flaws",
			"Cisco warns of IOS zero-day vulnerability exploited in attacks",
			"Cisco Firewall Zero-Days Exploited in China-Linked ArcaneDoor Attacks",
		},
		{
			"a famous vendor and one of its products",
			"Google Adds Layered Defenses to Chrome to Block Indirect Prompt Injection Threats",
			"Google fixes eighth Chrome zero-day exploited in attacks in 2025",
		},
		{
			"a name and a country",
			"US Charges Coinbase Employee Over Theft",
			"Coinbase Opens Stock Trading to US Customers",
		},
		{
			"a vendor and a product in a list",
			"Hackers exploited Citrix, Cisco ISE flaws in zero-day attacks",
			"Cisco Patches ISE Security Vulnerability After Public PoC Exploit Release",
		},
		{
			"a country and one of the victims in a list",
			"UK Retailers M&S and Harrods Hit by Cyberattacks",
			"UK retailer M&S confirms cyberattack as customers face delays",
		},
		{
			"a vendor and the numbers of two flaws",
			"Fortinet Patches CVE-2026-11111",
			"Fortinet Fixes CVE-2026-22222",
		},
		{
			"a famous vendor and a list that adds another one",
			"Cisco patches critical zero-day flaw in email gateways",
			"Cisco and Microsoft Patch Critical Zero-Day Flaws in Email Gateways, Windows",
		},
		{
			"two lists that share a small part",
			"Hooli, Initech, Globex, Zyxel, and Quokka Patch Critical Flaws",
			"Critical Flaws Patched by Hooli and Initech",
		},
		{
			"another product than the ones in a list",
			"Microsoft Patches Exploited Zero-Days in Office and Exchange",
			"Microsoft Patches Exploited Zero-Day in Windows",
		},
		{
			"an everyday word that is also a product",
			"Crypto exchange hacked, $30 million in customer funds stolen",
			"Hackers Steal $12 Million in Customer Funds From Crypto Exchange",
		},
		{
			"an everyday word that both of them capitalize like a product",
			"Crypto Exchange Hacked, $30 Million in Customer Funds Stolen",
			"Hackers Steal $12 Million in Customer Funds From Crypto Exchange",
		},
		{
			"a quarter of the year",
			"Ransomware Attacks Jump 50% in Q4",
			"Phishing Overtakes Ransomware as Top Threat in Q4",
		},
		{
			"the same sentence about another product",
			"Microsoft patches critical Exchange zero-day flaw",
			"Microsoft patches critical Office zero-day flaw",
		},
		{
			"the same sentence about another victim",
			"Harvard University discloses data breach affecting alumni, donors",
			"Princeton University Data Breach Affects Donors and Alumni",
		},
		{
			"the usual words of an advisory",
			"QNAP warns of critical ASP.NET flaw in its Windows backup software",
			"Veeam warns of critical RCE flaw in Backup & Replication software",
		},
		{
			"the usual words of a breach",
			"Abbott Data Breach Reportedly Impacts 14.5 Million People",
			"Singapore healthcare data breach impacts 1.1 million people",
		},
		{
			"the usual words of a breach and the same country",
			"US drug testing firm data breach impacts 3.3 million people",
			"US Dental Insurer Data Breach Impacts 7 Million People",
		},
		{
			"the usual words of a breach and a city of two words",
			"Hong Kong Bank Discloses Data Breach Affecting Customers",
			"Hong Kong Airline Data Breach Exposes Customer Records",
		},
		{
			"the possessive of a country",
			"UK's Largest Water Supplier Hit by Ransomware",
			"Ransomware Gang Leaks Files of UK's Biggest Law Firm",
		},
		{
			"the usual words of an attack",
			"Apple Patches iPhone Zero-Day Vulnerability Suspected of Exploitation in Targeted Attacks",
			"PaperCut NG, MF servers targeted in AI-assisted zero-day attacks",
		},
		{
			"the usual words of an outage",
			"School Cancels Classes After Ransomware Attack",
			"Airport Cancels Flights After Ransomware Attack",
		},
		{
			"a technology that is in the news every day",
			"MCP Server Flaw Exposes Secrets of Developers",
			"Malicious MCP Server Steals Emails",
		},
		{
			"many everyday words and no name",
			"Critical remote code execution flaw patched in popular backup library",
			"Over 75,000 cameras vulnerable to critical remote code execution flaw",
		},
		{
			"everyday words and another number",
			"Data breach impacts 1.5 million people",
			"Data breach impacts 3.3 million people",
		},
		{
			"a name in only one of them",
			"Bank breach exposes customer records",
			"Hooli Bank Breach Exposes Customer Records",
		},
		{
			"companies that are in the news every day",
			"OpenAI Agents Went Off-Script as Anthropic Limits AI Research Capabilities",
			"Anthropic and OpenAI Launch New AI Models With Stronger Offensive Cyber Capabilities",
		},
		{
			"a word that one of them writes in lower case",
			"Quokka Spotted in Customer Data",
			"Tourists feed quokka in public parks while customers watch",
		},
		{
			"a word that one of them also writes in lower case",
			"Why quokkas Smile: Customers Meet Quokka",
			"Quokka Spotted in Customer Data",
		},
		{
			"contractions",
			"Why a Password Isn't Enough for Banks",
			"Encryption Isn’t Enough, Experts Say",
		},
		{
			"amounts",
			"Initech Buys Hooli in $500M Deal After 390K Requests",
			"Umbrella Closes $500M Round, Counts 390K Users",
		},
		{
			"units and ordinal numbers",
			"Initech Leaks 570GB in Its 3rd Breach of the Year",
			"Umbrella Loses 570GB of Backups, 3rd Outage This Week",
		},
		{
			"single letters",
			"U.S. Charges Initech Founder",
			"U.S. Sanctions Umbrella Subsidiary",
		},
		{
			"no words at all",
			"???",
			"!!!",
		},
	} {
		if toldTogether(t, tc.a, tc.b) || toldTogether(t, tc.b, tc.a) {
			t.Errorf("%s: %q and %q share a group", tc.name, tc.a, tc.b)
		}
	}
}

func TestRoundupJoinsNoSingleStory(t *testing.T) {
	for _, heading := range []string{
		"In Other News", "ThreatsDay", "ThreatsDay Bulletin", "Cyber Digest", "Hooli Weekly Recap", "UK Week in Review",
	} {
		roundup := heading + ": Voya Data Breach, Router Worm, New Phishing Kit and 17 More Stories"
		for _, story := range []string{
			"Voya Financial Discloses Data Breach Impacting Thousands",
			"UK advisors affected by Voya data breach",
		} {
			if toldTogether(t, roundup, story) || toldTogether(t, story, roundup) {
				t.Errorf("%q and %q share a group", roundup, story)
			}
		}
	}
}

func TestHeadlineAboutSeveralStoriesTiesNoneTogether(t *testing.T) {
	stories := []string{
		"Fortinet Patches Critical Authentication Bypass Vulnerabilities",
		"Ivanti warns of critical Endpoint Manager code execution flaw",
		"SAP fixes three critical vulnerabilities across multiple products",
		"Microsoft shares mitigations for unpatched Windows SMB flaw",
		"Cisco patches critical zero-day flaw in email gateways",
	}
	for _, several := range []string{
		"Fortinet, Ivanti, and SAP Issue Urgent Patches for Authentication and Code Execution Flaws",
		"Critical Fortinet and Ivanti Flaws Allow Authentication Bypass, Code Execution",
		"SAP/Ivanti Customers Told to Patch Critical Code Execution Flaws",
		"Fortinet 8.0, Ivanti 2026 Fix Critical Authentication Bypass, Code Execution Flaws",
		"Cisco and Microsoft Patch Critical Zero-Day Flaws in Email Gateways, Windows",
		"Cisco, Fortinet Patch Critical Zero-Day Flaws in Email Gateways",
	} {
		for _, titles := range [][]string{slices.Concat([]string{several}, stories), slices.Concat(stories, []string{several})} {
			clusters := compute(t, fromDifferentOutlets(titles...), titleThreshold, bigWindow)
			if got := findCluster(clusters, int64(slices.Index(titles, several))).Members; len(got) > 2 {
				t.Errorf("%q ties stories together: %v of %q", several, got, titles)
			}
		}
	}
}

func TestStoriesOfAPatchDayAreToldApart(t *testing.T) {
	items := fromDifferentOutlets(
		"Fortinet, Ivanti, and SAP Issue Urgent Patches for Authentication and Code Execution Flaws",
		"Fortinet warns of critical FortiCloud SSO login auth bypass flaws",
		"Fortinet Patches Critical Authentication Bypass Vulnerabilities",
		"Ivanti warns of critical Endpoint Manager code execution flaw",
		"Ivanti EPM Update Patches Critical Remote Code Execution Flaw",
		"SAP fixes three critical vulnerabilities across multiple products",
		"SAP Patches Critical Vulnerabilities With December Security Updates",
	)
	clusters := compute(t, items, titleThreshold, bigWindow)
	for _, want := range [][]int64{{0}, {1, 2}, {3, 4}, {5, 6}} {
		if got := findCluster(clusters, want[0]).Members; !slices.Equal(got, want) {
			t.Errorf("%q is grouped as %v, want %v", items[want[0]].Title, got, want)
		}
	}
}

func TestHeadlineWithOneColonAndOneCommaTellsOneStory(t *testing.T) {
	if !toldTogether(t,
		"Unpatched SMB Flaw: Microsoft Shares Mitigations, Patch Is Months Away",
		"Microsoft shares mitigations for unpatched Windows SMB flaw",
	) {
		t.Error("only a colon with a list after it makes a roundup")
	}
}

func TestEndlessHeadlineIsReadUpToTheLimit(t *testing.T) {
	const written = 100 * maxWords
	var endless strings.Builder
	for i := range written {
		fmt.Fprintf(&endless, "word%d ", i)
	}
	if got := len(readHeadline(endless.String()).kinds); got != maxWords {
		t.Errorf("%d of %d words are compared, want %d", got, written, maxWords)
	}
}

func TestStoryStaysTogetherHoweverManyOutletsReportIt(t *testing.T) {
	headlines := []string{
		"Hackers Exploit Coinbase Deposit Processing Bug to Steal Corporate Funds",
		"Coinbase confirms Christmas Day exploit after $80 million in crypto withdrawals",
		"Coinbase Loses $80 Million to Hackers Over the Holidays",
		"Coinbase hands crooks $80M for Christmas",
		"What the Coinbase Theft Says About Deposit Checks",
	}
	for n := 2; n <= len(headlines); n++ {
		if !toldTogether(t, headlines[:n]...) {
			t.Errorf("the story falls apart when outlet %d reports it: %q", n, headlines[n-1])
		}
	}
}
