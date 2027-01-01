<!-- ©AngelaMos | 2026 -->
<!-- 01-CONCEPTS.md -->

# Nadezhda: Concepts

This document explains the ideas the project is built on. If you read only one file to understand *why* nadezhda works the way it does, read this one. Every concept here maps to a package you will meet in [02-ARCHITECTURE.md](./02-ARCHITECTURE.md) and a function you will read in [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md).

## Feeds are a contract

Publishers offer RSS and Atom feeds as a machine readable promise: here are my latest items, structured, with a title, a link, a publish time, and a summary. Nadezhda takes that promise at face value and reads nothing but feeds. It does not download article pages, and a site that offers no feed cannot be a source.

This choice has an ethical edge. Fetching a feed a user configured is user directed retrieval, the same category as a browser loading a page or a feed reader polling for updates. Scraping arbitrary HTML across a site is crawler behavior, and robots.txt is written for crawlers. Several publishers, The Register among them, blanket disallow generic bots in robots.txt while serving a public feed for exactly this kind of reader. Respecting robots on the feed would mean refusing a document the publisher explicitly built for you, so nadezhda does not consult robots.txt. The check itself exists, as the `Allowed` method of the fetch client, for the day you add a path that does download pages. [04-CHALLENGES.md](./04-CHALLENGES.md) describes that exercise.

The seven seed feeds (Krebs on Security, The Hacker News, BleepingComputer, SecurityWeek, Dark Reading, The Register, and CISA) were each verified live. A useful thing you learn immediately: only three of the seven (Krebs, The Register, and CISA) ship the full text in the feed. The other four are summary only. That bounds how many CVEs you can extract, because you can only find a CVE ID in text the feed actually gives you.

## The CVE intelligence stack

A CVE identifier like CVE-2021-44228 is just a name. It says "this specific vulnerability exists" and nothing about how bad it is, whether it is being exploited, or how likely exploitation is. Four different data sources answer those questions, and each answers a different one. Understanding what each is for is the core of this project.

### CVSS: how severe is it, in theory

The Common Vulnerability Scoring System turns a vulnerability's characteristics into a number from 0.0 to 10.0 and a band (LOW, MEDIUM, HIGH, CRITICAL). There are several versions in circulation. Version 2 is old. Versions 3.0 and 3.1 are the common ones. Version 4.0 arrived in 2023 and is slowly spreading. A single CVE record may carry a score in several versions, one version, or none at all.

Nadezhda resolves this with a fixed precedence: prefer v4.0, then v3.1, then v3.0, then v2.0. Newer is better, and a missing score is a real possibility the code handles rather than assumes away. This is why the stored score is a nullable value and not a plain number.

The subtle part is *where* the score lives. In the CVE Program record for **Log4Shell (CVE-2021-44228)**, the CVSS metric does not sit in the vendor's own container. Apache's container carries only a placeholder `other` metric. The real 10.0 score lives in a second container added by CISA's enrichment program. A parser that only looks at the vendor container reports "no score" for the single most famous vulnerability of the decade. Contrast **Citrix Bleed 2 (CVE-2025-5777)**, whose CVSS 4.0 score of 9.3 sits in the vendor container where you would expect it. The lesson is to look in both places and apply the precedence across everything you find.

### CWE: what kind of weakness is it

Where CVSS scores severity, the Common Weakness Enumeration classifies the *kind* of flaw. CVE-2025-5777 is CWE-125, an out of bounds read. Log4Shell is CWE-502, deserialization of untrusted data. CWE is what lets you say "we keep shipping the same class of bug" across many CVEs, and it is a natural axis to filter or group on.

### CISA KEV: is it being exploited right now

The single most actionable signal in the stack is the CISA Known Exploited Vulnerabilities catalog. A CVE on the KEV catalog is not a theoretical risk. CISA lists it because it has evidence of active exploitation against real targets. A CVSS 6.5 on the KEV catalog frequently deserves your attention before a CVSS 9.8 that nobody has touched.

The catalog is a single JSON download, which makes it cheap to fetch once per run and diff against every CVE in the store. That matters because exploitation can start long after a CVE was published: a flaw you stored weeks ago can be added to the catalog today. It carries one field that trips up almost everyone: `knownRansomwareCampaignUse` is not a boolean. It is the string `"Known"` or `"Unknown"`. Treat it as a boolean and every entry looks the same. Map the string explicitly and you recover a genuinely useful signal, because a KEV entry with known ransomware use is about as urgent as security news gets.

### FIRST EPSS: how likely is exploitation

The Exploit Prediction Scoring System, published by FIRST, is a daily updated probability between 0 and 1 that a given CVE will be exploited in the next 30 days, plus a percentile that places it against every other scored CVE. Where KEV tells you exploitation is already happening, EPSS tells you it is coming. Log4Shell's EPSS score sat near the very top of the scale, which is what you would expect for a flaw the whole internet was scanning for.

EPSS has its own trap. In the API response, the `epss` and `percentile` values are JSON *strings*, not numbers. They have to be parsed as floats, because a JSON decoder does not do that for you. Go's returns an error and leaves the score at zero, and a client that ignores the error has lost one of its ranking signals.

## No key needed

You can get all of this without an API key. The CVE core comes from the CVE Program's cvelistV5 repository, which publishes every record as raw JSON at a predictable, bucketed URL. CISA KEV is a public download. FIRST EPSS is a public API. None of them gate the data behind a key. A tool whose core value is locked behind a key setup step is a tool most people never finish setting up.

The source most tutorials reach for is the NVD API 2.0, and nadezhda does not use it. NVD was valuable because NIST gave every CVE a score of its own. Since April 15, 2026 it no longer does that routinely when the CVE record already has a score from the organization that assigned the CVE. That leaves the records without any score, and they are rare in the news: on December 26, 2026 the seven feeds named 126 CVEs, and every one of those records had a score. NVD would have added nothing, and without a key it answers only five requests per thirty seconds.

## Clustering turns coverage into velocity

If BleepingComputer, The Hacker News, and Krebs all publish about the same flaw in the same afternoon, that is a stronger signal than any one of them alone. Measuring it requires recognizing that three differently worded headlines describe one story. That is clustering.

Nadezhda clusters with a connected components approach (union-find). Two items join the same cluster when they fall within a time window (72 hours by default) and either share most of their CVE IDs or, if they come from different outlets, have headlines with enough in common.

"Most" means that the shared IDs are more than half of the IDs each of the two items names. One shared ID is not enough, because of bulletins. A CISA notice or a monthly roundup that names eight CVEs shares one with every story about any of them, and joining on a single ID would pull up to eight unrelated stories into one cluster. The rule has a price: when a story is about two CVEs and one outlet names only the first, that article can join the others only by its headline.

The headlines have to do most of the work, because many outlets rarely name a CVE. On December 26, 2026 the feeds of The Hacker News, BleepingComputer, SecurityWeek, and Dark Reading held 125 articles and six CVE references between them.

### When two headlines tell one story

Counting the words that two headlines share does not work. These four are from December 2026, and each pair has five words in common:

```
Voya Financial Discloses Data Breach Impacting Thousands
Financial services giant Voya discloses data breach affecting advisors

Abbott Data Breach Reportedly Impacts 14.5 Million People
Singapore healthcare data breach impacts 1.1 million people
```

The first pair is one story. The second pair is two stories. What tells them apart is which words they share: of the 216 headlines in `testdata/headlines`, 13 say `data breach`, and only these two say `Voya`. So nadezhda sorts the words of a headline into five kinds, with the help of four lists in `internal/cluster`, and each kind that both headlines share counts differently:

- **A name counts 4 points.** It is a word that none of the lists has, such as `Voya`, `Coinbase`, or `n8n`.
- **A famous name counts 1 point.** `famous_names.txt` holds vendors with many products, operating systems, and platforms that other people's stories happen on, such as GitHub. Microsoft is in the news whatever the story is about.
- **A background name counts 1 point.** `background_names.txt` holds countries, cities, and states that are in the news all the time, and products that are named like an everyday word, such as Office. The forms of a country are one entry, because one outlet writes `Chinese hackers` where the next one writes `China-linked hackers`.
- **An everyday word counts 1 point.** `common_words.txt` holds about 7,200 of them, from plain English and from the trade, such as `breach`, `ransomware`, and `CISA`. A word that none of the lists has is treated the same way if one of the headlines writes it in lower case and it contains no digit. So is `exchange` in lower case, although `Exchange` is a background name.
- **Filler counts nothing.** `filler_words.txt` holds grammar and what any security headline may say, such as `attack`, `warn`, and `CVE`. Numbers and single letters are filler too. Two breaches of 1.1 million records are still two breaches, and CVE IDs have a rule of their own.

Words are compared without the endings -s, -ing, -ed, and -e, as long as three letters remain, so `exploits` and `exploited` are the same word. So are `flaw`, `bug`, and `vulnerability`, because outlets use them interchangeably. A hyphen separates words: `zero-day` is two everyday words, but in `T-Mobile` the single letter belongs to the word after it.

It takes 5 points to match, so a name and one more word are enough, while a famous name needs four more. The Voya pair has 7 points. The other pair has 5, all from everyday words, and still does not match, because points are only half of the rule.

The one more word has to be an everyday word. When headlines share a name, the famous and background names that they share as well count nothing. Any headline about Chrome may mention Google, and a gang always comes from the same country, so neither is a sign that the story is the same.

**The other half is that the names must agree.** At least one name has to be in both headlines, and Abbott is not Singapore. A famous name will do as well, but a single background name will not, because two breaches in the US are two breaches. Two background names will, such as the country of the attackers and the country of the victim. One of the headlines may add a name of its own, such as the attacker behind a breach. When each of them has a name that the other one lacks, a single shared name is not enough. In general, one of them may add up to as many names as the two have in common, and the other one has to add fewer. Names that stand directly side by side, such as `Louis Vuitton` or `Windows CLFS`, are added as one. Famous and background names are left out of this count, unless they are the only names that the headlines have in common.

A headline that lists several names is a bulletin in one line. `Fortinet, Ivanti, and SAP Issue Urgent Patches for Authentication and Code Execution Flaws` shares a name with the stories about each of the three vendors and would tie them together. It gets the same rule as a list of CVEs: the names in common, counted in the same way, must be more than half of what each headline names. So this one stays alone. It is different when the headlines also share a name or a famous name outside the list. `Apple Patches CVE-2025-43300 Zero-Day in iOS, iPadOS, and macOS Exploited in Targeted Attacks` is one story about Apple, so what the other headline does not have of that list counts as a single name. A background name outside the list is enough only if all the names they share are famous or background names. If they share a name from the list, it is not: `UK Retailers M&S and Harrods Hit by Cyberattacks` can be two stories, and both of them happen in the UK.

Four special cases complete the rule:

- **A name can have several words.** `Red Hat` must not count as a name and one more word, because that would be enough to join two unrelated stories about Red Hat. So a word that stands right before a name in both headlines, or right after it in both, belongs to that name and brings no points of its own. Only spaces, periods, and hyphens may be in between. Famous and background names have no such effect: `patches` in `Cisco patches` counts as usual.
- **Some headlines have no name.** If neither headline has a name or a famous name, everyday words are enough only when one of the headlines contains every word of the other, filler included. `Bank breach exposes customer records` matches `Bank Breach Exposes 5 Million Customer Records Online`, but not `Data Breach at Regional Bank Exposes Customer Accounts`.
- **Two outlets can use the same headline.** If the words are the same, it is one story, whatever kind of words they are.
- **A roundup tells several stories.** A headline like `In Other News: Voya Data Breach, Satellite Hacking, Coinbase Exploit Explained` would tie the stories about Voya and Coinbase together, so a headline with a colon and at least two commas after it matches no other headline. The exception is one that shares a name or a famous name from before the colon. `F5 Hack: Attack Linked to China, BIG-IP Flaws Patched, Governments Issue Alerts` tells one story, and other headlines about F5 can match it.

Search engines give a word more weight when few documents contain it, and it is tempting to do the same with names. But the more outlets cover a story, the more headlines contain its name, so the weight would drop exactly when the story gets big. That is why the points depend on nothing but the two headlines. A new article can join a cluster, but it can never push another one out.

The cross outlet condition is deliberate. A publisher reuses generic titles for its own posts, and CISA has given the same one to two distinct advisories. Two outlets that name the same things within three days are much more likely to be covering the same story.

### How well it works

The two possible mistakes are not equally bad. If a pair is missed, you read about the same story twice. If two unrelated stories are joined, one of them disappears behind the headline of the other, and the cluster gets a velocity that neither of them has. The rule therefore leans towards missing a pair.

`testdata/headlines/december-2026.yaml` is the measure: 216 headlines from two weeks, each filed by hand under the story it tells. 28 of the stories ran in more than one outlet. Nadezhda recognizes 21 of them and finds 40 of the 55 pairs of headlines about them. It also joins 33 pairs that tell different stories. None of those is unrelated: all 33 are in one cluster, nine headlines about six stories, and each story is about the attacks on NemesIIS, a flaw in Microsoft IIS. Six of the nine articles name the CVE of that flaw and no other, which is reason enough to join them.

`go test -v -run TwoWeeks ./internal/cluster` prints these numbers and the pairs it misses. The lists and the points were chosen with these headlines at hand, so expect a little less from the news of another month.

These are the reasons why it misses a story:

- **The headlines share no name.** `Kryptos Logic's Ties to Intellexa Reveals Scope of Spyware Ecosystem` and `'Without them, Predator was useless': Researchers finger US vendor as spyware strain's 0-day source` are one story, but you have to know that Predator is made by Intellexa.
- **They share a name and nothing else.** `Redis Development Systems Hacked, Customer Data Exposed` and `Redis recovering after attackers creamed creds, boosted backups` have only `Redis` in common. `Salesforce investigates customer data theft via Gainsight breach` and `Salesforce Instances Hacked via Gainsight Integrations` are no better off, because the famous `Salesforce` counts nothing when they share `Gainsight` as well.
- **The one more word passes for a part of the name.** `Voya Breach Exposes Records of Thousands` and `Advisors affected by Voya breach` look like a match, but `breach` comes right after `Voya` in both, so it belongs to the name like `Red` in `Red Hat`. It would count if it came before the name in one of them, as in `Hackers breach Voya, steal details of advisors`. The same rule keeps two stories about `Interlock ransomware` apart.
- **The name is famous.** `Code Execution Flaw in Cisco Firewalls Exploited in Attacks` and `Cisco inferno: 10.0-rated firewall flaw already under attack` share three words that count, and one of them is `Cisco`.
- **The only name is a place.** `Interpol arrests over 1,200 suspects in major cybercrime crackdown in Africa` and `Large Interpol Cybercrime Crackdown in Africa Leads to the Arrest of Over 1,200 Suspects` share 6 points, but `Africa` alone does not make them one story.
- **Each headline adds a name of its own.** `Kaseya urges customers to immediately shut down VSA servers after ransomware attack` and `Kaseya Supply-Chain Attack Hits Nearly 40 Service Providers With REvil Ransomware` share 5 points, but only the first one names the product and only the second one names the gang.
- **The name is one of several.** `GitLab warns of high-severity 2FA bypass, denial-of-service flaws` and `Zoom and GitLab Release Security Updates Fixing RCE, DoS, and 2FA Bypass Flaws` share 7 points, but the second one names two vendors and could be two stories.
- **The headline reads like a roundup.** `Patch Now: Apple's iOS, iPadOS, macOS, and Safari Under Attack with New Zero-Day Flaw` tells one story. But it has a list after the colon and no name before it, so it matches no other headline.
- **The name does not look like one.** `nginx` and `curl` are written in lower case, and `Check Point` consists of two everyday words. As long as nothing else in the headlines is a name, they match only if one contains every word of the other.
- **They are more than 72 hours apart.** A follow up after a week starts a new cluster.

And these are the reasons why it joins two stories:

- **One vendor has two flaws within three days.** Headlines like `Ivanti warns of critical Endpoint Manager code execution flaw` and `Ivanti Connect Secure flaw exploited to deploy malware` share a name and the word `flaw`. Two shared names do not even need another word, and a vendor and its product can be two names, as `Citrix` and `NetScaler` are. A famous vendor needs four more words, but on a patch day that is possible: `Cisco Patches Zero-Day Flaw Affecting Routers and Switches` and `Cisco Patches Zero-Day Flaw Exploited to Hack Firewalls` have them. Different CVE IDs in the headlines do not keep them apart.
- **One vendor fixes several products.** `Cisco Patches Critical Flaws in ASA, ISE, and Webex` shares `Cisco` and one of its products with `Cisco ASA flaw exploited in attacks` and with `Cisco warns of critical ISE flaw`, so it ties the two together.
- **Hackers from one country attack several famous vendors.** `Chinese Hackers Exploit Zero-Day Flaws in Microsoft, Cisco, and VMware Products` shares the country and one of the vendors with `Chinese hackers exploit Cisco zero-day flaw in attacks` and with `Chinese hackers exploiting VMware zero-day since October 2024`, so it ties the two together.
- **A roundup does not look like one.** `Week in Review: Voya Data Breach, Coinbase Exploit` has only one comma, so it matches the story about Voya as well as the one about Coinbase.
- **One gang has two victims.** Headlines like `Qilin claims hospital attack and leaks patient data` and `Qilin leaks data of law firm` match, because the gang is the only name in them.
- **One place has two victims.** `Ohio Hospital Cancels Surgeries After Ransomware Attack` matches `Ransomware Attack Disrupts Ohio School District`. Smaller places like Ohio are not in `background_names.txt`, because they are often the victim themselves, as Nevada was in August 2025.
- **A topic stays in the news.** A cluster grows link by link. A new headline only has to match one of the headlines that are already there, and the time window moves along with each of them. The more headlines there are about a topic, the more chances for a link that should not be there.
- **An ampersand splits a name.** It can just as well stand between two vendors, so nadezhda reads it like an `and`. That makes `Marks & Spencer` a name and one more word, which is enough for a match: `Marks & Spencer Cyberattack Wipes Out Online Orders` and `Marks & Spencer Names New Chief Executive` have nothing else in common. `M&S` and `AT&T` are written without spaces and count as one word each.
- **An ordinary word passes for a name.** Many outlets capitalize every word of a headline, so a word that is missing from `common_words.txt` counts 4 points there. In a language that the lists do not cover, that happens all the time. German capitalizes every noun, and `Angreifer erbeuten Kundendaten` (attackers steal customer data) matches `Angreifer löschen Kundendaten bei Volkswagen` (attackers delete customer data at Volkswagen).

### From clusters to velocity

The number of outlets and how quickly they followed each other become the *velocity* signal in ranking. A story eight outlets picked up in six hours ranks above a story one outlet ran a day ago, even if the second has a scarier CVE. A follow up by an outlet that is already in the cluster does not raise it, because one publisher writing twice says little about how far a story has spread.

## Ranking is deterministic and news first

The final score for a cluster is a weighted sum of normalized signals:

```
score =  w_recency  * recency_decay(age)
       + w_velocity * normalized(outlets / span)
       + w_kev      * is_kev
       + w_cvss     * normalized(max_cvss)
       + w_epss     * max_epss
       + w_source   * source_weight
       + w_keyword  * keyword_match(watchlist)
```

`recency_decay` is an exponential half life function, so a story loses half its recency weight every configured number of hours. `span` is the time between the first and the latest article of the story, counted as at least one hour, and a story with a single outlet has no velocity at all. Every weight lives in configuration, not in the code, so there are no magic numbers to hunt for and the model is fully tunable.

The default weights are news first: recency, velocity, source, and keyword together carry 70 percent, and the CVE signals (KEV, CVSS, EPSS) carry the remaining 30. This reflects a specific product decision. Nadezhda is a security *news* tool. A breach or a campaign with no CVE at all should not be buried beneath a routine patch note just because the patch note has a number attached. The CVE data is intelligence that enriches a story, not the reason the story matters.

Because ranking is a pure function of stored inputs, the same corpus always produces the same order. That property is what lets the project assert its ranking with golden order tests: feed fixed inputs, expect one exact ordering.

## References

- **MITRE CVE**: the identifier system. https://www.cve.org
- **CVE Program cvelistV5**: the keyless record source. https://github.com/CVEProject/cvelistV5
- **CVSS**, published by FIRST: the scoring system and its versions. https://www.first.org/cvss/
- **CWE**, MITRE: the weakness taxonomy. https://cwe.mitre.org
- **CISA KEV**: the exploited-in-the-wild catalog. https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- **FIRST EPSS**: exploitation probability. https://www.first.org/epss/
- **NVD**, NIST: why it no longer scores every CVE. https://www.nist.gov/itl/nvd

## Testing your understanding

- Why does a CVSS 6.5 on the KEV catalog often outrank a CVSS 9.8 that is not? What would you change in the weights to make that happen or stop it?
- The project extracts fewer CVEs from four of the seven feeds than from the other three. Why, and where in the pipeline is that limit imposed?
- If EPSS scores are parsed as zero because of the string typing bug, which ranking signal disappears, and would any test catch it?
- Why can headlines only match across outlets? Construct an example where dropping that restriction produces a wrong cluster.
- `Coinbase confirms Christmas Day exploit after $80 million in crypto withdrawals` and `Hackers Exploit Coinbase Deposit Processing Bug to Steal Corporate Funds` share two words. Why is that enough, while five shared words are not enough for the two breaches above?
- A CISA notice names four CVEs, and three outlets each cover a different one of them. How many clusters do you get, and how many would there be if one shared CVE were enough to join two items?
- Log4Shell's CVSS score is not in the vendor's container of its CVE record. Where is it, and what does a naive parser report instead?
