<!-- ©AngelaMos | 2026 -->
<!-- 04-CHALLENGES.md -->

# Nadezhda: Challenges

Ways to extend the project, ordered roughly from an afternoon to a serious undertaking. Each one names the code you would touch and gives a hint, not a full solution. The best way to understand a pipeline is to add a stage to it.

## Warm up

**Add a source.** The source list is `internal/source/sources.yaml`, built into the binary. Copy it to a file of your own, set `sources_path` in a config file to that copy, and add an entry:

```yaml
- name: example
  title: Example Security News
  url: https://news.example/feed.xml
  type: rss
  weight: 0.7
  enabled: true
```

A source without `enabled: true` is listed but skipped, unless you name it with `scrape --source`. Run `nadezhda sources --config config.yaml` to check the list and `nadezhda scrape --config config.yaml` to pull it. Pick an English feed that overlaps with the existing seven (say, a second general security outlet) and watch it start joining clusters. The source `weight` feeds ranking, so a source you trust more nudges its stories up.

**Retune the ranking.** Every weight can be set under `rank.weights` in a config file; the [Configuration section of the README](../README.md#configuration) shows one. The defaults are news first (recency and velocity are the heaviest weights). Flip that: crank `cvss`, `kev`, and `epss` up and `recency` down, and compare the top of `nadezhda digest --config config.yaml` with the plain `nadezhda digest`. You will see the list reorder toward raw severity. There is no code change here, which is the point: the model is data, not logic.

**Add a keyword watchlist.** Set `watchlist` in the same config file to the vendors and products you actually run. `matchesWatchlist` in `internal/rank` scores a cluster higher when a word in one of its titles starts with a term, or when a term is one of its CVE IDs. Confirm it works by adding a vendor you know is in today's news and watching its stories climb.

**Add an export format.** `internal/export` renders Markdown and JSON. Add a third, for instance a plain text digest or an RSS feed of the ranked clusters, so nadezhda can feed another tool. Keep the renderer a pure function of the scored clusters, the way `export.Markdown` is, so it stays testable.

## Medium

**Add an AI provider.** `internal/ai` has one `Provider` interface. Three providers share the OpenAI compatible client. Add a new OpenAI compatible endpoint (a different local runtime, or a hosted model) by wiring its base URL and model into the config and the factory. The harder version is a provider that is not OpenAI compatible, which is why Anthropic has its own client: you will learn where the response shapes actually differ.

**Add an HTML article path.** The fetch client already has `Allowed`, a robots.txt gate, built and tested but intentionally never called, because the feed path does not use it. Write an HTML extractor for a source whose feed is summary only, with a setting in `sources.yaml` that turns it on, so you can pull the full article body and extract more CVEs. This is the one place robots.txt must be honored, so route the fetch through `Allowed` first. You are building the crawler path the architecture deliberately left out.

**Make the webhook smarter.** The watch daemon posts a `text`/`content`/`items` JSON payload that works for Slack, Discord, or a generic endpoint. Add a real Slack Block Kit or Discord embed formatter behind a config switch, so an alert renders as a rich card instead of a text line. The notable set is already capped and ranked, so you are formatting, not filtering.

**Report per source health.** `fetch_state` already stores each source's last status and last fetch time. Add a `nadezhda sources --health` view that flags a source that has returned an error or a 304 for many runs in a row, so a silently dead feed becomes visible.

## Hard

**Cluster ten thousand headlines.** `internal/cluster` compares every pair of articles inside the window, which is fine for hundreds of articles and quadratic for tens of thousands. Most of that work is wasted, because two headlines without a single word in common can never match. Build an index from each word to the headlines that contain it, and compare only the pairs that the index brings up. A word like `breach` brings up thousands of them, so find out which words you can leave out of the index without losing a match: `sameStory` tells you when a shared name is required and when it is not. Do not forget the pairs that match by their CVEs. Keep the existing `Compute` as the reference and assert that both produce the same clusters for the headlines in `testdata/headlines` before you trust the new one. Locality sensitive hashing, the usual answer for near duplicates, does not fit here: it finds texts that are alike as a whole, and two headlines about one story may have only a name and a verb in common.

**Find the stories without a shared name.** Of the 28 stories in `testdata/headlines` that ran in several outlets, seven are not recognized. Some of those headlines never mention the name that the others use, but the summary in the feed often does. Let the names in the summary count as well, and find out how many points they deserve. The measure is already there: `go test -v -run TwoWeeks ./internal/cluster` lists what is missed. The hard part is the other half of that test, which fails as soon as two unrelated headlines share a cluster. You will have to record summaries of your own, because the test data holds only titles, sources, dates, and CVEs.

**Make a repeated alert harmless.** The daemon marks an alert as sent after the webhook has accepted it, so a crash between the two sends it again. Give every alert a stable ID, send it with the payload, and write a small receiver that ignores an ID it has already seen. The interesting part is what the ID is made of. A cluster ID will not do, because clusters are rebuilt on every scrape, and the second alert a story gets when it reaches the KEV catalog must not be mistaken for a repeat of the first.

**Embed the real version in `go install` builds.** The release binaries carry their version because goreleaser injects it with `ldflags`. A plain `go install` build shows the development default, because `go install` does not inject anything. Read the module version from `runtime/debug.ReadBuildInfo` as a fallback in `internal/version` so a tagged `go install` build reports its tag. This is a small change that teaches you how Go embeds build metadata.

**Add full text search.** SQLite ships FTS5. Add a virtual table over article titles and bodies and a `nadezhda search "term"` command, so a user can search the whole archive by product, whether or not it is currently trending. Mind the migration: it is a new table, applied forward only, the way `internal/store` applies every other schema change.

## Expert

**Build a read only dashboard.** The store opens in WAL mode specifically so a reader can run while a scrape writes. Build a small web UI that reads `DigestClusters` and serves the same ranked dossier the TUI shows, with no write path of its own. The interesting constraint is that it must never migrate or write, so it opens the database read only and fails loudly if the schema is newer than it understands.

**Make clustering incremental.** `Rebuild` recomputes every cluster from scratch each scrape, which is correct and simple and eventually slow. Design an incremental version that only reclusters articles inside the active window and merges them into existing clusters, and prove it converges to the same result as a full rebuild. This is genuinely hard, because cluster identity has to stay stable across runs for the velocity signal to mean anything.

**Learn a relevance model.** The ranking is a fixed weighted sum. Collect which stories a user actually opens in the TUI and train a model that predicts relevance from the same signals plus the user's history. Keep the deterministic model as the cold start and the fallback, and treat the learned score as one more weighted input, so the system degrades gracefully when the model is absent or wrong.

**Ship a diff.** Add a `nadezhda digest --since-last` that shows only what changed since the previous digest: new clusters, clusters that grew, and CVEs that newly landed on KEV. This is the report a person actually wants each morning, and it forces you to think about what "changed" means for a cluster, which is the same watermark problem the watch daemon solves.

## Real world applications

- A morning triage feed for a small security team, replacing a folder of browser bookmarks with one ranked list and a Slack alert for KEV listed spikes.
- A research input for a writer or educator who needs to know what the security world is talking about today, with the CVE evidence attached.
- A personal monitor keyed to a watchlist of the exact products you run, so you hear about a trending flaw in one of them before your vendor's email arrives.

## Connections to other projects

- **sbom-generator-vulnerability-matcher** answers the question this project raises. Nadezhda tells you a CVE is trending and exploited. The SBOM matcher tells you whether that CVE is in something you actually ship. Together they are a prioritization loop.
- **ja3-ja4-tls-fingerprinting** is the same architecture applied to a different signal: a keyless intelligence engine over an embedded SQLite store, with the same discipline of pinning outputs to known answer vectors and keeping the engine testable in isolation. Read its clustering ideas alongside this one.
