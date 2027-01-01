<!-- ©AngelaMos | 2026 -->
<!-- 04-CHALLENGES.md -->

# Extension Challenges

You've built the base project. Now make it yours by extending it with new features.

These challenges are ordered by difficulty. Start with the easier ones to build confidence, then tackle the harder ones when you want to dive deeper. All of them build on code that exists in this repository, so the hints name the files and functions to look at.

Two tips for testing:

- After a rule fired, it stays quiet for the same address, user, or host for five minutes. If you play a scenario twice in a row, the second run raises nothing. `just dev-restart engine` clears the cooldowns.
- `just test` runs the backend tests inside the development stack. Run it before you change something, so you know what green looks like.

## Easy Challenges

### Challenge 1: Catch an Account That Moves Between Hosts

**What to build:**
A detection rule that fires when one account signs in successfully on three different hosts within ten minutes. You don't have to write any code for this.

**Why it's useful:**
That's what lateral movement looks like in the logs (T1021.004): an attacker takes one stolen account from host to host. The brute force playbook contains it, but no bundled rule looks for it. On its own, each of these logins looks like any other successful login.

**What you'll learn:**
- Turning an attack description into conditions
- Choosing the field to group by, which decides what a rule can see
- Judging a rule by the noise it makes

**Hints:**
- Look at the three `login_success` events in `backend/app/scenarios/playbooks/brute_force_lateral.yml`. Which field stays the same in all of them, and which one is different every time?
- Grouping by `source_ip` doesn't work here. The first login comes from the attacker's address, the others from the host they broke into.
- The "DNS tunneling" rule in `backend/app/engine/default_rules.yml` has the shape you need. `AggregationConditions` in `backend/app/schemas/rule.py` lists all fields.
- Create it on the **Rules** page. The engine needs up to 30 seconds to pick up a new rule.

**Test it works:**
Start "Brute Force with Lateral Movement". Near the end of the playbook, an alert for the user `deploy` appears with three matched events. Then click **Test** on your rule, which should report one alert for this run.

If you like the rule, make it a default: add it to `default_rules.yml` and to the expected alerts in `test_the_bundled_rules_detect_every_bundled_attack` in `backend/tests/test_engine.py`. An existing database doesn't get new defaults, so use `just dev-down -v` to start with an empty one.

Last question: who else signs in on three hosts within ten minutes on a normal day? Administrators and deployment tools do. How would you keep them out of your alerts?

### Challenge 2: Make the Rules Page Useful for Tuning

**What to build:**
Three small additions to the Rules page: show which groups a test run found and not only how many, let the user choose the period, and add a switch that turns a rule off and on.

**Why it's useful:**
"6 alerts would fire" doesn't tell you whether a rule is good. Six alerts for six attackers are great. Six alerts for your backup server mean that the rule needs an exception. And when a rule floods the team at night, somebody has to be able to silence it without deleting it.

**What you'll learn:**
- Finding out what an API already returns before changing it
- Mutations and cache invalidation with TanStack Query

**Hints:**
- The backend is finished. `test_rule()` in `backend/app/controllers/rule_ctrl.py` returns an `alerts` list with `group_value` and `matched_event_count`. `RuleCard` in `frontend/src/routes/rules/index.tsx` only shows the totals.
- The list ends after 100 alerts (`RULE_TEST_MAX_ALERTS`), while `alerts_would_fire` counts all of them. If it's cut, say so on the page.
- `RuleCard` always tests 24 hours. The API accepts up to 72 (`RULE_TEST_MAX_HOURS`).
- `useUpdateRule` in `frontend/src/api/hooks/useRules.ts` already sends changes to the API. No page uses it yet. Sending `{ enabled: false }` is enough.
- The engine reloads its rules every 30 seconds. Tell the user, or they'll think the switch is broken.

**Test it works:**
Play the brute force scenario and test the "Brute force login" rule. The list should show `203.0.113.42`. Then turn that rule off, run `just dev-restart engine`, and play the scenario again. "Successful login after brute force" should still fire, and "Brute force login" should stay silent.

### Challenge 3: Say Why You Closed It

**What to build:**
A text field for a note when an analyst changes the status of an alert. The alert list shows the note too, so that the False Positive tab becomes a list of reasons.

**Why it's useful:**
In three months, nobody remembers why this alert was harmless. A note like "vulnerability scanner, runs every Monday" saves the next analyst an hour. And false positives are the raw material for tuning rules. With the reasons next to them, you see at a glance which exception a rule needs.

**What you'll learn:**
- Following a field from the form through the API into the database
- Noticing the difference between what a system can do and what its interface offers

**Hints:**
- The API already takes a note. `AlertStatusUpdate` in `backend/app/schemas/alert.py` has a `notes` field, `Alert.update_status()` stores it, and the detail panel shows it. Only the input is missing.
- `AlertDetailPanel` in `frontend/src/routes/alerts/index.tsx` calls `updateStatus.mutate({ status: action.status })`. That's where the note goes.
- `AlertCard` in the same file draws one row of the list. The API returns `notes` with every alert, so the list already has what you need.
- A second note replaces the first. Is that what you want? If not, notes need to become a list with an author and a time.

**Test it works:**
Mark an alert as a false positive with a note, reload the page, and read the note on the False Positive tab. Then write a backend test that sends a note with `PATCH /v1/alerts/<id>/status` and reads it back.

## Intermediate Challenges

### Challenge 4: Investigate From an Alert

**What to build:**
In the alert detail, make addresses, usernames, and hostnames clickable. A click shows all events for that value around the time of the alert, page by page.

**Real world application:**
The first question after every alert is "what else did this address do?". An investigation consists mostly of following a value from one event to the next, so this is the feature analysts use all day.

**What you'll learn:**
- Extending a query without breaking those who already use it
- Building an investigation workflow, not just a list

**Implementation approach:**

1. **Add a time range**
   - An analyst wants the hour before and after an alert, not everything since last year. Neither `PivotParams` nor `LogQueryParams` in `backend/app/schemas/log_event.py` has a time filter yet.
   - `LogEvent.pivot()` already returns one page at a time, newest first. The range only has to narrow its query. Keep it optional.

2. **Look at both ends of a connection**
   - `PivotParams.shared()` turns `ip` into `source_ip`. If the address was the target, it's in `dest_ip`, and the pivot doesn't find it.

3. **Connect the interface**
   - `useLogPivot` in `frontend/src/api/hooks/useLogs.ts` exists, but no page uses it. It returns one page of events, and all its parameters are part of the cache key. If you add the time range to `PivotParams` in `frontend/src/api/types/log.types.ts`, it's part of the key too.

4. **Test edge cases:**
   - What does a second click do? The API combines the values, so an address and a username together only find events that have both. That's a good way to narrow a search, as long as the page shows what is set.
   - Which time is the middle of the range? `created_at` says when the alert was raised. If its events arrived late, they happened long before.
   - What if the value contains characters that mean something in a URL?

**Hints:**
- An alert stores its `group_value`, but not which field it came from. Is `app-server-01` a hostname or a username? The rule knows (`conditions["group_by"]`), but it may have been changed or deleted since. `Alert.create_from_rule()` is the place to keep that information.
- The matched events in the detail panel carry all the fields you need to make clickable.

**Extra credit:**
Put the current investigation into the URL, so that an analyst can send a colleague a link to exactly what they're looking at.

**Test it works:**
Play the brute force scenario, open one of its alerts, and click `203.0.113.42`. You should see 22 events: a firewall connection, 19 failed logins, an IDS alert, and the successful login. Then follow the username `deploy` to the other two hosts.

### Challenge 5: Delete Old Events, Keep the Evidence

**What to build:**
A retention policy. Log events are deleted after a configurable time, except those that belong to an alert.

**Real world application:**
Nothing in this project deletes events, so the database grows until the disk is full. Logs also contain personal data, like usernames and addresses, which you can't keep forever without a reason. Evidence is the exception: an alert without its events can't be investigated anymore.

**What you'll learn:**
- TTL indexes in MongoDB
- Changing an index on a collection that already exists
- Deciding what "old" means when events carry their own time

**Implementation approach:**

1. **Let MongoDB do the deleting**
   - A TTL index removes documents on its own once a date field is older than `expireAfterSeconds`. No cron job needed.
   - Indexes are defined in the `meta` dict of `LogEvent` in `backend/app/models/LogEvent.py`. There's already a plain index on `timestamp`, and MongoDB refuses a second one on the same field with different options. The `collMod` command converts the existing one. Change the `meta` dict too, because MongoEngine creates the indexes it finds there, and both definitions have to agree. If they don't, the log says `index_not_created`.

2. **Mark the evidence**
   - `LogEvent` has a field `matched_alert_ids` that nothing fills. Fill it when an alert is created.
   - A TTL index can have a `partialFilterExpression`, so it only covers events without an alert. The expression can compare a field with a value, but it can't look into another collection. A simple flag next to the list is easier to filter on.

3. **Make it configurable**
   - Add the retention time to `Settings` in `backend/app/config.py` and to `x-backend` in both Compose files. Store it in seconds, so that you can test with a minute instead of a month.

4. **Test edge cases:**
   - A source sends events from last year. With an index on `timestamp`, they're gone within a minute or two. With `created_at`, they stay for the full period. Which one is right for you?
   - The rule test goes back 72 hours, and the timeline up to 30 days. What do they show if you keep less than that?
   - An event with `is_waiting` hasn't been seen by any rule yet. Should it be deleted before it was?
   - An alert names the newest 100 of its events (`MAX_MATCHED_IDS`). Are the others evidence too?

**Hints:**
- MongoDB runs the deletion every 60 seconds, so don't expect an event to disappear on the second.
- The engine may get a message for an event that was already deleted. Look at what `CorrelationEngine.process()` does in that case.

**Test it works:**
Set the retention to one minute in your development stack, play the brute force scenario, and wait about three minutes. In `just flask-shell`, `LogEvent.objects.count()` should go down to the 11 events that belong to its two alerts, and both alerts should still show their matched events.

### Challenge 6: Notice When Detection Stops

**What to build:**
A status for the engine: is it alive, and how far is it behind? Show it in the header of the dashboard, and give the `engine` service a health check.

**Real world application:**
A SIEM whose engine died looks exactly like a quiet night. Events keep coming in, the charts keep moving, and there are no alerts. This is the most dangerous failure a monitoring system can have, because its symptom is that nothing happens.

**What you'll learn:**
- Heartbeats, and why a missing signal has to be a signal
- Reading the state of a consumer group
- The difference between "running" and "working"

**Implementation approach:**

1. **Write a heartbeat**
   - Let the engine set a Redis key that expires after a few seconds. `CorrelationEngine.run()` comes around at least every two seconds, because `read_new()` never waits longer than `STREAM_BLOCK_MS`.

2. **Measure the backlog**
   - `XINFO GROUPS siem:logs` returns `lag` (events the engine hasn't received) and `pending` (events it hasn't acknowledged). In Python, that's `get_redis().xinfo_groups(settings.LOG_STREAM_KEY)`.
   - Events that were stored while Redis was away aren't in the stream yet, so neither number contains them. `LogEvent.objects(is_waiting = True).count()` does.

3. **Show it**
   - The header in `frontend/src/core/app/shell.tsx` says "Live" when the browser has a connection to the web process. That says nothing about the engine. Make both visible.

4. **Tell Docker**
   - In `compose.yml`, the backend has a `healthcheck` and the engine has none. A small command next to `run_engine` in `backend/app/cli.py` that ends with an error when the heartbeat is missing is enough.

**Hints:**
- Don't add the engine to `/health`. Compose uses that for the web container, and a dead engine is no reason to take the dashboard offline.
- `lag` can be null when Redis can't determine it. Treat that as unknown and not as zero.
- Think about where exactly the heartbeat goes. An engine that is stuck on one event should not look healthy.

**Test it works:**
Run `docker compose -f dev.compose.yml stop engine`. The header should change within a few seconds. Send ten failed logins with the loop from [00-OVERVIEW.md](./00-OVERVIEW.md) and watch the backlog grow. A scenario won't do, because the engine is also what plays scenarios. Then start the engine again. The backlog should drop to zero, and the "Brute force login" alert should appear.

### Challenge 7: Find Out Which Rules Are Worth It

**What to build:**
A report with one row per rule: how many alerts it raised in the last 30 days, how many of the closed ones were false positives, how long it took until somebody acknowledged them, and which groups cause most of them.

**Real world application:**
Every alert costs an analyst's time. A rule that is wrong nine times out of ten also teaches them to click it away, and then they click away the tenth one too. [01-CONCEPTS.md](./01-CONCEPTS.md) describes what an ignored alert cost Target. With numbers, you can decide which rule to tune first.

**What you'll learn:**
- Aggregation pipelines with grouping by more than one field
- Turning daily work into data about the quality of your detection
- Handling small numbers honestly

**Implementation approach:**

1. **Aggregate the alerts**
   - Group the `alerts` collection by `rule_id` and count by `status`. `LogEvent.top_sources()` and `overview()` in `backend/app/controllers/dashboard_ctrl.py` show the style.
   - The time until acknowledgment is `acknowledged_at` minus `created_at`. Use the median and not the average, because one alert from a long weekend would ruin the average. MongoDB has a `$median` operator.

2. **Add an endpoint and a page**
   - Follow "Adding a New API Endpoint" in [02-ARCHITECTURE.md](./02-ARCHITECTURE.md).

3. **Test edge cases:**
   - A rule with two alerts and one false positive has a rate of 50 percent. Does that mean anything? Always show the count next to the rate.
   - Alerts that are still open are neither right nor wrong. Leave them out of the rate and show them separately.
   - A deleted rule still has alerts. They carry its name in `rule_name`.

**Hints:**
- "Resolved" doesn't say whether it was an attack. Maybe closing an alert needs a third choice.
- `Alert` has no index on `created_at`. Look at the `meta` dict before you filter by it.

**Extra credit:**
Link each row to the test run of the rule (Challenge 2), so that an analyst can change the conditions and see at once how many of the false positives would have been avoided.

**Test it works:**
Play all four scenarios, close some of the alerts as resolved and some as false positives, and leave one open. Calculate the rates by hand and compare them with the report. Then write a backend test that creates alerts with known times and checks the median.

## Advanced Challenges

### Challenge 8: Start With Warm Windows

**What to build:**
When the engine starts, it rebuilds its sliding windows and cooldowns from the events in MongoDB, so that a restart doesn't make it forget an attack that is under way.

**Why this is hard:**
Replaying old events is easy. The difficulty is the border between events the last engine finished and events that are still waiting in the stream. Get it wrong in one direction and an attack is missed. Get it wrong in the other and an alert is swallowed.

**What you'll learn:**
- Rebuilding state from a log of events
- Reasoning about what was processed, what was only delivered, and what is still waiting
- The value of code that takes the time from the event

**Architecture changes needed:**

```
┌──────────────────────────────┐
│ Engine starts                │
└──────────────┬───────────────┘
               v
┌──────────────────────────────┐
│ Which events aren't finished?│  XPENDING, XINFO GROUPS, XRANGE,
│                              │  and is_waiting in MongoDB
└──────────────┬───────────────┘
               v
┌──────────────────────────────┐
│ Replay all others            │  evaluate_rule() and mark_fired(),
│ from MongoDB                 │  but create no alerts
└──────────────┬───────────────┘
               v
┌──────────────────────────────┐
│ Normal loop                  │  read_unfinished(), then read_new()
└──────────────────────────────┘
```

**Implementation steps:**

1. **Research phase**
   - Read `_replay()` in `backend/app/controllers/rule_ctrl.py`. It already replays stored events into a fresh `CorrelationState`. That's most of what you need.
   - Find out how to list pending messages and how to read everything after the group's `last-delivered-id`.
   - Events with `is_waiting` aren't in the stream at all. The engine publishes them after the start, so they aren't finished either.

2. **Design phase**
   - How far back do you have to go? Look at the largest `window_seconds` of the enabled rules, and don't forget the cooldown.
   - A window can be seven days long (`MAX_WINDOW_SECONDS`). Do you really want to load a week of events before the engine starts to work?

3. **Implementation phase**
   - Start with a replay of everything, without caring about unfinished events
   - Leave out the unfinished ones by their event ID
   - Load as few events as possible. Most filters name an `event_type`, and that field has an index.

4. **Testing phase**
   - `test_failed_logins_become_an_alert` in `backend/tests/test_engine.py` states that a new engine starts with empty windows. With your change, that's no longer true, so this test has to describe the new behavior.
   - Add a test for the border: an event that is pending during the replay must still raise its alert afterwards.

**Gotchas:**
- **The swallowed alert:** if the replay includes an event that is still waiting in the stream, the rule fires during the replay, where no alert is created, and `mark_fired()` starts the cooldown. When the event then arrives for real, the rule is quiet.
- **Comparing times instead of IDs:** `created_at` comes from the web process and the message ID from Redis, a moment later. An event can be on the wrong side of the border by a few milliseconds.

**Test it works:**
Send five failed logins from one address, run `just dev-restart engine`, and send five more. With the original engine, nothing happens. With yours, the "Brute force login" alert appears with ten matched events.

### Challenge 9: Notice When a Source Goes Silent

**What to build:**
A fourth rule type, `absence`. It fires when a group that used to send events hasn't sent any for a given time. Example: a server that logged something every minute has been silent for 15 minutes.

**Why this is hard:**
The engine only does something when an event arrives. Here the interesting thing is that none does. You need something that runs on the clock, inside a system that was built around event time.

**What you'll learn:**
- Extending a rule engine with a new kind of rule
- The difference between event time and processing time, and when you need which
- Why attackers like to turn off logging first (T1685, Disable or Modify Tools)

**Architecture changes needed:**

```
                 ┌──────────────────────────┐
event arrives ──>│ remember: group was seen │
                 └──────────────────────────┘

                 ┌──────────────────────────┐
every few     ──>│ any group silent for     │──> Alert.create_from_rule()
seconds          │ longer than allowed?     │
                 └──────────────────────────┘
```

**Implementation steps:**

1. **Research phase**
   - Follow "Adding a New Correlation Rule Type" in [02-ARCHITECTURE.md](./02-ARCHITECTURE.md) and note where a rule without a triggering event doesn't fit.

2. **Design phase**
   - What are the matched events of an alert about nothing? The last event before the silence is a good candidate.
   - Should a rule know its groups from a list, or learn them from the events it sees?

3. **Implementation phase**
   - Add the type to `RuleType` and its conditions to `CONDITION_SCHEMAS`
   - `LOGIC` needs an entry too, or `evaluate_rule()` can't handle the rule. Its check never fires, because an event that arrives is the opposite of silence.
   - Remember when each group was last seen, by the engine's own clock. A `Group` can't tell you: it only knows the times its events carry, and an old time may just mean that an event was late.
   - Check for silence at a fixed interval. `CorrelationEngine._sweep()` shows how the engine does something regularly between two reads.
   - Make the rule test work: it has to look for gaps between stored events, and for one at the end

4. **Testing phase**
   - `test_an_engine_that_has_run_for_a_day_still_waits_for_a_late_event` in `backend/tests/test_engine.py` replaces the clock of the engine. Use the same trick, so no test has to wait.

**Gotchas:**
- **Forgetting the wrong groups:** when there are too many events, `CorrelationState` drops the groups first that were quiet the longest. Those are exactly the ones you're looking for, so don't rely on it to know who exists.
- **One cause, many alerts:** if the network fails, every host goes silent at once. Five hundred alerts don't help anybody.
- **After a restart:** the engine has seen nobody yet. That doesn't mean everybody is silent. And a host that went silent while the engine was down is easy to miss (Challenge 8 helps).

**Test it works:**
Create an absence rule with a window of 60 seconds, grouped by `hostname`. Send one event every few seconds for two hosts, then stop one of them. After a minute there should be exactly one alert, for the right host. Start it again, and no further alert should appear.

### Challenge 10: Import Sigma Rules

**What to build:**
A command that reads a [Sigma](https://github.com/SigmaHQ/sigma) rule and creates the matching rule in this project, or explains precisely why it can't.

**Why this is hard:**
Sigma can express much more than this engine. A filter here is a list of fields that all have to be equal. Sigma has wildcards, lists of alternatives, negation, and conditions that combine them. The hard part is to recognize what you can't translate, because a rule that was translated almost correctly is worse than none.

**What you'll learn:**
- The open standard for detection rules, and thousands of examples to learn from
- Writing a translator that fails loudly
- Extending a matching function without breaking existing rules

**Architecture changes needed:**

Sigma's correlation rules fit surprisingly well:

```
Sigma correlation type    Rule type here    What changes
────────────────────────  ────────────────  ─────────────────────────────
event_count               threshold         condition gte -> threshold
value_count               aggregation       field -> aggregation_field
temporal_ordered          sequence          rules -> steps
temporal                  none              the order doesn't matter there
value_sum, value_avg,     none              needs numbers, not counts
value_percentile
```

In all of them, `timespan: 5m` becomes `window_seconds: 300`, and `group-by` becomes `group_by`.

**Implementation steps:**

1. **Research phase**
   - Read the [Sigma specification](https://github.com/SigmaHQ/sigma-specification), first the part about detections, then the one about [correlations](https://sigmahq.io/docs/meta/correlations.html)
   - Look at `install_default_rules()` in `backend/app/engine/defaults.py`. It reads rules from YAML and validates them with `RuleCreateRequest`. Your command ends the same way.

2. **Design phase**
   - Sigma uses field names like `Image` and `CommandLine`. This project has `process_name` and `command_line`. Keep the mapping in a file, because you'll add to it with every new kind of rule.
   - Decide what happens with a rule you can only translate in part. The safe answer is to refuse it.

3. **Implementation phase**
   - Start with rules that compare single values and nothing else
   - Add lists of values, where any of them may match
   - Add the modifiers `contains`, `startswith`, and `endswith`. They need a change in `_matches()` in `backend/app/engine/correlation.py` and in `EventFilter` in `backend/app/schemas/rule.py`.

4. **Testing phase**
   - Write the Sigma version of "Brute force login" by hand, import it, and compare its conditions with those in `default_rules.yml`

**Gotchas:**
- **Dropping what you don't understand:** many rules end with `selection and not filter`. If you ignore the filter, the rule fires for everything its author wanted to exclude.
- **Upper and lower case:** Sigma compares without regard to case by default. `_matches()` compares exactly.
- **Empty and missing values:** in Sigma, `''` stands for an empty value and `null` for none at all. This engine treats both as missing, and `EventFilter` refuses a filter with an empty text.
- **More than one field in `group-by`:** this engine groups by exactly one.
- **`gt` and `gte`:** "more than 100" is a threshold of 101.

**Resources:**
- [Sigma specification](https://github.com/SigmaHQ/sigma-specification) - The sections on value modifiers and conditions show what you're up against
- [pySigma](https://github.com/SigmaHQ/pySigma) - The official Python library for parsing Sigma rules. Use it or read it, but don't write your own parser for conditions.

**Test it works:**
The imported "Brute force login" must have the same conditions as the bundled one and raise the same alert for the brute force playbook. A rule with `not filter` must be refused with a message that names the reason.

## Expert Challenges

### Challenge 11: Run More Than One Engine

**What to build:**
Several engine processes that share the work. Together they raise exactly the alerts a single engine would.

**Estimated time:**
This is the largest challenge here. Treat it as a project of its own, with milestones and a plan for each phase.

**Prerequisites:**
You should have completed Challenge 6 first, because you need to see the backlog of each engine. Challenge 8 helps a lot when an engine takes over the work of another.

**What you'll learn:**
- Partitioning a stream of events by key
- What happens to state when the number of workers changes
- Proving that a parallel system behaves like a sequential one

**Planning this feature:**

Before you code, think through:
- Why can't you just start a second engine? Both would read from the same consumer group, and Redis would give each of them a part of the events. Read the comment above the `engine` service in `compose.yml`.
- Why can't you split the events by `source_ip`? One rule groups by `source_ip`, the next one by `hostname`. The same event belongs to different groups for different rules.
- What happens to the windows of an engine that dies?
- What's your way back if it doesn't work?

**High level architecture:**

Sliding windows belong to a group, and the key of a group is the rule and the value it groups by (`CorrelationState.group()` in `backend/app/engine/correlation.py`). That's also the natural way to split the work: every pair of rule and value belongs to exactly one engine.

```
                                      ┌───────────────┐    ┌──────────┐
                                 ┌───>│ siem:work:0   │───>│ engine 0 │
┌───────────┐    ┌──────────┐    │    └───────────────┘    └──────────┘
│ siem:logs │───>│ router   │────┤    ┌───────────────┐    ┌──────────┐
└───────────┘    └──────────┘    ├───>│ siem:work:1   │───>│ engine 1 │
                                 │    └───────────────┘    └──────────┘
                                 │    ┌───────────────┐    ┌──────────┐
                                 └───>│ siem:work:2   │───>│ engine 2 │
                                      └───────────────┘    └──────────┘

For each event and each rule whose filter matches:
    number = hash(rule, group value) modulo the number of engines
```

The alternative is to move the windows into Redis, so that any engine can handle any event. That makes the engines interchangeable, but every evaluation becomes a network call, and "add the event, check the rule, start the cooldown" has to happen as one atomic step.

**Implementation phases:**

**Phase 1: Foundation**
- Put everything `evaluate_rule()` needs from `CorrelationState` behind an interface
- Write the comparison test described below while there's still one engine, and make it pass

**Phase 2: Core Feature**
- Build the router. It evaluates filters and groups, and it holds no windows.
- Let each engine read its own work stream, with its own consumer group

**Phase 3: Integration**
- Decide who installs the default rules, who publishes waiting events, and who plays scenarios. Two scenario watchers don't play a run twice, because `ScenarioRun.claim_next()` is atomic. But `stop_abandoned()` would close the runs of the engine next door.
- Change the number of engines while events are coming in

**Phase 4: Polish**
- Show the backlog per engine
- Write down how to add and remove an engine

**Testing strategy:**
- **Comparison test:** generate random events, run them through one engine and through three, and compare the alerts. `test_rule()` in `backend/app/controllers/rule_ctrl.py` gives you a third opinion, because it always works on a single state.
- **Failure test:** kill an engine in the middle of an attack and check that the alert still comes.
- **Load test:** measure how many events per second one engine handles, and then three. If three aren't faster, find out what they're waiting for.

**Known challenges:**

1. **Changing the number of engines**
   - Problem: with a different number, almost every group belongs to a different engine, and all windows are in the wrong place.
   - Hint: use many more partitions than engines and move whole partitions. Then most groups stay where they are.

2. **Two owners at the same time**
   - Problem: while a partition moves, the old and the new engine may both work on it, and the same alert is raised twice.
   - Hint: let the old one finish and confirm before the new one starts.

3. **A hash that everybody agrees on**
   - Problem: Python's `hash()` gives the same text a different number in every process. Inside of one engine that's fine, and `CorrelationState` uses it. Between a router and several engines it isn't.
   - Hint: `zlib.crc32()` always returns the same number.

**Success criteria:**
Your implementation should:
- [ ] Raise exactly the same alerts with one, two, and three engines
- [ ] Never raise an alert twice while all engines are healthy
- [ ] Continue after one engine is killed, without losing an unacknowledged event
- [ ] Handle events that arrive late or twice as well as the single engine does
- [ ] Process more events per second with three engines than with one

**Test it works:**
Start three engines, play all four scenarios at the same time, and compare the alerts with a run on a single engine. The rule names, groups, and matched event counts must be identical.

## Mix and Match

Combine features for bigger projects:

**Project Idea 1: An Investigation Workbench**
- Combine Challenge 3 (notes) + Challenge 4 (pivot)
- Add a timeline that shows all events of an investigation in order, across hosts
- Result: an analyst can go from an alert to a written explanation without leaving the dashboard

**Project Idea 2: Detection as Code**
- Combine Challenge 1 (your own rules) + Challenge 7 (rule report) + Challenge 10 (Sigma)
- Keep all rules as files in a repository, with a test for each one that contains events it must detect and events it must ignore
- Result: a change to a rule goes through review and tests like any other code

**Project Idea 3: A Monitoring System That Monitors Itself**
- Combine Challenge 6 (engine status) + Challenge 9 (silent sources)
- Result: if a log source, the engine, or a rule stops working, you hear about it before an attacker benefits from it

## Real World Integration Challenges

### Integrate with a Real Log Source

**The goal:**
See real SSH logins from a Linux machine in the dashboard, next to the simulated ones.

**Why it matters:**
The playbooks send events that fit this project perfectly. Real logs don't. They're text, they come at any time, and they keep coming when the SIEM is down. Most of the work in a real SIEM is here.

**What you'll need:**
- A Linux machine with systemd and an SSH server
- A small script that reads the journal and sends events to `/api/v1/logs/ingest`

**Implementation plan:**
1. Read the log with `journalctl -u ssh -o json -f`. On some distributions the unit is called `sshd`. Every line is a JSON object with the text in `MESSAGE`.
2. Turn lines like `Failed password for root from 203.0.113.42 port 48201 ssh2` into fields: `event_type`, `username`, `source_ip`, `source_port`, `auth_method`. Use `login_failure` and `login_success` as event types, and the bundled rules work right away.
3. Send each event with its own time from `__REALTIME_TIMESTAMP`, not with the time of sending.
4. Keep events in a queue when the SIEM can't be reached, and send them later, the oldest first. The engine sorts late events into the right place, also when they are hours or days old.
5. Remember the position in the journal. Every entry has a `__CURSOR`, and `--after-cursor` continues right behind it, so a restart of the script neither loses nor repeats anything.

**Watch out for:**
- **Time units:** the journal counts in microseconds. The ingest endpoint understands seconds and milliseconds and refuses microseconds with a 422.
- **Status codes:** after a 429, slow down. If the answer has a `Retry-After` header, it says how long to wait. After a 400, 415, or 422, don't try again, because the request itself is the problem. After a timeout or a status that begins with a 5, try again later: a 503 means that the database is away for a moment.
- **Duplicates:** if an answer gets lost, you don't know whether the event was stored. This project counts it twice then. How could the sender and `store_event()` prevent that together?

**Test it works:**
From another machine, enter a wrong password ten times within five minutes. "Brute force login" should fire with the address of that machine. Then stop the SIEM for a minute, fail another login, and check that the event arrives with the correct time after you start it again.

### Send Alerts to a Chat or Mailbox

**The goal:**
A critical alert reaches somebody who isn't looking at the dashboard.

**Why it matters:**
A toast helps the person who has the page open. At three in the morning, that's nobody.

**What you'll need:**
- A chat webhook or a mail server
- A second consumer on the `siem:alerts` stream

**Implementation plan:**
1. Read the alert stream with a consumer group of its own. `ensure_consumer_group()` and `_read_group()` in `backend/app/core/streaming.py` do almost what you need, but they use one fixed group name from the settings.
2. Run it as a separate process next to the engine, with a command in `backend/app/cli.py`. If the chat is slow, detection must not have to wait for it.
3. Acknowledge an alert only after it was delivered, like `CorrelationEngine.process()` does with events.
4. Let the user choose the severity from which a message is sent.

**Watch out for:**
- **Alerts that aren't in the stream:** if Redis is down, `Alert.create_from_rule()` stores the alert and nobody publishes it later. For a browser that's fine, because it asks for the list again. Your process has to look into the `alerts` collection too, or it will miss them.
- **Texts that end early:** every text in the stream is cut after 128 characters. The full alert is in MongoDB, under the `id` from the message.
- **A flood:** a bad rule can raise hundreds of alerts. Send a summary when there are too many.
- **Content from outside:** `group_value` comes from a log event, and anyone who can reach the ingest endpoint can write one. Escape it before it goes into a message.
- **Secrets:** treat a webhook address like a password. It belongs in `.env`, not in the repository.

**Test it works:**
Play the brute force scenario with the limit set to critical. You should get one message, for "Successful login after brute force", and none for "Brute force login", which is only high. Then make the webhook unreachable, raise another alert, and check that the message arrives once it's back.

## Performance Challenges

### Challenge: Acknowledge in Batches

**The goal:**
The engine should handle more events per second, without missing one.

**Why it matters:**
When events arrive faster than the engine can handle them, alerts come later and later. After about 10,000 events of backlog, Redis starts to drop the oldest ones, and the engine never sees them.

**Current bottleneck:**
`CorrelationEngine.process()` loads all events of a batch with one query. Then it calls `ack_message()` for each of them, and every call waits for an answer from Redis. That takes about a third of the time the engine spends on an event, at least as much as all six rules together.

**Optimization approaches:**

**Approach 1: One acknowledgment per batch**
- How: `XACK` takes as many message IDs as you like. Collect them, and send them once at the end of `process()`.
- Gain: one round trip for ten events instead of ten. In a first try on one developer machine, the engine handled about a third more events per second.
- Tradeoff: if the engine dies in the middle of a batch, it gets the whole batch again after the restart, with empty windows. Every event in it that raises an alert on its own, like `privilege_escalation`, then raises it twice. With one acknowledgment per event, that can only happen to a single one.

**Approach 2: Larger batches**
- How: raise `STREAM_READ_COUNT` in `backend/app/config.py` from 10 to 100
- Gain: fewer reads from Redis, and fewer queries to MongoDB. Together with the first approach, the engine was more than twice as fast.
- Tradeoff: there's more to repeat after a crash. And `CorrelationEngine.run()` only looks at the `stop` event between two batches, so a shutdown takes longer.

**Benchmark it:**

Save this as `backend/bench.py`:

```python
# A sketch: how many events per second does the engine get through?
import os
import threading
import time

os.environ["MONGO_URI"] = "mongodb://mongo:27017/siem_bench"
os.environ["REDIS_URL"] = "redis://redis:6379/9"

from mongoengine import get_db

from app import create_app
from app.config import settings
from app.core.streaming import ensure_consumer_group, read_new
from app.engine.correlation import CorrelationEngine
from app.engine.defaults import install_default_rules
from app.engine.pipeline import store_event
from app.extensions import get_redis

EVENTS = 5_000

create_app()
settings.STREAM_BLOCK_MS = 1
get_redis().flushdb()
install_default_rules()
for number in range(EVENTS):
    address = f"10.0.{number % 7}.{number % 250}"
    store_event(
        {
            "source_type": "auth",
            "event_type": "login_failure",
            "source_ip": address
        }
    )

ensure_consumer_group(settings.LOG_STREAM_KEY)
engine = CorrelationEngine(threading.Event())
began = time.perf_counter()
while messages := read_new(settings.LOG_STREAM_KEY):
    engine.process(messages)
print(f"{EVENTS / (time.perf_counter() - began):.0f} events per second")

get_db().client.drop_database(get_db().name)
get_redis().flushdb()
```

```bash
docker compose -f dev.compose.yml exec backend python bench.py
```

It works on databases of its own, so your events stay as they are. Run it several times and compare the middle values, because a busy machine gives a different number every time.

Target metrics:
- With batches of 10: a quarter more events per second than before
- With batches of 100: twice as many as before

**Test it works:**
`just test` must stay green without changing a single test. Then add one for a failure in the middle of a batch: three `privilege_escalation` events from different hosts, where storing the second alert fails once. `test_an_alert_that_could_not_be_stored_is_raised_again` in `backend/tests/test_engine.py` shows how. In the end, there must be exactly one alert for each host.

## Security Challenges

### Challenge: Know Who Sent an Event

**What to implement:**
A key for each log source. The ingest endpoint only accepts events with a valid key and stores which source each event came from.

**Why it matters:**
A detection is only as trustworthy as its data. If anybody can write events, an alert proves nothing, and neither does the absence of one.

**Threat model:**
This protects against:
- Made-up events that accuse somebody or bury a real alert in noise
- A flood of events that fills the database and slows down the engine
- A compromised host that sends events in the name of another one

**Implementation:**
- Add a model for log sources with a name, a hashed key, and a flag to turn it off. `User` in `backend/app/models/User.py` is a good template.
- The ingest route in `backend/app/routes/logs.py` uses `@endpoint(auth_required = False)`. It needs its own check instead, one that answers with a 401 through `AuthenticationError`.
- Give `LogEvent` a field for the source, set in `store_event()`. Take it from the key and never from what the event says about itself.
- Limit by key and not by address. `limiter.limit()` accepts a `key_func`.

**Hints:**
- Store only a hash of the key, and show the key once when it's created. A fast hash like SHA-256 is fine here, although it would be wrong for passwords: a random key with 32 bytes can't be guessed, and Argon2 for 600 events per minute would keep the CPU busy.
- If you compare hashes in Python, use `hmac.compare_digest()`. It takes the same time wherever the first difference is.
- The scenario player calls `store_event()` directly and doesn't need a key. Its events should still say where they come from.

**Testing the security:**
- Send an event without a key and with a wrong one. Both must get a 401, and nothing may be stored.
- Turn a source off and check that its very next event is refused.
- Send an event that contains a different source name in its own fields. The stored source must still be the one that belongs to the key.

## Contribution Ideas

Finished a challenge? Share it back:

1. **Fork the repo**
2. **Implement your extension** in a new branch
3. **Document it** - add to the learn folder
4. **Submit a PR** with:
   - Your implementation
   - Tests
   - Documentation
   - Example usage

Good extensions might get merged into the main project.

## Challenge Yourself Further

### Build Something New

Use the concepts you learned here to build:
- **A log shipper** - Reads files and journals on a machine, buffers them, and sends them somewhere reliably. It's the other half of this project.
- **An uptime monitor** - Windows, thresholds, cooldowns, and alerts work for response times just as well as for logins.
- **A playbook editor** - A page to build attack scenarios event by event and play them at once.

### Study Real Implementations

Compare your implementation to production tools:
- [Wazuh](https://wazuh.com/) - An open source security platform with its own agents. Its detection rules are written in the Sigma format, so Challenge 10 is good preparation.
- [Elastic Security](https://www.elastic.co/docs/solutions/security/detect-and-alert) - Has threshold rules like the ones here, and sequences in a query language of their own (EQL), where `maxspan` plays the role of `window_seconds`.
- [Sigma](https://github.com/SigmaHQ/sigma) - Not a tool but a collection of detection rules. Pick an attack you know and see how others detect it.

Read their code, understand their tradeoffs, steal their good ideas.

### Write About It

Document your extension:
- A blog post about a rule you tuned, with the numbers before and after
- A tutorial for connecting a log source that isn't covered here
- A comparison of your solution to one of the tools above

Teaching others is the best way to verify you understand it.

## Getting Help

Stuck on a challenge?

1. **Debug systematically**
   - What did you expect?
   - What actually happened?
   - What's the smallest test case that reproduces it? For rules, the `Replay` helper in `backend/tests/test_correlation.py` gets you there in a few lines.

2. **Read the existing code**
   - The test names in `backend/tests/` describe how the system is supposed to behave
   - "Common Debugging Scenarios" in [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) lists what to check when events or alerts don't show up

3. **Look at the logs**
   - `just dev-logs engine` for detection and scenarios
   - `just dev-logs backend` for the API

4. **Ask for help**
   - Open an issue in the repository
   - Include: what you tried, what happened, what you expected
   - Don't just paste error messages. Explain your understanding.

## Challenge Completion

Track your progress:

- [ ] Easy Challenge 1: Catch an Account That Moves Between Hosts
- [ ] Easy Challenge 2: Make the Rules Page Useful for Tuning
- [ ] Easy Challenge 3: Say Why You Closed It
- [ ] Intermediate Challenge 4: Investigate From an Alert
- [ ] Intermediate Challenge 5: Delete Old Events, Keep the Evidence
- [ ] Intermediate Challenge 6: Notice When Detection Stops
- [ ] Intermediate Challenge 7: Find Out Which Rules Are Worth It
- [ ] Advanced Challenge 8: Start With Warm Windows
- [ ] Advanced Challenge 9: Notice When a Source Goes Silent
- [ ] Advanced Challenge 10: Import Sigma Rules
- [ ] Expert Challenge 11: Run More Than One Engine
- [ ] Integration: A Real Log Source
- [ ] Integration: Alerts to a Chat or Mailbox
- [ ] Performance: Acknowledge in Batches
- [ ] Security: Know Who Sent an Event

Completed all of them? You've mastered this project. Time to build something new or contribute back to the community.
