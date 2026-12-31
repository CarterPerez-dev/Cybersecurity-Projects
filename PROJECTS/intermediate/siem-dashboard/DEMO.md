<!-- ©AngelaMos | 2026 -->
<!-- DEMO.md -->

<div align="center">

```ruby
███████╗██╗███████╗███╗   ███╗
██╔════╝██║██╔════╝████╗ ████║
███████╗██║█████╗  ██╔████╔██║
╚════██║██║██╔══╝  ██║╚██╔╝██║
███████║██║███████╗██║ ╚═╝ ██║
╚══════╝╚═╝╚══════╝╚═╝     ╚═╝
```

**Demo & Preview**

<br>

<a href="https://siem.carterperez-dev.com">
  <img src="https://img.shields.io/badge/TRY_IT_LIVE-siem.carterperez--dev.com-DC143C?style=for-the-badge&logo=googlechrome&logoColor=white" alt="Live Demo"/>
</a>

<br>

```ruby
docker compose -f dev.compose.yml up --build    # http://localhost:8431
```

<br>

[Dashboard](#dashboard) | [Log Viewer](#log-viewer) | [Alert Investigation](#alert-investigation) | [Correlation Rules](#correlation-rules) | [Attack Scenarios](#attack-scenarios) | [User Management](#user-management)

</div>

---

### Dashboard

Event and alert counters, an event timeline, a severity breakdown as a donut chart, and the ten busiest source IPs. Refreshes every 15 seconds, and at once when a new alert arrives

![Dashboard](assets/images/dashboard.png)

---

### Log Viewer

Paginated event list that refreshes as events arrive, with filters for source, severity, and event type, and a detail panel with the normalized and raw fields of an event

![Log Viewer](assets/images/log-viewer.png)

---

### Alert Investigation

An alert with the newest of the events that caused it and a button for each step of its lifecycle: Acknowledge, Investigate, Resolve, False Positive

![Alert Detail](assets/images/alert-detail.png)

---

### Correlation Rules

Threshold, sequence, and aggregation rules with their conditions as JSON, a form to create new ones, and a test run against the last 24 hours of events

![Rules](assets/images/rules.png)

---

### Attack Scenarios

Four playbooks mapped to MITRE ATT&CK that generate multi-stage events: brute force with lateral movement, data exfiltration via DNS tunneling, phishing to C2 beaconing, and privilege escalation with persistence. A running scenario can be paused, stopped, slowed down, or sped up, and one that has ended stays on the page for five minutes and says how it ended

![Scenarios](assets/images/scenarios.png)

---

### User Management

Two roles, Admin and Analyst. Admins can change roles, deactivate and reactivate accounts, and delete them

![Users](assets/images/users.png)
