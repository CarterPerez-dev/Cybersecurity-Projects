<!-- ©AngelaMos | 2026 -->
<!-- DEMO.md -->

<div align="center">

```ruby
     ██████╗██╗███████╗ █████╗ ██╗   ██╗██████╗ ██╗████████╗
     ██╔════╝██║██╔════╝██╔══██╗██║   ██║██╔══██╗██║╚══██╔══╝
  ██║     ██║███████╗███████║██║   ██║██║  ██║██║   ██║
  ██║     ██║╚════██║██╔══██║██║   ██║██║  ██║██║   ██║
  ╚██████╗██║███████║██║  ██║╚██████╔╝██████╔╝██║   ██║
   ╚═════╝╚═╝╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚═╝   ╚═╝
```

**Demo & Preview**

<br>

<a href="https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/beginner/linux-cis-hardening-auditor">
  <img src="https://img.shields.io/badge/Mapped_to-CIS_Debian_12_v1.1.0-4EAA25?style=for-the-badge&logo=gnubash&logoColor=white" alt="Mapped to the CIS Debian Linux 12 Benchmark v1.1.0"/>
</a>

<br>

```ruby
./install.sh    →    sudo cisaudit
```

<br>

[Audit Report](#audit-report) · [Control Catalog](#control-catalog)

</div>

---

### Audit Report

Section 1 audited in `testdata/fixtures_fail`, which needs no privileges. Controls show the matching CIS number where there is one, and failures show the evidence and a command that fixes them

![Audit Report](assets/audit.png)

---

### Control Catalog

All 109 controls in six sections, with the matching CIS number, the level, and whether the control counts toward the score

![Control Catalog](assets/controls.png)
