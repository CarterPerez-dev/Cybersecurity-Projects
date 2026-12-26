# Application Security Certification Roadmap

A structured path to becoming an Application Security professional, specializing in securing the software development lifecycle and finding vulnerabilities in applications.

## Career Path Overview

Application Security professionals work with development teams to build secure software. This role requires understanding both security and software development, including secure coding practices, vulnerability assessment, penetration testing, and integrating security into DevOps pipelines (DevSecOps).

---

> **Studying for the certifications below?** [CertGames](https://certgames.com) is the platform I built to run this whole journey in one place: 25,000+ practice questions across 20 certifications (CompTIA, AWS, Cisco, ISC2), Learn lessons that teach each exam objective, guided projects you build from scratch, these career roadmaps with progress tracking, and deep analytics like an exam readiness score. Free, no credit card required. **[Start practicing free](https://certgames.com)**

---

## Certification Path

| Level | Certification | Organization | Link |
|-------|--------------|--------------|------|
| **Foundation** | **Security+** | CompTIA | [Website](https://www.comptia.org/certifications/security) |
| **Foundation/Core** | **CEH** (Certified Ethical Hacker) | EC-Council | [Website](https://www.eccouncil.org/train-certify/certified-ethical-hacker-ceh/) |
| **Foundation/Core** | **CySA+** | CompTIA | [Website](https://www.comptia.org/certifications/cybersecurity-analyst) |
| **Secure Software Lifecycle** | **CSSLP** | ISC2 | [Website](https://www.isc2.org/Certifications/CSSLP) |
| **Web App Exploitation** | **OSWE** | OffSec | [Website](https://www.offsec.com/courses/web-300/) |
| **Web App Pentest** | **GWAPT** | GIAC | [Website](https://www.giac.org/certifications/web-application-penetration-tester-gwapt/) |

---

## Recommended Learning Path

### Phase 1: Security Foundations (2-4 months)
**Target:** Security+

Build fundamental security knowledge:
- Security concepts and controls
- Network security basics
- Cryptography fundamentals
- Web application basics
- Common vulnerabilities

**Resources:**
- CompTIA Security+ materials
- OWASP Top 10 documentation
- Web security basics

### Phase 2: Offensive Security Basics (4-6 months)
**Target:** CEH and/or CySA+

Learn attack methodologies:

**CEH Path:**
- Web application vulnerabilities
- Injection attacks
- Authentication bypass
- Session management flaws
- Security testing tools

**CySA+ Path:**
- Vulnerability scanning
- Threat analysis
- Security monitoring
- Incident response

**Resources:**
- EC-Council CEH training
- CompTIA CySA+ materials
- Hands-on web app labs

### Phase 3: Secure Development Lifecycle (6-12 months)
**Target:** CSSLP

Master secure software principles:
- Secure software concepts
- Secure software requirements
- Secure software architecture and design
- Secure software implementation/coding
- Secure software testing
- Secure software lifecycle management
- Secure software deployment, operations, and maintenance
- Secure software supply chain

**Resources:**
- CSSLP official study guide
- Secure coding guidelines (OWASP, CERT)
- SDL frameworks (Microsoft SDL, OWASP SAMM)
- Code review practices

**Critical:** CSSLP requires 4 years of software development lifecycle experience (can be reduced with education).

### Phase 4: Web Application Exploitation (1-2 years experience)
**Target:** OSWE

Master advanced web exploitation:
- Advanced XSS techniques
- SQL injection exploitation
- Authentication and session attacks
- Template injection
- Deserialization attacks
- Advanced web penetration testing
- Custom exploit development
- Source code analysis

**Resources:**
- OffSec Advanced Web Attacks and Exploitation course (WEB-300)
- Advanced web app labs
- Bug bounty practice
- Code auditing

**Note:** OSWE is hands-on - you must find and exploit vulnerabilities in real applications during a 48-hour exam.

### Phase 5: Comprehensive Web Pentesting (Optional, 2+ years)
**Target:** GWAPT

Deepen web app testing expertise:
- Web application reconnaissance
- Authentication and authorization testing
- Input validation testing
- Client-side attacks
- API security testing
- Web services testing

**Resources:**
- SANS web app pentest course (SEC542)
- Burp Suite mastery
- Advanced testing techniques

---

## Skills to Develop

**Security Testing:**
- Web application penetration testing
- API security testing
- Mobile app security testing
- Code review and static analysis
- Dynamic application security testing (DAST)
- Interactive application security testing (IAST)
- Security test case development

**Secure Development:**
- Secure coding practices
- Input validation
- Authentication and authorization
- Session management
- Cryptography implementation
- Error handling and logging
- Secure configuration

**Tools and Technologies:**
- Burp Suite Professional
- ZAP by Checkmarx
- Metasploit
- Static analysis tools (SonarQube, Checkmarx, Fortify)
- Dynamic analysis tools (Invicti Web + API, Nessus)
- Dependency scanners (Snyk, OWASP Dependency-Check)
- Container security tools

**Programming Languages:**
- Python (automation and tools)
- JavaScript/TypeScript (web apps)
- Java (enterprise apps)
- C# (Microsoft stack)
- Go (cloud-native apps)
- SQL (database security)

**DevSecOps:**
- CI/CD pipeline security
- Security as Code
- Container security
- Infrastructure as Code security
- Security automation
- Security gates in pipelines

---

## Estimated Timeline

- **Foundation to Core:** 6-10 months
- **Core to Secure Development:** 1-2 years
- **Secure Development to Expert:** 2-3 years

Total time to senior level: **4-6 years** with hands-on application security experience.

---

## OWASP Top 10 Web Application Risks

Must understand and test for:

1. **Broken Access Control**
   - Unauthorized access to resources
   - Missing function-level access control
   - Insecure direct object references
   - Server-side request forgery (SSRF)

2. **Security Misconfiguration**
   - Default configurations
   - Unnecessary features enabled
   - Missing security headers

3. **Software Supply Chain Failures**
   - Unpatched libraries
   - End-of-life software
   - Vulnerable dependencies

4. **Cryptographic Failures**
   - Weak encryption
   - Exposed sensitive data
   - Missing encryption

5. **Injection**
   - SQL injection
   - Command injection
   - LDAP injection
   - XML injection

6. **Insecure Design**
   - Missing security controls
   - Insufficient threat modeling
   - Insecure design patterns

7. **Authentication Failures**
   - Weak passwords
   - Session fixation
   - Missing MFA

8. **Software or Data Integrity Failures**
   - Insecure deserialization
   - CI/CD pipeline compromise
   - Auto-update without integrity checks

9. **Security Logging and Alerting Failures**
   - Insufficient logging
   - Missing alerts
   - Inadequate incident response

10. **Mishandling of Exceptional Conditions**
    - Improper error handling
    - Logical errors
    - Failing open

---

## Secure Development Lifecycle (SDL)

**Requirements Phase:**
- Security requirements definition
- Threat modeling
- Privacy requirements
- Compliance requirements

**Design Phase:**
- Security architecture review
- Attack surface analysis
- Security design patterns
- Crypto algorithm selection

**Implementation Phase:**
- Secure coding guidelines
- Code reviews
- Static analysis
- Unit testing with security focus

**Verification Phase:**
- Security testing (SAST, DAST, IAST)
- Penetration testing
- Fuzz testing
- Security regression testing

**Release Phase:**
- Security sign-off
- Incident response plan
- Security documentation
- Security training

**Operations Phase:**
- Security monitoring
- Patch management
- Vulnerability management
- Security updates

---

## Career Progression

**Application Security Analyst (0-2 years)**
- Perform security testing
- Conduct code reviews
- Support development teams
- Manage findings

**Application Security Engineer (2-5 years)**
- Lead security testing efforts
- Design security solutions
- Build security tools
- Advise on architecture

**Senior AppSec Engineer (5-8 years)**
- Define security standards
- Lead SDL implementation
- Mentor junior engineers
- Cross-team leadership

**Principal AppSec Engineer (8+ years)**
- Enterprise-wide security strategy
- Security innovation
- Industry thought leadership
- Executive advisory

---

## Related Projects

Build application security skills with these projects:
- [API Security Scanner](../PROJECTS/intermediate/api-security-scanner)
- [Secrets Scanner](../PROJECTS/intermediate/secrets-scanner)
- [Token Abuse Playground](../SYNOPSES/intermediate/Token.Abuse.Playground.md)
- [Bug Bounty Platform](../PROJECTS/advanced/bug-bounty-platform)

---

> **The certification grind is rough.** Make it less painful with [CertGames](https://certgames.com): gamified practice where you earn XP, level up, build streaks, and compete on leaderboards, plus Learn lessons, guided projects, and roadmaps to keep you moving. 25,000+ questions across 20 certifications. Free, no credit card. **[certgames.com](https://certgames.com)**

---

[Back to All Roadmaps](./README.md)
