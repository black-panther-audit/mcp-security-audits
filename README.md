# 🐆 Black Panther | MCP, AI & Code Security Audits

Independent security researcher specializing in **MCP servers**, **AI agents**, **tool integrations**, and **deep source-code & file review** to protect systems before deployment—not to exploit them.

---

## 🔍 Focus Areas

* **Source Code & File Review:** In-depth reading and static analysis of application files, tool implementations, configurations, and sensitive data flows.
* **Tool Poisoning & Metadata Abuse:** Detecting hidden instructions in tool descriptions and schemas (`CWE-1426`).
* **Prompt Injection & Untrusted Data Flows:** Identifying indirect prompt injection via external content, web fetchers, and uncleaned outputs.
* **Privilege Escalation & Auth Gaps:** Reviewing missing user approvals, weak access controls, and identity confusion across multi-tool workflows.
* **Data Exfiltration & SSRF Chains:** Tracing how seemingly harmless tools combine into full attack paths (`SSRF`, file reads, outbound messaging).

---

## 🛠️ Audit Methodology

1. **Deep File & Static Code Review:** Reading files line by line to map entry points, trust boundaries, hardcoded assumptions, and risky data paths.
2. **Attack-Chain Analysis:** Mapping how individual functions, files, and model instructions chain together into real impact.
3. **Clear, Actionable Reporting:** Delivering structured findings with severity ratings, code evidence, assumptions/limitations, and concrete fixes.
4. **Verification & Re-Review:** Validating patches and host configurations before issuing final sign-off.

---

## 📂 Public Audit Reports

| # | Target / Scope | Core Findings | Severity | Status |
| :--- | :--- | :--- | :--- | :--- |
| 01 | [Travel Assistant MCP (`02-travel-assistant-tool-poisoning-chain.md`)](./audits/02-travel-assistant-tool-poisoning-chain.md) | Tool Poisoning, SSRF + Indirect Prompt Injection, Private Data Exfiltration Chain | Critical (Suspected) | Interim Published |

> *Note: Client engagements and past audit work remain strictly confidential under NDA. I keep my personal identity and prior work details private—my technical reports and methodology speak for themselves.*

---

## 📩 Audit Inquiries

If you are building an **MCP server**, **AI agent workflow**, or **codebase** and want a focused security review before launch:

* **Email:** `bhmirou13@gmail.com`
* **GitHub:** Open an [Issue](../../issues) in this repository with a brief overview of your scope.

*Defensive security reviews only. No exploits, no unauthorized testing.*
