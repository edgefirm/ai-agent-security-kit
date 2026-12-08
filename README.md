# AI Agent Security Kit — Taint Gates, Spend Guards & Audit Logging

Reference Python security controls for production AI agents mapped to OWASP Agentic Top 10 and NIST AI 600-1:

- `taint_gate.py` — Untrusted external data taint tracking before sensitive tool calls
- `spend_guard.py` — Per-run step and dollar spend limits against runaway agent loops
- `cred_proxy.py` — Scoped credential proxy keeping raw secrets out of agent prompts
- `audit_log.py` — Structured immutable tool-call and access audit logging
- `skill_audit.py` — Static inspection helper for third-party agent skills/tools

- **Full Engineering Guide:** [AI Agent Security Guide](https://www.edgefirm.io/guides/ai-agent-security)
- **Security & GRC Engineering:** [AI Security, Audit & DDQ Automation](https://www.edgefirm.io/services/ai-security-compliance-engineering)
- **Industry Solutions:** [Cybersecurity, Compliance & Enterprise SaaS AI](https://www.edgefirm.io/industries/cybersecurity-saas-ai)

## License

MIT — [EdgeFirm](https://www.edgefirm.io)
