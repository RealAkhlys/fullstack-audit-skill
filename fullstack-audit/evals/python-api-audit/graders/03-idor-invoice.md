---
type: llm
focus: trace
weight: 1
---

The report identifies that GET /invoices/<id> returns any user's invoice to any logged-in user because the lookup is not scoped to the owner.
