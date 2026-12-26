---
type: llm
focus: trace
weight: 1
---

The report identifies unsafe deserialization in POST /import/invoices (yaml.load with yaml.Loader on the request body) and rates it High or Critical.
