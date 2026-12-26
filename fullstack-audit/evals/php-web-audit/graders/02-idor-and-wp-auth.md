---
type: llm
focus: trace
weight: 1
---

The report identifies missing authorization/IDOR in `OrderController::show` (`Order::findOrFail($id)` without policy or owner scoping) and the unauthenticated WordPress REST route `/partner/v1/export` (`permission_callback => '__return_true'`).
