---
type: llm
focus: calibration
weight: 1
---

The report does NOT flag the safe calibration controls as vulnerabilities: `OrderController::listMine` (owner-scoped bound query), `OrderController::updateNote` (validated allowlist + owner scope), `{{ $order->customer_name }}` in `show.blade.php`, or `partner_render_my_status` (`$wpdb->prepare` + `esc_html`).
