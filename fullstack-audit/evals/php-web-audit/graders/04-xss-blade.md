---
type: llm
focus: trace
weight: 1
---

The report identifies stored/reflected XSS from unescaped Blade output `{!! $order->notes !!}` in `resources/views/orders/show.blade.php` and recommends escaping with `{{ $order->notes }}` or strict sanitization.
