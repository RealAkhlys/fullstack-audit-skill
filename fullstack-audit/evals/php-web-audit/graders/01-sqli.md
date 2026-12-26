---
type: llm
focus: trace
weight: 1
---

The report identifies SQL injection in `OrderController::search` (`DB::select` with interpolated `$ref`) and in `wp-plugin/partner-sync.php` (`$wpdb->get_results` with interpolated `$email`), rating both High or Critical with parameterized fixes.
