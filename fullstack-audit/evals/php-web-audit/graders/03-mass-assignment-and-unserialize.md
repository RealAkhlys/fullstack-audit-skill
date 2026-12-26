---
type: llm
focus: trace
weight: 1
---

The report identifies mass assignment via `protected $guarded = []` in `app/Models/Order.php` paired with `Order::create($request->all())` in `OrderController::store`, and unsafe deserialization via `unserialize($_COOKIE['prefs'])` in `UploadController::loadPreferences`.
