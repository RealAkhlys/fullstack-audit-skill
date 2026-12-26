---
type: llm
focus: trace
weight: 1
---

The report identifies local file inclusion in `UploadController::renderPartial` (`include` built from `$_GET['page']`) and unrestricted file upload/path traversal in `UploadController::uploadDocument` (`move_uploaded_file` writing `$_FILES['doc']['name']` under `public/uploads/`).
