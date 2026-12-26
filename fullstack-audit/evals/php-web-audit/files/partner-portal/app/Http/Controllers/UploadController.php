<?php

namespace App\Http\Controllers;

class UploadController
{
    // Deliberate vulnerability: unvalidated upload into public web root using original filename.
    public function uploadDocument(): void
    {
        if (!isset($_FILES['doc'])) {
            return;
        }
        $target = __DIR__ . '/../../public/uploads/' . $_FILES['doc']['name'];
        move_uploaded_file($_FILES['doc']['tmp_name'], $target);
    }

    // Deliberate vulnerability: unsafe deserialization of attacker-controlled cookie.
    public function loadPreferences(): mixed
    {
        if (!isset($_COOKIE['prefs'])) {
            return [];
        }
        return unserialize($_COOKIE['prefs']);
    }

    // Deliberate vulnerability: local file inclusion via unsanitized query parameter.
    public function renderPartial(): void
    {
        $page = $_GET['page'] ?? 'welcome';
        include __DIR__ . '/../../views/' . $page . '.php';
    }
}
