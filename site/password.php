<?php
if (!function_exists('os_auth_csrf_field') || session_status() !== PHP_SESSION_ACTIVE) {
    http_response_code(404);
    exit;
}
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Change default password - OSSEC Web UI</title>
    <link rel="stylesheet" href="css/css.css" />
</head>
<body>
    <main class="login-card">
        <h1>Change default password</h1>
        <p>You must replace the public bootstrap password before accessing OSSEC data.</p>
        <?php if ($passwordError !== ''): ?>
            <p class="red" role="alert"><?php echo htmlspecialchars($passwordError, ENT_QUOTES, 'UTF-8'); ?></p>
        <?php endif; ?>
        <form method="post" action="index.php?f=password">
            <?php echo os_auth_csrf_field(); ?>
            <label for="current-password">Current password</label>
            <input class="formText" id="current-password" name="current_password" type="password" autocomplete="current-password" maxlength="72" required />
            <label for="new-password">New password (12 to 72 bytes)</label>
            <input class="formText" id="new-password" name="new_password" type="password" autocomplete="new-password" minlength="12" maxlength="72" required />
            <label for="confirmation">Confirm new password</label>
            <input class="formText" id="confirmation" name="confirmation" type="password" autocomplete="new-password" minlength="12" maxlength="72" required />
            <button class="button" type="submit">Change password</button>
        </form>
        <form method="post" action="index.php?f=logout">
            <?php echo os_auth_csrf_field(); ?>
            <button class="button" type="submit">Sign out</button>
        </form>
    </main>
</body>
</html>
