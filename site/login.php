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
    <title>Sign in - OSSEC Web UI</title>
    <link rel="stylesheet" href="css/css.css" />
</head>
<body>
    <main class="login-card">
        <img src="img/ossec_webui.png" width="191" height="67" alt="OSSEC Web UI" />
        <h1>Sign in</h1>
        <p>Sign in to view your OSSEC installation.</p>
        <?php if ($loginError !== ''): ?>
            <p class="red" role="alert"><?php echo htmlspecialchars($loginError, ENT_QUOTES, 'UTF-8'); ?></p>
        <?php endif; ?>
        <form method="post" action="index.php?f=login">
            <?php echo os_auth_csrf_field(); ?>
            <label for="username">Username</label>
            <input class="formText" id="username" name="username" autocomplete="username" maxlength="64" required autofocus />
            <label for="password">Password</label>
            <input class="formText" id="password" name="password" type="password" autocomplete="current-password" maxlength="72" required />
            <button class="button" type="submit">Sign in</button>
        </form>
        <p class="ar-hint">Accounts are managed by your administrator. There is no public registration.</p>
    </main>
</body>
</html>
