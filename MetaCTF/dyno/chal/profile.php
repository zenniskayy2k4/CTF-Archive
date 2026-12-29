<?php
require_once 'database.php';

$CSP = "default-src 'none'; " .
    "script-src 'self'; " .
    "style-src 'self'; " .
    "img-src 'self'; " .
    "font-src 'self'; " .
    "connect-src 'self'; " .
    "frame-ancestors 'none'; " .
    "form-action 'self'; " .
    "base-uri 'self'; " .
    "block-all-mixed-content;";

extract($_GET);

if (!isset($id)) {
    header("Location: index.php");
    exit();
}

$stmt = $pdo->prepare("SELECT * FROM profiles WHERE id = ?");
$stmt->execute([$_GET['id']]);
$profile = $stmt->fetch(PDO::FETCH_ASSOC);

if (!$profile) {
    header("Location: index.php");
    exit();
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta http-equiv="Content-Security-Policy" content="<?php echo $CSP; ?>">
    <title><?php echo $profile['name']; ?> - Dyno Profiles</title>
    <link rel="stylesheet" href="style.css">
</head>
<body>
    <nav class="navbar">
        <div class="nav-container">
            <div class="nav-brand">
                <span>👤 Dyno Profiles</span>
            </div>
            <a href="index.php" class="nav-link">🏠 Home</a>
        </div>
    </nav>

    <div class="container">
        <div class="profile-card">
            <div class="profile-content">
                <div class="profile-header">
                    <div class="profile-avatar-wrapper">
                        <?php if ($profile['avatar_path']): ?>
                            <img src="<?php echo htmlspecialchars($profile['avatar_path']); ?>" 
                                 alt="<?php echo htmlspecialchars($profile['name']); ?>'s Profile Picture" 
                                 class="profile-avatar">
                        <?php else: ?>
                            <div class="profile-avatar-default">👤</div>
                        <?php endif; ?>
                    </div>
                    
                    <div class="profile-info">
                        <h1 class="profile-name"><?php echo $profile['name']; ?></h1>
                        <div class="profile-email">
                            📧 <a href="mailto:<?php echo htmlspecialchars($profile['email']); ?>">
                                <?php echo htmlspecialchars($profile['email']); ?>
                            </a>
                        </div>
                    </div>
                </div>

                <?php if ($profile['bio']): ?>
                <div class="profile-section">
                    <h2 class="section-title">ℹ️ About</h2>
                    <div class="profile-bio">
                        <?php echo nl2br(htmlspecialchars($profile['bio'])); ?>
                    </div>
                </div>
                <?php endif; ?>

                <div class="profile-meta">
                    <div class="meta-item">
                        🔑 ID: <?php echo htmlspecialchars($profile['id']); ?>
                    </div>
                </div>

                <div class="profile-actions">
                    <a href="index.php" class="btn btn-primary">← Back to Home</a>
                    <a href="generate.php" class="btn btn-outline">+ Create Another</a>
                </div>
            </div>
        </div>
    </div>

    <footer class="footer">
        <p>&copy; 2025 Dyno Profiles. All rights reserved.</p>
    </footer>
</body>
</html>