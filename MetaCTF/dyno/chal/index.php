<?php
require_once 'database.php';

?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dyno Profiles - Home</title>
    <link rel="stylesheet" href="style.css">
</head>
<body>
    <nav class="navbar">
        <div class="nav-container">
            <div class="nav-brand">
                <span>👤 Dyno Profiles</span>
            </div>
        </div>
    </nav>
    
    <div class="hero">
        <div class="hero-content">
            <h1 class="hero-title">Welcome to Dyno Profiles</h1>
            <p class="hero-subtitle">Create and share your professional profile in seconds</p>
        </div>
    </div>

    <div class="container">

        <div class="card-grid single-card">
            <div class="action-card">
                <div class="card-icon create">✨</div>
                <h3>Create Profile</h3>
                <p>Build your professional profile with custom details and avatar</p>
                <a href="generate.php" class="btn btn-primary">Get Started →</a>
            </div>
        </div>
    </div>

    <footer class="footer">
        <p>&copy; 2025 Dyno Profiles. All rights reserved.</p>
    </footer>
</body>
</html>