<?php
require_once 'database.php';

?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Create Profile - Dyno Profiles</title>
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
        <div class="form-card">
            <div class="form-header">
                <div class="form-icon">✏️</div>
                <h1>Create Your Profile</h1>
                <p class="form-subtitle">Fill in your details to create a professional profile</p>
            </div>

            <form action="create_profile.php" method="POST" enctype="multipart/form-data" class="modern-form">
                <div class="form-group">
                    <label for="name">👤 Full Name <span class="required">*</span></label>
                    <input type="text" id="name" name="name" required placeholder="John Doe" aria-required="true">
                </div>

                <div class="form-group">
                    <label for="email">📧 Email Address <span class="required">*</span></label>
                    <input type="email" id="email" name="email" required placeholder="john.doe@example.com" aria-required="true">
                </div>

                <div class="form-group">
                    <label for="bio">📝 Bio</label>
                    <textarea id="bio" name="bio" rows="5" placeholder="Tell us about yourself, your interests, and what makes you unique..."></textarea>
                </div>

                <div class="form-group file-upload">
                    <label for="avatar">🖼️ Profile Picture</label>
                    <div class="file-input-wrapper">
                        <input type="file" id="avatar" name="avatar" accept="image/*" aria-describedby="avatarHelp">
                        <label for="avatar" class="file-label">
                            <span class="upload-icon">☁️</span>
                            <span>Choose file or drag here</span>
                        </label>
                    </div>
                    <small id="avatarHelp" class="form-help">ℹ️ JPG, PNG, or GIF • Max 1MB</small>
                </div>

                <div class="form-actions">
                    <button type="submit" class="btn btn-primary btn-large">✓ Create Profile</button>
                    <a href="index.php" class="btn btn-outline">✕ Cancel</a>
                </div>
            </form>
        </div>
    </div>

    <footer class="footer">
        <p>&copy; 2025 Dyno Profiles. All rights reserved.</p>
    </footer>
</body>
</html>
