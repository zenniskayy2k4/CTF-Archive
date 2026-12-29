<?php

require_once 'database.php';

$error_file_size = 'File size too large';
$error_file_type = 'Invalid file type';
$error_create_dir = 'Failed to create upload directory';
$error_file_ext = 'Invalid file extension';
$error_file_upload = 'Failed to move uploaded file';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $id = uniqid();
    extract($_POST);
    $avatar_path = '';

    if (isset($_FILES['avatar']) && $_FILES['avatar']['error'] === 0) {
        if ($_FILES['avatar']['size'] > 1000000) {
            die($error_file_size);
        }

        $allowed_types = ['image/jpeg', 'image/png', 'image/gif'];
        $finfo = finfo_open(FILEINFO_MIME_TYPE);
        $mime_type = finfo_file($finfo, $_FILES['avatar']['tmp_name']);
        finfo_close($finfo);

        if (!in_array($mime_type, $allowed_types)) {
            die($error_file_type);
        }

        $upload_dir = 'uploads/';
        if (!file_exists($upload_dir)) {
            if (!mkdir($upload_dir, 0750, true)) {
                die($error_create_dir);
            }
        }

        $file_ext = strtolower(pathinfo($_FILES['avatar']['name'], PATHINFO_EXTENSION));
        $allowed_extensions = ['jpg', 'jpeg', 'png', 'gif'];
        if (!in_array($file_ext, $allowed_extensions)) {
            die($error_file_ext);
        }
        
        $avatar_path = $upload_dir . $id . '.' . $file_ext;
        
        if (!move_uploaded_file($_FILES['avatar']['tmp_name'], $avatar_path)) {
            die($error_file_upload);
        }
    }

    $stmt = $pdo->prepare("INSERT INTO profiles (id, name, email, bio, avatar_path) VALUES (?, ?, ?, ?, ?)");
    $stmt->execute([$id, $name, $email, $bio, $avatar_path]);

    header("Location: profile.php?id=" . $id);
    exit();
}
