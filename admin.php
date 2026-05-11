<?php
session_start();

// Konfigurasi DB
$host = "localhost"; $db_name = "pt_parhan"; $username = "root"; $password = "";
$pdo = new PDO("mysql:host={$host};dbname={$db_name}", $username, $password);
$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);

$message = '';

// Logika Logout
if (isset($_GET['action']) && $_GET['action'] === 'logout') {
    session_destroy();
    header("Location: admin.php");
    exit;
}

// Logika Login
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['login'])) {
    $user = $_POST['username'];
    $pass = $_POST['password'];
    
    $stmt = $pdo->prepare("SELECT id, password FROM admins WHERE username = :username LIMIT 1");
    $stmt->execute([':username' => $user]);
    $admin = $stmt->fetch(PDO::FETCH_ASSOC);
    
    if ($admin && password_verify($pass, $admin['password'])) {
        $_SESSION['admin_logged_in'] = true;
        header("Location: admin.php");
        exit;
    } else {
        $message = "Username atau password salah!";
    }
}

// Logika Upload Portofolio (Hanya jika session aktif)
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['upload']) && isset($_SESSION['admin_logged_in'])) {
    $title = htmlspecialchars($_POST['title']);
    $desc = htmlspecialchars($_POST['description']);
    
    if (isset($_FILES['image']) && $_FILES['image']['error'] === UPLOAD_ERR_OK) {
        $uploadDir = 'uploads/';
        if (!is_dir($uploadDir)) mkdir($uploadDir, 0755, true);
        
        $fileName = time() . '_' . preg_replace("/[^a-zA-Z0-9.]/", "", basename($_FILES['image']['name']));
        $targetFilePath = $uploadDir . $fileName;
        
        // Validasi tipe mime bisa ditambahkan di sini untuk keamanan ekstra (misal: image/jpeg, image/png)
        if (move_uploaded_file($_FILES['image']['tmp_name'], $targetFilePath)) {
            $stmt = $pdo->prepare("INSERT INTO portfolio (title, description, image_path) VALUES (:title, :desc, :path)");
            $stmt->execute([':title' => $title, ':desc' => $desc, ':path' => $targetFilePath]);
            $message = "Berhasil menambahkan item!";
        } else {
            $message = "Gagal memindahkan file gambar.";
        }
    } else {
        $message = "Harap pilih gambar yang valid.";
    }
}
?>

<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <title>Admin Panel - PT Jayainterior</title>
    <style>
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #f4f7f6; display: flex; justify-content: center; align-items: center; min-height: 100vh; margin: 0; }
        .card { background: white; padding: 30px; border-radius: 8px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); width: 100%; max-width: 400px; }
        h2 { text-align: center; color: #333; margin-top: 0; }
        .form-group { margin-bottom: 15px; }
        label { display: block; margin-bottom: 5px; color: #666; }
        input[type="text"], input[type="password"], textarea { width: 100%; padding: 10px; border: 1px solid #ddd; border-radius: 4px; box-sizing: border-box; }
        button { width: 100%; padding: 10px; background: #1a1a1a; color: white; border: none; border-radius: 4px; cursor: pointer; font-size: 16px; }
        button:hover { background: #333; }
        .msg { background: #e74c3c; color: white; padding: 10px; border-radius: 4px; margin-bottom: 15px; text-align: center; font-size: 14px; }
        .success { background: #2ecc71; }
        .logout { display: block; text-align: center; margin-top: 15px; color: #e74c3c; text-decoration: none; }
    </style>
</head>
<body>

<div class="card">
    <?php if (!isset($_SESSION['admin_logged_in'])): ?>
        <h2>Admin Login</h2>
        <?php if($message) echo "<div class='msg'>$message</div>"; ?>
        <form method="POST" action="">
            <div class="form-group"><label>Username</label><input type="text" name="username" required></div>
            <div class="form-group"><label>Password</label><input type="password" name="password" required></div>
            <button type="submit" name="login">Login</button>
        </form>
    <?php else: ?>
        <h2>Tambah Portofolio</h2>
        <?php if($message) echo "<div class='msg success'>$message</div>"; ?>
        <form method="POST" action="" enctype="multipart/form-data">
            <div class="form-group"><label>Judul Proyek</label><input type="text" name="title" required></div>
            <div class="form-group"><label>Deskripsi</label><textarea name="description" rows="4" required></textarea></div>
            <div class="form-group"><label>Gambar Proyek</label><input type="file" name="image" accept="image/*" required></div>
            <button type="submit" name="upload">Upload & Simpan</button>
        </form>
        <a href="?action=logout" class="logout">Logout</a>
    <?php endif; ?>
</div>

</body>
</html>