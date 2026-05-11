<?php
/**
 * api.php — Backend API untuk PT Jayainterior Berkah Selalu
 * 
 * Fitur:
 *  - Login admin dengan bcrypt password + JWT token
 *  - CRUD portofolio (upload gambar, list, delete)
 *  - Form kontak (simpan ke database + opsional kirim email)
 *  - CORS + rate limiting dasar
 *  - Validasi & sanitasi input
 * 
 * Persyaratan: PHP 7.4+, MySQL 5.7+ / MariaDB 10.3+, GD / Imagick
 */

/* ════════════════════════════════════════════
   KONFIGURASI — sesuaikan dengan server Anda
   ════════════════════════════════════════════ */
define('DB_HOST',     'localhost');
define('DB_NAME',     'pt_parhan');           // nama database (sesuai database.sql)
define('DB_USER',     'root');                // user MySQL — ganti di produksi!
define('DB_PASS',     '');                    // password MySQL — ganti di produksi!
define('DB_CHARSET',  'utf8mb4');

define('JWT_SECRET',  'c87aa6ab426b6c5c3c2ec46c0f281b1ced82512fe39e7740a0ae271ef28d3370');  // ← sudah diset, ganti jika perlu
define('JWT_EXPIRE',  3600 * 8);              // token berlaku 8 jam

define('UPLOAD_DIR',  __DIR__ . '/uploads/portfolio/');
define('UPLOAD_URL',  'uploads/portfolio/');  // URL relatif ke web root
define('MAX_FILE_SIZE', 5 * 1024 * 1024);     // 5 MB
define('ALLOWED_MIME', ['image/jpeg','image/png','image/webp','image/gif']);

define('RATE_LIMIT_LOGIN', 10);               // max percobaan login per 15 menit per IP
define('ADMIN_USER',  'admin');               // username admin (ubah sesuai kebutuhan)

/* ═══════════════════════════════════════════
   HEADER & CORS
   ═══════════════════════════════════════════ */
header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: SAMEORIGIN');

// Izinkan request dari domain yang sama (sesuaikan jika beda domain)
$allowed_origin = isset($_SERVER['HTTP_ORIGIN']) ? $_SERVER['HTTP_ORIGIN'] : '*';
header("Access-Control-Allow-Origin: $allowed_origin");
header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type, Authorization');
header('Access-Control-Allow-Credentials: true');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(204);
    exit;
}

/* ═══════════════════════════════════════════
   BUAT FOLDER UPLOAD JIKA BELUM ADA
   ═══════════════════════════════════════════ */
if (!is_dir(UPLOAD_DIR)) {
    mkdir(UPLOAD_DIR, 0755, true);
}

/* ═══════════════════════════════════════════
   KONEKSI DATABASE
   ═══════════════════════════════════════════ */
function getDB(): PDO {
    static $pdo = null;
    if ($pdo === null) {
        try {
            $dsn = 'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=' . DB_CHARSET;
            $pdo = new PDO($dsn, DB_USER, DB_PASS, [
                PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES   => false,
            ]);
        } catch (PDOException $e) {
            respond(500, false, 'Koneksi database gagal.');
        }
    }
    return $pdo;
}

/* ═══════════════════════════════════════════
   HELPER FUNCTIONS
   ═══════════════════════════════════════════ */

/** Kirim JSON response dan hentikan eksekusi */
function respond(int $code, bool $success, string $message, array $data = []): void {
    http_response_code($code);
    $res = ['success' => $success, 'message' => $message];
    if (!empty($data)) $res = array_merge($res, $data);
    echo json_encode($res, JSON_UNESCAPED_UNICODE);
    exit;
}

/** Baca body JSON dari request */
function getJsonBody(): array {
    $raw = file_get_contents('php://input');
    $decoded = json_decode($raw, true);
    return is_array($decoded) ? $decoded : [];
}

/** Sanitasi string */
function clean(string $s): string {
    return htmlspecialchars(strip_tags(trim($s)), ENT_QUOTES, 'UTF-8');
}

/** Validasi email */
function validEmail(string $e): bool {
    return (bool) filter_var($e, FILTER_VALIDATE_EMAIL);
}

/* ─── JWT ─── */

/** Encode JWT (header.payload.signature, HMAC-SHA256) */
function jwtEncode(array $payload): string {
    $header  = base64url_encode(json_encode(['alg'=>'HS256','typ'=>'JWT']));
    $payload = base64url_encode(json_encode($payload));
    $sig     = base64url_encode(hash_hmac('sha256', "$header.$payload", JWT_SECRET, true));
    return "$header.$payload.$sig";
}

/** Decode & verifikasi JWT, return payload atau null */
function jwtDecode(string $token): ?array {
    $parts = explode('.', $token);
    if (count($parts) !== 3) return null;
    [$header, $payload, $sig] = $parts;
    $expected = base64url_encode(hash_hmac('sha256', "$header.$payload", JWT_SECRET, true));
    if (!hash_equals($expected, $sig)) return null;
    $data = json_decode(base64url_decode($payload), true);
    if (!$data || (isset($data['exp']) && $data['exp'] < time())) return null;
    return $data;
}

function base64url_encode(string $data): string {
    return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
}
function base64url_decode(string $data): string {
    return base64_decode(strtr($data, '-_', '+/') . str_repeat('=', (4 - strlen($data) % 4) % 4));
}

/** Ambil token dari header Authorization atau body */
function getToken(array $body = []): string {
    $auth = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
    if (preg_match('/Bearer\s+(.+)$/i', $auth, $m)) return $m[1];
    return $body['token'] ?? '';
}

/** Verifikasi token admin, hentikan jika tidak valid */
function requireAdmin(array $body = []): array {
    $token   = getToken($body);
    $payload = $token ? jwtDecode($token) : null;
    $role    = $payload['role'] ?? '';
    if (!$payload || !in_array($role, ['admin', 'superadmin'])) {
        respond(401, false, 'Tidak terautentikasi. Silakan login ulang.');
    }
    return $payload;
}

/* ─── Rate limiting sederhana via database ─── */
function checkRateLimit(string $action, string $ip): void {
    $db  = getDB();
    $now = time();
    $window = 900; // 15 menit
    $max    = RATE_LIMIT_LOGIN;

    // Bersihkan entri lama
    $db->prepare("DELETE FROM rate_limit WHERE created_at < ?")
       ->execute([$now - $window]);

    // Hitung percobaan dalam window
    $stmt = $db->prepare("SELECT COUNT(*) FROM rate_limit WHERE action=? AND ip=? AND created_at > ?");
    $stmt->execute([$action, $ip, $now - $window]);
    $count = (int) $stmt->fetchColumn();

    if ($count >= $max) {
        respond(429, false, 'Terlalu banyak percobaan. Coba lagi dalam 15 menit.');
    }

    // Catat percobaan baru
    $db->prepare("INSERT INTO rate_limit (action, ip, created_at) VALUES (?,?,?)")
       ->execute([$action, $ip, $now]);
}

/* ═══════════════════════════════════════════
   ROUTER — pilih action berdasarkan request
   ═══════════════════════════════════════════ */
$method = $_SERVER['REQUEST_METHOD'];
$action = '';

if ($method === 'GET') {
    $action = $_GET['action'] ?? '';
} elseif ($method === 'POST') {
    // Coba baca dari JSON body, fallback ke $_POST (multipart/form-data)
    $body   = getJsonBody();
    $action = $body['action'] ?? ($_POST['action'] ?? '');
} else {
    respond(405, false, 'Metode tidak diizinkan.');
}

switch ($action) {
    case 'login':            handleLogin($body ?? []); break;
    case 'get_portfolio':    handleGetPortfolio();     break;
    case 'upload_portfolio': handleUploadPortfolio();  break;
    case 'delete_portfolio': handleDeletePortfolio($body ?? []); break;
    case 'send_contact':     handleSendContact($body ?? []);     break;
    default:
        respond(400, false, "Action '$action' tidak dikenal.");
}

/* ═══════════════════════════════════════════
   HANDLER: LOGIN
   ═══════════════════════════════════════════ */
function handleLogin(array $body): void {
    $ip       = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
    checkRateLimit('login', $ip);

    $username = clean($body['username'] ?? '');
    $password = $body['password'] ?? ''; // Jangan di-trim, spasi valid di password

    if (!$username || !$password) {
        respond(400, false, 'Username dan password wajib diisi.');
    }

    $db   = getDB();
    $stmt = $db->prepare("SELECT id, username, password, role FROM admins WHERE username = ? LIMIT 1");
    $stmt->execute([$username]);
    $admin = $stmt->fetch();

    if (!$admin || !password_verify($password, $admin['password'])) {
        // Simulasikan waktu verifikasi untuk mencegah timing attack
        password_hash('dummy', PASSWORD_BCRYPT);
        respond(401, false, 'Username atau password salah.');
    }

    // Buat JWT token
    $payload = [
        'sub'      => $admin['id'],
        'username' => $admin['username'],
        'role'     => $admin['role'],
        'iat'      => time(),
        'exp'      => time() + JWT_EXPIRE,
    ];
    $token = jwtEncode($payload);

    // Catat login berhasil
    $db->prepare("UPDATE admins SET last_login = NOW() WHERE id = ?")
       ->execute([$admin['id']]);

    respond(200, true, 'Login berhasil.', ['token' => $token, 'username' => $admin['username']]);
}

/* ═══════════════════════════════════════════
   HANDLER: GET PORTFOLIO
   ═══════════════════════════════════════════ */
function handleGetPortfolio(): void {
    $db   = getDB();
    $cat  = clean($_GET['category'] ?? '');
    $page = max(1, (int)($_GET['page'] ?? 1));
    $per  = min(50, max(1, (int)($_GET['per_page'] ?? 20)));
    $off  = ($page - 1) * $per;

    $sql    = "SELECT id, title, category, description, image_url AS image, created_at FROM portfolio WHERE status='active'";
    $params = [];

    if ($cat) {
        $sql    .= " AND category = ?";
        $params[] = $cat;
    }

    $sql .= " ORDER BY sort_order ASC, created_at DESC LIMIT ? OFFSET ?";
    $params[] = $per;
    $params[] = $off;

    $stmt = $db->prepare($sql);
    $stmt->execute($params);
    $items = $stmt->fetchAll();

    // Hitung total untuk pagination
    $countSql = "SELECT COUNT(*) FROM portfolio WHERE status='active'" . ($cat ? " AND category=?" : "");
    $cStmt    = $db->prepare($countSql);
    $cStmt->execute($cat ? [$cat] : []);
    $total = (int) $cStmt->fetchColumn();

    respond(200, true, '', [
        'data'       => $items,
        'total'      => $total,
        'page'       => $page,
        'per_page'   => $per,
        'last_page'  => (int) ceil($total / $per),
    ]);
}

/* ═══════════════════════════════════════════
   HANDLER: UPLOAD PORTFOLIO
   ═══════════════════════════════════════════ */
function handleUploadPortfolio(): void {
    requireAdmin($_POST);

    $title    = clean($_POST['title']       ?? '');
    $category = clean($_POST['category']    ?? '');
    $desc     = clean($_POST['description'] ?? '');

    if (!$title)    respond(400, false, 'Judul proyek wajib diisi.');
    if (!$category) respond(400, false, 'Kategori wajib dipilih.');

    $validCats = ['residensial','komersial','restoran','hotel','furnitur'];
    if (!in_array($category, $validCats)) respond(400, false, 'Kategori tidak valid.');

    /* Proses file upload */
    if (!isset($_FILES['image']) || $_FILES['image']['error'] !== UPLOAD_ERR_OK) {
        respond(400, false, 'File gambar wajib diunggah.');
    }

    $file = $_FILES['image'];

    if ($file['size'] > MAX_FILE_SIZE) respond(400, false, 'Ukuran file maksimal 5 MB.');

    // Verifikasi MIME type sungguhan (bukan hanya ekstensi)
    $finfo    = finfo_open(FILEINFO_MIME_TYPE);
    $mimeType = finfo_file($finfo, $file['tmp_name']);
    finfo_close($finfo);

    if (!in_array($mimeType, ALLOWED_MIME)) {
        respond(400, false, 'Format file tidak didukung. Gunakan JPG, PNG, atau WEBP.');
    }

    $ext      = pathinfo($file['name'], PATHINFO_EXTENSION);
    $ext      = strtolower(in_array($ext, ['jpg','jpeg','png','webp','gif']) ? $ext : 'jpg');
    $filename = uniqid('pf_', true) . '.' . $ext;
    $dest     = UPLOAD_DIR . $filename;

    if (!move_uploaded_file($file['tmp_name'], $dest)) {
        respond(500, false, 'Gagal menyimpan file. Periksa permission folder uploads/.');
    }

    $imageUrl = UPLOAD_URL . $filename;

    $db   = getDB();
    $stmt = $db->prepare(
        "INSERT INTO portfolio (title, category, description, image_url, image_filename, status, created_at)
         VALUES (?, ?, ?, ?, ?, 'active', NOW())"
    );
    $stmt->execute([$title, $category, $desc, $imageUrl, $filename]);
    $newId = $db->lastInsertId();

    respond(201, true, 'Portofolio berhasil ditambahkan.', [
        'data' => [
            'id'          => $newId,
            'title'       => $title,
            'category'    => $category,
            'description' => $desc,
            'image'       => $imageUrl,
        ]
    ]);
}

/* ═══════════════════════════════════════════
   HANDLER: DELETE PORTFOLIO
   ═══════════════════════════════════════════ */
function handleDeletePortfolio(array $body): void {
    requireAdmin($body);

    $id = (int)($body['id'] ?? 0);
    if (!$id) respond(400, false, 'ID tidak valid.');

    $db   = getDB();
    $stmt = $db->prepare("SELECT image_filename FROM portfolio WHERE id = ?");
    $stmt->execute([$id]);
    $row  = $stmt->fetch();

    if (!$row) respond(404, false, 'Item tidak ditemukan.');

    // Hapus file fisik
    $filePath = UPLOAD_DIR . $row['image_filename'];
    if ($row['image_filename'] && file_exists($filePath)) {
        unlink($filePath);
    }

    $db->prepare("DELETE FROM portfolio WHERE id = ?")->execute([$id]);

    respond(200, true, 'Item berhasil dihapus.');
}

/* ═══════════════════════════════════════════
   HANDLER: SEND CONTACT
   ═══════════════════════════════════════════ */
function handleSendContact(array $body): void {
    $ip = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
    checkRateLimit('contact', $ip);

    $name    = clean($body['name']    ?? '');
    $email   = clean($body['email']   ?? '');
    $phone   = clean($body['phone']   ?? '');
    $service = clean($body['service'] ?? '');
    $message = clean($body['message'] ?? '');

    if (!$name)             respond(400, false, 'Nama wajib diisi.');
    if (!$email)            respond(400, false, 'Email wajib diisi.');
    if (!validEmail($email)) respond(400, false, 'Format email tidak valid.');

    $db   = getDB();
    $stmt = $db->prepare(
        "INSERT INTO contacts (name, email, phone, service, message, ip_address, created_at)
         VALUES (?, ?, ?, ?, ?, ?, NOW())"
    );
    $stmt->execute([$name, $email, $phone, $service, $message, $ip]);

    // Opsional: kirim email notifikasi ke admin
    // sendContactEmail($name, $email, $phone, $service, $message);

    respond(201, true, 'Pesan Anda telah diterima. Kami akan segera menghubungi Anda.');
}

/**
 * Opsional: kirim email notifikasi
 * Aktifkan jika server mendukung mail() atau pakai PHPMailer/SMTP
 */
/*
function sendContactEmail(string $name, string $from, string $phone, string $service, string $msg): void {
    $to      = 'info@jayainterior.co.id';
    $subject = "Pesan Baru dari $name — PT Jayainterior";
    $body    = "Nama: $name\nEmail: $from\nTelepon: $phone\nLayanan: $service\n\nPesan:\n$msg";
    $headers = "From: noreply@jayainterior.co.id\r\nReply-To: $from";
    mail($to, $subject, $body, $headers);
}
*/