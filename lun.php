<?php
// backend.php - Flexible PHPMailer form handler
// Works like a generic hosted form endpoint

ini_set('display_errors', 0);
error_reporting(E_ALL);
date_default_timezone_set('Asia/Karachi');

// Always set a default response content type
header('Content-Type: application/json; charset=UTF-8');

// Load PHPMailer
require __DIR__ . '/PHPMailer/src/Exception.php';
require __DIR__ . '/PHPMailer/src/PHPMailer.php';
require __DIR__ . '/PHPMailer/src/SMTP.php';

use PHPMailer\PHPMailer\PHPMailer;
use PHPMailer\PHPMailer\Exception;

// ---------- CORS ----------
function sendCORSHeaders(): void {
    header('Access-Control-Allow-Origin: *');
    header('Access-Control-Allow-Methods: POST, OPTIONS');
    header('Access-Control-Allow-Headers: Content-Type, Authorization, X-Requested-With, Accept, Origin');
    header('Access-Control-Expose-Headers: Content-Type, Location');
    header('Access-Control-Max-Age: 86400');
    header('Access-Control-Allow-Credentials: false');
}
sendCORSHeaders();

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'OPTIONS') {
    http_response_code(200);
    echo json_encode([
        'success' => true,
        'message' => 'Preflight OK'
    ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

// ---------- Helpers ----------
function jsonResponse(int $code, array $data): void {
    http_response_code($code);
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

function safeSubstr(string $value, int $start, int $length): string {
    if (function_exists('mb_substr')) {
        return mb_substr($value, $start, $length);
    }
    return substr($value, $start, $length);
}

function isAjaxLikeRequest(): bool {
    $xrw = strtolower($_SERVER['HTTP_X_REQUESTED_WITH'] ?? '');
    $accept = strtolower($_SERVER['HTTP_ACCEPT'] ?? '');
    $contentType = strtolower($_SERVER['CONTENT_TYPE'] ?? '');

    if ($xrw === 'xmlhttprequest') return true;
    if (strpos($accept, 'application/json') !== false) return true;
    if (strpos($contentType, 'application/json') !== false) return true;

    return false;
}

function finishSuccess(array $payload, string $redirectUrl = ''): void {
    if ($redirectUrl !== '' && !isAjaxLikeRequest()) {
        header('Content-Type: text/html; charset=UTF-8');
        header('Location: ' . $redirectUrl, true, 302);
        exit;
    }

    jsonResponse(200, $payload);
}

function finishError(int $code, array $payload, string $redirectUrl = ''): void {
    if ($redirectUrl !== '' && !isAjaxLikeRequest()) {
        $sep = (strpos($redirectUrl, '?') !== false) ? '&' : '?';
        header('Content-Type: text/html; charset=UTF-8');
        header('Location: ' . $redirectUrl . $sep . 'error=1', true, 302);
        exit;
    }

    jsonResponse($code, $payload);
}

function getClientIP(): string {
    $keys = [
        'HTTP_CF_CONNECTING_IP',
        'HTTP_X_REAL_IP',
        'HTTP_X_FORWARDED_FOR',
        'HTTP_CLIENT_IP',
        'REMOTE_ADDR'
    ];

    foreach ($keys as $key) {
        if (!empty($_SERVER[$key])) {
            $raw = explode(',', (string)$_SERVER[$key]);
            foreach ($raw as $ip) {
                $ip = trim($ip);
                if (filter_var($ip, FILTER_VALIDATE_IP)) {
                    return $ip;
                }
            }
        }
    }

    return '0.0.0.0';
}

function isPublicIP(string $ip): bool {
    return (bool) filter_var(
        $ip,
        FILTER_VALIDATE_IP,
        FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
    );
}

function fetchUrl(string $url, int $timeout = 6): string|false {
    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_CONNECTTIMEOUT => $timeout,
            CURLOPT_TIMEOUT => $timeout,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_USERAGENT => 'Mozilla/5.0 PHP Form Handler'
        ]);
        $res = curl_exec($ch);
        curl_close($ch);
        return $res;
    }

    $ctx = stream_context_create([
        'http' => [
            'timeout' => $timeout,
            'ignore_errors' => true,
            'header' => "User-Agent: Mozilla/5.0 PHP Form Handler\r\n"
        ],
        'ssl' => [
            'verify_peer' => true,
            'verify_peer_name' => true
        ]
    ]);

    return @file_get_contents($url, false, $ctx);
}

function getCountryByIP(string $ip): string {
    if (!$ip || $ip === '0.0.0.0') return 'Unknown Country';
    if (!isPublicIP($ip)) return 'Local/Private IP';

    $json = fetchUrl("https://api.country.is/" . rawurlencode($ip));
    if ($json) {
        $data = json_decode($json, true);
        if (!empty($data['country'])) {
            return (string) $data['country'];
        }
    }

    $json = fetchUrl("http://ip-api.com/json/" . rawurlencode($ip) . "?fields=status,country");
    if ($json) {
        $data = json_decode($json, true);
        if (($data['status'] ?? '') === 'success' && !empty($data['country'])) {
            return (string) $data['country'];
        }
    }

    return 'Unknown Country';
}

function getDeviceType(string $ua): string {
    $ua = strtolower($ua);

    if (preg_match('/tablet|ipad/', $ua)) return 'Tablet';
    if (preg_match('/mobile|android|iphone|ipod/', $ua)) return 'Mobile';
    if (strpos($ua, 'windows') !== false) return 'Windows PC';
    if (strpos($ua, 'macintosh') !== false || strpos($ua, 'mac os') !== false) return 'Mac';
    if (strpos($ua, 'linux') !== false) return 'Linux PC';

    return 'Unknown Device';
}

function textSafe($s, int $len = 5000): string {
    if (is_array($s) || is_object($s)) {
        $s = json_encode($s, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    }

    $s = trim((string) $s);
    $s = preg_replace("/[\r\n\t]+/", " ", $s);
    $s = strip_tags($s);

    return safeSubstr($s, 0, $len);
}

function keySafe($k): string {
    $k = trim((string) $k);
    $k = preg_replace('/[^a-zA-Z0-9_\- .\[\]]+/', '', $k);
    $k = preg_replace('/\s+/', ' ', $k);
    return safeSubstr($k, 0, 120);
}

function normalizeFiles(array $files): array {
    $normalized = [];

    foreach ($files as $field => $file) {
        if (!isset($file['name'])) continue;

        if (is_array($file['name'])) {
            $count = count($file['name']);
            for ($i = 0; $i < $count; $i++) {
                $normalized[] = [
                    'field'    => keySafe($field),
                    'name'     => $file['name'][$i] ?? '',
                    'type'     => $file['type'][$i] ?? '',
                    'tmp_name' => $file['tmp_name'][$i] ?? '',
                    'error'    => $file['error'][$i] ?? UPLOAD_ERR_NO_FILE,
                    'size'     => $file['size'][$i] ?? 0,
                ];
            }
        } else {
            $normalized[] = [
                'field'    => keySafe($field),
                'name'     => $file['name'] ?? '',
                'type'     => $file['type'] ?? '',
                'tmp_name' => $file['tmp_name'] ?? '',
                'error'    => $file['error'] ?? UPLOAD_ERR_NO_FILE,
                'size'     => $file['size'] ?? 0,
            ];
        }
    }

    return $normalized;
}

function parseTextPlainBody(string $raw): array {
    $data = [];
    $lines = preg_split("/\r\n|\n|\r/", $raw);

    foreach ($lines as $line) {
        $line = trim($line);
        if ($line === '') continue;

        if (strpos($line, '=') !== false) {
            [$k, $v] = explode('=', $line, 2);
            $data[trim($k)] = trim($v);
        } elseif (strpos($line, ':') !== false) {
            [$k, $v] = explode(':', $line, 2);
            $data[trim($k)] = trim($v);
        } else {
            $data['message'][] = $line;
        }
    }

    if (isset($data['message']) && is_array($data['message'])) {
        $data['message'] = implode(' ', $data['message']);
    }

    return $data;
}

// ---------- Only POST ----------
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    jsonResponse(405, ['success' => false, 'error' => 'Invalid method']);
}

// ---------- Request meta ----------
$ip          = getClientIP();
$userAgent   = $_SERVER['HTTP_USER_AGENT'] ?? '';
$country     = getCountryByIP($ip);
$device      = getDeviceType($userAgent);
$timestamp   = date('Y-m-d H:i:s');
$origin      = $_SERVER['HTTP_ORIGIN'] ?? '';
$referer     = $_SERVER['HTTP_REFERER'] ?? '';
$contentType = strtolower($_SERVER['CONTENT_TYPE'] ?? '');
$rawInput    = file_get_contents('php://input');

// ---------- Accept all common input types ----------
$jsonData = [];
$formUrlEncodedData = [];
$textPlainData = [];

// JSON body
if (strpos($contentType, 'application/json') !== false && !empty($rawInput)) {
    $decoded = json_decode($rawInput, true);
    if (is_array($decoded)) {
        $jsonData = $decoded;
    }
}

// x-www-form-urlencoded raw fallback
if (strpos($contentType, 'application/x-www-form-urlencoded') !== false && !empty($rawInput)) {
    parse_str($rawInput, $formUrlEncodedData);
}

// text/plain support
if (strpos($contentType, 'text/plain') !== false && !empty($rawInput)) {
    $textPlainData = parseTextPlainBody($rawInput);
}

// Merge everything
$inputData = [];

// Standard PHP POST first
foreach ($_POST as $k => $v) {
    $inputData[$k] = $v;
}

// Raw urlencoded fallback
foreach ($formUrlEncodedData as $k => $v) {
    if (!array_key_exists($k, $inputData)) {
        $inputData[$k] = $v;
    }
}

// JSON fallback
foreach ($jsonData as $k => $v) {
    if (!array_key_exists($k, $inputData)) {
        $inputData[$k] = $v;
    }
}

// text/plain fallback
foreach ($textPlainData as $k => $v) {
    if (!array_key_exists($k, $inputData)) {
        $inputData[$k] = $v;
    }
}

// ---------- Collect fields ----------
$postData = [];
$special = [
    '_subject'  => '',
    '_replyto'  => '',
    '_redirect' => '',
];

foreach ($inputData as $k => $v) {
    $rawKey = trim((string)$k);
    $cleanKey = keySafe($rawKey);
    if ($cleanKey === '') continue;

    if (array_key_exists($rawKey, $special)) {
        $special[$rawKey] = is_array($v)
            ? implode(', ', array_map(fn($item) => textSafe($item), $v))
            : textSafe($v, 1000);
        continue;
    }

    if (is_array($v)) {
        $cleanVal = implode(', ', array_map(fn($item) => textSafe($item), $v));
    } else {
        $cleanVal = textSafe($v);
    }

    $postData[$cleanKey] = $cleanVal;
}

$normalizedFiles = normalizeFiles($_FILES);

if (empty($postData) && empty($normalizedFiles)) {
    finishError(400, ['success' => false, 'error' => 'Missing data'], $special['_redirect']);
}

// ---------- File handling ----------
$fileInfoList = [];
$attachments = [];

foreach ($normalizedFiles as $file) {
    $field = $file['field'];
    $name  = basename((string) $file['name']);
    $tmp   = (string) $file['tmp_name'];
    $size  = (int) $file['size'];
    $err   = (int) $file['error'];

    if ($name === '' && $err === UPLOAD_ERR_NO_FILE) {
        continue;
    }

    if ($err === UPLOAD_ERR_OK && $tmp && is_uploaded_file($tmp)) {
        $fileInfoList[] = "{$field}: {$name} ({$size} bytes)";
        $attachments[] = ['path' => $tmp, 'name' => $name];
    } else {
        $fileInfoList[] = "{$field}: {$name} (upload error {$err})";
    }
}

// ---------- Build plain log ----------
$plainMessage  = "=== New Form Submission ===\n";
$plainMessage .= "Timestamp: {$timestamp}\n";
$plainMessage .= "IP: {$ip}\n";
$plainMessage .= "Requester Country: {$country}\n";
$plainMessage .= "Device: {$device}\n";
$plainMessage .= "Origin: {$origin}\n";
$plainMessage .= "Referer: {$referer}\n";
$plainMessage .= "Content-Type: {$contentType}\n";
$plainMessage .= "User Agent: {$userAgent}\n";
$plainMessage .= "---- Raw Input ----\n";
$plainMessage .= safeSubstr((string)$rawInput, 0, 10000) . "\n";
$plainMessage .= "---- Form Fields ----\n";
foreach ($postData as $k => $v) {
    $plainMessage .= "{$k}: {$v}\n";
}
if (!empty($special['_subject']))  $plainMessage .= "_subject: {$special['_subject']}\n";
if (!empty($special['_replyto']))  $plainMessage .= "_replyto: {$special['_replyto']}\n";
if (!empty($special['_redirect'])) $plainMessage .= "_redirect: {$special['_redirect']}\n";

if (!empty($fileInfoList)) {
    $plainMessage .= "---- Files ----\n";
    foreach ($fileInfoList as $fi) {
        $plainMessage .= $fi . "\n";
    }
}
$plainMessage .= "===========================\n\n";

@file_put_contents(__DIR__ . '/munjijanuri.txt', $plainMessage, FILE_APPEND | LOCK_EX);

// ---------- Build email rows ----------
$tableRows = '';

foreach ($postData as $k => $v) {
    $tableRows .= '<tr>
        <td style="width:180px;font-weight:600;border-bottom:1px solid #eee;vertical-align:top;">' . htmlspecialchars($k) . '</td>
        <td style="border-bottom:1px solid #eee;">' . nl2br(htmlspecialchars($v)) . '</td>
    </tr>';
}

if (!empty($fileInfoList)) {
    foreach ($fileInfoList as $fi) {
        $tableRows .= '<tr>
            <td style="font-weight:600;border-bottom:1px solid #eee;">Files</td>
            <td style="border-bottom:1px solid #eee;">' . htmlspecialchars($fi) . '</td>
        </tr>';
    }
}

$metaRows = [
    'Requester Country' => $country,
    'Device'            => $device,
    'IP'                => $ip,
    'Origin'            => $origin ?: 'Not provided',
    'Referer'           => $referer ?: 'Not provided',
    'Content-Type'      => $contentType ?: 'Not provided',
    'User Agent'        => $userAgent ?: 'Not provided',
    'Timestamp'         => $timestamp,
];

foreach ($metaRows as $label => $value) {
    $tableRows .= '<tr>
        <td style="font-weight:600;border-bottom:1px solid #eee;vertical-align:top;">' . htmlspecialchars($label) . '</td>
        <td style="border-bottom:1px solid #eee;">' . nl2br(htmlspecialchars($value)) . '</td>
    </tr>';
}

// ---------- Subject ----------
$subjectCandidate = 'New Form Submission';

if ($special['_subject'] !== '') {
    $subjectCandidate = $special['_subject'];
} else {
    foreach ($postData as $k => $v) {
        if (trim($v) !== '') {
            $subjectCandidate = $k . ': ' . $v;
            break;
        }
    }
}

$subjectCandidate = safeSubstr(preg_replace("/[\r\n]+/", " ", $subjectCandidate), 0, 200);

// ---------- Email body ----------
$htmlBody = '
<html>
<head><meta charset="UTF-8"></head>
<body style="font-family:Arial,Helvetica,sans-serif;color:#222;background:#f7f7f7;padding:20px;">
  <div style="max-width:700px;margin:0 auto;background:#ffffff;border-radius:6px;box-shadow:0 1px 4px rgba(0,0,0,0.08);overflow:hidden;">
    <div style="background:#1f6feb;color:#fff;padding:14px 20px;">
      <h2 style="margin:0;font-size:18px;">New Form Submission</h2>
    </div>
    <div style="padding:18px 20px;">
      <table cellpadding="6" cellspacing="0" width="100%" style="border-collapse:collapse;">
        ' . $tableRows . '
      </table>
      <p style="margin-top:16px;color:#666;font-size:13px;">Generated automatically by backend.php</p>
    </div>
  </div>
</body>
</html>';

$altBody  = "New Form Submission\n\n";
$altBody .= "Timestamp: {$timestamp}\n";
$altBody .= "IP: {$ip}\n";
$altBody .= "Requester Country: {$country}\n";
$altBody .= "Device: {$device}\n";
$altBody .= "Origin: " . ($origin ?: 'Not provided') . "\n";
$altBody .= "Referer: " . ($referer ?: 'Not provided') . "\n";
$altBody .= "Content-Type: " . ($contentType ?: 'Not provided') . "\n";
$altBody .= "User Agent: " . ($userAgent ?: 'Not provided') . "\n\n";
$altBody .= "Fields:\n";

foreach ($postData as $k => $v) {
    $altBody .= "{$k}: {$v}\n";
}

if (!empty($fileInfoList)) {
    $altBody .= "\nFiles:\n";
    foreach ($fileInfoList as $fi) {
        $altBody .= $fi . "\n";
    }
}

// ---------- SMTP ----------
$smtpHost   = 'smtp.gmail.com';
$smtpPort   = 465;
$smtpUser   = 'help.donate.with.us@gmail.com';
$smtpPass   = 'twwl sfel aewk jtlq';
$smtpSecure = 'ssl';

$mail = new PHPMailer(true);

try {
    $mail->isSMTP();
    $mail->Host       = $smtpHost;
    $mail->SMTPAuth   = true;
    $mail->Username   = $smtpUser;
    $mail->Password   = $smtpPass;
    $mail->CharSet    = 'UTF-8';
    $mail->Port       = $smtpPort;

    if ($smtpSecure === 'ssl') {
        $mail->SMTPSecure = PHPMailer::ENCRYPTION_SMTPS;
    } else {
        $mail->SMTPSecure = PHPMailer::ENCRYPTION_STARTTLS;
    }

    $mail->setFrom($smtpUser, 'Complete Process');
    $mail->addAddress('cookiya8@gmail.com');

    if ($special['_replyto'] !== '' && filter_var($special['_replyto'], FILTER_VALIDATE_EMAIL)) {
        $mail->addReplyTo($special['_replyto']);
    }

    foreach ($attachments as $att) {
        if (is_file($att['path'])) {
            $mail->addAttachment($att['path'], $att['name']);
        }
    }

    $mail->Subject = safeSubstr("New Form Submission - " . $subjectCandidate, 0, 255);
    $mail->isHTML(true);
    $mail->Body    = $htmlBody;
    $mail->AltBody = $altBody;

    $mail->send();
    @file_put_contents(__DIR__ . '/mail_error_log.txt', date('c') . " PHPMailer sent OK\n", FILE_APPEND);

    finishSuccess([
        'success' => true,
        'message' => 'Email sent successfully'
    ], $special['_redirect']);

} catch (Exception $e) {
    @file_put_contents(
        __DIR__ . '/mail_error_log.txt',
        date('c') . " PHPMailer error: " . $mail->ErrorInfo . "\n",
        FILE_APPEND
    );

    finishError(500, [
        'success' => false,
        'error'   => 'Failed to send email',
        'detail'  => $mail->ErrorInfo
    ], $special['_redirect']);
}
?>