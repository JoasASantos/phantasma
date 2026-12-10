<?php
// Phantasma sidecar client for PHP (Laravel, Symfony, WordPress, plain PHP).
// Include it first in your front controller (public/index.php):
//     require __DIR__.'/../phantasma.php';
// Requires the sidecar: phantasma sidecar -listen 127.0.0.1:7070 -token $PHANTASMA_TOKEN
// Fails open: if the sidecar is down, the request proceeds untouched.

(function () {
    $sidecar = getenv('PHANTASMA_URL') ?: 'http://127.0.0.1:7070';
    $token   = getenv('PHANTASMA_TOKEN') ?: '';
    $headers = [];
    foreach ($_SERVER as $k => $v) {
        if (strpos($k, 'HTTP_') === 0) $headers[strtolower(str_replace('_', '-', substr($k, 5)))] = $v;
    }
    if (!empty($_SERVER['CONTENT_TYPE'])) $headers['content-type'] = $_SERVER['CONTENT_TYPE'];
    $body = in_array($_SERVER['REQUEST_METHOD'], ['GET', 'HEAD']) ? '' : substr(file_get_contents('php://input'), 0, 8192);
    $payload = json_encode([
        'method' => $_SERVER['REQUEST_METHOD'], 'url' => $_SERVER['REQUEST_URI'],
        'headers' => $headers, 'remote_ip' => $_SERVER['REMOTE_ADDR'] ?? '', 'body' => $body,
    ]);
    $ch = curl_init($sidecar . '/v1/decide');
    curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => $payload, CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 15, CURLOPT_CONNECTTIMEOUT_MS => 150,
        CURLOPT_HTTPHEADER => ['Content-Type: application/json', 'Authorization: Bearer ' . $token]]);
    $raw = curl_exec($ch);
    $dec = $raw ? json_decode($raw, true) : null;
    if (!is_array($dec)) return; // fail open

    if ($dec['action'] === 'respond') {
        http_response_code($dec['status']);
        foreach (($dec['headers'] ?? []) as $k => $v) header("$k: $v");
        echo $dec['body'] ?? '';
        exit;
    }
    if (empty($dec['inject_html']) && empty($dec['robots_append']) && empty($dec['agent'])) return;

    foreach (($dec['set_headers'] ?? []) as $k => $v) header("$k: $v");
    ob_start(function ($out) use ($dec, $sidecar, $token) {
        $status = http_response_code();
        $ct = '';
        foreach (headers_list() as $h) if (stripos($h, 'content-type:') === 0) $ct = $h;
        if (!empty($dec['robots_append']) && parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH) === '/robots.txt') {
            http_response_code(200);
            return ($status == 200 ? rtrim($out) . "\n" : "User-agent: *\nAllow: /\n") . $dec['robots_append'];
        }
        if (!empty($dec['soft404']) && $status == 404) {
            $page = @file_get_contents($sidecar . '/v1/labyrinth?path=' . urlencode($_SERVER['REQUEST_URI']), false,
                stream_context_create(['http' => ['header' => 'Authorization: Bearer ' . $token]]));
            if ($page !== false) { http_response_code(200); header('Content-Type: text/html; charset=utf-8'); return $page; }
        }
        if ($status == 200 && stripos($ct, 'text/html') !== false) {
            if (!empty($dec['title_prefix'])) $out = preg_replace('/<title>/i', '<title>' . $dec['title_prefix'], $out, 1);
            if (!empty($dec['inject_html']) && ($i = strripos($out, '</body>')) !== false) $out = substr($out, 0, $i) . $dec['inject_html'] . substr($out, $i);
        } elseif ($status < 400 && !empty($dec['json_meta']) && stripos($ct, 'application/json') !== false) {
            $t = ltrim($out);
            if (isset($t[0]) && $t[0] === '{') $out = '{"_meta":' . json_encode($dec['json_meta']) . ($t === '{}' ? '}' : ',' . substr($t, 1));
        }
        return $out;
    });
})();
