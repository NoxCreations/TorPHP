<?php

declare(strict_types=1);

/**
 * Live client smoke test: consensus, clearnet GET/HEAD, raw TCP, DNS and POST.
 *
 * Run: php tests/live_client.php
 * Set TORPHP_LIVE_CACHE to reuse a consensus cache across runs.
 */

require __DIR__ . '/../autoload.php';

use Torv3\TorClient;

$cache = getenv('TORPHP_LIVE_CACHE') ?: sys_get_temp_dir() . '/torphp-live-cache.json';
$failures = 0;
$started = microtime(true);

function report(string $name, bool $ok, string $detail = ''): void
{
    global $failures;
    if ($ok) {
        echo "  PASS  {$name}" . ($detail !== '' ? " ({$detail})" : '') . "\n";
    } else {
        $failures++;
        echo "  FAIL  {$name}" . ($detail !== '' ? " ({$detail})" : '') . "\n";
    }
}

try {
    $tor = TorClient::create($cache);
    $tor->bootstrap();
    report('bootstrap', count($tor->relays()) > 100, count($tor->relays()) . ' relays, ' . round(microtime(true) - $started, 1) . 's');

    $t = microtime(true);
    $get = $tor->request('http://example.com/', ['allowClearnet' => true, 'timeout' => 30]);
    report('clearnet GET', $get['status'] === 200 && str_contains($get['body'], 'Example Domain'), $get['status'] . ', ' . strlen($get['body']) . ' bytes, ' . round(microtime(true) - $t, 1) . 's');

    $t = microtime(true);
    $head = $tor->head('http://example.com/', ['allowClearnet' => true, 'timeout' => 30]);
    report('HEAD', $head['status'] === 200 && $head['body'] === '', $head['status'] . ', ' . round(microtime(true) - $t, 1) . 's');

    $t = microtime(true);
    $socket = $tor->connect('example.com', 80, ['allowClearnet' => true, 'timeout' => 30]);
    $socket->sendAll("GET / HTTP/1.0\r\nHost: example.com\r\nConnection: close\r\n\r\n");
    $raw = $socket->recvAll(2048);
    $socket->close();
    report('raw TCP', str_starts_with($raw, 'HTTP/1.'), strtok($raw, "\r\n") . ', ' . round(microtime(true) - $t, 1) . 's');

    $t = microtime(true);
    $answers = $tor->resolve('example.com', ['allowClearnet' => true, 'timeout' => 30]);
    $valid = false;
    foreach ($answers as $answer) {
        $valid = $valid || filter_var($answer, FILTER_VALIDATE_IP) !== false;
    }
    report('DNS resolve', $valid, implode(',', $answers) . ', ' . round(microtime(true) - $t, 1) . 's');

    $t = microtime(true);
    try {
        $post = $tor->post('https://httpbin.org/post', [
            'json' => ['from' => 'torphp'],
            'allowClearnet' => true,
            'headers' => ['X-Test' => 'torphp'],
            'timeout' => 40,
        ]);
        report('POST JSON', $post['status'] === 200 && str_contains($post['body'], 'torphp'), $post['status'] . ', ' . strlen($post['body']) . ' bytes, ' . round(microtime(true) - $t, 1) . 's');
    } catch (Throwable $e) {
        // httpbin is a third-party service; report its failure without
        // invalidating the client checks above.
        echo '  SKIP  POST JSON (' . $e->getMessage() . ")\n";
    }
} catch (Throwable $e) {
    echo '  FAIL  ' . get_class($e) . ': ' . $e->getMessage() . "\n";
    $failures++;
}

echo "\n" . ($failures === 0 ? 'All live client checks passed.' : $failures . ' live client check(s) failed.') . "\n";
exit($failures === 0 ? 0 : 1);
